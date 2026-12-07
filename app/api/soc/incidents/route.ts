import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { createSocIncident, refreshIncidentTimeline } from '@/lib/soc/incidents-and-response';
import { toSafePublicError } from '@/lib/security/errors';
import { redactSensitiveData, redactSensitiveText } from '@/lib/security/redaction';
import {
  canAccessTenantResource,
  filterTenantRows,
  getEngineErrorStatus,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { SocIncidentRecord, SocTimelineEntry } from '@/lib/types';

const CreateIncidentSchema = z.object({
  action: z.enum(['create', 'refresh_timeline']).default('create'),
  incidentId: z.string().optional(),
  title: z.string().min(3).max(200).optional(),
  summary: z.string().max(2000).optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
  alertIds: z.array(z.string()).max(100).optional(),
  assignedTo: z.string().max(120).nullable().optional(),
});

const UpdateIncidentSchema = z.object({
  id: z.string().min(1),
  status: z.enum(['new', 'investigating', 'contained', 'eradicated', 'recovered', 'closed']).optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
  assigned_to: z.string().max(120).nullable().optional(),
  summary: z.string().max(2000).optional(),
});

function escapeMarkdown(raw: unknown): string {
  return redactSensitiveText(String(raw ?? ''), { includePersonalData: true })
    .replace(/[\r\n]+/g, ' ')
    .replace(/([\\`*_{}\[\]()#+.!|>~-])/g, '\\$1');
}

function formatIncidentMarkdown(inc: SocIncidentRecord): string {
  const hosts = JSON.parse(inc.affected_hosts_json || '[]') as string[];
  const users = JSON.parse(inc.affected_users_json || '[]') as string[];
  const mitre = JSON.parse(inc.mitre_techniques_json || '[]') as string[];
  const alerts = JSON.parse(inc.alert_ids_json || '[]') as string[];
  const findings = JSON.parse(inc.linked_finding_ids_json || '[]') as string[];
  const hashes = JSON.parse(inc.evidence_hashes_json || '[]') as string[];
  const timeline = JSON.parse(inc.timeline_json || '[]') as SocTimelineEntry[];

  const lines = [
    `# AWM SOC INCIDENT REPORT — ${escapeMarkdown(inc.title)}`,
    `Incident ID: ${escapeMarkdown(inc.id)}`,
    `Severity: ${escapeMarkdown(inc.severity.toUpperCase())} | Priority: ${escapeMarkdown(inc.priority.toUpperCase())} | Status: ${escapeMarkdown(inc.status)}`,
    `Created By: ${escapeMarkdown(inc.created_by)} | Created At: ${escapeMarkdown(inc.created_at)}`,
    `Assigned To: ${escapeMarkdown(inc.assigned_to || 'Unassigned')}`,
    '',
    '## Executive Summary',
    escapeMarkdown(inc.summary),
    '',
    '## Blast Radius & MITRE ATT&CK Mapping',
    `- Affected Hosts: ${hosts.map(escapeMarkdown).join(', ') || 'None recorded'}`,
    `- Affected Users: ${users.map(escapeMarkdown).join(', ') || 'None recorded'}`,
    `- MITRE ATT&CK Techniques: ${mitre.map(escapeMarkdown).join(', ') || 'None tagged'}`,
    `- Correlated SOC Alerts: ${alerts.length}`,
    `- Cross-Linked Pentest Findings: ${findings.map(escapeMarkdown).join(', ') || 'None'}`,
    '',
    '## Chronological Attack & Investigation Timeline',
  ];

  if (timeline.length === 0) {
    lines.push('No timeline entries reconstructed.');
  } else {
    for (const entry of timeline) {
      lines.push(
        `- **${escapeMarkdown(entry.timestamp)}** [${escapeMarkdown(entry.source.toUpperCase())} · ${escapeMarkdown(entry.reference_id)}] ${escapeMarkdown(entry.title)}${
          entry.mitre_technique ? ` (${escapeMarkdown(entry.mitre_technique)})` : ''
        }`
      );
      lines.push(`  - ${escapeMarkdown(entry.detail)}`);
    }
  }

  lines.push('');
  lines.push('## Preserved Evidence SHA-256 Hashes');
  if (hashes.length === 0) {
    lines.push('No SHA-256 evidence hashes attached.');
  } else {
    for (const h of hashes) lines.push(`- \`${escapeMarkdown(h)}\``);
  }

  lines.push('');
  lines.push('---');
  lines.push('Built by AWM. Engineered by Eng. Abdulkadir Mohamud.');
  return lines.join('\n');
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const { searchParams } = new URL(req.url);
  const id = searchParams.get('id');
  const format = searchParams.get('format') || 'json';

  if (id) {
    const rawIncident = db.prepare('SELECT * FROM soc_incidents WHERE id = ?').get(id) as SocIncidentRecord | undefined;
    const incident = rawIncident
      ? redactSensitiveData(rawIncident, { includePersonalData: true })
      : undefined;
    if (!incident) {
      return NextResponse.json({ error: 'SOC incident not found' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, {
      organization_id: incident.organization_id || 'org-legacy-unassigned',
      department_id: incident.department_id ?? null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
    if (format === 'markdown') {
      return new NextResponse(formatIncidentMarkdown(incident), {
        status: 200,
        headers: {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': `attachment; filename="awm-soc-incident-${incident.id}.md"`,
          'Cache-Control': 'no-store, private',
        },
      });
    }
    return NextResponse.json({ incident }, { headers: { 'Cache-Control': 'no-store, private' } });
  }

  const rows = db
    .prepare('SELECT * FROM soc_incidents WHERE organization_id = ? ORDER BY updated_at DESC LIMIT 150')
    .all(scope.organizationId) as SocIncidentRecord[];
  const incidents = filterTenantRows(auth.ctx.user, rows).slice(0, 100);
  return NextResponse.json(
    { incidents: redactSensitiveData(incidents, { includePersonalData: true }) },
    { headers: { 'Cache-Control': 'no-store, private' } }
  );
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const body = await req.json().catch(() => null);
  const parsed = CreateIncidentSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid SOC incident payload' }, { status: 400 });
  }

  if (parsed.data.action === 'refresh_timeline') {
    if (!parsed.data.incidentId) {
      return NextResponse.json({ error: 'incidentId is required' }, { status: 400 });
    }
    const existing = db
      .prepare('SELECT * FROM soc_incidents WHERE id = ?')
      .get(parsed.data.incidentId) as SocIncidentRecord | undefined;
    if (!existing) {
      return NextResponse.json({ error: 'Incident not found' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, {
      organization_id: existing.organization_id || 'org-legacy-unassigned',
      department_id: existing.department_id ?? null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
    try {
      const incident = refreshIncidentTimeline(parsed.data.incidentId, scope.organizationId);
      return NextResponse.json(
        { incident: redactSensitiveData(incident, { includePersonalData: true }) },
        { headers: { 'Cache-Control': 'no-store, private' } }
      );
    } catch (err) {
      return NextResponse.json(
        { error: toSafePublicError(err, 'Failed to refresh incident timeline', 'soc_incident_error') },
        { status: getEngineErrorStatus(err) }
      );
    }
  }

  if (!parsed.data.title) {
    return NextResponse.json({ error: 'Incident title is required' }, { status: 400 });
  }

  try {
    const incident = createSocIncident({
      title: parsed.data.title,
      summary: parsed.data.summary || 'SOC security incident opened from correlated alert telemetry.',
      severity: parsed.data.severity || 'high',
      alertIds: parsed.data.alertIds || [],
      assignedTo: parsed.data.assignedTo ?? auth.ctx.user.email,
      createdBy: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
    });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'SOC_INCIDENT_CREATED',
      resourceType: 'soc_incident',
      resourceId: incident.id,
      details: { title: incident.title, severity: incident.severity, alertCount: (parsed.data.alertIds || []).length },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(
      { incident: redactSensitiveData(incident, { includePersonalData: true }) },
      { status: 201, headers: { 'Cache-Control': 'no-store, private' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to create SOC incident', 'soc_incident_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}

export async function PATCH(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = UpdateIncidentSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid incident update payload' }, { status: 400 });
  }

  const db = getDb();
  const existing = db.prepare('SELECT * FROM soc_incidents WHERE id = ?').get(parsed.data.id) as
    | SocIncidentRecord
    | undefined;
  if (!existing) {
    return NextResponse.json({ error: 'SOC incident not found' }, { status: 404 });
  }

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: existing.organization_id || 'org-legacy-unassigned',
    department_id: existing.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason }, { status: 403 });
  }

  const now = new Date().toISOString();
  const closedAt = parsed.data.status === 'closed' ? now : existing.closed_at;

  db.prepare(`
    UPDATE soc_incidents
    SET status = COALESCE(?, status),
        severity = COALESCE(?, severity),
        assigned_to = COALESCE(?, assigned_to),
        summary = COALESCE(?, summary),
        closed_at = ?,
        updated_at = ?
    WHERE id = ?
  `).run(
    parsed.data.status ?? null,
    parsed.data.severity ?? null,
    parsed.data.assigned_to === undefined ? null : parsed.data.assigned_to,
    parsed.data.summary ?? null,
    closedAt,
    now,
    parsed.data.id
  );

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    action: 'SOC_INCIDENT_UPDATED',
    resourceType: 'soc_incident',
    resourceId: parsed.data.id,
    details: parsed.data,
    ipAddress: getClientIp(req),
  });

  const incident = db.prepare('SELECT * FROM soc_incidents WHERE id = ?').get(parsed.data.id) as SocIncidentRecord;
  return NextResponse.json({ incident });
}
