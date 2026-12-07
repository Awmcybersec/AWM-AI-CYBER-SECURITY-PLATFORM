import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { pruneSocRetention, registerSocCollector } from '@/lib/soc/normalization';
import {
  canAccessTenantResource,
  filterTenantRows,
  getTenantScope,
  isPlatformSuperAdmin,
} from '@/lib/tenant/rbac';
import type { SocCollectorRecord } from '@/lib/types';

const CreateCollectorSchema = z.object({
  action: z.enum(['register', 'prune_retention', 'update_status']).default('register'),
  name: z.string().min(2).max(120).optional(),
  sourceType: z
    .enum([
      'windows_event',
      'sysmon',
      'linux_auth',
      'linux_syslog',
      'firewall',
      'dns',
      'web_access',
      'database',
      'cloud_audit',
      'kubernetes',
      'edr',
      'application',
      'json_stream',
    ])
    .optional(),
  transport: z.enum(['api_push', 'syslog_ingest', 'file_import', 'local_agent', 'edr_webhook']).optional(),
  endpointOrPath: z.string().min(1).max(300).optional(),
  collectorId: z.string().optional(),
  status: z.enum(['OPERATIONAL', 'DEGRADED', 'OFFLINE', 'NOT CONFIGURED', 'ERROR']).optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT * FROM soc_collectors
       WHERE organization_id = ? OR organization_id = 'platform'
       ORDER BY created_at DESC`
    )
    .all(scope.organizationId) as SocCollectorRecord[];
  const collectors = filterTenantRows(auth.ctx.user, rows, { allowPlatformBaseline: true });
  return NextResponse.json({ collectors });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = CreateCollectorSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid SOC collector payload' }, { status: 400 });
  }

  const db = getDb();
  if (parsed.data.action === 'prune_retention') {
    const res = pruneSocRetention(scope.organizationId, scope.isOrgAdmin ? null : scope.departmentId);
    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'SOC_RETENTION_PRUNED',
      resourceType: 'soc_collector',
      details: res,
      ipAddress: getClientIp(req),
    });
    return NextResponse.json(res);
  }

  if (parsed.data.action === 'update_status' && parsed.data.collectorId && parsed.data.status) {
    const existing = db
      .prepare('SELECT * FROM soc_collectors WHERE id = ?')
      .get(parsed.data.collectorId) as SocCollectorRecord | undefined;
    if (!existing) {
      return NextResponse.json({ error: 'SOC collector not found' }, { status: 404 });
    }
    if (existing.organization_id === 'platform' && !isPlatformSuperAdmin(auth.ctx.user)) {
      return NextResponse.json(
        { error: 'Only a Platform Super Admin may modify platform baseline SOC collectors.' },
        { status: 403 }
      );
    }
    if (existing.organization_id !== 'platform') {
      const access = canAccessTenantResource(auth.ctx.user, {
        organization_id: existing.organization_id || 'org-legacy-unassigned',
        department_id: existing.department_id ?? null,
      });
      if (!access.allowed) {
        return NextResponse.json({ error: access.reason }, { status: 403 });
      }
    }

    db.prepare('UPDATE soc_collectors SET status = ?, updated_at = ? WHERE id = ?').run(
      parsed.data.status,
      new Date().toISOString(),
      parsed.data.collectorId
    );
    const updated = db.prepare('SELECT * FROM soc_collectors WHERE id = ?').get(parsed.data.collectorId);
    return NextResponse.json({ collector: updated });
  }

  if (!parsed.data.name || !parsed.data.sourceType || !parsed.data.transport) {
    return NextResponse.json({ error: 'name, sourceType, and transport are required' }, { status: 400 });
  }

  const collector = registerSocCollector({
    name: parsed.data.name,
    sourceType: parsed.data.sourceType,
    transport: parsed.data.transport,
    endpointOrPath: parsed.data.endpointOrPath || '/api/soc/events',
    createdBy: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
  });

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    action: 'SOC_COLLECTOR_REGISTERED',
    resourceType: 'soc_collector',
    resourceId: collector.id,
    details: { name: collector.name, sourceType: collector.source_type, transport: collector.transport },
    ipAddress: getClientIp(req),
  });

  return NextResponse.json({ collector }, { status: 201 });
}
