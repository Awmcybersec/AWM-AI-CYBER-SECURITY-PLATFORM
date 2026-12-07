import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { refreshIncidentTimeline } from '@/lib/soc/incidents-and-response';
import {
  collectForensicArtifact,
  verifyForensicArtifactIntegrity,
} from '@/lib/soc/intel-hunting-forensics';
import {
  canAccessTenantResource,
  filterTenantRows,
  getEngineErrorStatus,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { SocForensicArtifactRecord } from '@/lib/types';

const ForensicsPostSchema = z.object({
  action: z.enum(['collect', 'verify']).default('collect'),
  artifactId: z.string().optional(),
  incidentId: z.string().nullable().optional(),
  artifactType: z
    .enum([
      'windows_event_log',
      'linux_log',
      'process_tree',
      'auth_record',
      'network_flow',
      'file_hash',
      'timeline_package',
    ])
    .optional(),
  title: z.string().min(2).max(200).optional(),
  sourceHost: z.string().min(1).max(120).optional(),
  contentExcerpt: z.string().min(1).max(64000).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM soc_forensic_artifacts WHERE organization_id = ? ORDER BY collected_at DESC LIMIT 100')
    .all(scope.organizationId) as SocForensicArtifactRecord[];
  const artifacts = filterTenantRows(auth.ctx.user, rows);
  return NextResponse.json({ artifacts });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = ForensicsPostSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid digital forensics payload' }, { status: 400 });
  }

  if (parsed.data.action === 'verify') {
    if (!parsed.data.artifactId) {
      return NextResponse.json({ error: 'artifactId is required' }, { status: 400 });
    }
    const db = getDb();
    const existing = db
      .prepare('SELECT * FROM soc_forensic_artifacts WHERE id = ?')
      .get(parsed.data.artifactId) as SocForensicArtifactRecord | undefined;
    if (!existing) {
      return NextResponse.json({ error: 'Forensic artifact not found' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, {
      organization_id: existing.organization_id || 'org-legacy-unassigned',
      department_id: existing.department_id ?? null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
    try {
      const verification = verifyForensicArtifactIntegrity(
        parsed.data.artifactId,
        auth.ctx.user.email,
        scope.organizationId
      );
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'SOC_FORENSIC_INTEGRITY_VERIFIED',
        resourceType: 'soc_forensic_artifact',
        resourceId: parsed.data.artifactId,
        details: { integrityValid: verification.integrityValid, hash: verification.recomputedHash },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(verification);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Verification failed';
      return NextResponse.json(
        { error: msg },
        { status: msg.includes('not found') ? 404 : getEngineErrorStatus(err) }
      );
    }
  }

  if (!parsed.data.title || !parsed.data.sourceHost || !parsed.data.contentExcerpt) {
    return NextResponse.json(
      { error: 'title, sourceHost, and contentExcerpt are required' },
      { status: 400 }
    );
  }

  try {
    const artifact = collectForensicArtifact({
      incidentId: parsed.data.incidentId ?? null,
      artifactType: parsed.data.artifactType || 'timeline_package',
      title: parsed.data.title,
      sourceHost: parsed.data.sourceHost,
      contentExcerpt: parsed.data.contentExcerpt,
      metadata: parsed.data.metadata || {},
      collectedBy: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
    });

    if (parsed.data.incidentId) {
      try {
        refreshIncidentTimeline(parsed.data.incidentId, scope.organizationId);
      } catch {
        // optional incident link
      }
    }

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'SOC_FORENSIC_ARTIFACT_COLLECTED',
      resourceType: 'soc_forensic_artifact',
      resourceId: artifact.id,
      details: { title: artifact.title, sourceHost: artifact.source_host, sha256: artifact.sha256_hash },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ artifact }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Forensic collection failed' },
      { status: getEngineErrorStatus(err) }
    );
  }
}
