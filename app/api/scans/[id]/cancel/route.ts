import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { cancelScanJob, writeAuditLog } from '@/lib/platform/jobs';
import { canAccessTenantResource } from '@/lib/tenant/rbac';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const { id } = await context.params;
  const db = getDb();
  const job = db
    .prepare('SELECT id, organization_id, department_id FROM scan_jobs WHERE id = ?')
    .get(id) as { id: string; organization_id?: string | null; department_id?: string | null } | undefined;

  if (!job) {
    return NextResponse.json({ error: 'Scan job not found' }, { status: 404 });
  }

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: job.organization_id || 'org-legacy-unassigned',
    department_id: job.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json(
      { error: access.reason || 'Cross-organization scan cancellation denied.' },
      { status: 403 }
    );
  }

  const ok = cancelScanJob(id, auth.ctx.user.email);
  if (!ok) {
    return NextResponse.json({ error: 'Scan job not found' }, { status: 404 });
  }

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: job.organization_id || auth.ctx.user.organization_id || 'org-default-enterprise',
    departmentId: job.department_id ?? auth.ctx.user.department_id ?? null,
    action: 'SCAN_CANCELLED',
    resourceType: 'scan_job',
    resourceId: id,
    ipAddress: getClientIp(req),
  });

  return NextResponse.json({ ok: true, id, status: 'cancelled' });
}
