import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

const CreateApprovalSchema = z.object({
  asset_id: z.string().min(1),
  engine_id: z.string().min(1),
  scope_summary: z.string().min(3).max(500),
  justification: z.string().min(3).max(500),
  auto_approve_if_authorized_lead: z.boolean().optional(),
});

const DecideApprovalSchema = z.object({
  id: z.string().min(1),
  status: z.enum(['approved', 'rejected']),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  const rows = db
    .prepare(
      `SELECT ap.*, a.name as asset_name, a.target_value as asset_target
       FROM approvals ap
       LEFT JOIN assets a ON a.id = ap.asset_id
       WHERE ap.organization_id = ?
       ORDER BY ap.created_at DESC`
    )
    .all(organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>;

  const approvals = filterTenantRows(auth.ctx.user, rows);
  return NextResponse.json({ approvals });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = CreateApprovalSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid approval request payload' }, { status: 400 });
  }

  const db = getDb();
  const asset = db.prepare('SELECT * FROM assets WHERE id = ?').get(parsed.data.asset_id) as
    | { id: string; authorization_status: string; organization_id?: string | null; department_id?: string | null }
    | undefined;
  if (!asset) {
    return NextResponse.json({ error: 'Referenced asset not found' }, { status: 404 });
  }

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: asset.organization_id || 'org-legacy-unassigned',
    department_id: asset.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason || 'Tenant access denied' }, { status: 403 });
  }

  const canApprove = auth.ctx.user.role === 'admin' || auth.ctx.user.role === 'lead_analyst';
  const status =
    parsed.data.auto_approve_if_authorized_lead && canApprove && asset.authorization_status === 'authorized'
      ? 'approved'
      : 'pending';

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const orgId = asset.organization_id || auth.ctx.user.organization_id || 'org-default-enterprise';
  const deptId = asset.department_id ?? auth.ctx.user.department_id ?? null;

  db.prepare(`
    INSERT INTO approvals (
      id, asset_id, organization_id, department_id, engine_id, requested_by, approved_by, status,
      scope_summary, justification, expires_at, created_at, decided_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    parsed.data.asset_id,
    orgId,
    deptId,
    parsed.data.engine_id,
    auth.ctx.user.email,
    status === 'approved' ? auth.ctx.user.email : null,
    status,
    parsed.data.scope_summary,
    parsed.data.justification,
    expiresAt,
    now,
    status === 'approved' ? now : null
  );

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: orgId,
    departmentId: deptId,
    action: status === 'approved' ? 'HUMAN_APPROVAL_GRANTED' : 'HUMAN_APPROVAL_REQUESTED',
    resourceType: 'approval',
    resourceId: id,
    details: { asset_id: parsed.data.asset_id, engine_id: parsed.data.engine_id, status },
    ipAddress: getClientIp(req),
  });

  const approval = db.prepare('SELECT * FROM approvals WHERE id = ?').get(id);
  return NextResponse.json({ approval });
}

export async function PATCH(req: NextRequest) {
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = DecideApprovalSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid approval decision payload' }, { status: 400 });
  }

  const db = getDb();
  const existing = db.prepare('SELECT * FROM approvals WHERE id = ?').get(parsed.data.id) as
    | { id: string; organization_id?: string | null; department_id?: string | null }
    | undefined;
  if (!existing) {
    return NextResponse.json({ error: 'Approval record not found' }, { status: 404 });
  }

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: existing.organization_id || 'org-legacy-unassigned',
    department_id: existing.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason || 'Tenant access denied' }, { status: 403 });
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE approvals SET status = ?, approved_by = ?, decided_at = ? WHERE id = ?').run(
    parsed.data.status,
    auth.ctx.user.email,
    now,
    parsed.data.id
  );

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: existing.organization_id || auth.ctx.user.organization_id,
    departmentId: existing.department_id ?? auth.ctx.user.department_id,
    action: `HUMAN_APPROVAL_${parsed.data.status.toUpperCase()}`,
    resourceType: 'approval',
    resourceId: parsed.data.id,
    ipAddress: getClientIp(req),
  });

  const approval = db.prepare('SELECT * FROM approvals WHERE id = ?').get(parsed.data.id);
  return NextResponse.json({ approval });
}
