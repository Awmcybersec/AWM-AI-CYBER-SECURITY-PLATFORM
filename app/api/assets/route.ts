import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

const CreateAssetSchema = z.object({
  name: z.string().min(2).max(120),
  type: z.enum(['web', 'api', 'network', 'repo', 'container', 'iac', 'mobile', 'websocket']),
  target_value: z.string().min(1).max(500),
  environment: z.enum(['local_fixture', 'staging', 'production']),
  authorized_scope_patterns: z.string().min(1).max(1000),
  owner: z.string().min(1).max(120),
  department_id: z.string().nullable().optional(),
});

const PatchAssetSchema = z.object({
  id: z.string().min(1),
  authorization_status: z.enum(['pending', 'authorized', 'revoked']),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  const rows = db
    .prepare('SELECT * FROM assets WHERE organization_id = ? ORDER BY created_at DESC')
    .all(organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>;

  const assets = filterTenantRows(auth.ctx.user, rows);
  return NextResponse.json({ assets });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = CreateAssetSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid asset payload', details: parsed.error.flatten() }, { status: 400 });
  }

  const db = getDb();
  const scope = getTenantScope(auth.ctx.user);
  const deptId = parsed.data.department_id ?? scope.departmentId ?? null;
  if (deptId && !scope.isOrgAdmin && !scope.departmentIds.includes(deptId)) {
    return NextResponse.json(
      { error: 'Department isolation blocks creating an asset outside your active department memberships.' },
      { status: 403 }
    );
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const initialStatus = auth.ctx.user.role === 'admin' || auth.ctx.user.role === 'lead_analyst' ? 'authorized' : 'pending';

  db.prepare(`
    INSERT INTO assets (
      id, organization_id, department_id, name, type, target_value, environment, authorized_scope_patterns,
      authorization_status, owner, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    scope.organizationId,
    deptId,
    parsed.data.name,
    parsed.data.type,
    parsed.data.target_value,
    parsed.data.environment,
    parsed.data.authorized_scope_patterns,
    initialStatus,
    parsed.data.owner,
    now,
    now
  );

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: deptId,
    action: 'ASSET_REGISTERED',
    resourceType: 'asset',
    resourceId: id,
    details: { name: parsed.data.name, target: parsed.data.target_value, status: initialStatus },
    ipAddress: getClientIp(req),
  });

  const asset = db.prepare('SELECT * FROM assets WHERE id = ?').get(id);
  return NextResponse.json({ asset });
}

export async function PATCH(req: NextRequest) {
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = PatchAssetSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid asset update payload' }, { status: 400 });
  }

  const db = getDb();
  const existing = db.prepare('SELECT * FROM assets WHERE id = ?').get(parsed.data.id) as
    | { id: string; organization_id?: string | null; department_id?: string | null }
    | undefined;
  if (!existing) {
    return NextResponse.json({ error: 'Asset not found' }, { status: 404 });
  }

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: existing.organization_id || 'org-legacy-unassigned',
    department_id: existing.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason || 'Tenant access denied' }, { status: 403 });
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE assets SET authorization_status = ?, updated_at = ? WHERE id = ?').run(
    parsed.data.authorization_status,
    now,
    parsed.data.id
  );

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: existing.organization_id || auth.ctx.user.organization_id,
    departmentId: existing.department_id ?? auth.ctx.user.department_id,
    action: 'ASSET_AUTHORIZATION_UPDATED',
    resourceType: 'asset',
    resourceId: parsed.data.id,
    details: { authorization_status: parsed.data.authorization_status },
    ipAddress: getClientIp(req),
  });

  const asset = db.prepare('SELECT * FROM assets WHERE id = ?').get(parsed.data.id);
  return NextResponse.json({ asset });
}
