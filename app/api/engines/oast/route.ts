import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { createOastToken, runOastSelfTest } from '@/lib/engines/oast';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const rawTokens = db
    .prepare('SELECT * FROM oast_tokens WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(scope.organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>;
  const rawCallbacks = db
    .prepare('SELECT * FROM oast_callbacks WHERE organization_id = ? ORDER BY recorded_at DESC LIMIT 150')
    .all(scope.organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>;

  const tokens = filterTenantRows(auth.ctx.user, rawTokens).slice(0, 50);
  const callbacks = filterTenantRows(auth.ctx.user, rawCallbacks).slice(0, 100);
  return NextResponse.json({ tokens, callbacks });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => ({}));
  const db = getDb();

  if (body?.assetId) {
    const asset = db
      .prepare('SELECT organization_id, department_id FROM assets WHERE id = ?')
      .get(String(body.assetId)) as { organization_id: string; department_id: string | null } | undefined;
    if (asset) {
      const access = canAccessTenantResource(auth.ctx.user, asset);
      if (!access.allowed) return NextResponse.json({ error: access.reason }, { status: 403 });
    }
  }
  if (body?.scanId) {
    const scan = db
      .prepare('SELECT organization_id, department_id FROM scan_jobs WHERE id = ?')
      .get(String(body.scanId)) as { organization_id: string; department_id: string | null } | undefined;
    if (scan) {
      const access = canAccessTenantResource(auth.ctx.user, scan);
      if (!access.allowed) return NextResponse.json({ error: access.reason }, { status: 403 });
    }
  }

  if (body?.action === 'self_test') {
    const origin = new URL(req.url).origin;
    const result = await runOastSelfTest({
      baseOrigin: origin,
      startedBy: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
    });
    return NextResponse.json(result);
  }

  const issued = createOastToken({
    label: String(body?.label || 'OAST Manual Correlation Token'),
    scanId: body?.scanId,
    assetId: body?.assetId,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    createdBy: auth.ctx.user.email,
  });

  return NextResponse.json(issued);
}
