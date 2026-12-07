import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { redactSensitiveData } from '@/lib/security/redaction';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  const rows = db
    .prepare(
      `SELECT * FROM notifications
       WHERE organization_id = ? AND (user_id IS NULL OR user_id = ?)
       ORDER BY created_at DESC LIMIT 100`
    )
    .all(organizationId, auth.ctx.user.id) as Array<{ organization_id?: string | null; department_id?: string | null }>;

  const notifications = redactSensitiveData(filterTenantRows(auth.ctx.user, rows).slice(0, 50), {
    includePersonalData: true,
  });
  return NextResponse.json({ notifications }, { headers: { 'Cache-Control': 'no-store, private' } });
}

export async function PATCH(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => ({}));
  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);

  if (body?.markAllRead) {
    db.prepare('UPDATE notifications SET read = 1 WHERE organization_id = ? AND (user_id IS NULL OR user_id = ?)').run(
      organizationId,
      auth.ctx.user.id
    );
  } else if (body?.id) {
    const existing = db.prepare('SELECT id, organization_id, department_id FROM notifications WHERE id = ?').get(String(body.id)) as
      | { id: string; organization_id?: string | null; department_id?: string | null }
      | undefined;
    if (!existing) {
      return NextResponse.json({ error: 'Notification not found' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, {
      organization_id: existing.organization_id || 'org-legacy-unassigned',
      department_id: existing.department_id ?? null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason || 'Tenant access denied' }, { status: 403 });
    }
    db.prepare('UPDATE notifications SET read = 1 WHERE id = ?').run(String(body.id));
  }
  return NextResponse.json({ ok: true });
}
