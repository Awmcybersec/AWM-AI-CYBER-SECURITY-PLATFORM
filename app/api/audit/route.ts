import { NextRequest, NextResponse } from 'next/server';
import { requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { redactSensitiveData } from '@/lib/security/redaction';
import { filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'access_audit_logs', 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const scope = getTenantScope(auth.ctx.user);

  const rawLogs = scope.isSuperAdmin
    ? db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200').all()
    : filterTenantRows(
        auth.ctx.user,
        db
          .prepare('SELECT * FROM audit_logs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 250')
          .all(scope.organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>
      ).slice(0, 200);
  const logs = redactSensitiveData(rawLogs, { includePersonalData: true });

  return NextResponse.json({ logs }, { headers: { 'Cache-Control': 'no-store, private' } });
}
