import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { redactSensitiveData } from '@/lib/security/redaction';
import { filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const engineId = searchParams.get('engine_id');
  const status = searchParams.get('status');

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  let query = 'SELECT * FROM scan_jobs WHERE organization_id = ?';
  const args: string[] = [organizationId];

  if (engineId) {
    query += ' AND engine_id = ?';
    args.push(engineId);
  }
  if (status) {
    query += ' AND status = ?';
    args.push(status);
  }
  query += ' ORDER BY created_at DESC LIMIT 150';

  const rows = db.prepare(query).all(...args) as Array<{ organization_id?: string | null; department_id?: string | null }>;
  const scans = redactSensitiveData(filterTenantRows(auth.ctx.user, rows).slice(0, 100), {
    includePersonalData: true,
  });
  return NextResponse.json({ scans }, { headers: { 'Cache-Control': 'no-store, private' } });
}
