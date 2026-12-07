import { NextRequest, NextResponse } from 'next/server';
import { requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { redactSensitiveData } from '@/lib/security/redaction';
import { filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'access_evidence', 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const engineId = searchParams.get('engine_id');
  const scanId = searchParams.get('scan_id');

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  let query = 'SELECT * FROM evidence WHERE organization_id = ?';
  const args: string[] = [organizationId];

  if (engineId) {
    query += ' AND engine_id = ?';
    args.push(engineId);
  }
  if (scanId) {
    query += ' AND scan_id = ?';
    args.push(scanId);
  }

  query += ' ORDER BY created_at DESC LIMIT 200';
  const rows = db.prepare(query).all(...args) as Array<{ organization_id?: string | null; department_id?: string | null }>;
  const evidence = redactSensitiveData(filterTenantRows(auth.ctx.user, rows).slice(0, 150), {
    includePersonalData: true,
  });
  return NextResponse.json({ evidence }, { headers: { 'Cache-Control': 'no-store, private' } });
}
