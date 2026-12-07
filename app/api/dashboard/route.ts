import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { redactSensitiveData } from '@/lib/security/redaction';
import { filterTenantRows, getTenantScope, hasPermission } from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);

  const orgAssets = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT id, authorization_status, organization_id, department_id FROM assets WHERE organization_id = ?')
      .all(organizationId) as Array<{ id: string; authorization_status: string; organization_id?: string | null; department_id?: string | null }>
  );
  const assetsCount = orgAssets.length;
  const authorizedAssetsCount = orgAssets.filter((a) => a.authorization_status === 'authorized').length;

  const orgScans = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM scan_jobs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 300')
      .all(organizationId) as Array<{
      id: string;
      engine_id: string;
      status: string;
      organization_id?: string | null;
      department_id?: string | null;
      created_at: string;
    }>
  );
  const completedScans = orgScans.filter((s) => s.status === 'completed').length;
  const activeScans = orgScans.filter((s) => s.status === 'queued' || s.status === 'running').length;

  const orgFindings = filterTenantRows(
    auth.ctx.user,
    db
      .prepare('SELECT * FROM findings WHERE organization_id = ? ORDER BY created_at DESC LIMIT 400')
      .all(organizationId) as Array<{
      id: string;
      severity: string;
      status: string;
      organization_id?: string | null;
      department_id?: string | null;
      created_at: string;
    }>
  );

  const severities: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of orgFindings) {
    if (f.status !== 'false_positive') {
      severities[f.severity] = (severities[f.severity] || 0) + 1;
    }
  }

  const totalFindings = Object.values(severities).reduce((a, b) => a + b, 0);

  const recentScans = redactSensitiveData(orgScans.slice(0, 8), { includePersonalData: true });
  const recentFindings = redactSensitiveData(orgFindings.slice(0, 8), { includePersonalData: true });

  const engines = db
    .prepare('SELECT engine_id, name, category, status, last_execution_at, last_test_status FROM engine_health ORDER BY name ASC')
    .all();

  const rawRecentAudit = hasPermission(auth.ctx.user, 'access_audit_logs')
    ? filterTenantRows(
        auth.ctx.user,
        db
          .prepare('SELECT * FROM audit_logs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 20')
          .all(organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>
      ).slice(0, 10)
    : [];
  const recentAudit = redactSensitiveData(rawRecentAudit, { includePersonalData: true });

  const trendMap = new Map<string, { day: string; critical: number; high: number; medium: number; low: number }>();
  for (const f of orgFindings) {
    const day = String(f.created_at || '').slice(0, 10);
    if (!day) continue;
    const entry = trendMap.get(day) || { day, critical: 0, high: 0, medium: 0, low: 0 };
    if (f.severity === 'critical') entry.critical += 1;
    else if (f.severity === 'high') entry.high += 1;
    else if (f.severity === 'medium') entry.medium += 1;
    else if (f.severity === 'low') entry.low += 1;
    trendMap.set(day, entry);
  }
  const trends = Array.from(trendMap.values())
    .sort((a, b) => a.day.localeCompare(b.day))
    .slice(-14);

  const covMap = new Map<string, number>();
  for (const s of orgScans) {
    if (s.status === 'completed') {
      covMap.set(s.engine_id, (covMap.get(s.engine_id) || 0) + 1);
    }
  }
  const engineCoverage = Array.from(covMap.entries()).map(([engine_id, runs]) => ({ engine_id, runs }));

  const aiProviders = db
    .prepare(
      `SELECT id, name, provider_type, model_id, enabled, status, organization_id
       FROM ai_providers
       WHERE organization_id = ? OR organization_id = 'platform'
       ORDER BY is_default DESC, created_at ASC`
    )
    .all(organizationId);

  return NextResponse.json({
    metrics: {
      registeredAssets: assetsCount,
      authorizedAssets: authorizedAssetsCount,
      completedAssessments: completedScans,
      activeScans,
      totalFindings,
      criticalFindings: severities.critical,
      highFindings: severities.high,
      mediumFindings: severities.medium,
      lowFindings: severities.low,
      infoFindings: severities.info,
    },
    recentScans,
    recentFindings,
    engines,
    recentAudit,
    trends,
    engineCoverage,
    aiProviders,
  }, { headers: { 'Cache-Control': 'no-store, private' } });
}
