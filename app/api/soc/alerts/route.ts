import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { runDetectionAndCorrelationEngine } from '@/lib/soc/detection-and-correlation';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';
import type { SocAlertRecord, SocDetectionRuleRecord } from '@/lib/types';

const UpdateAlertSchema = z.object({
  id: z.string().min(1),
  status: z.enum(['new', 'triaged', 'investigating', 'escalated', 'resolved', 'false_positive']).optional(),
  assigned_to: z.string().max(120).nullable().optional(),
  verification_tier: z.enum(['confirmed', 'suspicious_indicator', 'unverified_hypothesis']).optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const alertRows = db
    .prepare('SELECT * FROM soc_alerts WHERE organization_id = ? ORDER BY created_at DESC LIMIT 200')
    .all(scope.organizationId) as SocAlertRecord[];
  const alerts = filterTenantRows(auth.ctx.user, alertRows).slice(0, 100);

  const ruleRows = db
    .prepare("SELECT * FROM soc_detection_rules WHERE organization_id = ? OR organization_id = 'platform' ORDER BY hit_count DESC")
    .all(scope.organizationId) as SocDetectionRuleRecord[];
  const rules = filterTenantRows(auth.ctx.user, ruleRows, { allowPlatformBaseline: true });

  return NextResponse.json({ alerts, rules });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const res = runDetectionAndCorrelationEngine(undefined, {
    organizationId: scope.organizationId,
    departmentId: scope.isOrgAdmin ? null : scope.departmentId,
  });
  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    action: 'SOC_DETECTION_SWEEP_RUN',
    resourceType: 'soc_alert',
    details: { evaluatedEvents: res.evaluatedEvents, newAlertsCount: res.newAlertsCount },
    ipAddress: getClientIp(req),
  });
  return NextResponse.json(res);
}

export async function PATCH(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = UpdateAlertSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid alert update payload' }, { status: 400 });
  }

  const db = getDb();
  const existing = db.prepare('SELECT * FROM soc_alerts WHERE id = ?').get(parsed.data.id) as SocAlertRecord | undefined;
  if (!existing) {
    return NextResponse.json({ error: 'SOC alert not found' }, { status: 404 });
  }

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: existing.organization_id || 'org-legacy-unassigned',
    department_id: existing.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason }, { status: 403 });
  }

  const now = new Date().toISOString();
  db.prepare(`
    UPDATE soc_alerts
    SET status = COALESCE(?, status),
        assigned_to = COALESCE(?, assigned_to),
        verification_tier = COALESCE(?, verification_tier),
        updated_at = ?
    WHERE id = ?
  `).run(
    parsed.data.status ?? null,
    parsed.data.assigned_to === undefined ? null : parsed.data.assigned_to,
    parsed.data.verification_tier ?? null,
    now,
    parsed.data.id
  );

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    action: 'SOC_ALERT_TRIAGED',
    resourceType: 'soc_alert',
    resourceId: parsed.data.id,
    details: parsed.data,
    ipAddress: getClientIp(req),
  });

  const alert = db.prepare('SELECT * FROM soc_alerts WHERE id = ?').get(parsed.data.id);
  return NextResponse.json({ alert });
}
