import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth, requirePermission } from '@/lib/auth';
import { getDb, pruneDatabaseRetention } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const RetentionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('upsert_policy'),
    resourceDomain: z.enum(['intelligence_runs', 'soc_events', 'osint_investigations', 'geo_location_records', 'http_history']),
    retainDays: z.number().int().min(1).max(3650),
    departmentId: z.string().nullable().optional(),
  }),
  z.object({
    action: z.literal('prune_now'),
    daysToKeep: z.number().int().min(1).max(3650).optional(),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const orgId = auth.ctx.user.organization_id || 'org-default-enterprise';
  const policies = isPlatformSuperAdmin(auth.ctx.user)
    ? db.prepare('SELECT * FROM retention_policies ORDER BY updated_at DESC').all()
    : db.prepare('SELECT * FROM retention_policies WHERE organization_id = ? ORDER BY updated_at DESC').all(orgId);

  const org = db
    .prepare('SELECT id, name, category, retention_days, deployment_mode FROM organizations WHERE id = ?')
    .get(orgId);

  return NextResponse.json({ organization: org || null, policies });
}

export async function POST(req: NextRequest) {
  const auth = requirePermission(req, 'manage_retention_policies', 'admin');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = RetentionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid retention policy payload.' }, { status: 400 });
  }

  const db = getDb();
  const orgId = auth.ctx.user.organization_id || 'org-default-enterprise';
  const now = new Date().toISOString();

  if (parsed.data.action === 'upsert_policy') {
    const existing = db
      .prepare('SELECT id FROM retention_policies WHERE organization_id = ? AND resource_domain = ? LIMIT 1')
      .get(orgId, parsed.data.resourceDomain) as { id: string } | undefined;

    if (existing) {
      db.prepare('UPDATE retention_policies SET retain_days = ?, updated_by = ?, updated_at = ? WHERE id = ?').run(
        parsed.data.retainDays,
        auth.ctx.user.email,
        now,
        existing.id
      );
    } else {
      db.prepare(`
        INSERT INTO retention_policies (id, organization_id, department_id, resource_domain, retain_days, updated_by, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(
        `ret-${crypto.randomUUID().slice(0, 10)}`,
        orgId,
        parsed.data.departmentId ?? null,
        parsed.data.resourceDomain,
        parsed.data.retainDays,
        auth.ctx.user.email,
        now
      );
    }

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      action: 'RETENTION_POLICY_UPDATED',
      resourceType: 'retention_policy',
      resourceId: orgId,
      details: { resourceDomain: parsed.data.resourceDomain, retainDays: parsed.data.retainDays },
    });

    const policies = db.prepare('SELECT * FROM retention_policies WHERE organization_id = ? ORDER BY updated_at DESC').all(orgId);
    return NextResponse.json({ policies });
  }

  const pruneResult = pruneDatabaseRetention(parsed.data.daysToKeep ?? 30);
  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    action: 'RETENTION_PRUNE_EXECUTED',
    resourceType: 'retention_policy',
    resourceId: orgId,
    details: pruneResult,
  });
  return NextResponse.json({ pruned: pruneResult });
}
