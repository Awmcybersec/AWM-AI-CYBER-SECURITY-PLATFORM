import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';
import type { EngagementRecord } from '@/lib/types';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  const rows = db
    .prepare('SELECT * FROM engagements WHERE organization_id = ? ORDER BY updated_at DESC')
    .all(organizationId) as Array<EngagementRecord & { organization_id?: string | null; department_id?: string | null }>;
  const engagements = filterTenantRows(auth.ctx.user, rows);

  const enriched = engagements.map((eng) => {
    const scans = (
      db.prepare('SELECT COUNT(*) as cnt FROM scan_jobs WHERE engagement_id = ? AND organization_id = ?').get(eng.id, organizationId) as {
        cnt: number;
      }
    ).cnt;
    const findings = (
      db.prepare('SELECT COUNT(*) as cnt FROM findings WHERE engagement_id = ? AND organization_id = ?').get(eng.id, organizationId) as {
        cnt: number;
      }
    ).cnt;
    const discovered = (
      db
        .prepare('SELECT COUNT(*) as cnt FROM discovered_assets WHERE engagement_id = ? AND organization_id = ?')
        .get(eng.id, organizationId) as { cnt: number }
    ).cnt;
    const paths = (
      db
        .prepare('SELECT COUNT(*) as cnt FROM attack_paths WHERE engagement_id = ? AND organization_id = ?')
        .get(eng.id, organizationId) as { cnt: number }
    ).cnt;
    const terminals = (
      db
        .prepare('SELECT COUNT(*) as cnt FROM terminal_executions WHERE engagement_id = ? AND organization_id = ?')
        .get(eng.id, organizationId) as { cnt: number }
    ).cnt;
    return {
      ...eng,
      metrics: { scans, findings, discovered, paths, terminals },
    };
  });

  return NextResponse.json({ engagements: enriched });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  try {
    const name = String(body?.name || '').trim();
    const targetScope = String(body?.target_scope || '').trim();
    if (name.length < 3 || !targetScope) {
      return NextResponse.json({ error: 'Engagement name (min 3 chars) and target_scope are required.' }, { status: 400 });
    }

    const db = getDb();
    const scope = getTenantScope(auth.ctx.user);
    const deptId = body?.department_id !== undefined ? (body.department_id ? String(body.department_id) : null) : scope.departmentId;
    if (deptId && !scope.isOrgAdmin && !scope.departmentIds.includes(deptId)) {
      return NextResponse.json({ error: 'Department isolation blocks creating engagements in this department.' }, { status: 403 });
    }

    const id = `eng-${crypto.randomBytes(5).toString('hex')}`;
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO engagements (
        id, organization_id, department_id, name, description, status, target_scope, exclusions,
        rules_of_engagement, assigned_users_json, default_runtime_id,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      scope.organizationId,
      deptId,
      name,
      String(body?.description || ''),
      targetScope,
      String(body?.exclusions || '169.254.169.254,metadata.google.internal'),
      String(body?.rules_of_engagement || 'Authorized testing only within approved target_scope.'),
      JSON.stringify(Array.isArray(body?.assigned_users) ? body.assigned_users : [auth.ctx.user.email]),
      body?.default_runtime_id || 'runtime-local-server',
      auth.ctx.user.email,
      now,
      now
    );

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: deptId,
      action: 'ENGAGEMENT_CREATED',
      resourceType: 'engagement',
      resourceId: id,
      details: { name, targetScope },
      ipAddress: getClientIp(req),
    });

    const engagement = db.prepare('SELECT * FROM engagements WHERE id = ?').get(id);
    return NextResponse.json({ engagement }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to create engagement', 'engagements_post_error') },
      { status: 400 }
    );
  }
}

export async function PATCH(req: NextRequest) {
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const id = String(body?.id || '');
  if (!id) return NextResponse.json({ error: 'Engagement id required' }, { status: 400 });

  const db = getDb();
  const existing = db.prepare('SELECT * FROM engagements WHERE id = ?').get(id) as
    | (EngagementRecord & { organization_id?: string | null; department_id?: string | null })
    | undefined;
  if (!existing) return NextResponse.json({ error: 'Engagement not found' }, { status: 404 });

  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: existing.organization_id || 'org-legacy-unassigned',
    department_id: existing.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason || 'Tenant access denied' }, { status: 403 });
  }

  const nextStatus = ['active', 'paused', 'completed'].includes(body?.status) ? body.status : existing.status;
  const now = new Date().toISOString();

  db.prepare(`
    UPDATE engagements
    SET status = ?,
        target_scope = COALESCE(?, target_scope),
        exclusions = COALESCE(?, exclusions),
        rules_of_engagement = COALESCE(?, rules_of_engagement),
        default_runtime_id = COALESCE(?, default_runtime_id),
        updated_at = ?
    WHERE id = ?
  `).run(
    nextStatus,
    body?.target_scope ?? null,
    body?.exclusions ?? null,
    body?.rules_of_engagement ?? null,
    body?.default_runtime_id ?? null,
    now,
    id
  );

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: existing.organization_id || auth.ctx.user.organization_id,
    departmentId: existing.department_id ?? auth.ctx.user.department_id,
    action: 'ENGAGEMENT_UPDATED',
    resourceType: 'engagement',
    resourceId: id,
    details: { status: nextStatus },
    ipAddress: getClientIp(req),
  });

  const engagement = db.prepare('SELECT * FROM engagements WHERE id = ?').get(id);
  return NextResponse.json({ engagement });
}
