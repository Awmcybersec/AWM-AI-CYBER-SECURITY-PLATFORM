import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { executeThreatHunt, saveAndRunHuntQuery } from '@/lib/soc/intel-hunting-forensics';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';
import type { SocHuntingQueryRecord } from '@/lib/types';

const FilterSchema = z.object({
  text: z.string().max(300).optional(),
  host: z.string().max(120).optional(),
  user_name: z.string().max(120).optional(),
  src_ip: z.string().max(80).optional(),
  domain: z.string().max(200).optional(),
  process_name: z.string().max(120).optional(),
  severity: z.string().max(30).optional(),
  mitre_technique: z.string().max(30).optional(),
  category: z.string().max(60).optional(),
  timeFrom: z.string().max(60).optional(),
  timeTo: z.string().max(60).optional(),
  limit: z.number().int().min(1).max(500).optional(),
});

const HuntPostSchema = z.object({
  action: z.enum(['run', 'save_and_run']).default('run'),
  name: z.string().min(2).max(120).optional(),
  description: z.string().max(400).optional(),
  filter: FilterSchema.default({}),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const { searchParams } = new URL(req.url);
  const queryId = searchParams.get('queryId');

  if (queryId) {
    const q = db.prepare('SELECT * FROM soc_hunting_queries WHERE id = ?').get(queryId) as
      | SocHuntingQueryRecord
      | undefined;
    if (!q) {
      return NextResponse.json({ error: 'Saved hunt query not found' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, {
      organization_id: q.organization_id || 'org-legacy-unassigned',
      department_id: q.department_id ?? null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
    const filter = JSON.parse(q.filter_json || '{}');
    const result = executeThreatHunt({
      ...filter,
      organizationId: scope.organizationId,
      departmentIds: scope.isOrgAdmin ? null : scope.departmentIds,
    });
    const now = new Date().toISOString();
    db.prepare('UPDATE soc_hunting_queries SET last_run_at = ?, last_hit_count = ? WHERE id = ?').run(
      now,
      result.totalMatched,
      q.id
    );
    return NextResponse.json({ query: { ...q, last_run_at: now, last_hit_count: result.totalMatched }, result });
  }

  const rows = db
    .prepare('SELECT * FROM soc_hunting_queries WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(scope.organizationId) as SocHuntingQueryRecord[];
  const queries = filterTenantRows(auth.ctx.user, rows);

  return NextResponse.json({ queries });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = HuntPostSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid threat hunting payload' }, { status: 400 });
  }

  if (parsed.data.action === 'save_and_run') {
    if (!parsed.data.name) {
      return NextResponse.json({ error: 'name is required to save a hunt query' }, { status: 400 });
    }
    const saved = saveAndRunHuntQuery({
      name: parsed.data.name,
      description: parsed.data.description || '',
      filter: parsed.data.filter,
      createdBy: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      departmentIds: scope.isOrgAdmin ? null : scope.departmentIds,
    });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'SOC_THREAT_HUNT_SAVED',
      resourceType: 'soc_hunting_query',
      resourceId: saved.query.id,
      details: { name: saved.query.name, matched: saved.result.totalMatched },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(saved, { status: 201 });
  }

  const result = executeThreatHunt({
    ...parsed.data.filter,
    organizationId: scope.organizationId,
    departmentIds: scope.isOrgAdmin ? null : scope.departmentIds,
  });
  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    action: 'SOC_THREAT_HUNT_EXECUTED',
    resourceType: 'soc_hunting_query',
    details: { filter: parsed.data.filter, matched: result.totalMatched },
    ipAddress: getClientIp(req),
  });

  return NextResponse.json({ result });
}
