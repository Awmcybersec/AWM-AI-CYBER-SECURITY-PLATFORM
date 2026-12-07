import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import {
  decideSocResponseAction,
  executeSocResponseAction,
  getSocBlockedIpsSettingKey,
  requestSocResponseAction,
  rollbackSocResponseAction,
} from '@/lib/soc/incidents-and-response';
import {
  canAccessTenantResource,
  filterTenantRows,
  getEngineErrorStatus,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { SocResponseActionRecord } from '@/lib/types';

const ResponsePostSchema = z.object({
  action: z.enum(['request', 'decide', 'execute', 'rollback']),
  actionId: z.string().optional(),
  incidentId: z.string().nullable().optional(),
  alertId: z.string().nullable().optional(),
  actionType: z
    .enum([
      'endpoint_isolation',
      'account_disabling',
      'ip_blocking',
      'firewall_rule_change',
      'process_termination',
      'network_containment',
    ])
    .optional(),
  targetEntity: z.string().min(1).max(200).optional(),
  executionMode: z.enum(['dry_run', 'controlled_local', 'external_connector']).default('dry_run'),
  rollbackPlan: z.string().min(4).max(500).optional(),
  decision: z.enum(['approved', 'rejected']).optional(),
  parameters: z.record(z.string(), z.unknown()).optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM soc_response_actions WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(scope.organizationId) as SocResponseActionRecord[];
  const actions = filterTenantRows(auth.ctx.user, rows);

  const blockedKey = getSocBlockedIpsSettingKey(scope.organizationId);
  const blockedRow = db
    .prepare('SELECT value_json FROM platform_settings WHERE key = ?')
    .get(blockedKey) as { value_json: string } | undefined;
  const blockedIps = blockedRow ? (JSON.parse(blockedRow.value_json) as string[]) : [];

  return NextResponse.json({ actions, blockedIps });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = ResponsePostSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid SOC response payload' }, { status: 400 });
  }

  const data = parsed.data;
  const ipAddress = getClientIp(req);

  if (data.action === 'request') {
    if (!data.actionType || !data.targetEntity) {
      return NextResponse.json({ error: 'actionType and targetEntity are required' }, { status: 400 });
    }
    try {
      const created = requestSocResponseAction({
        incidentId: data.incidentId ?? null,
        alertId: data.alertId ?? null,
        actionType: data.actionType,
        targetEntity: data.targetEntity,
        parameters: data.parameters || {},
        executionMode: data.executionMode,
        rollbackPlan:
          data.rollbackPlan || `Revert ${data.actionType} targeting ${data.targetEntity} via AWM rollback audit`,
        requestedBy: auth.ctx.user.email,
        requestedById: auth.ctx.user.id,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        ipAddress,
      });
      return NextResponse.json({ responseAction: created }, { status: 201 });
    } catch (err) {
      return NextResponse.json(
        { error: err instanceof Error ? err.message : 'Response action request failed' },
        { status: getEngineErrorStatus(err) }
      );
    }
  }

  if (auth.ctx.user.role !== 'lead_analyst' && auth.ctx.user.role !== 'admin') {
    return NextResponse.json(
      { error: 'Human Lead Analyst or Admin role required to approve, execute, or roll back SOC response actions' },
      { status: 403 }
    );
  }

  if (!data.actionId) {
    return NextResponse.json({ error: 'actionId is required' }, { status: 400 });
  }

  const db = getDb();
  const target = db.prepare('SELECT * FROM soc_response_actions WHERE id = ?').get(data.actionId) as
    | SocResponseActionRecord
    | undefined;
  if (!target) {
    return NextResponse.json({ error: 'Response action not found' }, { status: 404 });
  }
  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: target.organization_id || 'org-legacy-unassigned',
    department_id: target.department_id ?? null,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason }, { status: 403 });
  }

  try {
    if (data.action === 'decide') {
      if (!data.decision) {
        return NextResponse.json({ error: 'decision (approved|rejected) is required' }, { status: 400 });
      }
      const updated = decideSocResponseAction({
        actionId: data.actionId,
        decision: data.decision,
        decidedBy: auth.ctx.user.email,
        decidedById: auth.ctx.user.id,
        organizationId: scope.organizationId,
        ipAddress,
      });
      return NextResponse.json({ responseAction: updated });
    }

    if (data.action === 'execute') {
      const executed = executeSocResponseAction({
        actionId: data.actionId,
        actorEmail: auth.ctx.user.email,
        actorId: auth.ctx.user.id,
        organizationId: scope.organizationId,
        ipAddress,
      });
      return NextResponse.json({ responseAction: executed });
    }

    const rolledBack = rollbackSocResponseAction({
      actionId: data.actionId,
      actorEmail: auth.ctx.user.email,
      actorId: auth.ctx.user.id,
      organizationId: scope.organizationId,
      ipAddress,
    });
    return NextResponse.json({ responseAction: rolledBack });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Response action operation failed';
    const status = message.includes('approval is strictly required')
      ? 403
      : message.includes('not found')
        ? 404
        : getEngineErrorStatus(err);
    return NextResponse.json({ error: message }, { status });
  }
}
