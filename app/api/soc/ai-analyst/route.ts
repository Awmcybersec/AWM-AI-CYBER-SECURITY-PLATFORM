import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { AI_SOC_AGENTS, runSocAiInvestigation } from '@/lib/soc/ai-soc-agents';
import {
  canAccessTenantResource,
  filterTenantRows,
  getEngineErrorStatus,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { SocAiInvestigationRecord } from '@/lib/types';

const InvestigateSchema = z.object({
  agentId: z.string().min(1),
  targetType: z.enum(['alert', 'incident', 'hunt', 'event_batch', 'forensics']),
  targetId: z.string().min(1),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM soc_ai_investigations WHERE organization_id = ? ORDER BY created_at DESC LIMIT 60')
    .all(scope.organizationId) as SocAiInvestigationRecord[];
  const investigations = filterTenantRows(auth.ctx.user, rows);

  return NextResponse.json({
    agents: AI_SOC_AGENTS,
    investigations,
  });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const parsed = InvestigateSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid AI SOC investigation payload' }, { status: 400 });
  }

  const db = getDb();
  const tableMap: Record<string, string> = {
    alert: 'soc_alerts',
    incident: 'soc_incidents',
    forensics: 'soc_forensic_artifacts',
  };
  const targetTable = tableMap[parsed.data.targetType];
  if (targetTable) {
    const targetRow = db
      .prepare(`SELECT organization_id, department_id FROM ${targetTable} WHERE id = ?`)
      .get(parsed.data.targetId) as { organization_id?: string | null; department_id?: string | null } | undefined;
    if (!targetRow) {
      return NextResponse.json({ error: `Referenced SOC ${parsed.data.targetType} not found` }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, {
      organization_id: targetRow.organization_id || 'org-legacy-unassigned',
      department_id: targetRow.department_id ?? null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
  }

  try {
    const investigation = await runSocAiInvestigation({
      agentId: parsed.data.agentId,
      targetType: parsed.data.targetType,
      targetId: parsed.data.targetId,
      createdBy: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
    });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'SOC_AI_INVESTIGATION_COMPLETED',
      resourceType: 'soc_ai_investigation',
      resourceId: investigation.id,
      details: {
        agentId: investigation.agent_id,
        targetType: investigation.target_type,
        targetId: investigation.target_id,
        deterministicFallback: Boolean(investigation.is_deterministic_fallback),
      },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ investigation }, { status: 201 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'AI SOC investigation failed';
    return NextResponse.json(
      { error: msg },
      { status: msg.includes('not found') ? 404 : getEngineErrorStatus(err) }
    );
  }
}
