import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth, requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import {
  classifyInvestigationInput,
  emergencyStopIntelligenceRun,
  executeIntelligenceOrchestration,
  getIntelligenceCapabilityRegistry,
  getTelecomGovernanceBannerForOrg,
  selectCompatibleEngines,
} from '@/lib/intelligence/orchestrator-engine';
import { canAccessTenantResource, filterTenantRows, getEngineErrorStatus } from '@/lib/tenant/rbac';
import type { IntelligenceRunRecord, InvestigationCaseRecord } from '@/lib/types';

const AttachmentSchema = z.object({
  filename: z.string().min(1).max(160),
  content: z.string().max(400_000),
});

const CenterActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('classify'),
    prompt: z.string().min(2).max(10_000),
    targetInput: z.string().max(10_000).optional(),
    attachments: z.array(AttachmentSchema).max(10).optional(),
  }),
  z.object({
    action: z.literal('execute'),
    prompt: z.string().min(2).max(10_000),
    targetInput: z.string().max(10_000).optional(),
    caseId: z.string().nullable().optional(),
    attachments: z.array(AttachmentSchema).max(10).optional(),
    executeNow: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('emergency_stop'),
    runId: z.string().min(2),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const user = auth.ctx.user;
  const orgId = user.organization_id || 'org-default-enterprise';
  const selectedRunId = req.nextUrl.searchParams.get('runId');

  if (selectedRunId) {
    const requestedRun = db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(selectedRunId) as
      | IntelligenceRunRecord
      | undefined;
    if (!requestedRun) {
      return NextResponse.json({ error: 'Intelligence run not found.' }, { status: 404 });
    }
    const access = canAccessTenantResource(user, requestedRun);
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason || 'Access denied.' }, { status: 403 });
    }
  }

  const allRuns = db
    .prepare('SELECT * FROM intelligence_runs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(orgId) as IntelligenceRunRecord[];
  const runs = allRuns.filter((r) => canAccessTenantResource(user, r).allowed);

  const targetRunId = selectedRunId || runs[0]?.id || null;
  const rawEntities = targetRunId
    ? (db
        .prepare('SELECT * FROM intelligence_entities WHERE organization_id = ? AND run_id = ? ORDER BY created_at ASC LIMIT 50')
        .all(orgId, targetRunId) as Array<{ organization_id?: string | null; department_id?: string | null }>)
    : (db
        .prepare('SELECT * FROM intelligence_entities WHERE organization_id = ? ORDER BY created_at DESC LIMIT 40')
        .all(orgId) as Array<{ organization_id?: string | null; department_id?: string | null }>);
  const entities = filterTenantRows(user, rawEntities);

  const rawRelationships = db
    .prepare('SELECT * FROM intelligence_relationships WHERE organization_id = ? ORDER BY created_at DESC LIMIT 60')
    .all(orgId) as Array<{ organization_id?: string | null; department_id?: string | null }>;
  const relationships = filterTenantRows(user, rawRelationships);

  const telecomBanner = getTelecomGovernanceBannerForOrg(orgId);
  const capabilityRegistry = getIntelligenceCapabilityRegistry(orgId);

  return NextResponse.json({
    accountCategory: user.account_category || 'enterprise',
    organizationId: orgId,
    departmentId: user.department_id ?? null,
    runs,
    entities,
    relationships,
    telecomStatusBanner: telecomBanner.banner,
    capabilityRegistry,
  });
}

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => null);
  const parsed = CenterActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid AI Intelligence Center request payload.' }, { status: 400 });
  }

  const db = getDb();
  const p = parsed.data;
  if (p.action === 'classify') {
    const auth = requireAuth(req, 'viewer');
    if (auth.errorResponse) return auth.errorResponse;
    const classification = classifyInvestigationInput({
      prompt: p.prompt,
      targetInput: p.targetInput,
      attachments: p.attachments,
    });
    const routing = selectCompatibleEngines(classification.targetType);
    return NextResponse.json({ classification, routing });
  }

  if (p.action === 'emergency_stop') {
    const auth = requireAuth(req, 'analyst');
    if (auth.errorResponse) return auth.errorResponse;
    const targetRun = db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(p.runId) as
      | IntelligenceRunRecord
      | undefined;
    if (!targetRun) return NextResponse.json({ error: 'Intelligence run not found.' }, { status: 404 });
    const access = canAccessTenantResource(auth.ctx.user, targetRun);
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason || 'Access denied.' }, { status: 403 });
    }
    const run = emergencyStopIntelligenceRun(p.runId, auth.ctx.user.email);
    if (!run) return NextResponse.json({ error: 'Intelligence run not found.' }, { status: 404 });
    return NextResponse.json({ run });
  }

  const auth = requirePermission(req, 'execute_investigation', 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  if (p.caseId) {
    const caseRow = db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(p.caseId) as
      | InvestigationCaseRecord
      | undefined;
    if (!caseRow) {
      return NextResponse.json({ error: 'Referenced investigation case not found.' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, caseRow);
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason || 'Access denied.' }, { status: 403 });
    }
  }

  try {
    const run = await executeIntelligenceOrchestration({
      actor: auth.ctx.user,
      prompt: p.prompt,
      targetInput: p.targetInput,
      caseId: p.caseId,
      attachments: p.attachments,
      executeNow: p.executeNow,
    });

    return NextResponse.json({ run }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Intelligence execution failed.' },
      { status: getEngineErrorStatus(err) }
    );
  }
}
