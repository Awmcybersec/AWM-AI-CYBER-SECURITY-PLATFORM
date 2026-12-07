import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth } from '@/lib/auth';
import { listVisibleCases } from '@/lib/government/service';
import {
  addInvestigationNote,
  addManualEntityAndRelationship,
  addTimelineEvent,
  createAuthorizationRecord,
  createInvestigationFinding,
  decideAuthorizationRecord,
  generateManualInvestigationReport,
  getCaseWorkspaceBundle,
  recordEvidenceCustodyAction,
  registerCaseEvidence,
  updateCaseWorkflow,
  verifyCaseEvidenceIntegrity,
  verifyInvestigationFinding,
} from '@/lib/investigation/service';

const InvestigationActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('create_authorization'),
    caseId: z.string().min(2),
    purpose: z.string().min(3).max(800),
    legalBasis: z.string().min(2).max(400),
    authorizationReference: z.string().min(2).max(160),
    authorizedOrganization: z.string().min(2).max(160),
    responsibleDepartment: z.string().max(160).optional(),
    assignedInvestigator: z.string().min(2).max(160),
    approvingAuthority: z.string().max(160).optional(),
    scope: z.string().min(3).max(800),
    authorizedDataSources: z.array(z.string()).max(30).optional(),
    permittedActivities: z.array(z.string()).max(30).optional(),
    startDate: z.string().min(4),
    expiryDate: z.string().min(4),
    restrictions: z.string().max(600).optional(),
    supportingDocumentRef: z.string().max(240).optional(),
  }),
  z.object({
    action: z.literal('decide_authorization'),
    authorizationId: z.string().min(2),
    decision: z.enum(['approved', 'rejected', 'revoked', 'suspended']),
    reason: z.string().min(2).max(500),
  }),
  z.object({
    action: z.literal('register_evidence'),
    caseId: z.string().min(2),
    source: z.string().min(2).max(200),
    originalFilename: z.string().min(1).max(200),
    mimeType: z.string().max(120).optional(),
    contentText: z.string().min(1).max(500_000),
    metadata: z.record(z.string(), z.unknown()).optional(),
    collectedAt: z.string().optional(),
    parentEvidenceId: z.string().nullable().optional(),
    requireActiveAuthorization: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('verify_evidence'),
    evidenceId: z.string().min(2),
    expectedSha256: z.string().max(128).optional(),
    markVerified: z.boolean().optional(),
    reason: z.string().max(400).optional(),
  }),
  z.object({
    action: z.literal('custody_action'),
    evidenceId: z.string().min(2),
    custodyAction: z.enum(['VIEW', 'DOWNLOAD', 'TRANSFER', 'ANALYZE', 'SHARE']),
    reason: z.string().min(2).max(400),
    recipientEmail: z.string().max(160).optional(),
  }),
  z.object({
    action: z.literal('add_timeline'),
    caseId: z.string().min(2),
    eventTimestamp: z.string().min(4),
    eventType: z.enum([
      'observation',
      'evidence_collected',
      'telecom_event',
      'geo_point',
      'analysis',
      'decision',
      'authorization',
    ]),
    title: z.string().min(2).max(200),
    description: z.string().min(2).max(2000),
    sourceRef: z.string().max(200).optional(),
    evidenceId: z.string().nullable().optional(),
    latitude: z.number().min(-90).max(90).nullable().optional(),
    longitude: z.number().min(-180).max(180).nullable().optional(),
    confidenceTier: z
      .enum(['sourced_fact', 'inferred_relationship', 'analyst_assessment', 'ai_hypothesis'])
      .optional(),
  }),
  z.object({
    action: z.literal('add_note'),
    caseId: z.string().min(2),
    noteType: z.enum(['investigation_note', 'analyst_assessment', 'supervisor_review', 'hypothesis']),
    title: z.string().min(2).max(200),
    content: z.string().min(2).max(20_000),
    confidenceTier: z
      .enum(['sourced_fact', 'inferred_relationship', 'analyst_assessment', 'ai_hypothesis'])
      .optional(),
  }),
  z.object({
    action: z.literal('add_entity'),
    caseId: z.string().min(2),
    entityType: z.string().min(2).max(80),
    entityValue: z.string().min(1).max(300),
    confidenceTier: z.enum(['sourced_fact', 'inferred_relationship', 'unverified_hypothesis']),
    attributes: z.record(z.string(), z.unknown()).optional(),
    linkToEntityId: z.string().optional(),
    relationType: z.string().max(100).optional(),
    evidenceRef: z.string().max(160).optional(),
  }),
  z.object({
    action: z.literal('create_finding'),
    caseId: z.string().min(2),
    title: z.string().min(2).max(200),
    severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
    category: z.string().max(100).optional(),
    confidenceTier: z.enum(['confirmed_fact', 'unverified_info', 'analyst_assessment', 'ai_hypothesis']),
    evidenceIds: z.array(z.string()).max(40).optional(),
    summary: z.string().min(3).max(4000),
    remediationOrAction: z.string().max(2000).optional(),
  }),
  z.object({
    action: z.literal('verify_finding'),
    findingId: z.string().min(2),
    decision: z.enum(['verified', 'rejected']),
    confidenceTier: z
      .enum(['confirmed_fact', 'unverified_info', 'analyst_assessment', 'ai_hypothesis'])
      .optional(),
  }),
  z.object({
    action: z.literal('update_case_workflow'),
    caseId: z.string().min(2),
    status: z.enum(['open', 'active', 'under_review', 'approved', 'closed', 'archived']).optional(),
    supervisorEmail: z.string().nullable().optional(),
    assignedUsers: z.array(z.string()).max(30).optional(),
    summary: z.string().max(4000).optional(),
  }),
  z.object({
    action: z.literal('generate_report'),
    caseId: z.string().min(2),
    title: z.string().max(200).optional(),
    mode: z.enum(['human_manual', 'ai_assisted', 'combined']).optional(),
    methodology: z.string().min(4).max(3000),
    dataSources: z.array(z.string()).max(30),
    limitations: z.array(z.string()).max(30),
  }),
]);

function mapErrorStatus(msg: string): number {
  if (msg.startsWith('FORBIDDEN:')) return 403;
  if (msg.startsWith('NOT_FOUND:')) return 404;
  if (msg.startsWith('CONFLICT:')) return 409;
  if (msg.startsWith('BAD_REQUEST:')) return 400;
  const lower = msg.toLowerCase();
  if (
    lower.includes('denied') ||
    lower.includes('missing') ||
    lower.includes('isolation') ||
    lower.includes('requires') ||
    lower.includes('revoked') ||
    lower.includes('expired')
  ) {
    return 403;
  }
  if (lower.includes('not found')) return 404;
  return 400;
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const caseId = req.nextUrl.searchParams.get('caseId');
  if (!caseId) {
    return NextResponse.json({ cases: listVisibleCases(auth.ctx.user) });
  }

  try {
    const bundle = getCaseWorkspaceBundle(auth.ctx.user, caseId);
    return NextResponse.json(bundle);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to load case workspace.';
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND|BAD_REQUEST|CONFLICT):/, '') },
      { status: mapErrorStatus(msg) }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = InvestigationActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Invalid human investigation operation payload.', issues: parsed.error.issues },
      { status: 400 }
    );
  }

  try {
    const p = parsed.data;
    switch (p.action) {
      case 'create_authorization': {
        const authorization = createAuthorizationRecord({
          actor: auth.ctx.user,
          caseId: p.caseId,
          purpose: p.purpose,
          legalBasis: p.legalBasis,
          authorizationReference: p.authorizationReference,
          authorizedOrganization: p.authorizedOrganization,
          responsibleDepartment: p.responsibleDepartment,
          assignedInvestigator: p.assignedInvestigator,
          approvingAuthority: p.approvingAuthority,
          scope: p.scope,
          authorizedDataSources: p.authorizedDataSources,
          permittedActivities: p.permittedActivities,
          startDate: p.startDate,
          expiryDate: p.expiryDate,
          restrictions: p.restrictions,
          supportingDocumentRef: p.supportingDocumentRef,
        });
        return NextResponse.json({ authorization }, { status: 201 });
      }
      case 'decide_authorization': {
        const authorization = decideAuthorizationRecord({
          actor: auth.ctx.user,
          authorizationId: p.authorizationId,
          decision: p.decision,
          reason: p.reason,
        });
        return NextResponse.json({ authorization });
      }
      case 'register_evidence': {
        const res = registerCaseEvidence({
          actor: auth.ctx.user,
          caseId: p.caseId,
          source: p.source,
          originalFilename: p.originalFilename,
          mimeType: p.mimeType,
          contentText: p.contentText,
          metadata: p.metadata,
          collectedAt: p.collectedAt,
          parentEvidenceId: p.parentEvidenceId,
          requireActiveAuthorization: p.requireActiveAuthorization,
        });
        return NextResponse.json(res, { status: 201 });
      }
      case 'verify_evidence': {
        const res = verifyCaseEvidenceIntegrity({
          actor: auth.ctx.user,
          evidenceId: p.evidenceId,
          expectedSha256: p.expectedSha256,
          markVerified: p.markVerified,
          reason: p.reason,
        });
        return NextResponse.json(res);
      }
      case 'custody_action': {
        const res = recordEvidenceCustodyAction({
          actor: auth.ctx.user,
          evidenceId: p.evidenceId,
          action: p.custodyAction,
          reason: p.reason,
          recipientEmail: p.recipientEmail,
        });
        return NextResponse.json(res);
      }
      case 'add_timeline': {
        const timeline = addTimelineEvent({
          actor: auth.ctx.user,
          caseId: p.caseId,
          eventTimestamp: p.eventTimestamp,
          eventType: p.eventType,
          title: p.title,
          description: p.description,
          sourceRef: p.sourceRef,
          evidenceId: p.evidenceId,
          latitude: p.latitude,
          longitude: p.longitude,
          confidenceTier: p.confidenceTier,
        });
        return NextResponse.json({ timeline }, { status: 201 });
      }
      case 'add_note': {
        const note = addInvestigationNote({
          actor: auth.ctx.user,
          caseId: p.caseId,
          noteType: p.noteType,
          title: p.title,
          content: p.content,
          confidenceTier: p.confidenceTier,
        });
        return NextResponse.json({ note }, { status: 201 });
      }
      case 'add_entity': {
        const res = addManualEntityAndRelationship({
          actor: auth.ctx.user,
          caseId: p.caseId,
          entityType: p.entityType,
          entityValue: p.entityValue,
          confidenceTier: p.confidenceTier,
          attributes: p.attributes,
          linkToEntityId: p.linkToEntityId,
          relationType: p.relationType,
          evidenceRef: p.evidenceRef,
        });
        return NextResponse.json(res, { status: 201 });
      }
      case 'create_finding': {
        const finding = createInvestigationFinding({
          actor: auth.ctx.user,
          caseId: p.caseId,
          title: p.title,
          severity: p.severity,
          category: p.category || 'general_investigation',
          confidenceTier: p.confidenceTier,
          evidenceIds: p.evidenceIds,
          summary: p.summary,
          remediationOrAction: p.remediationOrAction,
        });
        return NextResponse.json({ finding }, { status: 201 });
      }
      case 'verify_finding': {
        const finding = verifyInvestigationFinding({
          actor: auth.ctx.user,
          findingId: p.findingId,
          decision: p.decision,
          confidenceTier: p.confidenceTier,
        });
        return NextResponse.json({ finding });
      }
      case 'update_case_workflow': {
        const updatedCase = updateCaseWorkflow({
          actor: auth.ctx.user,
          caseId: p.caseId,
          status: p.status,
          supervisorEmail: p.supervisorEmail,
          assignedUsers: p.assignedUsers,
          summary: p.summary,
        });
        return NextResponse.json({ case: updatedCase });
      }
      case 'generate_report': {
        const res = generateManualInvestigationReport({
          actor: auth.ctx.user,
          caseId: p.caseId,
          title: p.title,
          mode: p.mode,
          methodology: p.methodology,
          dataSources: p.dataSources,
          limitations: p.limitations,
        });
        return NextResponse.json(res, { status: 201 });
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Investigation action failed.';
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND|BAD_REQUEST|CONFLICT):/, '') },
      { status: mapErrorStatus(msg) }
    );
  }
}
