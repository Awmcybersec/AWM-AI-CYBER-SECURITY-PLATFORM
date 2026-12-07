import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import {
  decideRemediationProposal,
  generateRemediationProposal,
  retestRemediationProposal,
} from '@/lib/ai/orchestrator';
import { toSafePublicError } from '@/lib/security/errors';
import { filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

const RemediationActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('generate'),
    findingId: z.string().min(1),
    assessmentId: z.string().nullable().optional(),
  }),
  z.object({
    action: z.enum(['approve', 'reject']),
    proposalId: z.string().min(1),
  }),
  z.object({
    action: z.literal('retest'),
    proposalId: z.string().min(1),
    updatedSourceContent: z.string().optional(),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  const rows = db
    .prepare(
      `SELECT rp.*, f.title as finding_title, f.severity as finding_severity, f.engine_id as finding_engine
       FROM remediation_proposals rp
       LEFT JOIN findings f ON f.id = rp.finding_id
       WHERE rp.organization_id = ?
       ORDER BY rp.created_at DESC LIMIT 100`
    )
    .all(organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>;

  const proposals = filterTenantRows(auth.ctx.user, rows).slice(0, 60);
  return NextResponse.json({ proposals });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = RemediationActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid remediation action payload' }, { status: 400 });
  }

  try {
    if (parsed.data.action === 'generate') {
      const proposal = await generateRemediationProposal({
        findingId: parsed.data.findingId,
        assessmentId: parsed.data.assessmentId,
        proposedBy: auth.ctx.user.email,
        actorUser: auth.ctx.user,
      });
      return NextResponse.json({ proposal });
    }

    if (parsed.data.action === 'approve' || parsed.data.action === 'reject') {
      const proposal = decideRemediationProposal({
        proposalId: parsed.data.proposalId,
        decision: parsed.data.action === 'approve' ? 'approved' : 'rejected',
        actorEmail: auth.ctx.user.email,
        actorRole: auth.ctx.user.role,
        actorId: auth.ctx.user.id,
        actorUser: auth.ctx.user,
      });
      return NextResponse.json({ proposal });
    }

    if (parsed.data.action === 'retest') {
      const proposal = await retestRemediationProposal({
        proposalId: parsed.data.proposalId,
        updatedSourceContent: parsed.data.updatedSourceContent,
        actorEmail: auth.ctx.user.email,
        actorId: auth.ctx.user.id,
        actorUser: auth.ctx.user,
      });
      return NextResponse.json({ proposal });
    }
    return NextResponse.json({ error: 'Unsupported remediation action' }, { status: 400 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Remediation workflow error';
    const isForbidden =
      msg.includes('Only Admin or Lead Analyst') ||
      msg.includes('Human approval is required') ||
      msg.includes('Tenant access denied') ||
      msg.includes('Cross-organization') ||
      msg.includes('Department isolation');
    return NextResponse.json(
      { error: toSafePublicError(err, msg, 'ai_remediation_error') },
      { status: isForbidden ? 403 : 400 }
    );
  }
}
