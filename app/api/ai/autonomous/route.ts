import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { AI_SECURITY_AGENTS, getBugHunterCapabilityMatrix } from '@/lib/ai/agents';
import {
  controlAutonomousAssessment,
  createAutonomousAssessment,
  getAssessmentBundle,
} from '@/lib/ai/orchestrator';
import { toSafePublicError } from '@/lib/security/errors';
import { getTenantScope } from '@/lib/tenant/rbac';

const CreateAssessmentSchema = z.object({
  action: z.literal('create'),
  assetId: z.string().min(1),
  engagementId: z.string().optional(),
  targetUrl: z.string().optional(),
  executionMode: z.enum(['autonomous_ai', 'human_supervised_ai', 'human_manual']).default('autonomous_ai'),
  sourceFiles: z
    .array(z.object({ filename: z.string().optional(), path: z.string().optional(), content: z.string() }))
    .max(25)
    .optional(),
  manifestType: z.enum(['npm', 'pypi', 'maven', 'nuget']).optional(),
  manifestContent: z.string().optional(),
  dockerfileContent: z.string().optional(),
  iacContent: z.string().optional(),
  manifestXmlText: z.string().optional(),
  autoRun: z.boolean().optional(),
});

const ControlAssessmentSchema = z.object({
  action: z.enum([
    'run',
    'pause',
    'resume',
    'stop',
    'approve_task',
    'reject_task',
    'assign_task',
    'investigate_validate',
    'complete',
  ]),
  assessmentId: z.string().min(1),
  taskId: z.string().optional(),
  assignee: z.string().optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const assessmentId = searchParams.get('assessmentId') || undefined;

  const bundle = getAssessmentBundle(auth.ctx.user, assessmentId);
  const capabilityMatrix = getBugHunterCapabilityMatrix();

  return NextResponse.json({
    agents: AI_SECURITY_AGENTS,
    capabilityMatrix,
    ...bundle,
  });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const action = String(body?.action || '');

  try {
    if (action === 'create') {
      const parsed = CreateAssessmentSchema.safeParse(body);
      if (!parsed.success) {
        return NextResponse.json(
          { error: 'Invalid autonomous assessment configuration', details: parsed.error.flatten() },
          { status: 400 }
        );
      }

      const scope = getTenantScope(auth.ctx.user);
      const created = await createAutonomousAssessment({
        assetId: parsed.data.assetId,
        engagementId: parsed.data.engagementId,
        targetUrl: parsed.data.targetUrl,
        executionMode: parsed.data.executionMode,
        sourceFiles: parsed.data.sourceFiles,
        manifestType: parsed.data.manifestType,
        manifestContent: parsed.data.manifestContent,
        dockerfileContent: parsed.data.dockerfileContent,
        iacContent: parsed.data.iacContent,
        manifestXmlText: parsed.data.manifestXmlText,
        startedBy: auth.ctx.user.email,
        userRole: auth.ctx.user.role,
        userId: auth.ctx.user.id,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
      });

      if (parsed.data.autoRun && parsed.data.executionMode !== 'human_manual') {
        const ran = await controlAutonomousAssessment({
          assessmentId: created.assessment.id,
          action: 'run',
          actorEmail: auth.ctx.user.email,
          actorRole: auth.ctx.user.role,
          actorId: auth.ctx.user.id,
          actorUser: auth.ctx.user,
        });
        return NextResponse.json({
          assessment: ran.assessment,
          tasks: ran.tasks,
          note: ran.note,
          ip: getClientIp(req),
        });
      }

      return NextResponse.json({
        assessment: created.assessment,
        tasks: created.tasks,
        note: 'Assessment registered, recon completed, and attack surface planned.',
      });
    }

    const parsedControl = ControlAssessmentSchema.safeParse(body);
    if (!parsedControl.success) {
      return NextResponse.json({ error: 'Invalid autonomous control payload' }, { status: 400 });
    }

    const result = await controlAutonomousAssessment({
      assessmentId: parsedControl.data.assessmentId,
      action: parsedControl.data.action,
      taskId: parsedControl.data.taskId,
      assignee: parsedControl.data.assignee,
      actorEmail: auth.ctx.user.email,
      actorRole: auth.ctx.user.role,
      actorId: auth.ctx.user.id,
      actorUser: auth.ctx.user,
    });

    return NextResponse.json(result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Autonomous assessment operation failed';
    const isAuthErr =
      msg.includes('Only Admin or Lead Analyst') ||
      msg.includes('Human Approval') ||
      msg.includes('Cross-organization') ||
      msg.includes('Tenant access denied') ||
      msg.includes('Department isolation');
    return NextResponse.json(
      { error: toSafePublicError(err, msg, 'ai_autonomous_error') },
      { status: isAuthErr ? 403 : 400 }
    );
  }
}
