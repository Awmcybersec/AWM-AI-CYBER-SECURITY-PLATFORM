import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth, requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  createSseProject,
  decideAndApplySseRemediation,
  diffSseVersions,
  executeSseTestRun,
  generateSseReport,
  getAuthorizedSseProject,
  getSseWorkspaceOverview,
  handoffSseFindingToAwm,
  proposeSseRemediation,
  rollbackSseProjectVersion,
  runSseAssessment,
  updateSseFindingLifecycle,
} from '@/lib/sse/service';

const FileInputSchema = z.object({
  path: z.string().min(1).max(300),
  content: z.string().max(1_500_000),
});

const SseActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('create_project'),
    name: z.string().min(2).max(160),
    description: z.string().max(2000).optional(),
    sourceType: z.enum(['zip', 'files', 'git', 'directory']),
    operatingMode: z
      .enum(['autonomous_ai', 'hybrid_ai_native', 'human_supervised_ai', 'human_manual'])
      .optional(),
    zipBase64: z.string().optional(),
    files: z.array(FileInputSchema).max(400).optional(),
    repoUrl: z.string().max(500).optional(),
    defaultBranch: z.string().max(120).optional(),
    ownerConfirmedAuth: z.boolean().optional(),
    scopeNotes: z.string().max(1000).optional(),
  }),
  z.object({
    action: z.literal('run_assessment'),
    projectId: z.string().min(2),
    versionId: z.string().optional(),
    operatingMode: z
      .enum(['autonomous_ai', 'hybrid_ai_native', 'human_supervised_ai', 'human_manual'])
      .optional(),
    aiEnabled: z.boolean().optional(),
    enabledAnalyzers: z.array(z.string()).max(20).optional(),
  }),
  z.object({
    action: z.literal('cancel_job'),
    jobId: z.string().min(2),
  }),
  z.object({
    action: z.literal('update_finding_status'),
    findingId: z.string().min(2),
    lifecycleStatus: z.enum([
      'DETECTED',
      'TRIAGED',
      'REMEDIATION_PROPOSED',
      'APPROVED',
      'PATCH_APPLIED',
      'TESTING',
      'VERIFIED',
      'FAILED',
      'PARTIAL',
      'UNVERIFIED',
      'FALSE_POSITIVE',
    ]),
    note: z.string().max(1000).optional(),
  }),
  z.object({
    action: z.literal('propose_remediation'),
    findingId: z.string().min(2),
    customOriginalSnippet: z.string().optional(),
    customProposedSnippet: z.string().optional(),
    customExplanation: z.string().max(2000).optional(),
    preferAi: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('decide_remediation'),
    remediationId: z.string().min(2),
    decision: z.enum(['approve_and_apply', 'approve', 'reject']),
  }),
  z.object({
    action: z.literal('diff_versions'),
    projectId: z.string().min(2),
    baseVersionId: z.string().min(2),
    targetVersionId: z.string().min(2),
  }),
  z.object({
    action: z.literal('rollback_version'),
    projectId: z.string().min(2),
    targetVersionId: z.string().min(2),
    reason: z.string().max(600).optional(),
  }),
  z.object({
    action: z.literal('run_tests'),
    projectId: z.string().min(2),
    versionId: z.string().optional(),
    remediationId: z.string().nullable().optional(),
    findingId: z.string().nullable().optional(),
    testTypes: z.array(z.string()).max(12).optional(),
  }),
  z.object({
    action: z.literal('generate_report'),
    projectId: z.string().min(2),
    reportType: z.enum(['technical', 'executive']),
  }),
  z.object({
    action: z.literal('handoff_finding'),
    findingId: z.string().min(2),
    target: z.enum(['awm_findings', 'soc_event']),
  }),
  z.object({
    action: z.literal('update_project_settings'),
    projectId: z.string().min(2),
    operatingMode: z
      .enum(['autonomous_ai', 'hybrid_ai_native', 'human_supervised_ai', 'human_manual'])
      .optional(),
    status: z.enum(['active', 'archived']).optional(),
    description: z.string().max(2000).optional(),
  }),
]);

function mapErrorStatus(msg: string): number {
  if (msg.startsWith('FORBIDDEN:')) return 403;
  if (msg.startsWith('NOT_FOUND:')) return 404;
  if (msg.startsWith('CONFLICT:')) return 409;
  const lower = msg.toLowerCase();
  if (lower.includes('denied') || lower.includes('permission') || lower.includes('isolation')) return 403;
  if (lower.includes('not found')) return 404;
  return 400;
}

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'view_module', 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  try {
    const projectId = req.nextUrl.searchParams.get('projectId');
    if (projectId) {
      getAuthorizedSseProject(auth.ctx.user, projectId);
    }
    const bundle = getSseWorkspaceOverview(auth.ctx.user, projectId);
    return NextResponse.json(bundle);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to load Software Security Engineering workspace.';
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND|CONFLICT):/, '').trim() },
      { status: mapErrorStatus(msg) }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const contentType = req.headers.get('content-type') || '';

  try {
    // Support genuine multipart/form-data ZIP upload directly from UI or curl/tests
    if (contentType.includes('multipart/form-data')) {
      const formData = await req.formData();
      const file = formData.get('file');
      const name = String(formData.get('name') || '').trim();
      const description = String(formData.get('description') || '').trim();
      const operatingModeRaw = String(formData.get('operatingMode') || 'hybrid_ai_native');
      const scopeNotes = String(formData.get('scopeNotes') || '').trim();

      if (!file || !(file instanceof File)) {
        return NextResponse.json({ error: 'ZIP file field ("file") is required.' }, { status: 400 });
      }
      if (!name || name.length < 2) {
        return NextResponse.json({ error: 'Project name must be at least 2 characters.' }, { status: 400 });
      }
      const mode = (['autonomous_ai', 'hybrid_ai_native', 'human_supervised_ai', 'human_manual'].includes(
        operatingModeRaw
      )
        ? operatingModeRaw
        : 'hybrid_ai_native') as 'autonomous_ai' | 'hybrid_ai_native' | 'human_supervised_ai' | 'human_manual';

      const buf = Buffer.from(await file.arrayBuffer());
      const res = await createSseProject({
        actor: auth.ctx.user,
        name,
        description,
        sourceType: 'zip',
        operatingMode: mode,
        zipBuffer: buf,
        ownerConfirmedAuth: true,
        scopeNotes,
      });
      return NextResponse.json(res, { status: 201 });
    }

    const body = await req.json().catch(() => null);
    const parsed = SseActionSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Invalid Software Security Engineering payload.', issues: parsed.error.issues },
        { status: 400 }
      );
    }

    const p = parsed.data;
    switch (p.action) {
      case 'create_project': {
        const zipBuffer = p.zipBase64 ? Buffer.from(p.zipBase64, 'base64') : undefined;
        const res = await createSseProject({
          actor: auth.ctx.user,
          name: p.name,
          description: p.description,
          sourceType: p.sourceType,
          operatingMode: p.operatingMode,
          zipBuffer,
          files: p.files,
          repoUrl: p.repoUrl,
          defaultBranch: p.defaultBranch,
          ownerConfirmedAuth: p.ownerConfirmedAuth,
          scopeNotes: p.scopeNotes,
        });
        return NextResponse.json(res, { status: 201 });
      }
      case 'run_assessment': {
        const res = await runSseAssessment({
          actor: auth.ctx.user,
          projectId: p.projectId,
          versionId: p.versionId,
          operatingMode: p.operatingMode,
          aiEnabled: p.aiEnabled,
          enabledAnalyzers: p.enabledAnalyzers,
        });
        return NextResponse.json(res, { status: 201 });
      }
      case 'cancel_job': {
        const db = getDb();
        const job = db
          .prepare('SELECT id, project_id, status FROM sse_assessment_jobs WHERE id = ?')
          .get(p.jobId) as { id: string; project_id: string; status: string } | undefined;
        if (!job) return NextResponse.json({ error: 'Assessment job not found.' }, { status: 404 });
        getAuthorizedSseProject(auth.ctx.user, job.project_id);
        db.prepare(
          "UPDATE sse_assessment_jobs SET cancel_requested = 1, status = CASE WHEN status IN ('queued','running') THEN 'cancelled' ELSE status END, completed_at = COALESCE(completed_at, ?) WHERE id = ?"
        ).run(new Date().toISOString(), job.id);
        return NextResponse.json({ ok: true, jobId: job.id });
      }
      case 'update_finding_status': {
        const finding = updateSseFindingLifecycle({
          actor: auth.ctx.user,
          findingId: p.findingId,
          lifecycleStatus: p.lifecycleStatus,
          note: p.note,
        });
        return NextResponse.json({ finding });
      }
      case 'propose_remediation': {
        const remediation = await proposeSseRemediation({
          actor: auth.ctx.user,
          findingId: p.findingId,
          customOriginalSnippet: p.customOriginalSnippet,
          customProposedSnippet: p.customProposedSnippet,
          customExplanation: p.customExplanation,
          preferAi: p.preferAi,
        });
        return NextResponse.json({ remediation }, { status: 201 });
      }
      case 'decide_remediation': {
        const res = decideAndApplySseRemediation({
          actor: auth.ctx.user,
          remediationId: p.remediationId,
          decision: p.decision,
        });
        return NextResponse.json(res);
      }
      case 'diff_versions': {
        const diff = diffSseVersions({
          actor: auth.ctx.user,
          projectId: p.projectId,
          baseVersionId: p.baseVersionId,
          targetVersionId: p.targetVersionId,
        });
        return NextResponse.json(diff);
      }
      case 'rollback_version': {
        const version = rollbackSseProjectVersion({
          actor: auth.ctx.user,
          projectId: p.projectId,
          targetVersionId: p.targetVersionId,
          reason: p.reason,
        });
        return NextResponse.json({ version });
      }
      case 'run_tests': {
        const testRun = await executeSseTestRun({
          actor: auth.ctx.user,
          projectId: p.projectId,
          versionId: p.versionId,
          remediationId: p.remediationId,
          findingId: p.findingId,
          testTypes: p.testTypes,
        });
        return NextResponse.json({ testRun }, { status: 201 });
      }
      case 'generate_report': {
        const report = generateSseReport({
          actor: auth.ctx.user,
          projectId: p.projectId,
          reportType: p.reportType,
        });
        return NextResponse.json({ report }, { status: 201 });
      }
      case 'handoff_finding': {
        const res = handoffSseFindingToAwm({
          actor: auth.ctx.user,
          findingId: p.findingId,
          target: p.target,
        });
        return NextResponse.json(res, { status: 201 });
      }
      case 'update_project_settings': {
        const project = getAuthorizedSseProject(auth.ctx.user, p.projectId);
        const db = getDb();
        const now = new Date().toISOString();
        db.prepare(`
          UPDATE sse_projects
          SET operating_mode = COALESCE(?, operating_mode),
              status = COALESCE(?, status),
              description = COALESCE(?, description),
              updated_at = ?
          WHERE id = ?
        `).run(p.operatingMode ?? null, p.status ?? null, p.description ?? null, now, project.id);

        writeAuditLog({
          userId: auth.ctx.user.id,
          userEmail: auth.ctx.user.email,
          organizationId: project.organization_id,
          departmentId: project.department_id,
          action: 'SSE_PROJECT_UPDATED',
          resourceType: 'sse_project',
          resourceId: project.id,
          details: { operatingMode: p.operatingMode, status: p.status },
        });
        return NextResponse.json({
          project: db.prepare('SELECT * FROM sse_projects WHERE id = ?').get(project.id),
        });
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Software Security Engineering operation failed.';
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND|CONFLICT):/, '').trim() },
      { status: mapErrorStatus(msg) }
    );
  }
}
