import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { runAiSecurityAnalysis } from '@/lib/ai/intelligence';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';

const AnalyzeSchema = z.object({
  providerId: z.string().optional(),
  analysisType: z.enum([
    'finding_explanation',
    'correlation',
    'prioritization',
    'remediation',
    'executive_summary',
    'analyst_chat',
  ]),
  findingIds: z.array(z.string()).default([]),
  analystQuestion: z.string().optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const { organizationId } = getTenantScope(auth.ctx.user);
  const rows = db
    .prepare('SELECT * FROM ai_analyses WHERE organization_id = ? ORDER BY created_at DESC LIMIT 50')
    .all(organizationId) as Array<{ organization_id?: string | null; department_id?: string | null }>;
  const analyses = filterTenantRows(auth.ctx.user, rows).slice(0, 30);
  return NextResponse.json({ analyses });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = AnalyzeSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid AI analysis request' }, { status: 400 });
  }

  try {
    const scope = getTenantScope(auth.ctx.user);
    const analysis = await runAiSecurityAnalysis({
      providerId: parsed.data.providerId,
      analysisType: parsed.data.analysisType,
      findingIds: parsed.data.findingIds,
      analystQuestion: parsed.data.analystQuestion,
      createdBy: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
    });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'AI_ANALYSIS_EXECUTED',
      resourceType: 'ai_analysis',
      resourceId: analysis.id,
      details: { type: analysis.analysis_type, model: analysis.model_id, tokens: analysis.tokens_used },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ analysis });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'AI analysis failed', 'ai_analyze_error') },
      { status: 400 }
    );
  }
}
