import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { createInvestigationCase, listVisibleCases, shareCaseWithDepartment } from '@/lib/government/service';
import { canAccessTenantResource } from '@/lib/tenant/rbac';
import type { InvestigationCaseRecord } from '@/lib/types';

const CaseActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('create'),
    title: z.string().min(3).max(160),
    purpose: z.string().min(3).max(800),
    departmentId: z.string().nullable().optional(),
    legalAuthReference: z.string().max(160).optional(),
    classificationLabel: z.string().max(80).optional(),
    restricted: z.boolean().optional(),
    supervisorEmail: z.string().email().optional().or(z.literal('')),
    summary: z.string().max(2000).optional(),
  }),
  z.object({
    action: z.literal('share'),
    caseId: z.string().min(2),
    targetDepartmentId: z.string().min(2),
    reason: z.string().min(3).max(400),
  }),
  z.object({
    action: z.literal('get_single'),
    caseId: z.string().min(2),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const caseId = req.nextUrl.searchParams.get('caseId');
  if (caseId) {
    const db = getDb();
    const record = db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(caseId) as
      | InvestigationCaseRecord
      | undefined;
    if (!record) return NextResponse.json({ error: 'Case not found.' }, { status: 404 });
    const access = canAccessTenantResource(auth.ctx.user, record);
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason || 'Access denied.' }, { status: 403 });
    }
    return NextResponse.json({ case: record });
  }

  const cases = listVisibleCases(auth.ctx.user);
  return NextResponse.json({ cases });
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = CaseActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid case payload.' }, { status: 400 });
  }

  try {
    const p = parsed.data;
    if (p.action === 'create') {
      const created = createInvestigationCase({
        actor: auth.ctx.user,
        title: p.title,
        purpose: p.purpose,
        departmentId: p.departmentId,
        legalAuthReference: p.legalAuthReference,
        classificationLabel: p.classificationLabel,
        restricted: p.restricted,
        supervisorEmail: p.supervisorEmail || null,
        summary: p.summary,
      });
      return NextResponse.json({ case: created }, { status: 201 });
    }
    if (p.action === 'share') {
      const updated = shareCaseWithDepartment({
        actor: auth.ctx.user,
        caseId: p.caseId,
        targetDepartmentId: p.targetDepartmentId,
        reason: p.reason,
      });
      return NextResponse.json({ case: updated });
    }
    const db = getDb();
    const record = db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(p.caseId) as
      | InvestigationCaseRecord
      | undefined;
    if (!record) return NextResponse.json({ error: 'Case not found.' }, { status: 404 });
    const access = canAccessTenantResource(auth.ctx.user, record);
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason || 'Access denied.' }, { status: 403 });
    }
    return NextResponse.json({ case: record });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Case operation denied.';
    const status = msg.toLowerCase().includes('denied') || msg.toLowerCase().includes('missing') || msg.toLowerCase().includes('isolation') ? 403 : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
