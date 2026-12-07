import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth, requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { runPublicOsintInvestigation } from '@/lib/intelligence/osint-engine';
import { canAccessTenantResource, getEngineErrorStatus } from '@/lib/tenant/rbac';
import type { InvestigationCaseRecord, OsintInvestigationRecord } from '@/lib/types';

const OsintSchema = z.object({
  subjectType: z.enum(['person_public', 'organization', 'business', 'domain_footprint']),
  subjectQuery: z.string().min(2).max(200),
  purpose: z.string().min(4).max(500),
  authorizationRef: z.string().min(2).max(160),
  caseId: z.string().nullable().optional(),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const orgId = auth.ctx.user.organization_id || 'org-default-enterprise';
  const rows = db
    .prepare('SELECT * FROM osint_investigations WHERE organization_id = ? ORDER BY created_at DESC LIMIT 40')
    .all(orgId) as OsintInvestigationRecord[];

  return NextResponse.json({
    investigations: rows.filter((r) => canAccessTenantResource(auth.ctx.user, r).allowed),
  });
}

export async function POST(req: NextRequest) {
  const auth = requirePermission(req, 'execute_investigation', 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = OsintSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Invalid OSINT request. Provide subjectType, subjectQuery, purpose, and authorizationRef.' },
      { status: 400 }
    );
  }

  if (parsed.data.caseId) {
    const db = getDb();
    const caseRow = db
      .prepare('SELECT * FROM investigation_cases WHERE id = ?')
      .get(parsed.data.caseId) as InvestigationCaseRecord | undefined;
    if (!caseRow) {
      return NextResponse.json({ error: 'Referenced investigation case not found.' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, caseRow);
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason || 'Access denied.' }, { status: 403 });
    }
  }

  try {
    const res = await runPublicOsintInvestigation({
      organizationId: auth.ctx.user.organization_id || 'org-default-enterprise',
      departmentId: auth.ctx.user.department_id ?? null,
      caseId: parsed.data.caseId,
      subjectType: parsed.data.subjectType,
      subjectQuery: parsed.data.subjectQuery,
      purpose: parsed.data.purpose,
      authorizationRef: parsed.data.authorizationRef,
      createdBy: auth.ctx.user.email,
    });

    if (res.policyBlocked) {
      return NextResponse.json(
        {
          blocked: true,
          error: res.policyReason,
          investigation: res.record,
        },
        { status: 403 }
      );
    }

    return NextResponse.json({ investigation: res.record }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'OSINT investigation failed.' },
      { status: getEngineErrorStatus(err) }
    );
  }
}
