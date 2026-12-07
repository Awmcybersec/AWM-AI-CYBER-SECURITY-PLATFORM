import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  createInvestigationCase,
  generateGovernmentCaseReport,
  getGovernmentWorkspaceSummary,
  shareCaseWithDepartment,
} from '@/lib/government/service';
import { createGovDepartment, hasPermission, isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const GovActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('create_department'),
    name: z.string().min(2).max(120),
    departmentType: z.string().min(2).max(80),
    description: z.string().max(400).optional(),
    adminEmail: z.string().email().optional().or(z.literal('')),
    policyNotes: z.string().max(400).optional(),
  }),
  z.object({
    action: z.literal('create_case'),
    title: z.string().min(3).max(160),
    purpose: z.string().min(3).max(800),
    departmentId: z.string().nullable().optional(),
    legalAuthReference: z.string().min(2).max(160),
    classificationLabel: z.string().max(80).optional(),
    restricted: z.boolean().optional(),
    supervisorEmail: z.string().email().optional().or(z.literal('')),
    summary: z.string().max(2000).optional(),
  }),
  z.object({
    action: z.literal('share_case'),
    caseId: z.string().min(2),
    targetDepartmentId: z.string().min(2),
    reason: z.string().min(3).max(400),
  }),
  z.object({
    action: z.literal('export_case_report'),
    caseId: z.string().min(2),
  }),
  z.object({
    action: z.literal('update_deployment_mode'),
    deploymentMode: z.enum(['on_premises', 'private_cloud', 'hybrid', 'restricted_network']),
  }),
]);

function checkGovernmentCenterAccess(user: NonNullable<ReturnType<typeof requireAuth>['ctx']>['user']): NextResponse | null {
  if (isPlatformSuperAdmin(user)) return null;
  if ((user.account_category || 'enterprise') !== 'government') {
    return NextResponse.json(
      { error: 'Government Intelligence Center is strictly restricted to verified government accounts.' },
      { status: 403 }
    );
  }
  return null;
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const denied = checkGovernmentCenterAccess(auth.ctx.user);
  if (denied) return denied;

  const summary = getGovernmentWorkspaceSummary(auth.ctx.user);
  return NextResponse.json(summary);
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const denied = checkGovernmentCenterAccess(auth.ctx.user);
  if (denied) return denied;

  const body = await req.json().catch(() => null);
  const parsed = GovActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid Government Intelligence Center request.' }, { status: 400 });
  }

  try {
    const p = parsed.data;
    if (p.action === 'create_department') {
      const instId = auth.ctx.user.organization_id || 'org-gov-national-cyber';
      const department = createGovDepartment({
        actor: auth.ctx.user,
        institutionId: instId,
        name: p.name,
        departmentType: p.departmentType,
        description: p.description || '',
        adminEmail: p.adminEmail || null,
        policyNotes: p.policyNotes,
      });
      return NextResponse.json({ department }, { status: 201 });
    }
    if (p.action === 'create_case') {
      const govCase = createInvestigationCase({
        actor: auth.ctx.user,
        title: p.title,
        purpose: p.purpose,
        departmentId: p.departmentId,
        legalAuthReference: p.legalAuthReference,
        classificationLabel: p.classificationLabel || 'RESTRICTED // GOVERNMENT',
        restricted: p.restricted ?? true,
        supervisorEmail: p.supervisorEmail || null,
        summary: p.summary,
      });
      return NextResponse.json({ case: govCase }, { status: 201 });
    }
    if (p.action === 'share_case') {
      const govCase = shareCaseWithDepartment({
        actor: auth.ctx.user,
        caseId: p.caseId,
        targetDepartmentId: p.targetDepartmentId,
        reason: p.reason,
      });
      return NextResponse.json({ case: govCase });
    }
    if (p.action === 'export_case_report') {
      const report = generateGovernmentCaseReport({
        actor: auth.ctx.user,
        caseId: p.caseId,
      });
      return NextResponse.json(report);
    }

    if (!hasPermission(auth.ctx.user, 'manage_organization_settings') && !isPlatformSuperAdmin(auth.ctx.user)) {
      return NextResponse.json({ error: 'Missing manage_organization_settings permission.' }, { status: 403 });
    }
    const db = getDb();
    const orgId = auth.ctx.user.organization_id || 'org-gov-national-cyber';
    db.prepare('UPDATE organizations SET deployment_mode = ?, updated_at = ? WHERE id = ?').run(
      p.deploymentMode,
      new Date().toISOString(),
      orgId
    );
    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: orgId,
      departmentId: auth.ctx.user.department_id ?? null,
      action: 'GOV_DEPLOYMENT_MODE_UPDATED',
      resourceType: 'organization',
      resourceId: orgId,
      details: { deploymentMode: p.deploymentMode },
    });
    return NextResponse.json({ deploymentMode: p.deploymentMode });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Government action failed.';
    const lower = msg.toLowerCase();
    const status =
      lower.includes('missing') ||
      lower.includes('denied') ||
      lower.includes('isolation') ||
      lower.includes('outside')
        ? 403
        : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
