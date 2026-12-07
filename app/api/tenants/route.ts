import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth } from '@/lib/auth';
import {
  assignDepartmentMembership,
  createCustomRole,
  createGovDepartment,
  createOrganization,
  listTenantGovernanceData,
  verifyOrganization,
  verifyUserAccount,
} from '@/lib/tenant/rbac';
import type { PermissionKey } from '@/lib/types';

const ActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('create_organization'),
    name: z.string().min(2).max(120),
    category: z.enum(['personal', 'enterprise', 'government']),
    deploymentMode: z.enum(['on_premises', 'private_cloud', 'hybrid', 'restricted_network']).optional(),
  }),
  z.object({
    action: z.literal('verify_organization'),
    organizationId: z.string().min(2),
    decision: z.enum(['verified', 'rejected', 'suspended']),
    note: z.string().max(400).optional(),
  }),
  z.object({
    action: z.literal('verify_user'),
    userId: z.string().min(2),
    decision: z.enum(['active', 'APPROVED', 'rejected', 'REJECTED', 'suspended', 'SUSPENDED', 'DISABLED']),
    assignDepartmentId: z.string().nullable().optional(),
    assignGranularRole: z.string().nullable().optional(),
    assignDepartmentRole: z.enum(['dept_admin', 'dept_lead', 'dept_analyst', 'dept_auditor', 'dept_viewer']).optional(),
    note: z.string().max(400).optional(),
    forceEmailVerified: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('assign_department_membership'),
    userId: z.string().min(2),
    departmentId: z.string().min(2),
    departmentRole: z.enum(['dept_admin', 'dept_lead', 'dept_analyst', 'dept_auditor', 'dept_viewer']),
    status: z.enum(['active', 'suspended', 'revoked']).optional(),
  }),
  z.object({
    action: z.literal('create_department'),
    institutionId: z.string().min(2),
    name: z.string().min(2).max(120),
    departmentType: z.string().min(2).max(80),
    description: z.string().max(400).optional(),
    adminEmail: z.string().email().optional().or(z.literal('')),
    enabledModules: z.array(z.string()).optional(),
    policyNotes: z.string().max(400).optional(),
  }),
  z.object({
    action: z.literal('create_role'),
    organizationId: z.string().min(2),
    category: z.enum(['personal', 'enterprise', 'government']),
    name: z.string().min(2).max(80),
    description: z.string().max(300).optional(),
    baseRole: z.enum(['admin', 'lead_analyst', 'analyst', 'viewer']),
    permissions: z.array(z.string()),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const data = listTenantGovernanceData(auth.ctx.user);
  return NextResponse.json(data);
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = ActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid governance action payload.' }, { status: 400 });
  }

  try {
    const p = parsed.data;
    if (p.action === 'create_organization') {
      const organization = createOrganization({
        actor: auth.ctx.user,
        name: p.name,
        category: p.category,
        deploymentMode: p.deploymentMode,
      });
      return NextResponse.json({ organization }, { status: 201 });
    }
    if (p.action === 'verify_organization') {
      const organization = verifyOrganization({
        actor: auth.ctx.user,
        organizationId: p.organizationId,
        decision: p.decision,
        note: p.note,
      });
      return NextResponse.json({ organization });
    }
    if (p.action === 'verify_user') {
      const user = verifyUserAccount({
        actor: auth.ctx.user,
        targetUserId: p.userId,
        decision: p.decision,
        assignDepartmentId: p.assignDepartmentId,
        assignGranularRole: p.assignGranularRole,
        assignDepartmentRole: p.assignDepartmentRole,
        note: p.note,
        forceEmailVerified: p.forceEmailVerified,
      });
      return NextResponse.json({ user });
    }
    if (p.action === 'assign_department_membership') {
      const memberships = assignDepartmentMembership({
        actor: auth.ctx.user,
        targetUserId: p.userId,
        departmentId: p.departmentId,
        departmentRole: p.departmentRole,
        status: p.status,
      });
      return NextResponse.json({ departmentMemberships: memberships });
    }
    if (p.action === 'create_department') {
      const department = createGovDepartment({
        actor: auth.ctx.user,
        institutionId: p.institutionId,
        name: p.name,
        departmentType: p.departmentType,
        description: p.description || '',
        adminEmail: p.adminEmail || null,
        enabledModules: p.enabledModules,
        policyNotes: p.policyNotes,
      });
      return NextResponse.json({ department }, { status: 201 });
    }
    const role = createCustomRole({
      actor: auth.ctx.user,
      organizationId: p.organizationId,
      category: p.category,
      name: p.name,
      description: p.description || '',
      baseRole: p.baseRole,
      permissions: p.permissions as PermissionKey[],
    });
    return NextResponse.json({ role }, { status: 201 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Governance operation denied.';
    const lower = msg.toLowerCase();
    const status =
      lower.includes('only a verified') ||
      lower.includes('insufficient') ||
      lower.includes('missing') ||
      lower.includes('cannot') ||
      lower.includes('must complete email')
        ? 403
        : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
