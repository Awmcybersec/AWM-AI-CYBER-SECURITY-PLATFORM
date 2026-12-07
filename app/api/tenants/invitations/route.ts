import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requirePermission } from '@/lib/auth';
import { createTenantInvitation } from '@/lib/auth/registration';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const CreateInviteSchema = z.object({
  action: z.literal('create').optional(),
  organizationId: z.string().min(2).max(100).optional(),
  email: z.string().email(),
  invitedRole: z.enum(['admin', 'lead_analyst', 'analyst', 'viewer']),
  granularRole: z.string().max(60).nullable().optional(),
  departmentId: z.string().max(100).nullable().optional(),
  departmentRole: z.enum(['dept_admin', 'dept_lead', 'dept_analyst', 'dept_auditor', 'dept_viewer']).nullable().optional(),
  expiresHours: z.number().int().min(1).max(336).optional(),
});

const RevokeInviteSchema = z.object({
  action: z.literal('revoke'),
  invitationId: z.string().min(3).max(100),
});

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'manage_users', 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const superAdmin = isPlatformSuperAdmin(auth.ctx.user);
  const orgId = auth.ctx.user.organization_id || 'org-default-enterprise';

  const invitations = superAdmin
    ? db
        .prepare(
          `SELECT i.id, i.organization_id, o.name AS organization_name, i.department_id, i.email,
                  i.invited_role, i.granular_role, i.department_role, i.invited_by, i.status,
                  i.expires_at, i.accepted_by, i.accepted_at, i.created_at
           FROM invitations i
           JOIN organizations o ON o.id = i.organization_id
           ORDER BY i.created_at DESC LIMIT 200`
        )
        .all()
    : db
        .prepare(
          `SELECT i.id, i.organization_id, o.name AS organization_name, i.department_id, i.email,
                  i.invited_role, i.granular_role, i.department_role, i.invited_by, i.status,
                  i.expires_at, i.accepted_by, i.accepted_at, i.created_at
           FROM invitations i
           JOIN organizations o ON o.id = i.organization_id
           WHERE i.organization_id = ?
           ORDER BY i.created_at DESC LIMIT 100`
        )
        .all(orgId);

  return NextResponse.json({ invitations });
}

export async function POST(req: NextRequest) {
  const auth = requirePermission(req, 'manage_users', 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const revokeParsed = RevokeInviteSchema.safeParse(body);
  if (revokeParsed.success) {
    const db = getDb();
    const superAdmin = isPlatformSuperAdmin(auth.ctx.user);
    const inv = db
      .prepare('SELECT id, organization_id, email FROM invitations WHERE id = ?')
      .get(revokeParsed.data.invitationId) as { id: string; organization_id: string; email: string } | undefined;
    if (!inv) {
      return NextResponse.json({ error: 'Invitation not found.' }, { status: 404 });
    }
    if (!superAdmin && inv.organization_id !== auth.ctx.user.organization_id) {
      return NextResponse.json({ error: 'Cannot revoke invitations for another organization.' }, { status: 403 });
    }
    db.prepare("UPDATE invitations SET status = 'revoked' WHERE id = ? AND status = 'pending'").run(inv.id);
    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: inv.organization_id,
      action: 'TENANT_INVITATION_REVOKED',
      resourceType: 'invitation',
      resourceId: inv.id,
      details: { email: inv.email },
      ipAddress: getClientIp(req),
    });
    return NextResponse.json({ revoked: true, invitationId: inv.id });
  }

  const parsed = CreateInviteSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid invitation payload.' }, { status: 400 });
  }

  const superAdmin = isPlatformSuperAdmin(auth.ctx.user);
  const targetOrgId =
    superAdmin && parsed.data.organizationId
      ? parsed.data.organizationId
      : auth.ctx.user.organization_id || 'org-default-enterprise';

  if (!superAdmin && parsed.data.organizationId && parsed.data.organizationId !== targetOrgId) {
    return NextResponse.json({ error: 'Cannot create invitations for another organization.' }, { status: 403 });
  }

  try {
    const { invitation, invitationToken } = createTenantInvitation({
      actor: auth.ctx.user,
      organizationId: targetOrgId,
      email: parsed.data.email,
      invitedRole: parsed.data.invitedRole,
      granularRole: parsed.data.granularRole ?? null,
      departmentId: parsed.data.departmentId ?? null,
      departmentRole: parsed.data.departmentRole ?? null,
      expiresHours: parsed.data.expiresHours,
    });

    return NextResponse.json(
      {
        invitation,
        invitationToken,
      },
      { status: 201 }
    );
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Unable to create invitation.' },
      { status: 400 }
    );
  }
}
