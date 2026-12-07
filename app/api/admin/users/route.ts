import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, hashPassword, requirePermission } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { isPlatformSuperAdmin, ROLE_PERMISSION_PRESETS } from '@/lib/tenant/rbac';

const CreateUserSchema = z.object({
  email: z.string().email(),
  name: z.string().min(2).max(80),
  role: z.enum(['admin', 'lead_analyst', 'analyst', 'viewer']),
  password: z.string().min(8).max(128),
  organizationId: z.string().min(2).max(80).optional(),
  departmentId: z.string().min(2).max(80).nullable().optional(),
  granularRole: z.string().max(60).optional(),
});

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'manage_users', 'admin');
  if (auth.errorResponse) return auth.errorResponse;

  const db = getDb();
  const superAdmin = isPlatformSuperAdmin(auth.ctx.user);
  const orgId = auth.ctx.user.organization_id || 'org-default-enterprise';

  const users = superAdmin
    ? db
        .prepare(
          `SELECT id, email, name, role, account_category, organization_id, department_id,
                  account_status, email_verified, granular_role, created_at, last_login_at
           FROM users ORDER BY created_at DESC`
        )
        .all()
    : db
        .prepare(
          `SELECT id, email, name, role, account_category, organization_id, department_id,
                  account_status, email_verified, granular_role, created_at, last_login_at
           FROM users
           WHERE organization_id = ?
              OR EXISTS (SELECT 1 FROM tenant_memberships tm WHERE tm.user_id = users.id AND tm.organization_id = ?)
           ORDER BY created_at DESC`
        )
        .all(orgId, orgId);

  return NextResponse.json({ users });
}

export async function POST(req: NextRequest) {
  const auth = requirePermission(req, 'manage_users', 'admin');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = CreateUserSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid user parameters.' }, { status: 400 });
  }

  const db = getDb();
  const superAdmin = isPlatformSuperAdmin(auth.ctx.user);
  const targetEmail = parsed.data.email.trim().toLowerCase();
  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(targetEmail);
  if (exists) {
    return NextResponse.json({ error: 'User with that email already exists.' }, { status: 409 });
  }

  const targetOrgId =
    superAdmin && parsed.data.organizationId
      ? parsed.data.organizationId
      : auth.ctx.user.organization_id || 'org-default-enterprise';

  if (!superAdmin && parsed.data.organizationId && parsed.data.organizationId !== targetOrgId) {
    return NextResponse.json({ error: 'Cannot create users inside another organization.' }, { status: 403 });
  }

  const org = db
    .prepare('SELECT id, category FROM organizations WHERE id = ?')
    .get(targetOrgId) as { id: string; category: 'personal' | 'enterprise' | 'government' } | undefined;
  if (!org) {
    return NextResponse.json({ error: 'Target organization not found.' }, { status: 404 });
  }

  const targetDeptId = parsed.data.departmentId ?? null;
  if (targetDeptId) {
    const dept = db
      .prepare('SELECT id FROM government_departments WHERE id = ? AND institution_id = ?')
      .get(targetDeptId, targetOrgId);
    if (!dept) {
      return NextResponse.json({ error: 'Department does not belong to target organization.' }, { status: 400 });
    }
  }

  let granularRole = parsed.data.granularRole || null;
  if (granularRole === 'platform_super_admin' && !superAdmin) {
    return NextResponse.json({ error: 'Only a Platform Super Admin may grant platform_super_admin.' }, { status: 403 });
  }
  if (!granularRole) {
    granularRole =
      org.category === 'government'
        ? parsed.data.role === 'admin'
          ? 'gov_institution_admin'
          : parsed.data.role === 'lead_analyst'
            ? 'gov_lead_investigator'
            : parsed.data.role === 'viewer'
              ? 'gov_viewer'
              : 'gov_intel_analyst'
        : parsed.data.role === 'admin'
          ? targetOrgId === 'org-default-enterprise' && superAdmin
            ? 'enterprise_admin'
            : 'enterprise_admin'
          : parsed.data.role === 'lead_analyst'
            ? 'enterprise_lead_analyst'
            : parsed.data.role === 'viewer'
              ? 'viewer'
              : 'enterprise_analyst';
  }
  if (!ROLE_PERMISSION_PRESETS[granularRole]) {
    granularRole = 'enterprise_analyst';
  }

  const id = crypto.randomUUID();
  const { hash, salt } = hashPassword(parsed.data.password);
  const now = new Date().toISOString();

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      INSERT INTO users (
        id, email, name, role, account_category, organization_id, department_id,
        account_status, email_verified, email_verified_at, granular_role,
        verified_by, verified_at, password_hash, password_salt, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      targetEmail,
      parsed.data.name.trim(),
      parsed.data.role,
      org.category,
      targetOrgId,
      targetDeptId,
      now,
      granularRole,
      auth.ctx.user.email,
      now,
      hash,
      salt,
      now
    );

    db.prepare(`
      INSERT INTO tenant_memberships (
        id, user_id, organization_id, role, granular_role, status, is_default, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'active', 1, ?, ?)
    `).run(`tm-${crypto.randomUUID().slice(0, 10)}`, id, targetOrgId, parsed.data.role, granularRole, now, now);

    if (targetDeptId) {
      const deptRole =
        parsed.data.role === 'admin'
          ? 'dept_admin'
          : parsed.data.role === 'lead_analyst'
            ? 'dept_lead'
            : parsed.data.role === 'viewer'
              ? 'dept_viewer'
              : 'dept_analyst';
      db.prepare(`
        INSERT INTO department_memberships (
          id, user_id, organization_id, department_id, department_role, status, is_default, assigned_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'active', 1, ?, ?, ?)
      `).run(`dm-${crypto.randomUUID().slice(0, 10)}`, id, targetOrgId, targetDeptId, deptRole, auth.ctx.user.email, now, now);
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: targetOrgId,
    departmentId: targetDeptId,
    action: 'ADMIN_CREATE_USER',
    resourceType: 'user',
    resourceId: id,
    details: { role: parsed.data.role, targetEmail, organizationId: targetOrgId },
    ipAddress: getClientIp(req),
  });

  return NextResponse.json({
    user: {
      id,
      email: targetEmail,
      name: parsed.data.name.trim(),
      role: parsed.data.role,
      account_category: org.category,
      organization_id: targetOrgId,
      department_id: targetDeptId,
      account_status: 'active',
      granular_role: granularRole,
      created_at: now,
    },
  });
}
