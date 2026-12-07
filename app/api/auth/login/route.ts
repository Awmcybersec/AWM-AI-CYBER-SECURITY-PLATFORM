import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import {
  createSessionForUser,
  getClientIp,
  hashPassword,
  verifyEnvPasscode,
  verifyPassword,
} from '@/lib/auth';
import { getDb } from '@/lib/db';
import { logger } from '@/lib/logger';
import { writeAuditLog } from '@/lib/platform/jobs';
import { checkRateLimit } from '@/lib/security/rate-limit';
import {
  getUserDepartmentMemberships,
  getUserTenantMemberships,
  isAccountOperational,
  isPlatformSuperAdmin,
  resolveUserPermissions,
} from '@/lib/tenant/rbac';
import type { UserRecord } from '@/lib/types';

const LoginSchema = z.object({
  email: z.string().email().optional(),
  password: z.string().min(1),
});

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  const ipLimit = checkRateLimit({ key: `login:ip:${clientIp}`, limit: 15, windowMs: 60_000 });
  if (!ipLimit.allowed) {
    logger.warn('auth_login_rate_limited', { ip: clientIp, scope: 'ip' });
    return NextResponse.json(
      { error: 'Too many authentication attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(ipLimit.retryAfterSeconds) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = LoginSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid credentials payload.' }, { status: 400 });
  }

  if (parsed.data.email) {
    const acctLimit = checkRateLimit({
      key: `login:acct:${clientIp}:${parsed.data.email.toLowerCase()}`,
      limit: 10,
      windowMs: 60_000,
    });
    if (!acctLimit.allowed) {
      logger.warn('auth_login_rate_limited', { ip: clientIp, scope: 'account' });
      return NextResponse.json(
        { error: 'Too many failed attempts for this account. Try again shortly.' },
        { status: 429, headers: { 'Retry-After': String(acctLimit.retryAfterSeconds) } }
      );
    }
  }

  const db = getDb();

  // Check optional AWM_ADMIN_PASSCODE override if configured in server environment
  if (verifyEnvPasscode(parsed.data.password)) {
    const adminEmail = (parsed.data.email || 'admin@awm.local').toLowerCase();
    let admin = db.prepare('SELECT * FROM users WHERE email = ?').get(adminEmail) as
      | (UserRecord & { password_hash: string; password_salt: string })
      | undefined;

    if (!admin) {
      const userId = crypto.randomUUID();
      const { hash, salt } = hashPassword(parsed.data.password);
      const now = new Date().toISOString();
      db.exec('BEGIN IMMEDIATE;');
      try {
        db.prepare(`
          INSERT INTO users (
            id, email, name, role, account_category, organization_id, account_status,
            email_verified, email_verified_at, granular_role, verified_by, verified_at,
            password_hash, password_salt, created_at, last_login_at
          )
          VALUES (?, ?, ?, 'admin', 'enterprise', 'org-default-enterprise', 'active', 1, ?, 'platform_super_admin', 'env_passcode', ?, ?, ?, ?, ?)
        `).run(userId, adminEmail, 'AWM Administrator', now, now, hash, salt, now, now);

        db.prepare(`
          INSERT OR IGNORE INTO tenant_memberships (
            id, user_id, organization_id, role, granular_role, status, is_default, created_at, updated_at
          ) VALUES (?, ?, 'org-default-enterprise', 'admin', 'platform_super_admin', 'active', 1, ?, ?)
        `).run(`tm-${crypto.randomUUID().slice(0, 10)}`, userId, now, now);
        db.exec('COMMIT;');
      } catch (e) {
        db.exec('ROLLBACK;');
        throw e;
      }

      admin = db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as
        | (UserRecord & { password_hash: string; password_salt: string })
        | undefined;
    }

    if (admin) {
      const session = createSessionForUser(admin.id);
      writeAuditLog({
        userId: admin.id,
        userEmail: admin.email,
        organizationId: admin.organization_id || 'org-default-enterprise',
        action: 'AUTH_LOGIN_PASSCODE',
        resourceType: 'session',
        ipAddress: clientIp,
      });
      logger.info('auth_login_passcode_success', { userId: admin.id, ip: clientIp });
      const memberships = getUserTenantMemberships(admin.id);
      const deptMemberships = getUserDepartmentMemberships(admin.id, admin.organization_id || 'org-default-enterprise');
      const permissions = resolveUserPermissions(admin);
      return NextResponse.json({
        token: session.token,
        expiresAt: session.expiresAt,
        user: {
          id: admin.id,
          email: admin.email,
          name: admin.name,
          role: admin.role,
          account_category: admin.account_category || 'enterprise',
          organization_id: admin.organization_id || 'org-default-enterprise',
          department_id: admin.department_id ?? null,
          department_ids: deptMemberships.filter((d) => d.status === 'active').map((d) => d.department_id),
          account_status: admin.account_status || 'active',
          email_verified: admin.email_verified ?? 1,
          granular_role: admin.granular_role || 'platform_super_admin',
          memberships,
          department_memberships: deptMemberships,
          permissions,
        },
      });
    }
  }

  if (!parsed.data.email) {
    return NextResponse.json({ error: 'Email and password are required.' }, { status: 400 });
  }

  const user = db
    .prepare('SELECT * FROM users WHERE email = ?')
    .get(parsed.data.email.toLowerCase()) as
    | (UserRecord & { password_hash: string; password_salt: string })
    | undefined;

  if (!user || !verifyPassword(parsed.data.password, user.password_hash, user.password_salt)) {
    writeAuditLog({
      userEmail: parsed.data.email.toLowerCase(),
      action: 'AUTH_LOGIN_FAILED',
      resourceType: 'session',
      ipAddress: clientIp,
    });
    logger.warn('auth_login_failed', { ip: clientIp });
    return NextResponse.json({ error: 'Invalid email or password.' }, { status: 401 });
  }

  if (user.email_verified === 0 || user.account_status === 'PENDING_EMAIL_VERIFICATION') {
    return NextResponse.json(
      {
        error: 'Email verification required before signing in.',
        account_status: user.account_status || 'PENDING_EMAIL_VERIFICATION',
        email_verified: false,
      },
      { status: 403 }
    );
  }

  if (!isAccountOperational(user.account_status || 'active')) {
    return NextResponse.json(
      {
        error: `Account status is "${user.account_status}". Access is locked until approved/active.`,
        account_status: user.account_status,
      },
      { status: 403 }
    );
  }

  const org = db
    .prepare('SELECT verification_status FROM organizations WHERE id = ?')
    .get(user.organization_id || 'org-default-enterprise') as { verification_status: string } | undefined;

  if (org && org.verification_status !== 'verified' && !isPlatformSuperAdmin(user)) {
    return NextResponse.json(
      {
        error: `Organization status is "${org.verification_status}". Access is locked pending organization verification.`,
        organization_status: org.verification_status,
      },
      { status: 403 }
    );
  }

  const session = createSessionForUser(user.id);
  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: user.organization_id || 'org-default-enterprise',
    departmentId: user.department_id ?? null,
    action: 'AUTH_LOGIN_SUCCESS',
    resourceType: 'session',
    ipAddress: clientIp,
  });

  const activeOrgId = user.organization_id || 'org-default-enterprise';
  const memberships = getUserTenantMemberships(user.id);
  const deptMemberships = getUserDepartmentMemberships(user.id, activeOrgId).filter((d) => d.status === 'active');
  const permissions = resolveUserPermissions(user);

  return NextResponse.json({
    token: session.token,
    expiresAt: session.expiresAt,
    user: {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      account_category: user.account_category || 'enterprise',
      organization_id: activeOrgId,
      department_id: user.department_id ?? null,
      department_ids: deptMemberships.map((d) => d.department_id),
      account_status: user.account_status || 'active',
      email_verified: user.email_verified ?? 1,
      granular_role: user.granular_role ?? null,
      memberships,
      department_memberships: deptMemberships,
      permissions,
    },
  });
}
