import crypto from 'node:crypto';
import net from 'node:net';
import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import {
  getUserDepartmentMemberships,
  getUserTenantMemberships,
  hasPermission,
  isAccountOperational,
  isPlatformSuperAdmin,
  resolveUserPermissions,
} from '@/lib/tenant/rbac';
import type { PermissionKey, UserRecord, UserRole } from '@/lib/types';

export interface AuthContext {
  user: UserRecord;
  tokenHash: string;
}

const ROLE_WEIGHT: Record<UserRole, number> = {
  viewer: 1,
  analyst: 2,
  lead_analyst: 3,
  admin: 4,
};

export function hashPassword(password: string, existingSalt?: string): { hash: string; salt: string } {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash: derived, salt };
}

export function verifyPassword(password: string, storedHash: string, salt: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(storedHash, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function hasAnyAdmin(): boolean {
  const db = getDb();
  const row = db
    .prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'admin' AND account_status IN ('active', 'APPROVED')")
    .get() as { cnt: number };
  return row.cnt > 0;
}

export function hasEnvPasscode(): boolean {
  const passcode = process.env.AWM_ADMIN_PASSCODE;
  return Boolean(passcode && passcode.trim().length > 0);
}

export function verifyEnvPasscode(candidate: string): boolean {
  const passcode = process.env.AWM_ADMIN_PASSCODE;
  if (!passcode || !passcode.trim()) return false;
  const a = Buffer.from(candidate);
  const b = Buffer.from(passcode);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function createSessionForUser(userId: string): { token: string; expiresAt: string } {
  const db = getDb();
  const userRow = db
    .prepare('SELECT id, organization_id, department_id, account_status FROM users WHERE id = ?')
    .get(userId) as
    | { id: string; organization_id: string | null; department_id: string | null; account_status: string | null }
    | undefined;

  if (!userRow) {
    throw new Error('Cannot create session: user not found.');
  }
  if (!isAccountOperational(userRow.account_status || 'active')) {
    throw new Error(
      `Cannot issue operational session for account in status "${userRow.account_status}". Complete email verification and administrator approval first.`
    );
  }

  const now = new Date();
  const nowIso = now.toISOString();

  // Sweep expired sessions and bound active sessions per user (max 10)
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso);
  db.prepare(
    `DELETE FROM sessions WHERE user_id = ? AND id NOT IN (
       SELECT id FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 9
     )`
  ).run(userId, userId);

  const memberships = getUserTenantMemberships(userId).filter((m) => m.status === 'active');
  const activeOrgId = memberships[0]?.organization_id || userRow.organization_id || 'org-default-enterprise';
  const deptMemberships = getUserDepartmentMemberships(userId, activeOrgId).filter((d) => d.status === 'active');
  const activeDeptId = deptMemberships[0]?.department_id || userRow.department_id || null;

  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(token);
  const id = crypto.randomUUID();
  const expiresAt = new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString();

  db.prepare(
    `INSERT INTO sessions (id, user_id, token_hash, active_organization_id, active_department_id, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, userId, tokenHash, activeOrgId, activeDeptId, expiresAt, nowIso);

  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(nowIso, userId);

  return { token, expiresAt };
}

export function revokeAllSessionsForUser(userId: string) {
  const db = getDb();
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

export function switchSessionTenantContext(params: {
  user: UserRecord;
  tokenHash: string;
  organizationId: string;
  departmentId?: string | null;
}): UserRecord {
  const db = getDb();
  const superAdmin = isPlatformSuperAdmin(params.user);
  const memberships = getUserTenantMemberships(params.user.id).filter((m) => m.status === 'active');
  const targetMembership = memberships.find((m) => m.organization_id === params.organizationId);

  if (!superAdmin && !targetMembership) {
    throw new Error('Access denied: you do not hold an active membership in the requested organization.');
  }

  const org = db
    .prepare('SELECT id, verification_status, category FROM organizations WHERE id = ?')
    .get(params.organizationId) as { id: string; verification_status: string; category: string } | undefined;
  if (!org) {
    throw new Error('Target organization not found.');
  }
  if (!superAdmin && org.verification_status !== 'verified') {
    throw new Error(`Target organization status is "${org.verification_status}" and cannot be activated.`);
  }

  let nextDeptId: string | null = params.departmentId ?? null;
  const deptMemberships = getUserDepartmentMemberships(params.user.id, params.organizationId).filter(
    (d) => d.status === 'active'
  );
  const isOrgAdmin =
    superAdmin ||
    targetMembership?.role === 'admin' ||
    targetMembership?.granular_role === 'gov_institution_admin' ||
    targetMembership?.granular_role === 'enterprise_admin';

  if (nextDeptId) {
    const dept = db
      .prepare('SELECT id FROM government_departments WHERE id = ? AND institution_id = ?')
      .get(nextDeptId, params.organizationId) as { id: string } | undefined;
    if (!dept) {
      throw new Error('Requested department does not belong to the selected organization.');
    }
    if (!isOrgAdmin && !deptMemberships.some((d) => d.department_id === nextDeptId)) {
      throw new Error('Access denied: you do not hold an active membership in the requested department.');
    }
  } else if (!isOrgAdmin) {
    nextDeptId = deptMemberships[0]?.department_id ?? null;
  }

  db.prepare(
    `UPDATE sessions SET active_organization_id = ?, active_department_id = ? WHERE token_hash = ?`
  ).run(params.organizationId, nextDeptId, params.tokenHash);

  const updatedOrgCategory = (org.category as UserRecord['account_category']) || params.user.account_category;
  const updatedRole = targetMembership?.role || params.user.role;
  const updatedGranularRole = targetMembership?.granular_role || params.user.granular_role || null;

  const updatedUser: UserRecord = {
    ...params.user,
    organization_id: params.organizationId,
    account_category: updatedOrgCategory,
    department_id: nextDeptId,
    role: updatedRole,
    granular_role: updatedGranularRole,
    department_memberships: deptMemberships,
    department_ids: deptMemberships.map((d) => d.department_id),
    memberships,
  };
  updatedUser.permissions = resolveUserPermissions(updatedUser);
  return updatedUser;
}

export function getAuthContext(req: NextRequest): AuthContext | null {
  const authHeader = req.headers.get('authorization');
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const rawToken = authHeader.slice('Bearer '.length).trim();
  if (!rawToken) return null;

  const tokenHash = hashToken(rawToken);
  const db = getDb();

  const row = db
    .prepare(
      `SELECT u.id, u.email, u.name, u.role, u.created_at, u.last_login_at,
              u.account_category, u.organization_id, u.department_id,
              u.account_status, u.email_verified, u.email_verified_at,
              u.granular_role, u.custom_permissions_json,
              u.verified_by, u.verified_at,
              s.active_organization_id, s.active_department_id, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as
    | (UserRecord & {
        expires_at: string;
        active_organization_id?: string | null;
        active_department_id?: string | null;
      })
    | undefined;

  if (!row) return null;

  if (new Date(row.expires_at).getTime() <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }

  const activeOrgId = row.active_organization_id || row.organization_id || 'org-default-enterprise';
  const memberships = getUserTenantMemberships(row.id);
  const activeMembership = memberships.find((m) => m.organization_id === activeOrgId && m.status === 'active');
  const deptMemberships = getUserDepartmentMemberships(row.id, activeOrgId).filter((d) => d.status === 'active');
  const activeDeptId = row.active_department_id !== undefined ? row.active_department_id : row.department_id ?? null;

  const orgRow = db
    .prepare('SELECT category, verification_status FROM organizations WHERE id = ?')
    .get(activeOrgId) as { category?: UserRecord['account_category']; verification_status?: string } | undefined;

  const user: UserRecord = {
    id: row.id,
    email: row.email,
    name: row.name,
    role: activeMembership?.role || row.role,
    created_at: row.created_at,
    last_login_at: row.last_login_at,
    account_category: orgRow?.category || row.account_category || 'enterprise',
    organization_id: activeOrgId,
    department_id: activeDeptId,
    department_ids: deptMemberships.map((d) => d.department_id),
    account_status: row.account_status || 'active',
    email_verified: row.email_verified ?? 1,
    email_verified_at: row.email_verified_at ?? null,
    granular_role: activeMembership?.granular_role || row.granular_role || null,
    custom_permissions_json: row.custom_permissions_json || '[]',
    verified_by: row.verified_by ?? null,
    verified_at: row.verified_at ?? null,
    memberships,
    department_memberships: deptMemberships,
  };
  user.permissions = resolveUserPermissions(user);

  return {
    user,
    tokenHash,
  };
}

export function requireAuth(
  req: NextRequest,
  minimumRole: UserRole = 'viewer'
): { ctx: AuthContext; errorResponse?: never } | { ctx?: never; errorResponse: NextResponse } {
  const ctx = getAuthContext(req);
  if (!ctx) {
    return {
      errorResponse: NextResponse.json(
        { error: 'Authentication required. Provide a valid Bearer session token.' },
        { status: 401 }
      ),
    };
  }

  if (!isAccountOperational(ctx.user.account_status || 'active')) {
    return {
      errorResponse: NextResponse.json(
        {
          error: `Account verification required (${ctx.user.account_status}). Zero operational privileges granted until verified.`,
          account_status: ctx.user.account_status,
        },
        { status: 403 }
      ),
    };
  }

  const db = getDb();
  const activeOrg = db
    .prepare('SELECT verification_status FROM organizations WHERE id = ?')
    .get(ctx.user.organization_id || 'org-default-enterprise') as { verification_status: string } | undefined;

  if (activeOrg && activeOrg.verification_status !== 'verified' && !isPlatformSuperAdmin(ctx.user)) {
    return {
      errorResponse: NextResponse.json(
        {
          error: `Organization status is "${activeOrg.verification_status}". Operational access is blocked until verified by an administrator.`,
          organization_status: activeOrg.verification_status,
        },
        { status: 403 }
      ),
    };
  }

  if (ROLE_WEIGHT[ctx.user.role] < ROLE_WEIGHT[minimumRole]) {
    return {
      errorResponse: NextResponse.json(
        { error: `Insufficient permissions. Requires ${minimumRole} role or higher.` },
        { status: 403 }
      ),
    };
  }

  return { ctx };
}

export function requirePermission(
  req: NextRequest,
  permission: PermissionKey,
  minimumRole: UserRole = 'viewer'
): { ctx: AuthContext; errorResponse?: never } | { ctx?: never; errorResponse: NextResponse } {
  const auth = requireAuth(req, minimumRole);
  if (auth.errorResponse) return auth;

  if (!hasPermission(auth.ctx.user, permission)) {
    return {
      errorResponse: NextResponse.json(
        { error: `Permission denied: requires "${permission}" capability.` },
        { status: 403 }
      ),
    };
  }

  return auth;
}

export function getClientIp(req: NextRequest): string {
  const fwd = req.headers.get('x-forwarded-for');
  const candidate = fwd ? fwd.split(',')[0].trim() : req.headers.get('x-real-ip')?.trim() || '';
  if (candidate && net.isIP(candidate)) {
    return candidate;
  }
  return '127.0.0.1';
}
