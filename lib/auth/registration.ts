import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { hashPassword, hashToken } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { logger } from '@/lib/logger';
import { writeAuditLog } from '@/lib/platform/jobs';
import { DEFAULT_MODULES_BY_CATEGORY } from '@/lib/tenant/rbac';
import type {
  AccountCategory,
  AccountLifecycleStatus,
  DepartmentMembershipRecord,
  InvitationRecord,
  RegistrationApplicationRecord,
  UserRecord,
  UserRole,
} from '@/lib/types';

export interface EmailDispatchResult {
  configured: boolean;
  mode: 'webhook' | 'local_outbox' | 'pending_admin_or_log';
  note: string;
}

function generateApplicationRef(): string {
  return `AWM-APP-${new Date().getUTCFullYear()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

async function dispatchVerificationEmail(params: {
  email: string;
  name: string;
  applicationRef: string;
  rawToken: string;
  category: AccountCategory;
  baseUrl?: string;
}): Promise<EmailDispatchResult> {
  const verifyPath = `/verify-email?token=${encodeURIComponent(params.rawToken)}`;
  const verifyUrl = params.baseUrl ? `${params.baseUrl}${verifyPath}` : verifyPath;

  const outboxFile = process.env.AWM_LOCAL_OUTBOX_FILE?.trim();
  if (outboxFile) {
    try {
      const resolved = path.resolve(outboxFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.appendFileSync(
        resolved,
        JSON.stringify({
          ts: new Date().toISOString(),
          to: params.email,
          subject: `Verify your AWM account (${params.applicationRef})`,
          applicationRef: params.applicationRef,
          category: params.category,
          token: params.rawToken,
          verifyUrl,
        }) + '\n',
        'utf8'
      );
      logger.info('auth_email_verification_outbox_written', {
        email: params.email,
        applicationRef: params.applicationRef,
      });
      return {
        configured: true,
        mode: 'local_outbox',
        note: 'Verification token dispatched to configured local verification outbox.',
      };
    } catch (err) {
      logger.warn('auth_email_outbox_write_failed', {
        error: err instanceof Error ? err.message : 'unknown error',
      });
    }
  }

  const webhookUrl = process.env.AWM_MAIL_WEBHOOK_URL?.trim();
  if (webhookUrl) {
    try {
      const res = await fetch(webhookUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(process.env.AWM_MAIL_WEBHOOK_TOKEN
            ? { Authorization: `Bearer ${process.env.AWM_MAIL_WEBHOOK_TOKEN}` }
            : {}),
        },
        body: JSON.stringify({
          to: params.email,
          name: params.name,
          subject: `AWM Account Verification (${params.applicationRef})`,
          verifyUrl,
          token: params.rawToken,
          category: params.category,
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) {
        return {
          configured: true,
          mode: 'webhook',
          note: 'Verification instructions dispatched via configured mail delivery webhook.',
        };
      }
    } catch {
      // fall through to honest unconfigured fallback notice
    }
  }

  logger.info('auth_email_verification_issued', {
    email: params.email,
    applicationRef: params.applicationRef,
    verifyPath,
    note: 'SMTP/mail webhook not configured; administrator approval or server log token verification required.',
  });

  return {
    configured: false,
    mode: 'pending_admin_or_log',
    note: 'Outbound SMTP/mail webhook is not configured on this node. Complete verification using the server-issued verification token or administrator verification queue.',
  };
}

export async function registerAccount(params: {
  email: string;
  name: string;
  password: string;
  accountCategory: AccountCategory;
  organizationName?: string;
  organizationDomain?: string;
  existingOrganizationId?: string;
  invitationToken?: string;
  departmentName?: string;
  departmentType?: string;
  justification?: string;
  ipAddress: string;
  baseUrl?: string;
}): Promise<{
  application: RegistrationApplicationRecord;
  emailVerificationRequired: true;
  delivery: EmailDispatchResult;
}> {
  const db = getDb();
  const email = params.email.trim().toLowerCase();
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email) as { id: string } | undefined;
  if (existing) {
    throw new Error('CONFLICT:An account with this email already exists.');
  }

  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const category = params.accountCategory;
  const userId = crypto.randomUUID();
  const appId = `app-${crypto.randomUUID().slice(0, 12)}`;
  const applicationRef = generateApplicationRef();
  const rawEmailToken = crypto.randomBytes(32).toString('hex');
  const emailTokenHash = hashToken(rawEmailToken);
  const { hash, salt } = hashPassword(params.password);

  let registrationMode: RegistrationApplicationRecord['registration_mode'] = 'create_personal';
  let orgId = '';
  let deptId: string | null = null;
  let baseRole: UserRole = 'viewer';
  let granularRole: string = 'viewer';
  let deptRole: DepartmentMembershipRecord['department_role'] = 'dept_analyst';
  let invitationId: string | null = null;
  const initialStatus: AccountLifecycleStatus = 'PENDING_EMAIL_VERIFICATION';

  if (params.existingOrganizationId && !params.invitationToken?.trim()) {
    throw new Error(
      'FORBIDDEN:Direct registration into an existing organization is disabled. An administrator-issued invitation token is required.'
    );
  }

  db.exec('BEGIN IMMEDIATE;');
  try {
    if (params.invitationToken?.trim()) {
      registrationMode = 'accept_invitation';
      const invHash = hashToken(params.invitationToken.trim());
      const inv = db
        .prepare("SELECT * FROM invitations WHERE token_hash = ? AND status = 'pending'")
        .get(invHash) as (InvitationRecord & { token_hash: string }) | undefined;

      if (!inv) {
        throw new Error('FORBIDDEN:Invalid or already used organization invitation token.');
      }
      if (new Date(inv.expires_at).getTime() <= Date.now()) {
        db.prepare("UPDATE invitations SET status = 'expired' WHERE id = ?").run(inv.id);
        throw new Error('FORBIDDEN:Organization invitation token has expired.');
      }
      if (inv.email.toLowerCase() !== email) {
        throw new Error('FORBIDDEN:Invitation email does not match the registering email address.');
      }
      if (params.existingOrganizationId && params.existingOrganizationId !== inv.organization_id) {
        throw new Error('FORBIDDEN:Invitation does not grant access to the requested organization.');
      }

      const org = db
        .prepare('SELECT id, category, verification_status FROM organizations WHERE id = ?')
        .get(inv.organization_id) as { id: string; category: AccountCategory; verification_status: string } | undefined;
      if (!org || org.verification_status === 'rejected' || org.verification_status === 'suspended') {
        throw new Error('FORBIDDEN:Target organization is unavailable for membership.');
      }

      orgId = org.id;
      deptId = inv.department_id ?? null;
      baseRole = inv.invited_role;
      const defaultGranularForRole =
        org.category === 'government'
          ? baseRole === 'admin'
            ? 'gov_institution_admin'
            : baseRole === 'lead_analyst'
              ? 'gov_lead_investigator'
              : baseRole === 'viewer'
                ? 'gov_viewer'
                : 'gov_intel_analyst'
          : baseRole === 'admin'
            ? 'enterprise_admin'
            : baseRole === 'lead_analyst'
              ? 'enterprise_lead_analyst'
              : baseRole === 'viewer'
                ? 'viewer'
                : 'enterprise_analyst';
      granularRole = inv.granular_role || defaultGranularForRole;
      deptRole = inv.department_role || 'dept_analyst';
      invitationId = inv.id;

      // Prevent privilege escalation via invitation to platform_super_admin
      if (granularRole === 'platform_super_admin') {
        granularRole = org.category === 'government' ? 'gov_institution_admin' : 'enterprise_admin';
      }

      db.prepare(`
        UPDATE invitations
        SET status = 'accepted', accepted_by = ?, accepted_at = ?
        WHERE id = ?
      `).run(email, now, inv.id);
    } else if (category === 'government') {
      registrationMode = 'create_government';
      orgId = `org-gov-${crypto.randomUUID().slice(0, 10)}`;
      const instName = params.organizationName?.trim() || `${params.name.trim()} Government Institution`;
      baseRole = 'viewer';
      granularRole = 'gov_viewer';

      db.prepare(`
        INSERT INTO organizations (
          id, name, category, verification_status, verified_by, verified_at,
          deployment_mode, enabled_modules_json, retention_days, classification_default,
          security_policies_json, created_by, created_at, updated_at
        ) VALUES (?, ?, 'government', 'pending', NULL, NULL, 'on_premises', ?, 365, 'RESTRICTED // GOVERNMENT', ?, ?, ?, ?)
      `).run(
        orgId,
        instName,
        JSON.stringify(DEFAULT_MODULES_BY_CATEGORY.government),
        JSON.stringify({ requireLegalAuthRef: true, departmentIsolationStrict: true, orgDomain: params.organizationDomain?.trim() || null }),
        email,
        now,
        now
      );

      db.prepare(`
        INSERT INTO organization_verifications (
          id, organization_id, submitted_by, org_domain, justification, status, created_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', ?)
      `).run(
        `orgv-${crypto.randomUUID().slice(0, 10)}`,
        orgId,
        email,
        params.organizationDomain?.trim() || null,
        params.justification?.trim() || 'Government institution registration request',
        now
      );

      if (params.departmentName?.trim()) {
        deptId = `dept-${crypto.randomUUID().slice(0, 10)}`;
        db.prepare(`
          INSERT INTO government_departments (
            id, institution_id, name, department_type, description, admin_email,
            status, enabled_modules_json, access_restrictions_json, policy_notes,
            created_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'Pending institution & administrator verification.', ?, 'inactive', ?, ?, 'Awaiting verification', ?, ?, ?)
        `).run(
          deptId,
          orgId,
          params.departmentName.trim(),
          params.departmentType?.trim() || 'custom',
          email,
          JSON.stringify(['intel_center', 'gov_center']),
          JSON.stringify({ isolateEvidenceByDept: true }),
          email,
          now,
          now
        );
      }
    } else if (category === 'enterprise') {
      registrationMode = 'create_enterprise';
      orgId = `org-ent-${crypto.randomUUID().slice(0, 10)}`;
      const entName = params.organizationName?.trim() || `${params.name.trim()} Enterprise Organization`;
      baseRole = 'viewer';
      granularRole = 'viewer';

      db.prepare(`
        INSERT INTO organizations (
          id, name, category, verification_status, verified_by, verified_at,
          deployment_mode, enabled_modules_json, retention_days, classification_default,
          security_policies_json, created_by, created_at, updated_at
        ) VALUES (?, ?, 'enterprise', 'pending', NULL, NULL, 'private_cloud', ?, 90, 'CONFIDENTIAL', ?, ?, ?, ?)
      `).run(
        orgId,
        entName,
        JSON.stringify(DEFAULT_MODULES_BY_CATEGORY.enterprise),
        JSON.stringify({ requireApprovalForActive: true, orgDomain: params.organizationDomain?.trim() || null }),
        email,
        now,
        now
      );

      db.prepare(`
        INSERT INTO organization_verifications (
          id, organization_id, submitted_by, org_domain, justification, status, created_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', ?)
      `).run(
        `orgv-${crypto.randomUUID().slice(0, 10)}`,
        orgId,
        email,
        params.organizationDomain?.trim() || null,
        params.justification?.trim() || 'Enterprise organization verification request',
        now
      );
    } else {
      registrationMode = 'create_personal';
      orgId = `org-pers-${crypto.randomUUID().slice(0, 10)}`;
      baseRole = 'analyst';
      granularRole = 'personal_researcher';

      db.prepare(`
        INSERT INTO organizations (
          id, name, category, verification_status, verified_by, verified_at,
          deployment_mode, enabled_modules_json, retention_days, classification_default,
          security_policies_json, created_by, created_at, updated_at
        ) VALUES (?, ?, 'personal', 'pending', NULL, NULL, 'private_cloud', ?, 30, 'PERSONAL', ?, ?, ?, ?)
      `).run(
        orgId,
        `${params.name.trim()} Personal Workspace`,
        JSON.stringify(DEFAULT_MODULES_BY_CATEGORY.personal),
        JSON.stringify({ requireScopeRegistration: true }),
        email,
        now,
        now
      );
    }

    db.prepare(`
      INSERT INTO users (
        id, email, name, role, account_category, organization_id, department_id,
        account_status, email_verified, email_verified_at, granular_role, custom_permissions_json,
        verified_by, verified_at, password_hash, password_salt, created_at, last_login_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, '[]', NULL, NULL, ?, ?, ?, NULL)
    `).run(
      userId,
      email,
      params.name.trim(),
      baseRole,
      category,
      orgId,
      deptId,
      initialStatus,
      granularRole,
      hash,
      salt,
      now
    );

    db.prepare(`
      INSERT INTO tenant_memberships (
        id, user_id, organization_id, role, granular_role, status, is_default, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'pending', 1, ?, ?)
    `).run(`tm-${crypto.randomUUID().slice(0, 10)}`, userId, orgId, baseRole, granularRole, now, now);

    if (deptId) {
      db.prepare(`
        INSERT INTO department_memberships (
          id, user_id, organization_id, department_id, department_role, status, is_default, assigned_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', 1, ?, ?, ?)
      `).run(`dm-${crypto.randomUUID().slice(0, 10)}`, userId, orgId, deptId, deptRole, email, now, now);
    }

    db.prepare(`
      INSERT INTO registration_applications (
        id, application_ref, user_id, email, name, account_category, registration_mode,
        organization_id, requested_org_name, requested_org_domain,
        requested_department_name, requested_department_type, department_id, invitation_id,
        email_verified, email_verified_at, status, reviewer_email, review_notes, reviewed_at,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, NULL, '', NULL, ?, ?)
    `).run(
      appId,
      applicationRef,
      userId,
      email,
      params.name.trim(),
      category,
      registrationMode,
      orgId,
      params.organizationName?.trim() || null,
      params.organizationDomain?.trim() || null,
      params.departmentName?.trim() || null,
      params.departmentType?.trim() || null,
      deptId,
      invitationId,
      initialStatus,
      now,
      now
    );

    db.prepare(`
      INSERT INTO email_verification_tokens (
        id, user_id, application_id, email, token_hash, expires_at, consumed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
    `).run(`evt-${crypto.randomUUID().slice(0, 10)}`, userId, appId, email, emailTokenHash, expiresAt, now);

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId,
    userEmail: email,
    organizationId: orgId,
    departmentId: deptId,
    action: 'USER_REGISTRATION_SUBMITTED',
    resourceType: 'registration_application',
    resourceId: appId,
    details: { category, registrationMode, organizationId: orgId, status: initialStatus },
    ipAddress: params.ipAddress,
  });

  const delivery = await dispatchVerificationEmail({
    email,
    name: params.name.trim(),
    applicationRef,
    rawToken: rawEmailToken,
    category,
    baseUrl: params.baseUrl,
  });

  const application = db
    .prepare('SELECT * FROM registration_applications WHERE id = ?')
    .get(appId) as RegistrationApplicationRecord;

  return {
    application,
    emailVerificationRequired: true,
    delivery,
  };
}

export function verifyEmailToken(params: { token: string; ipAddress: string }): {
  application: RegistrationApplicationRecord;
  nextStatus: AccountLifecycleStatus;
  canLoginNow: boolean;
  message: string;
} {
  const db = getDb();
  const tokenHash = hashToken(params.token.trim());
  const now = new Date().toISOString();

  const tokenRow = db
    .prepare('SELECT * FROM email_verification_tokens WHERE token_hash = ?')
    .get(tokenHash) as
    | {
        id: string;
        user_id: string;
        application_id: string | null;
        email: string;
        expires_at: string;
        consumed_at: string | null;
      }
    | undefined;

  if (!tokenRow) {
    throw new Error('BAD_REQUEST:Invalid email verification token.');
  }
  if (tokenRow.consumed_at) {
    throw new Error('BAD_REQUEST:This verification token has already been used.');
  }
  if (new Date(tokenRow.expires_at).getTime() <= Date.now()) {
    throw new Error('BAD_REQUEST:Email verification token has expired. Request a new verification email.');
  }

  const user = db
    .prepare('SELECT id, email, account_category, organization_id, department_id, account_status FROM users WHERE id = ?')
    .get(tokenRow.user_id) as UserRecord | undefined;
  if (!user) {
    throw new Error('NOT_FOUND:Associated user account not found.');
  }

  const app = db
    .prepare('SELECT * FROM registration_applications WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(user.id) as RegistrationApplicationRecord | undefined;

  const org = db
    .prepare('SELECT id, category, verification_status FROM organizations WHERE id = ?')
    .get(user.organization_id || '') as { id: string; category: AccountCategory; verification_status: string } | undefined;

  let nextStatus: AccountLifecycleStatus = 'PENDING_ADMIN_APPROVAL';
  let nextOrgStatus = org?.verification_status || 'pending';
  let activateMembership = false;

  if (app?.registration_mode === 'create_personal' || (!app && user.account_category === 'personal')) {
    nextStatus = 'APPROVED';
    nextOrgStatus = 'verified';
    activateMembership = true;
  } else if (app?.registration_mode === 'accept_invitation') {
    if (org?.category === 'government') {
      nextStatus = 'PENDING_ADMIN_APPROVAL';
      activateMembership = false;
    } else if (org?.verification_status === 'verified') {
      nextStatus = 'APPROVED';
      activateMembership = true;
    } else {
      nextStatus = 'PENDING_ORGANIZATION_VERIFICATION';
      activateMembership = false;
    }
  } else {
    nextStatus =
      org?.verification_status === 'verified'
        ? 'PENDING_ADMIN_APPROVAL'
        : 'PENDING_ORGANIZATION_VERIFICATION';
  }

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare('UPDATE email_verification_tokens SET consumed_at = ? WHERE id = ?').run(now, tokenRow.id);

    db.prepare(`
      UPDATE users
      SET email_verified = 1,
          email_verified_at = ?,
          account_status = ?,
          verified_by = CASE WHEN ? = 'APPROVED' THEN 'email_verification' ELSE verified_by END,
          verified_at = CASE WHEN ? = 'APPROVED' THEN ? ELSE verified_at END
      WHERE id = ?
    `).run(now, nextStatus, nextStatus, nextStatus, now, user.id);

    if (nextOrgStatus === 'verified' && org && org.verification_status !== 'verified') {
      db.prepare(`
        UPDATE organizations
        SET verification_status = 'verified', verified_by = 'email_verification', verified_at = ?, updated_at = ?
        WHERE id = ?
      `).run(now, now, org.id);
    }

    if (activateMembership && org) {
      db.prepare(`
        UPDATE tenant_memberships
        SET status = 'active', updated_at = ?
        WHERE user_id = ? AND organization_id = ?
      `).run(now, user.id, org.id);
      db.prepare(`
        UPDATE department_memberships
        SET status = 'active', updated_at = ?
        WHERE user_id = ? AND organization_id = ?
      `).run(now, user.id, org.id);
    }

    if (app) {
      db.prepare(`
        UPDATE registration_applications
        SET email_verified = 1,
            email_verified_at = ?,
            status = ?,
            updated_at = ?
        WHERE id = ?
      `).run(now, nextStatus, now, app.id);
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: user.organization_id || null,
    action: 'EMAIL_VERIFIED',
    resourceType: 'registration_application',
    resourceId: app?.id || user.id,
    details: { nextStatus, registrationMode: app?.registration_mode || 'unknown' },
    ipAddress: params.ipAddress,
  });

  const updatedApp = db
    .prepare('SELECT * FROM registration_applications WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(user.id) as RegistrationApplicationRecord;

  const canLoginNow = nextStatus === 'APPROVED';
  const message = canLoginNow
    ? 'Email verified and account activated. You may now sign in to your workspace.'
    : nextStatus === 'PENDING_ORGANIZATION_VERIFICATION'
      ? 'Email verified. Organization and account remain locked pending Platform Super Admin verification.'
      : 'Email verified. Account remains locked pending administrator approval.';

  return {
    application: updatedApp,
    nextStatus,
    canLoginNow,
    message,
  };
}

export async function resendVerificationToken(params: {
  email: string;
  ipAddress: string;
  baseUrl?: string;
}): Promise<{ delivered: boolean; delivery?: EmailDispatchResult }> {
  const db = getDb();
  const email = params.email.trim().toLowerCase();
  const user = db
    .prepare('SELECT id, email, name, account_category, email_verified, account_status FROM users WHERE email = ?')
    .get(email) as UserRecord | undefined;

  if (!user || user.email_verified === 1) {
    return { delivered: false };
  }

  const app = db
    .prepare('SELECT id, application_ref FROM registration_applications WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(user.id) as { id: string; application_ref: string } | undefined;

  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  db.prepare('UPDATE email_verification_tokens SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL').run(
    now,
    user.id
  );
  db.prepare(`
    INSERT INTO email_verification_tokens (
      id, user_id, application_id, email, token_hash, expires_at, consumed_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
  `).run(`evt-${crypto.randomUUID().slice(0, 10)}`, user.id, app?.id || null, email, tokenHash, expiresAt, now);

  const delivery = await dispatchVerificationEmail({
    email,
    name: user.name,
    applicationRef: app?.application_ref || 'AWM-REG',
    rawToken,
    category: user.account_category || 'personal',
    baseUrl: params.baseUrl,
  });

  writeAuditLog({
    userId: user.id,
    userEmail: email,
    action: 'EMAIL_VERIFICATION_RESENT',
    resourceType: 'user',
    resourceId: user.id,
    ipAddress: params.ipAddress,
  });

  return { delivered: true, delivery };
}

export function createTenantInvitation(params: {
  actor: UserRecord;
  organizationId: string;
  email: string;
  invitedRole: UserRole;
  granularRole?: string | null;
  departmentId?: string | null;
  departmentRole?: DepartmentMembershipRecord['department_role'] | null;
  expiresHours?: number;
}): { invitation: InvitationRecord; invitationToken: string } {
  const db = getDb();
  const targetEmail = params.email.trim().toLowerCase();
  const org = db.prepare('SELECT id, category, name, verification_status FROM organizations WHERE id = ?').get(params.organizationId) as
    | { id: string; category: AccountCategory; name: string; verification_status: string }
    | undefined;
  if (!org) throw new Error('Organization not found.');

  if (params.departmentId) {
    const dept = db
      .prepare('SELECT id FROM government_departments WHERE id = ? AND institution_id = ?')
      .get(params.departmentId, org.id) as { id: string } | undefined;
    if (!dept) throw new Error('Target department does not belong to the specified organization.');
  }

  let safeGranular = params.granularRole || null;
  if (safeGranular === 'platform_super_admin') {
    safeGranular = org.category === 'government' ? 'gov_institution_admin' : 'enterprise_admin';
  }

  const rawToken = `awm_inv_${crypto.randomBytes(24).toString('hex')}`;
  const tokenHash = hashToken(rawToken);
  const id = `inv-${crypto.randomUUID().slice(0, 10)}`;
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + Math.max(1, params.expiresHours || 72) * 3600_000).toISOString();

  db.prepare(`
    INSERT INTO invitations (
      id, organization_id, department_id, email, invited_role, granular_role, department_role,
      token_hash, invited_by, status, expires_at, accepted_by, accepted_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL, NULL, ?)
  `).run(
    id,
    org.id,
    params.departmentId ?? null,
    targetEmail,
    params.invitedRole,
    safeGranular,
    params.departmentRole ?? null,
    tokenHash,
    params.actor.email,
    expiresAt,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: org.id,
    departmentId: params.departmentId ?? null,
    action: 'TENANT_INVITATION_CREATED',
    resourceType: 'invitation',
    resourceId: id,
    details: { invitedEmail: targetEmail, invitedRole: params.invitedRole, departmentId: params.departmentId ?? null },
  });

  const invitation = db
    .prepare(
      `SELECT i.id, i.organization_id, o.name AS organization_name, i.department_id, i.email, i.invited_role,
              i.granular_role, i.department_role, i.invited_by, i.status, i.expires_at, i.accepted_by, i.accepted_at, i.created_at
       FROM invitations i
       JOIN organizations o ON o.id = i.organization_id
       WHERE i.id = ?`
    )
    .get(id) as InvitationRecord;

  return { invitation, invitationToken: rawToken };
}

export async function requestPasswordReset(params: {
  email: string;
  ipAddress: string;
  baseUrl?: string;
}): Promise<{ accepted: true; delivery: EmailDispatchResult }> {
  const db = getDb();
  const email = params.email.trim().toLowerCase();
  const user = db
    .prepare('SELECT id, email, name, account_category, account_status FROM users WHERE email = ?')
    .get(email) as UserRecord | undefined;

  if (!user || user.account_status === 'REJECTED' || user.account_status === 'DISABLED') {
    return {
      accepted: true,
      delivery: {
        configured: Boolean(process.env.AWM_LOCAL_OUTBOX_FILE?.trim() || process.env.AWM_MAIL_WEBHOOK_URL?.trim()),
        mode: 'pending_admin_or_log',
        note: 'If an eligible account matches that email address, password reset instructions have been issued.',
      },
    };
  }

  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();

  db.prepare(
    'UPDATE password_reset_tokens SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL'
  ).run(now, user.id);

  db.prepare(`
    INSERT INTO password_reset_tokens (
      id, user_id, email, token_hash, expires_at, consumed_at, requested_ip, created_at
    ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
  `).run(`pwr-${crypto.randomUUID().slice(0, 10)}`, user.id, email, tokenHash, expiresAt, params.ipAddress, now);

  const resetPath = `/reset-password?token=${encodeURIComponent(rawToken)}`;
  const resetUrl = params.baseUrl ? `${params.baseUrl}${resetPath}` : resetPath;

  let delivery: EmailDispatchResult = {
    configured: false,
    mode: 'pending_admin_or_log',
    note: 'SMTP/mail webhook not configured; reset token issued to local server log/outbox if enabled.',
  };

  const outboxFile = process.env.AWM_LOCAL_OUTBOX_FILE?.trim();
  if (outboxFile) {
    try {
      const resolved = path.resolve(outboxFile);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.appendFileSync(
        resolved,
        JSON.stringify({
          ts: now,
          type: 'password_reset',
          to: email,
          subject: 'AWM Password Reset Request',
          token: rawToken,
          resetUrl,
        }) + '\n',
        'utf8'
      );
      delivery = {
        configured: true,
        mode: 'local_outbox',
        note: 'Password reset token written to configured local verification outbox.',
      };
    } catch {
      // fall through
    }
  } else if (process.env.AWM_MAIL_WEBHOOK_URL?.trim()) {
    try {
      const res = await fetch(process.env.AWM_MAIL_WEBHOOK_URL.trim(), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(process.env.AWM_MAIL_WEBHOOK_TOKEN
            ? { Authorization: `Bearer ${process.env.AWM_MAIL_WEBHOOK_TOKEN}` }
            : {}),
        },
        body: JSON.stringify({
          type: 'password_reset',
          to: email,
          name: user.name,
          subject: 'AWM Password Reset Instructions',
          resetUrl,
          token: rawToken,
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) {
        delivery = {
          configured: true,
          mode: 'webhook',
          note: 'Password reset instructions dispatched via configured mail delivery webhook.',
        };
      }
    } catch {
      // fall through
    }
  }

  logger.info('auth_password_reset_issued', { email, userId: user.id, ip: params.ipAddress });
  writeAuditLog({
    userId: user.id,
    userEmail: email,
    action: 'PASSWORD_RESET_REQUESTED',
    resourceType: 'user',
    resourceId: user.id,
    ipAddress: params.ipAddress,
  });

  return { accepted: true, delivery };
}

export function completePasswordReset(params: {
  token: string;
  newPassword: string;
  ipAddress: string;
}): { reset: true; email: string } {
  const db = getDb();
  const tokenHash = hashToken(params.token.trim());
  const now = new Date().toISOString();

  const row = db
    .prepare('SELECT * FROM password_reset_tokens WHERE token_hash = ?')
    .get(tokenHash) as
    | { id: string; user_id: string; email: string; expires_at: string; consumed_at: string | null }
    | undefined;

  if (!row) {
    throw new Error('BAD_REQUEST:Invalid password reset token.');
  }
  if (row.consumed_at) {
    throw new Error('BAD_REQUEST:This password reset token has already been used.');
  }
  if (Date.parse(row.expires_at) <= Date.now()) {
    throw new Error('BAD_REQUEST:Password reset token has expired.');
  }

  const { hash, salt } = hashPassword(params.newPassword);

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare('UPDATE password_reset_tokens SET consumed_at = ? WHERE id = ?').run(now, row.id);
    db.prepare('UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?').run(hash, salt, row.user_id);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(row.user_id);
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId: row.user_id,
    userEmail: row.email,
    action: 'PASSWORD_RESET_COMPLETED_SESSIONS_REVOKED',
    resourceType: 'user',
    resourceId: row.user_id,
    ipAddress: params.ipAddress,
  });

  return { reset: true, email: row.email };
}

