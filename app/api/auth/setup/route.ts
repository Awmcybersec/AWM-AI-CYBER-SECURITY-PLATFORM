import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import {
  createSessionForUser,
  getClientIp,
  hasAnyAdmin,
  hasEnvPasscode,
  hashPassword,
} from '@/lib/auth';
import { getDb } from '@/lib/db';
import { logger } from '@/lib/logger';
import { writeAuditLog } from '@/lib/platform/jobs';
import { checkRateLimit } from '@/lib/security/rate-limit';
import { ROLE_PERMISSION_PRESETS } from '@/lib/tenant/rbac';

const SetupSchema = z.object({
  email: z.string().email(),
  name: z.string().min(2).max(80),
  password: z.string().min(8).max(128),
});

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  const setupLimit = checkRateLimit({ key: `setup:ip:${clientIp}`, limit: 10, windowMs: 60_000 });
  if (!setupLimit.allowed) {
    logger.warn('auth_setup_rate_limited', { ip: clientIp });
    return NextResponse.json(
      { error: 'Too many setup attempts. Please wait before retrying.' },
      { status: 429, headers: { 'Retry-After': String(setupLimit.retryAfterSeconds) } }
    );
  }

  if (hasAnyAdmin() || hasEnvPasscode()) {
    return NextResponse.json(
      { error: 'Initial administrator account has already been claimed or configured.' },
      { status: 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = SetupSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Invalid input. Provide a valid email, name, and password (8+ chars).' },
      { status: 400 }
    );
  }

  const db = getDb();
  const normalizedEmail = parsed.data.email.trim().toLowerCase();
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
  if (existing) {
    return NextResponse.json({ error: 'Email already registered.' }, { status: 409 });
  }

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
      VALUES (?, ?, ?, 'admin', 'enterprise', 'org-default-enterprise', 'active', 1, ?, 'platform_super_admin', 'system', ?, ?, ?, ?, ?)
    `).run(userId, normalizedEmail, parsed.data.name.trim(), now, now, hash, salt, now, now);

    db.prepare(`
      INSERT OR IGNORE INTO tenant_memberships (
        id, user_id, organization_id, role, granular_role, status, is_default, created_at, updated_at
      ) VALUES (?, ?, 'org-default-enterprise', 'admin', 'platform_super_admin', 'active', 1, ?, ?)
    `).run(`tm-${crypto.randomUUID().slice(0, 10)}`, userId, now, now);
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  const session = createSessionForUser(userId);
  writeAuditLog({
    userId,
    userEmail: normalizedEmail,
    organizationId: 'org-default-enterprise',
    action: 'ADMIN_ACCOUNT_CLAIMED',
    resourceType: 'user',
    resourceId: userId,
    ipAddress: clientIp,
  });

  return NextResponse.json({
    token: session.token,
    expiresAt: session.expiresAt,
    user: {
      id: userId,
      email: normalizedEmail,
      name: parsed.data.name.trim(),
      role: 'admin',
      account_category: 'enterprise',
      organization_id: 'org-default-enterprise',
      department_id: null,
      department_ids: [],
      account_status: 'active',
      email_verified: 1,
      granular_role: 'platform_super_admin',
      permissions: ROLE_PERMISSION_PRESETS.platform_super_admin,
    },
  });
}
