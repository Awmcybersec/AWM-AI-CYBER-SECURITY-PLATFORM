import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp } from '@/lib/auth';
import { registerAccount } from '@/lib/auth/registration';
import { logger } from '@/lib/logger';
import { checkRateLimit } from '@/lib/security/rate-limit';

const RegisterSchema = z.object({
  email: z.string().email(),
  name: z.string().min(2).max(100),
  password: z.string().min(8).max(128),
  accountCategory: z.enum(['personal', 'enterprise', 'government']),
  organizationName: z.string().min(2).max(140).optional(),
  organizationDomain: z.string().max(120).optional(),
  existingOrganizationId: z.string().min(3).max(80).optional(),
  invitationToken: z.string().min(10).max(200).optional(),
  departmentName: z.string().min(2).max(120).optional(),
  departmentType: z.string().min(2).max(80).optional(),
  justification: z.string().max(500).optional(),
});

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  const limit = checkRateLimit({ key: `register:ip:${clientIp}`, limit: 15, windowMs: 60_000 });
  if (!limit.allowed) {
    return NextResponse.json(
      { error: 'Too many registration requests. Wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = RegisterSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Invalid registration payload. Provide valid email, name, password (8+ chars), and accountCategory.' },
      { status: 400 }
    );
  }

  try {
    const proto = req.headers.get('x-forwarded-proto') || 'http';
    const host = req.headers.get('host');
    const baseUrl = host ? `${proto}://${host}` : undefined;

    const result = await registerAccount({
      ...parsed.data,
      ipAddress: clientIp,
      baseUrl,
    });

    logger.info('auth_registration_pending_email', {
      applicationId: result.application.id,
      applicationRef: result.application.application_ref,
      category: result.application.account_category,
      status: result.application.status,
    });

    return NextResponse.json(
      {
        token: null,
        expiresAt: null,
        verificationRequired: true,
        emailVerificationRequired: true,
        applicationRef: result.application.application_ref,
        applicationId: result.application.id,
        status: result.application.status,
        delivery: result.delivery,
        user: {
          id: result.application.user_id,
          email: result.application.email,
          name: result.application.name,
          account_category: result.application.account_category,
          organization_id: result.application.organization_id,
          department_id: result.application.department_id,
          account_status: result.application.status,
          email_verified: 0,
        },
        message:
          'Registration submitted. Verify your email address first; no operational session or workspace access is granted until verification and required administrator approval complete.',
      },
      { status: 201 }
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Registration failed.';
    if (msg.startsWith('CONFLICT:')) {
      return NextResponse.json({ error: msg.slice('CONFLICT:'.length) }, { status: 409 });
    }
    if (msg.startsWith('FORBIDDEN:')) {
      return NextResponse.json({ error: msg.slice('FORBIDDEN:'.length) }, { status: 403 });
    }
    logger.warn('auth_register_error', { error: msg });
    return NextResponse.json({ error: msg }, { status: 400 });
  }
}
