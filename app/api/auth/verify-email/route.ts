import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp } from '@/lib/auth';
import { verifyEmailToken } from '@/lib/auth/registration';
import { checkRateLimit } from '@/lib/security/rate-limit';

const VerifyEmailSchema = z.object({
  token: z.string().min(16).max(256),
});

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  const limit = checkRateLimit({ key: `verify-email:ip:${clientIp}`, limit: 20, windowMs: 60_000 });
  if (!limit.allowed) {
    return NextResponse.json(
      { error: 'Too many verification attempts. Wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = VerifyEmailSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Provide a valid email verification token.' }, { status: 400 });
  }

  try {
    const result = verifyEmailToken({ token: parsed.data.token, ipAddress: clientIp });
    return NextResponse.json({
      verified: true,
      nextStatus: result.nextStatus,
      canLoginNow: result.canLoginNow,
      applicationRef: result.application?.application_ref || null,
      message: result.message,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Email verification failed.';
    if (msg.startsWith('BAD_REQUEST:')) {
      return NextResponse.json({ error: msg.slice('BAD_REQUEST:'.length) }, { status: 400 });
    }
    if (msg.startsWith('NOT_FOUND:')) {
      return NextResponse.json({ error: msg.slice('NOT_FOUND:'.length) }, { status: 404 });
    }
    return NextResponse.json({ error: msg }, { status: 400 });
  }
}
