import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp } from '@/lib/auth';
import { resendVerificationToken } from '@/lib/auth/registration';
import { checkRateLimit } from '@/lib/security/rate-limit';

const ResendSchema = z.object({
  email: z.string().email(),
});

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  const limit = checkRateLimit({ key: `resend-verif:ip:${clientIp}`, limit: 6, windowMs: 60_000 });
  if (!limit.allowed) {
    return NextResponse.json(
      { error: 'Rate limit reached for verification email requests.' },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = ResendSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Valid email is required.' }, { status: 400 });
  }

  const proto = req.headers.get('x-forwarded-proto') || 'http';
  const host = req.headers.get('host');
  const baseUrl = host ? `${proto}://${host}` : undefined;

  const result = await resendVerificationToken({
    email: parsed.data.email,
    ipAddress: clientIp,
    baseUrl,
  });

  // Never confirm account existence to anonymous callers
  return NextResponse.json({
    ok: true,
    delivery: result.delivery ?? null,
    message: 'If an unverified account exists for that email address, a fresh verification token has been issued.',
  });
}
