import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp } from '@/lib/auth';
import { completePasswordReset, requestPasswordReset } from '@/lib/auth/registration';
import { checkRateLimit } from '@/lib/security/rate-limit';

const ResetActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('request'),
    email: z.string().email(),
  }),
  z.object({
    action: z.literal('confirm'),
    token: z.string().min(16).max(256),
    newPassword: z.string().min(8).max(128),
  }),
]);

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  const ipLimit = checkRateLimit({ key: `pwreset:ip:${clientIp}`, limit: 10, windowMs: 60_000 });
  if (!ipLimit.allowed) {
    return NextResponse.json(
      { error: 'Too many password reset requests. Please try again later.' },
      { status: 429, headers: { 'Retry-After': String(ipLimit.retryAfterSeconds) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = ResetActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid password reset payload.' }, { status: 400 });
  }

  try {
    if (parsed.data.action === 'request') {
      const origin = req.nextUrl.origin;
      const result = await requestPasswordReset({
        email: parsed.data.email,
        ipAddress: clientIp,
        baseUrl: origin,
      });
      return NextResponse.json({
        accepted: result.accepted,
        delivery: result.delivery,
        message: 'If an eligible account exists for that email, reset instructions have been issued.',
      });
    }

    const res = completePasswordReset({
      token: parsed.data.token,
      newPassword: parsed.data.newPassword,
      ipAddress: clientIp,
    });
    return NextResponse.json({
      reset: res.reset,
      email: res.email,
      message: 'Password updated successfully. All active sessions have been revoked.',
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Password reset failed.';
    return NextResponse.json(
      { error: msg.replace(/^(BAD_REQUEST|FORBIDDEN|NOT_FOUND):/, '') },
      { status: 400 }
    );
  }
}
