import { NextRequest, NextResponse } from 'next/server';
import { getAuthContext, hasAnyAdmin, hasEnvPasscode } from '@/lib/auth';

export async function GET(req: NextRequest) {
  const ctx = getAuthContext(req);
  return NextResponse.json({
    initialized: hasAnyAdmin(),
    hasEnvPasscode: hasEnvPasscode(),
    authenticated: Boolean(ctx),
    user: ctx?.user ?? null,
  });
}
