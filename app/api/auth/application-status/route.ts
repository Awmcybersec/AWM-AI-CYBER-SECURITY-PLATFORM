import { NextRequest, NextResponse } from 'next/server';
import { getAuthContext, getClientIp } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { checkRateLimit } from '@/lib/security/rate-limit';
import type { RegistrationApplicationRecord } from '@/lib/types';

export async function GET(req: NextRequest) {
  const clientIp = getClientIp(req);
  const limit = checkRateLimit({ key: `app-status:ip:${clientIp}`, limit: 20, windowMs: 60_000 });
  if (!limit.allowed) {
    return NextResponse.json(
      { error: 'Too many status lookup attempts.' },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } }
    );
  }

  const db = getDb();
  const ctx = getAuthContext(req);
  const { searchParams } = new URL(req.url);
  const email = searchParams.get('email')?.trim().toLowerCase() || '';
  const applicationRef = searchParams.get('applicationRef')?.trim().toUpperCase() || '';

  if (ctx && !applicationRef && !email) {
    const ownApp = db
      .prepare(
        `SELECT application_ref, account_category, registration_mode, requested_org_name,
                requested_department_name, email_verified, email_verified_at, status,
                review_notes, reviewed_at, created_at, updated_at
         FROM registration_applications WHERE user_id = ? ORDER BY created_at DESC LIMIT 1`
      )
      .get(ctx.user.id) as Partial<RegistrationApplicationRecord> | undefined;
    return NextResponse.json({
      found: Boolean(ownApp),
      application: ownApp ?? null,
    });
  }

  if (!email || !applicationRef) {
    return NextResponse.json(
      { error: 'Provide both registered email and applicationRef (e.g. AWM-APP-2026-...).' },
      { status: 400 }
    );
  }

  const app = db
    .prepare(
      `SELECT application_ref, account_category, registration_mode, requested_org_name,
              requested_department_name, email_verified, email_verified_at, status,
              review_notes, reviewed_at, created_at, updated_at
       FROM registration_applications
       WHERE email = ? AND application_ref = ? LIMIT 1`
    )
    .get(email, applicationRef) as Partial<RegistrationApplicationRecord> | undefined;

  if (!app) {
    return NextResponse.json({ found: false, error: 'No matching application found for those credentials.' }, { status: 404 });
  }

  return NextResponse.json({ found: true, application: app });
}
