import crypto from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { checkRateLimit } from '@/lib/security/rate-limit';
import { isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const ContactSchema = z.object({
  name: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(180),
  organization: z.string().trim().max(160).optional().default(''),
  accountCategory: z
    .enum(['general', 'personal', 'enterprise', 'government', 'security_disclosure', 'technical_support'])
    .optional()
    .default('general'),
  subject: z.string().trim().min(3).max(200),
  message: z.string().trim().min(10).max(4000),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'admin');
  if (auth.errorResponse) return auth.errorResponse;
  if (!isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json(
      { error: 'Only a verified Platform Super Admin may review public contact inquiries.' },
      { status: 403 }
    );
  }

  const db = getDb();
  const inquiries = db
    .prepare(
      `SELECT id, name, email, organization, account_category, subject, message, status, created_at
       FROM contact_inquiries
       ORDER BY created_at DESC LIMIT 200`
    )
    .all();

  return NextResponse.json({ inquiries });
}

export async function POST(req: NextRequest) {
  const clientIp = getClientIp(req);
  const limit = checkRateLimit({ key: `contact:ip:${clientIp}`, limit: 10, windowMs: 60_000 });
  if (!limit.allowed) {
    return NextResponse.json(
      { error: 'Too many contact submissions. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = ContactSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Provide a valid name, email, subject (3+ chars), and message (10+ chars).' },
      { status: 400 }
    );
  }

  const db = getDb();
  const id = `inq-${crypto.randomUUID().slice(0, 12).toUpperCase()}`;
  const createdAt = new Date().toISOString();

  db.prepare(`
    INSERT INTO contact_inquiries (
      id, name, email, organization, account_category, subject, message, ip_address, status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'received', ?)
  `).run(
    id,
    parsed.data.name,
    parsed.data.email.toLowerCase(),
    parsed.data.organization,
    parsed.data.accountCategory,
    parsed.data.subject,
    parsed.data.message,
    clientIp,
    createdAt
  );

  writeAuditLog({
    userEmail: parsed.data.email.toLowerCase(),
    action: 'PUBLIC_CONTACT_INQUIRY_SUBMITTED',
    resourceType: 'contact_inquiry',
    resourceId: id,
    details: {
      accountCategory: parsed.data.accountCategory,
      organization: parsed.data.organization,
    },
    ipAddress: clientIp,
  });

  return NextResponse.json(
    {
      ok: true,
      inquiryId: id,
      status: 'received',
      createdAt,
      message: 'Inquiry recorded in platform database for engineering and governance review.',
    },
    { status: 201 }
  );
}
