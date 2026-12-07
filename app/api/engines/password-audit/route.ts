import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth } from '@/lib/auth';
import { runPasswordAudit } from '@/lib/engines/password-audit';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';

const MAX_REQUEST_BYTES = 1024 * 1024;
const PasswordAuditRequestSchema = z.object({
  action: z.enum(['identify_and_policy', 'verify_wordlist', 'runtime_crack']).default('identify_and_policy'),
  hashes: z.array(z.string().max(16 * 1024)).max(50).default([]),
  policyCandidate: z.string().max(4096).optional(),
  wordlist: z.array(z.string().max(1024)).max(200).default([]),
  runtimeId: z.string().max(128).optional(),
  tool: z.enum(['john', 'hashcat']).optional(),
  hashMode: z.number().int().min(0).max(100_000).optional(),
  assetId: z.string().max(256).nullable().optional(),
  engagementId: z.string().max(256).optional(),
  approvalId: z.string().max(256).nullable().optional(),
}).strict();

export async function POST(req: NextRequest) {
  const contentLength = Number(req.headers.get('content-length') || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_REQUEST_BYTES) {
    return NextResponse.json({ error: 'Password audit request exceeds the 1 MB limit.' }, { status: 413 });
  }
  const rawBody = await req.text();
  if (Buffer.byteLength(rawBody, 'utf8') > MAX_REQUEST_BYTES) {
    return NextResponse.json({ error: 'Password audit request exceeds the 1 MB limit.' }, { status: 413 });
  }
  let decodedBody: unknown;
  try {
    decodedBody = JSON.parse(rawBody);
  } catch {
    return NextResponse.json({ error: 'Invalid password audit JSON payload.' }, { status: 400 });
  }
  const parsed = PasswordAuditRequestSchema.safeParse(decodedBody);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid password audit request payload.' }, { status: 400 });
  }
  const body = parsed.data;
  const action = body.action;

  const requiredRole = action === 'identify_and_policy' ? 'analyst' : 'lead_analyst';
  const auth = requireAuth(req, requiredRole);
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const runtimeId = body.runtimeId || 'auto';
  const assetId = body.assetId || null;
  const engagementId = body.engagementId || undefined;

  const access = checkEngineResourceAccess(auth.ctx.user, {
    assetId,
    engagementId: engagementId ?? null,
    runtimeId,
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason }, { status: 403 });
  }

  try {
    const result = await runPasswordAudit({
      action,
      engagementId,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      hashes: body.hashes,
      policyCandidate: body.policyCandidate,
      wordlist: body.wordlist,
      runtimeId,
      tool: body.tool,
      hashMode: body.hashMode,
      assetId,
      approvalId: body.approvalId || null,
      startedBy: auth.ctx.user.email,
    });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'PASSWORD_AUDIT_EXECUTED',
      resourceType: 'scan_job',
      resourceId: result.scanId,
      details: { action, matchCount: result.matches.length },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Password audit failed', 'password_audit_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
