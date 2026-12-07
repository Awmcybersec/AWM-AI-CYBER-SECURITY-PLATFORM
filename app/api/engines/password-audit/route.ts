import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { runPasswordAudit } from '@/lib/engines/password-audit';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => null);
  const action = String(body?.action || 'identify_and_policy') as
    | 'identify_and_policy'
    | 'verify_wordlist'
    | 'runtime_crack';

  const requiredRole = action === 'identify_and_policy' ? 'analyst' : 'lead_analyst';
  const auth = requireAuth(req, requiredRole);
  if (auth.errorResponse) return auth.errorResponse;

  if (!['identify_and_policy', 'verify_wordlist', 'runtime_crack'].includes(action)) {
    return NextResponse.json({ error: 'Invalid password audit action' }, { status: 400 });
  }

  const scope = getTenantScope(auth.ctx.user);
  const runtimeId = body?.runtimeId ? String(body.runtimeId) : 'auto';
  const assetId = body?.assetId ? String(body.assetId) : null;
  const engagementId = body?.engagementId ? String(body.engagementId) : undefined;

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
      hashes: Array.isArray(body?.hashes) ? body.hashes.map(String) : [],
      policyCandidate: body?.policyCandidate !== undefined ? String(body.policyCandidate) : undefined,
      wordlist: Array.isArray(body?.wordlist) ? body.wordlist.map(String) : [],
      runtimeId,
      tool: body?.tool === 'hashcat' ? 'hashcat' : 'john',
      hashMode: typeof body?.hashMode === 'number' ? body.hashMode : undefined,
      assetId,
      approvalId: body?.approvalId ? String(body.approvalId) : null,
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

    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Password audit failed', 'password_audit_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
