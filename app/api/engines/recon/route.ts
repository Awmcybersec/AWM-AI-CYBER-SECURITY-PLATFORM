import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { runReconAssessment } from '@/lib/engines/recon';
import { runReconKaliViaRuntime } from '@/lib/tools/adapters';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 1024 * 1024, 'Recon');
  if (lengthError) return NextResponse.json({ error: lengthError }, { status: 413 });
  const body = await req.json().catch(() => null);
  try {
    const runtimeId = typeof body?.runtimeId === 'string' && body.runtimeId.trim() ? body.runtimeId.trim() : 'native_awm';
    const access = checkEngineResourceAccess(auth.ctx.user, {
      assetId: body?.assetId ? String(body.assetId) : null,
      engagementId: body?.engagementId ? String(body.engagementId) : null,
      runtimeId,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }

    const result =
      runtimeId !== 'native_awm'
        ? await runReconKaliViaRuntime({
            runtimeId,
            engagementId: body?.engagementId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            domain: String(body?.domain || ''),
            assetId: body?.assetId,
            startedBy: auth.ctx.user.email,
          })
        : await runReconAssessment({
            domain: String(body?.domain || ''),
            includeSubdomains: body?.includeSubdomains,
            includeCtLogs: body?.includeCtLogs,
            assetId: body?.assetId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            startedBy: auth.ctx.user.email,
          });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: runtimeId !== 'native_awm' ? 'RECON_KALI_EXECUTED' : 'RECON_EXECUTED',
      resourceType: 'scan_job',
      resourceId: result.scanId,
      details: { runtimeId, domain: result.domain },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Reconnaissance failed', 'engine_recon_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
