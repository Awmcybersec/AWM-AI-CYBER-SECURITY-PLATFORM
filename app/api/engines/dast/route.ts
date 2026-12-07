import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { runDastAssessment } from '@/lib/engines/dast';
import { runDastKaliViaRuntime } from '@/lib/tools/adapters';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 3 * 1024 * 1024, 'DAST');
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

    const externalTool = body?.externalTool === 'nikto' ? 'nikto' : 'whatweb';

    const result =
      runtimeId !== 'native_awm'
        ? await runDastKaliViaRuntime({
            runtimeId,
            tool: externalTool,
            engagementId: body?.engagementId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            targetUrl: String(body?.targetUrl || ''),
            assetId: body?.assetId,
            approvalId: body?.approvalId,
            startedBy: auth.ctx.user.email,
          })
        : await runDastAssessment({
            targetUrl: String(body?.targetUrl || ''),
            mode: body?.mode === 'active' ? 'active' : 'passive',
            maxDepth: body?.maxDepth,
            maxPages: body?.maxPages,
            openApiJson: body?.openApiJson,
            assetId: body?.assetId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            approvalId: body?.approvalId,
            startedBy: auth.ctx.user.email,
          });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: runtimeId !== 'native_awm' ? 'DAST_KALI_EXECUTED' : 'DAST_EXECUTED',
      resourceType: 'scan_job',
      resourceId: result.scanId,
      details: { mode: result.mode, endpoints: result.discoveredEndpoints.length, runtimeId },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'DAST execution failed', 'engine_dast_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
