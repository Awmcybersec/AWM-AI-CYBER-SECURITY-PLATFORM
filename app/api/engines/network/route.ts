import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { runNetworkDiscovery } from '@/lib/engines/network';
import { runNmapViaRuntime } from '@/lib/tools/adapters';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 1024 * 1024, 'Network');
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
        ? await runNmapViaRuntime({
            runtimeId,
            engagementId: body?.engagementId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            targetHost: String(body?.targetHost || ''),
            profile: body?.profile || 'quick',
            customPorts: Array.isArray(body?.customPorts) ? body.customPorts.map(Number) : undefined,
            assetId: body?.assetId,
            approvalId: body?.approvalId,
            startedBy: auth.ctx.user.email,
          })
        : await runNetworkDiscovery({
            targetHost: String(body?.targetHost || ''),
            profile: body?.profile || 'quick',
            customPorts: Array.isArray(body?.customPorts) ? body.customPorts.map(Number) : undefined,
            timeoutMs: body?.timeoutMs,
            assetId: body?.assetId,
            engagementId: body?.engagementId,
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
      action: runtimeId !== 'native_awm' ? 'NMAP_RUNTIME_EXECUTED' : 'NETWORK_DISCOVERY_EXECUTED',
      resourceType: 'scan_job',
      resourceId: result.scanId,
      details: { runtimeId },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Network discovery failed', 'engine_network_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}

