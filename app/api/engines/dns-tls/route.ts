import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { runDnsTlsAnalysis } from '@/lib/engines/dns-tls';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { runSslscanViaRuntime } from '@/lib/tools/adapters';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 1024 * 1024, 'DNS/TLS');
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
        ? await runSslscanViaRuntime({
            runtimeId,
            engagementId: body?.engagementId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            targetHost: String(body?.targetHost || ''),
            port: body?.port ? Number(body.port) : 443,
            assetId: body?.assetId,
            startedBy: auth.ctx.user.email,
          })
        : await runDnsTlsAnalysis({
            targetHost: String(body?.targetHost || ''),
            port: body?.port ? Number(body.port) : 443,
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
      action: runtimeId !== 'native_awm' ? 'DNS_TLS_SSLSCAN_EXECUTED' : 'DNS_TLS_EXECUTED',
      resourceType: 'scan_job',
      resourceId: result.scanId,
      details: { runtimeId, host: result.host, port: result.port },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'DNS/TLS analysis failed', 'engine_dns_tls_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
