import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { runFuzzingScan } from '@/lib/engines/fuzzing';
import { runWebFuzzerViaRuntime } from '@/lib/tools/adapters';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 1024 * 1024, 'Fuzzing');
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

    const tool = body?.externalTool === 'gobuster' ? 'gobuster' : 'ffuf';
    const result =
      runtimeId !== 'native_awm'
        ? await runWebFuzzerViaRuntime({
            runtimeId,
            tool,
            engagementId: body?.engagementId,
            organizationId: scope.organizationId,
            departmentId: scope.departmentId,
            urlTemplate: String(body?.urlTemplate || ''),
            wordlist: Array.isArray(body?.wordlist) ? body.wordlist.map(String) : [],
            assetId: body?.assetId,
            approvalId: body?.approvalId,
            startedBy: auth.ctx.user.email,
          })
        : await runFuzzingScan({
            urlTemplate: String(body?.urlTemplate || ''),
            mode: body?.mode || 'directory',
            method: body?.method || 'GET',
            wordlist: Array.isArray(body?.wordlist) ? body.wordlist.map(String) : [],
            headers: body?.headers || {},
            filterStatusCodes: body?.filterStatusCodes,
            excludeStatusCodes: body?.excludeStatusCodes,
            minSize: body?.minSize,
            maxSize: body?.maxSize,
            concurrency: body?.concurrency,
            delayMs: body?.delayMs,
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
      action: runtimeId !== 'native_awm' ? 'EXTERNAL_FUZZER_EXECUTED' : 'FUZZING_EXECUTED',
      resourceType: 'scan_job',
      resourceId: result.scanId,
      details: { runtimeId, tool: runtimeId !== 'native_awm' ? tool : 'native_awm' },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Fuzzing execution failed', 'engine_fuzzing_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}

