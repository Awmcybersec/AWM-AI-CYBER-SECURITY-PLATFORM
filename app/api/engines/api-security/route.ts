import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { runApiSecurityAssessment } from '@/lib/engines/api-security';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 3 * 1024 * 1024, 'API Security');
  if (lengthError) return NextResponse.json({ error: lengthError }, { status: 413 });
  const body = await req.json().catch(() => null);
  try {
    const access = checkEngineResourceAccess(auth.ctx.user, {
      assetId: body?.assetId ? String(body.assetId) : null,
      engagementId: body?.engagementId ? String(body.engagementId) : null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }

    const result = await runApiSecurityAssessment({
      baseUrl: String(body?.baseUrl || ''),
      openApiSpecText: body?.openApiSpecText,
      graphqlEndpoint: body?.graphqlEndpoint,
      bolaTemplateUrl: body?.bolaTemplateUrl,
      tokenA: body?.tokenA,
      tokenB: body?.tokenB,
      assetId: body?.assetId,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      approvalId: body?.approvalId,
      startedBy: auth.ctx.user.email,
    });
    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'API security scan failed', 'engine_api_sec_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
