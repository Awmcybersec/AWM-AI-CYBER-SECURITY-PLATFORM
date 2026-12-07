import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { runScaAnalysis } from '@/lib/engines/sca';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 5 * 1024 * 1024, 'SCA');
  if (lengthError) return NextResponse.json({ error: lengthError }, { status: 413 });
  const body = await req.json().catch(() => null);
  try {
    const access = checkEngineResourceAccess(auth.ctx.user, {
      assetId: body?.assetId ? String(body.assetId) : null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }

    const result = await runScaAnalysis({
      manifestType: body?.manifestType || 'npm',
      manifestContent: String(body?.manifestContent || ''),
      projectName: body?.projectName,
      enableLiveOsv: Boolean(body?.enableLiveOsv),
      assetId: body?.assetId,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      startedBy: auth.ctx.user.email,
    });
    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'SCA analysis failed', 'engine_sca_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
