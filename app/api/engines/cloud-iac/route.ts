import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { runCloudIacAnalysis } from '@/lib/engines/cloud-iac';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 3 * 1024 * 1024, 'Cloud/IaC');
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

    const result = runCloudIacAnalysis({
      iacFormat: body?.iacFormat || 'auto',
      content: String(body?.content || ''),
      filename: body?.filename,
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
      { error: toSafePublicError(err, 'Cloud/IaC analysis failed', 'engine_cloud_iac_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
