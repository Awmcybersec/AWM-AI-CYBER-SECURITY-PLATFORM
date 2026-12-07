import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { runWebSocketSecurityAssessment } from '@/lib/engines/websocket';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 1024 * 1024, 'WebSocket');
  if (lengthError) return NextResponse.json({ error: lengthError }, { status: 413 });
  const body = await req.json().catch(() => null);
  try {
    const access = checkEngineResourceAccess(auth.ctx.user, {
      assetId: body?.assetId ? String(body.assetId) : null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }

    const result = await runWebSocketSecurityAssessment({
      wsUrl: String(body?.wsUrl || ''),
      authHeader: body?.authHeader,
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
      { error: toSafePublicError(err, 'WebSocket audit failed', 'engine_websocket_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
