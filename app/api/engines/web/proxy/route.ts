import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import {
  ensureRootCa,
  getProxyStatus,
  regenerateRootCa,
  startProxyListener,
  stopProxyListener,
  updateProxyModes,
} from '@/lib/engines/proxy-server';
import { writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { getTenantScope, isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const noStoreHeaders = { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' };

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  try {
    const { searchParams } = new URL(req.url);
    if (searchParams.get('download') === 'ca') {
      const ca = await ensureRootCa();
      return new NextResponse(ca.certPem, {
        status: 200,
        headers: {
          'Content-Type': 'application/x-x509-ca-cert',
          'Content-Disposition': 'attachment; filename="awm-proxy-root-ca.crt"',
          ...noStoreHeaders,
        },
      });
    }

    const status = await getProxyStatus();
    return NextResponse.json(status, { headers: noStoreHeaders });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Proxy status is unavailable', 'proxy_status_error') },
      { status: 503, headers: noStoreHeaders }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const action = String(body?.action || '');

  try {
    const currentStatus = await getProxyStatus();
    if (
      currentStatus.running &&
      currentStatus.organizationId &&
      currentStatus.organizationId !== scope.organizationId &&
      !isPlatformSuperAdmin(auth.ctx.user)
    ) {
      return NextResponse.json(
        { error: 'Active proxy listener is bound to another organization. Cross-tenant proxy control is blocked.' },
        { status: 403 }
      );
    }

    if (action === 'start') {
      const port = body?.port !== undefined ? Number(body.port) : 8888;
      const status = await startProxyListener({
        port,
        interceptEnabled: typeof body?.interceptEnabled === 'boolean' ? body.interceptEnabled : undefined,
        mitmEnabled: typeof body?.mitmEnabled === 'boolean' ? body.mitmEnabled : undefined,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'PROXY_LISTENER_STARTED',
        resourceType: 'proxy_listener',
        details: { host: status.host, port: status.port, mitmEnabled: status.mitmEnabled },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(status);
    }

    if (action === 'stop') {
      const status = await stopProxyListener();
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'PROXY_LISTENER_STOPPED',
        resourceType: 'proxy_listener',
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(status);
    }

    if (action === 'toggle_intercept') {
      const status = await updateProxyModes({ interceptEnabled: Boolean(body?.enabled) });
      return NextResponse.json(status);
    }

    if (action === 'toggle_mitm') {
      const status = await updateProxyModes({ mitmEnabled: Boolean(body?.enabled) });
      return NextResponse.json(status);
    }

    if (action === 'regenerate_ca') {
      const adminAuth = requireAuth(req, 'admin');
      if (adminAuth.errorResponse) return adminAuth.errorResponse;
      if (!isPlatformSuperAdmin(adminAuth.ctx.user)) {
        return NextResponse.json(
          { error: 'Only a Platform Super Admin may regenerate the shared platform Root CA.' },
          { status: 403 }
        );
      }

      await regenerateRootCa();
      const status = await getProxyStatus();
      writeAuditLog({
        userId: adminAuth.ctx.user.id,
        userEmail: adminAuth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'PROXY_ROOT_CA_REGENERATED',
        resourceType: 'proxy_root_ca',
        details: { fingerprintSha256: status.ca.fingerprintSha256 },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(status);
    }

    return NextResponse.json({ error: 'Unsupported proxy action' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Proxy listener operation failed', 'proxy_api_error') },
      { status: 400 }
    );
  }
}
