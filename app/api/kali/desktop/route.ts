import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  getActiveDesktopSessionRecord,
  getDesktopClipboard,
  getDesktopStatus,
  installDesktopAppPackage,
  launchDesktopApp,
  listDesktopApps,
  resetDesktopWorkspace,
  resizeDesktop,
  restartDesktop,
  sendDesktopInput,
  setDesktopClipboard,
  startDesktop,
  stopDesktop,
} from '@/lib/runtime/kali-desktop';
import { issueDesktopWsTicket } from '@/lib/runtime/desktop-ws-auth';
import { getPersistedKaliPackages } from '@/lib/runtime/kali-managed';
import { getHostResourceTelemetry, getRuntimeResourcePolicies } from '@/lib/runtime/resources';
import { toSafePublicError } from '@/lib/security/errors';
import {
  canAccessTenantResource,
  checkEngineResourceAccess,
  getEngineErrorStatus,
  getTenantScope,
  isPlatformSuperAdmin,
} from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const includeClipboard = searchParams.get('clipboard') === '1';

  try {
    const [status, apps] = await Promise.all([getDesktopStatus(), listDesktopApps()]);
    const activeSession = getActiveDesktopSessionRecord();
    const sessionAccessible =
      !activeSession ||
      !status.vncRunning ||
      canAccessTenantResource(auth.ctx.user, activeSession).allowed;

    const hostResources = getHostResourceTelemetry();
    const resourcePolicies = getRuntimeResourcePolicies();
    const persistedPackages = getPersistedKaliPackages();

    let clipboard: string | undefined;
    if (
      includeClipboard &&
      sessionAccessible &&
      (auth.ctx.user.role === 'admin' || auth.ctx.user.role === 'lead_analyst')
    ) {
      clipboard = await getDesktopClipboard();
    }

    return NextResponse.json({
      desktop: sessionAccessible
        ? status
        : {
            ...status,
            status: 'stopped' as const,
            vncRunning: false,
            xfceRunning: false,
            pid: null,
            xfcePid: null,
            recoveryNote: 'Host TigerVNC display :1 is currently in use by another organization session.',
          },
      apps,
      hostResources,
      resourcePolicies,
      persistedPackages,
      clipboard,
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to query Kali Desktop telemetry', 'kali_desktop_get_error') },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => null);
  const action = String(body?.action || '').trim();

  const isAdminOnlyAction = ['install_app', 'reset_workspace'].includes(action);
  const auth = requireAuth(req, isAdminOnlyAction ? 'admin' : 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);

  if (isAdminOnlyAction && !isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json(
      { error: 'Cross-organization host protection: only Platform Super Admin may modify shared host Kali rootfs packages or global XFCE cache.' },
      { status: 403 }
    );
  }

  try {
    const explicitEngagementId = typeof body?.engagementId === 'string' && body.engagementId.trim() ? body.engagementId.trim() : undefined;
    if (explicitEngagementId) {
      const engAccess = checkEngineResourceAccess(auth.ctx.user, { engagementId: explicitEngagementId });
      if (!engAccess.allowed) {
        return NextResponse.json({ error: engAccess.reason }, { status: 403 });
      }
    }

    // Reconcile status first so dead PIDs don't falsely lock the desktop
    const currentStatus = await getDesktopStatus();
    const activeSession = getActiveDesktopSessionRecord();
    if (activeSession && currentStatus.vncRunning) {
      const access = canAccessTenantResource(auth.ctx.user, activeSession);
      if (!access.allowed) {
        return NextResponse.json(
          { error: 'Cross-organization tenant isolation: active Kali GUI Desktop session belongs to another organization or department.' },
          { status: 403 }
        );
      }
    }

    if (action === 'start') {
      if (currentStatus.status === 'rootfs_missing') {
        return NextResponse.json(
          {
            error:
              'Kali Linux rootfs is not yet bootstrapped at /opt/awm-kali/rootfs. Run Bootstrap Kali Linux first.',
            code: 'kali_rootfs_missing',
          },
          { status: 409 }
        );
      }
      const desktop = await startDesktop({
        actor: auth.ctx.user.email,
        engagementId: explicitEngagementId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        resolution: typeof body?.resolution === 'string' ? body.resolution : undefined,
        dpi: typeof body?.dpi === 'number' ? body.dpi : undefined,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_DESKTOP_STARTED',
        resourceType: 'kali_desktop',
        resourceId: desktop.display,
        details: { resolution: desktop.resolution, dpi: desktop.dpi },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ desktop });
    }

    if (action === 'stop') {
      const desktop = await stopDesktop(auth.ctx.user.email);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_DESKTOP_STOPPED',
        resourceType: 'kali_desktop',
        resourceId: desktop.display,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ desktop });
    }

    if (action === 'restart') {
      const desktop = await restartDesktop({
        actor: auth.ctx.user.email,
        engagementId: explicitEngagementId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        resolution: typeof body?.resolution === 'string' ? body.resolution : undefined,
        dpi: typeof body?.dpi === 'number' ? body.dpi : undefined,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_DESKTOP_RESTARTED',
        resourceType: 'kali_desktop',
        resourceId: desktop.display,
        details: { resolution: desktop.resolution },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ desktop });
    }

    if (action === 'reset_workspace') {
      const desktop = await resetDesktopWorkspace(auth.ctx.user.email, {
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_DESKTOP_WORKSPACE_RESET',
        resourceType: 'kali_desktop',
        resourceId: desktop.display,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ desktop });
    }

    if (action === 'resize') {
      const resolution = String(body?.resolution || '').trim();
      if (!resolution) {
        return NextResponse.json({ error: 'resolution is required (e.g. 1280x800)' }, { status: 400 });
      }
      const desktop = await resizeDesktop({ resolution, actor: auth.ctx.user.email });
      return NextResponse.json({ desktop });
    }

    if (action === 'ws_ticket') {
      if (!currentStatus.vncRunning) {
        return NextResponse.json(
          { error: 'Kali Desktop is not running. Start the desktop session before opening a VNC WebSocket stream.' },
          { status: 409 }
        );
      }
      const issued = issueDesktopWsTicket({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        userRole: auth.ctx.user.role,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        vncPort: currentStatus.vncPort,
        display: currentStatus.display,
        ttlSeconds: 60,
      });
      return NextResponse.json({
        ticket: issued.ticket,
        expiresAt: issued.expiresAt,
        wsPath: `/api/kali/desktop/ws?ticket=${encodeURIComponent(issued.ticket)}`,
        display: currentStatus.display,
        resolution: currentStatus.resolution,
      });
    }

    if (action === 'clipboard_get') {
      const text = await getDesktopClipboard();
      return NextResponse.json({ text });
    }

    if (action === 'clipboard_set') {
      const text = String(body?.text ?? '');
      const result = await setDesktopClipboard(text);
      return NextResponse.json(result);
    }

    if (action === 'send_key') {
      const res = await sendDesktopInput({
        key: typeof body?.key === 'string' ? body.key : undefined,
        text: typeof body?.text === 'string' ? body.text : undefined,
      });
      return NextResponse.json(res);
    }

    if (action === 'launch_app') {
      const appId = String(body?.appId || '').trim();
      if (!appId) {
        return NextResponse.json({ error: 'appId is required' }, { status: 400 });
      }
      const launched = await launchDesktopApp({
        appId,
        engagementId: explicitEngagementId || activeSession?.engagement_id,
        actor: auth.ctx.user.email,
      });
      return NextResponse.json(launched);
    }

    if (action === 'install_app') {
      const packageName = String(body?.packageName || '').trim();
      if (!packageName) {
        return NextResponse.json({ error: 'packageName is required' }, { status: 400 });
      }
      const installResult = await installDesktopAppPackage(packageName, auth.ctx.user.email);
      const apps = await listDesktopApps();
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_DESKTOP_APP_INSTALLED',
        resourceType: 'kali_desktop',
        resourceId: packageName,
        details: { ok: installResult.ok, exitCode: installResult.exitCode },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ installResult, apps });
    }

    return NextResponse.json({ error: 'Unsupported Kali Desktop action' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Kali Desktop operation failed', 'kali_desktop_post_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
