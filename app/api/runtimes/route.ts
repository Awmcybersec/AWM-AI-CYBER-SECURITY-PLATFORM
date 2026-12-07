import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { registerLocalAgentRuntime, rotateAgentPairingToken } from '@/lib/runtime/agent-hub';
import { checkCloudKaliHealth } from '@/lib/runtime/cloud-kali';
import { getDesktopStatus } from '@/lib/runtime/kali-desktop';
import {
  installKaliCategory,
  installOrUpdateKaliPackage,
  refreshManagedKaliRuntime,
  removeKaliPackage,
  restartManagedKaliRuntime,
  setKaliPackagePolicy,
  startManagedKaliRuntime,
  stopManagedKaliRuntime,
} from '@/lib/runtime/kali-managed';
import { getLocalSystemInfo } from '@/lib/runtime/local-executor';
import { listRuntimesWithStatus } from '@/lib/runtime/manager';
import {
  getHostResourceTelemetry,
  getRuntimeResourcePolicies,
  updateRuntimeResourcePolicy,
} from '@/lib/runtime/resources';
import { toSafePublicError } from '@/lib/security/errors';
import {
  canAccessTenantResource,
  filterTenantRows,
  getEngineErrorStatus,
  getTenantScope,
  isPlatformSuperAdmin,
} from '@/lib/tenant/rbac';
import type { KaliInstallPolicy } from '@/lib/types';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const probeParam = searchParams.get('probe');
  const probeLive = probeParam === 'true' || probeParam === '1';
  const checkUpdatesParam = searchParams.get('checkUpdates');
  const checkUpdates = checkUpdatesParam === 'true' || checkUpdatesParam === '1';

  try {
    const [rawRuntimes, cloudHealth, kaliRes, desktopStatus] = await Promise.all([
      listRuntimesWithStatus({ probeLive }),
      checkCloudKaliHealth(),
      refreshManagedKaliRuntime({ checkUpdates }),
      getDesktopStatus(),
    ]);
    const runtimes = filterTenantRows(auth.ctx.user, rawRuntimes, { allowPlatformBaseline: true });
    const localSystem = getLocalSystemInfo();
    const hostResources = getHostResourceTelemetry();
    const resourcePolicies = getRuntimeResourcePolicies();
    return NextResponse.json({
      runtimes,
      localSystem,
      cloudHealth: {
        configured: cloudHealth.configured,
        reachable: cloudHealth.deployed,
        status: cloudHealth.status,
        baseUrl: cloudHealth.endpointUrl,
        detail: cloudHealth.message,
        tools: cloudHealth.tools,
      },
      kaliTelemetry: kaliRes.telemetry,
      kaliPackages: kaliRes.packages,
      desktopStatus,
      hostResources,
      resourcePolicies,
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to inspect execution runtimes', 'runtimes_list_error') },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => null);
  const action = String(body?.action || '');

  // Lifecycle, package installation, & resource policies strictly require Admin
  const isKaliAdminAction = [
    'kali_start',
    'kali_stop',
    'kali_restart',
    'kali_install_tool',
    'kali_remove_tool',
    'kali_install_category',
    'kali_set_package_policy',
    'update_resource_policy',
  ].includes(action);
  const auth = requireAuth(req, isKaliAdminAction ? 'admin' : 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);

  if (isKaliAdminAction && !isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json(
      { error: 'Platform host protection: only Platform Super Admin may manage shared host Kali lifecycle, packages, or resource policies.' },
      { status: 403 }
    );
  }

  try {
    if (action === 'kali_start') {
      const kali = await startManagedKaliRuntime(auth.ctx.user.email);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_RUNTIME_STARTED',
        resourceType: 'execution_runtime',
        resourceId: 'runtime-awm-kali',
        details: { status: kali.status },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ kali, kaliTelemetry: kali.telemetry, kaliPackages: kali.packages });
    }

    if (action === 'kali_stop') {
      const kali = await stopManagedKaliRuntime(auth.ctx.user.email);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_RUNTIME_STOPPED',
        resourceType: 'execution_runtime',
        resourceId: 'runtime-awm-kali',
        details: { status: kali.status },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ kali, kaliTelemetry: kali.telemetry, kaliPackages: kali.packages });
    }

    if (action === 'kali_restart') {
      const kali = await restartManagedKaliRuntime(auth.ctx.user.email);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_RUNTIME_RESTARTED',
        resourceType: 'execution_runtime',
        resourceId: 'runtime-awm-kali',
        details: { status: kali.status },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ kali, kaliTelemetry: kali.telemetry, kaliPackages: kali.packages });
    }

    if (action === 'kali_install_tool') {
      const packageName = String(body?.packageName || '').trim();
      const mode = body?.upgrade === true ? 'upgrade' : 'install';
      if (!packageName) {
        return NextResponse.json({ error: 'packageName is required' }, { status: 400 });
      }
      const installResult = await installOrUpdateKaliPackage(packageName, auth.ctx.user.email, mode);
      const kali = await refreshManagedKaliRuntime();
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: mode === 'upgrade' ? 'KALI_TOOL_UPGRADED' : 'KALI_TOOL_INSTALLED',
        resourceType: 'execution_runtime',
        resourceId: 'runtime-awm-kali',
        details: { packageName, mode, ok: installResult.ok, exitCode: installResult.exitCode },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({
        installResult,
        kali,
        kaliTelemetry: kali.telemetry,
        kaliPackages: kali.packages,
      });
    }

    if (action === 'kali_remove_tool') {
      const packageName = String(body?.packageName || '').trim();
      if (!packageName) {
        return NextResponse.json({ error: 'packageName is required' }, { status: 400 });
      }
      const removeResult = await removeKaliPackage(packageName, auth.ctx.user.email);
      const kali = await refreshManagedKaliRuntime();
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_TOOL_REMOVED',
        resourceType: 'execution_runtime',
        resourceId: 'runtime-awm-kali',
        details: { packageName, ok: removeResult.ok, exitCode: removeResult.exitCode },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({
        removeResult,
        kali,
        kaliTelemetry: kali.telemetry,
        kaliPackages: kali.packages,
      });
    }

    if (action === 'kali_install_category') {
      const category = String(body?.category || '').trim();
      if (!category) {
        return NextResponse.json({ error: 'category is required' }, { status: 400 });
      }
      const categoryResult = await installKaliCategory(category, auth.ctx.user.email);
      const kali = await refreshManagedKaliRuntime();
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_CATEGORY_INSTALLED',
        resourceType: 'execution_runtime',
        resourceId: 'runtime-awm-kali',
        details: {
          category,
          installedPackages: categoryResult.installedPackages,
          ok: categoryResult.ok,
          exitCode: categoryResult.exitCode,
        },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({
        categoryResult,
        kali,
        kaliTelemetry: kali.telemetry,
        kaliPackages: kali.packages,
      });
    }

    if (action === 'kali_set_package_policy') {
      const rawPolicy = String(body?.policy || '').trim();
      if (rawPolicy !== 'on_demand' && rawPolicy !== 'auto_core') {
        return NextResponse.json({ error: 'policy must be on_demand or auto_core' }, { status: 400 });
      }
      const policy: KaliInstallPolicy = rawPolicy;
      const manifest = setKaliPackagePolicy(policy);
      const kali = await refreshManagedKaliRuntime();
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_PACKAGE_POLICY_UPDATED',
        resourceType: 'execution_runtime',
        resourceId: 'runtime-awm-kali',
        details: { policy: manifest.policy },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({
        manifest,
        kali,
        kaliTelemetry: kali.telemetry,
        kaliPackages: kali.packages,
      });
    }

    if (action === 'update_resource_policy') {
      const runtimeId = String(body?.runtimeId || 'runtime-awm-kali').trim();
      const policy = updateRuntimeResourcePolicy({
        runtimeId,
        maxRamMb: body?.maxRamMb === null || body?.maxRamMb === '' ? null : Number(body?.maxRamMb),
        maxCpuPercent:
          body?.maxCpuPercent === null || body?.maxCpuPercent === '' ? null : Number(body?.maxCpuPercent),
        maxDiskMb: body?.maxDiskMb === null || body?.maxDiskMb === '' ? null : Number(body?.maxDiskMb),
        desktopResolution: String(body?.desktopResolution || '1280x800'),
        autoRecover: body?.autoRecover !== false,
        updatedBy: auth.ctx.user.email,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'RUNTIME_RESOURCE_POLICY_UPDATED',
        resourceType: 'execution_runtime',
        resourceId: runtimeId,
        details: policy,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ policy, resourcePolicies: getRuntimeResourcePolicies() });
    }

    if (action === 'register_agent') {
      const name = String(body?.name || '').trim();
      if (name.length < 2) {
        return NextResponse.json({ error: 'Runtime name must be at least 2 characters.' }, { status: 400 });
      }
      const res = registerLocalAgentRuntime({
        name,
        createdBy: auth.ctx.user.email,
        organizationId: scope.organizationId,
      });
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'RUNTIME_AGENT_REGISTERED',
        resourceType: 'execution_runtime',
        resourceId: res.runtime.id,
        details: { name },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(res, { status: 201 });
    }

    if (action === 'rotate_token') {
      const runtimeId = String(body?.runtimeId || '');
      const db = getDb();
      const row = db
        .prepare("SELECT id, organization_id FROM execution_runtimes WHERE id = ? AND runtime_type = 'local_agent'")
        .get(runtimeId) as { id: string; organization_id?: string } | undefined;
      if (!row) {
        return NextResponse.json({ error: 'Local workstation agent runtime not found' }, { status: 404 });
      }
      if (row.organization_id === 'platform' && !isPlatformSuperAdmin(auth.ctx.user)) {
        return NextResponse.json({ error: 'Platform agent runtimes require Super Admin.' }, { status: 403 });
      }
      const access = canAccessTenantResource(auth.ctx.user, {
        organization_id: row.organization_id || 'org-legacy-unassigned',
      });
      if (!access.allowed) {
        return NextResponse.json({ error: access.reason }, { status: 403 });
      }
      const res = rotateAgentPairingToken(runtimeId);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'RUNTIME_AGENT_TOKEN_ROTATED',
        resourceType: 'execution_runtime',
        resourceId: runtimeId,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json(res);
    }

    if (action === 'check_cloud_kali') {
      const health = await checkCloudKaliHealth();
      return NextResponse.json({ health });
    }

    if (action === 'probe_local') {
      const checkUpdates = body?.checkUpdates === true;
      const [rawRuntimes, cloudHealth, kaliRes, desktopStatus] = await Promise.all([
        listRuntimesWithStatus({ probeLive: true }),
        checkCloudKaliHealth(),
        refreshManagedKaliRuntime({ checkUpdates }),
        getDesktopStatus(),
      ]);
      const runtimes = filterTenantRows(auth.ctx.user, rawRuntimes, { allowPlatformBaseline: true });
      return NextResponse.json({
        runtimes,
        localSystem: getLocalSystemInfo(),
        cloudHealth: {
          configured: cloudHealth.configured,
          reachable: cloudHealth.deployed,
          status: cloudHealth.status,
          baseUrl: cloudHealth.endpointUrl,
          detail: cloudHealth.message,
          tools: cloudHealth.tools,
        },
        kaliTelemetry: kaliRes.telemetry,
        kaliPackages: kaliRes.packages,
        desktopStatus,
        hostResources: getHostResourceTelemetry(),
        resourcePolicies: getRuntimeResourcePolicies(),
      });
    }

    return NextResponse.json({ error: 'Unknown runtime action' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Runtime operation failed', 'runtimes_post_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}

export async function DELETE(req: NextRequest) {
  const auth = requireAuth(req, 'admin');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const id = searchParams.get('id') || searchParams.get('runtimeId') || '';
  if (!id || ['runtime-local-server', 'runtime-awm-kali', 'runtime-cloud-kali'].includes(id)) {
    return NextResponse.json({ error: 'Built-in platform runtimes cannot be deleted.' }, { status: 400 });
  }

  const db = getDb();
  const row = db
    .prepare("SELECT id, organization_id FROM execution_runtimes WHERE id = ? AND runtime_type = 'local_agent'")
    .get(id) as { id: string; organization_id?: string } | undefined;
  if (!row) {
    return NextResponse.json({ error: 'Runtime not found' }, { status: 404 });
  }
  if (row.organization_id === 'platform' && !isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json({ error: 'Only Platform Super Admin may delete platform agent runtimes.' }, { status: 403 });
  }
  const access = canAccessTenantResource(auth.ctx.user, {
    organization_id: row.organization_id || 'org-legacy-unassigned',
  });
  if (!access.allowed) {
    return NextResponse.json({ error: access.reason }, { status: 403 });
  }

  const res = db.prepare("DELETE FROM execution_runtimes WHERE id = ? AND runtime_type = 'local_agent'").run(id);
  writeAuditLog({
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    action: 'RUNTIME_AGENT_DELETED',
    resourceType: 'execution_runtime',
    resourceId: id,
    ipAddress: getClientIp(req),
  });
  return NextResponse.json({ deleted: Number(res.changes || 0) > 0 });
}
