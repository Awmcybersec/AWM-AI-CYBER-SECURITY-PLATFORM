import { executeAndRecordHttp } from './http-client';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  unregisterScanAbortController,
  updateEngineHealth,
  updateScanProgress,
} from '@/lib/platform/jobs';
import { validateExecutionScope } from '@/lib/security/scope';

export async function runAuthAccessAssessment(params: {
  protectedAdminUrl: string;
  lowPrivilegeToken: string;
  highPrivilegeToken?: string;
  sessionCheckUrl?: string;
  assetId?: string | null;
  approvalId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  lowPrivStatus: number;
  unauthStatus: number;
  highPrivStatus: number | null;
  privilegeBypassDetected: boolean;
}> {
  if (!/^https?:\/\//i.test(params.protectedAdminUrl)) {
    throw new Error('Auth & Access protectedAdminUrl must be an absolute HTTP or HTTPS URL.');
  }
  if (!params.lowPrivilegeToken.trim()) {
    throw new Error('A lowPrivilegeToken is required for the authorization boundary comparison.');
  }
  const scope = validateExecutionScope({
    target: params.protectedAdminUrl,
    engineId: 'auth_access',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: params.organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Auth & Access studio requires authorized scope and Human Approval');
  }

  const effOrgId =
    params.organizationId ||
    (scope.asset as { organization_id?: string | null } | undefined)?.organization_id ||
    'org-default-enterprise';
  const effDeptId =
    params.departmentId !== undefined
      ? params.departmentId
      : (scope.asset as { department_id?: string | null } | undefined)?.department_id ?? null;

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'auth_access',
    engineName: 'AWM Authentication & Access Control',
    mode: 'active',
    targetSummary: params.protectedAdminUrl,
    config: { hasHighPrivToken: Boolean(params.highPrivilegeToken) },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);

  try {
    // 1. Unauthenticated request
    const unauthEx = await executeAndRecordHttp({
      url: params.protectedAdminUrl,
      method: 'GET',
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      scanId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    updateScanProgress(scanId, 35);

    // 2. Low-privilege authorized test token
    const lowEx = await executeAndRecordHttp({
      url: params.protectedAdminUrl,
      method: 'GET',
      headers: { Authorization: `Bearer ${params.lowPrivilegeToken}` },
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      scanId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    updateScanProgress(scanId, 70);

    // 3. Optional high-privilege baseline
    let highPrivStatus: number | null = null;
    if (params.highPrivilegeToken) {
      const highEx = await executeAndRecordHttp({
        url: params.protectedAdminUrl,
        method: 'GET',
        headers: { Authorization: `Bearer ${params.highPrivilegeToken}` },
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        scanId,
        signal: controller.signal,
        allowLocalFixture: scope.isLocalFixture,
      });
      highPrivStatus = highEx.statusCode;
    }

    const privilegeBypassDetected = lowEx.statusCode >= 200 && lowEx.statusCode < 300;
    const unauthBypassDetected = unauthEx.statusCode >= 200 && unauthEx.statusCode < 300;

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'auth_access',
      evidenceType: 'rbac_boundary_matrix',
      title: `Access Control Matrix for ${params.protectedAdminUrl}`,
      content: {
        unauthStatus: unauthEx.statusCode,
        lowPrivStatus: lowEx.statusCode,
        highPrivStatus,
        lowPrivBodyExcerpt: lowEx.responseBody.slice(0, 400),
      },
      rawExcerpt: `Unauthenticated: ${unauthEx.statusCode} | Low-Priv Token: ${lowEx.statusCode} | High-Priv Token: ${highPrivStatus ?? 'N/A'}`,
    });

    if (unauthBypassDetected || privilegeBypassDetected) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'auth_access',
        title: unauthBypassDetected
          ? 'Missing Authentication on Privileged Endpoint'
          : 'Broken Function-Level Authorization (Low-Privilege Role Bypass)',
        category: 'Access Control',
        severity: 'critical',
        confidence: 'confirmed',
        affectedComponent: params.protectedAdminUrl,
        detectionMethod: 'Role-Based Authorization Boundary Comparison',
        evidenceId: evId,
        verificationInstructions: `Send GET ${params.protectedAdminUrl} with low-privilege Bearer token and verify HTTP ${lowEx.statusCode}.`,
        remediationGuidance: 'Enforce strict server-side role/RBAC guards before executing privileged handlers.',
      });
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'auth_access',
      status: 'OPERATIONAL',
      lastTestStatus: `RBAC boundary test complete (lowPriv=${lowEx.statusCode}, bypass=${privilegeBypassDetected})`,
    });

    return {
      scanId,
      lowPrivStatus: lowEx.statusCode,
      unauthStatus: unauthEx.statusCode,
      highPrivStatus,
      privilegeBypassDetected,
    };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'Auth/Access test failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
