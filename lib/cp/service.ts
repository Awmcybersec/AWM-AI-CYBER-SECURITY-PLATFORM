import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { addNotification, writeAuditLog } from '@/lib/platform/jobs';
import {
  isLocalFixtureUrl,
  validateResolvedAddressSafety,
  validateUrlSafety,
} from '@/lib/security/scope';
import { decryptProviderSecret, encryptProviderSecret } from '@/lib/security/secret-keyring';
import {
  getTelecomKeyStatus,
} from '@/lib/telecom/service';
import {
  canAccessTenantResource,
  filterTenantRows,
  getTenantScope,
  hasPermission,
} from '@/lib/tenant/rbac';
import type {
  AccountCategory,
  CpAiInvestigationRecord,
  CpAlertRecord,
  CpAssetCategory,
  CpConnectorRecord,
  CpConnectorType,
  CpDeploymentMode,
  CpDomainScope,
  CpIncidentLifecycleStage,
  CpIncidentRecord,
  CpMonitoringJobRecord,
  CpOperatingMode,
  CpOsFamily,
  CpProtectedAssetRecord,
  CpProtectionAgentRecord,
  CpProtectionPolicyRecord,
  CpProtectionStatus,
  CpRecoveryPlanRecord,
  CpReportRecord,
  CpResponseActionRecord,
  CpResponseActionType,
  CpTelemetryEventRecord,
  UserRecord,
} from '@/lib/types';
import {
  CP_AI_AGENTS,
  runCpAiProtectionAnalysis,
} from './ai-agents';
import {
  type EngineDetectionFinding,
  evaluateTelemetryWithNativeEngines,
  markCpEngineExecution,
  runApiProtectionCheck,
  runEmailSecurityAnalysis,
  runWebsiteProtectionCheck,
  syncCpEngineCatalog,
} from './engines';

export const CP_CONNECTOR_CATALOG: Array<{
  connectorType: CpConnectorType;
  label: string;
  domain: string;
  capabilities: string[];
  notes: string;
}> = [
  {
    connectorType: 'firewall',
    label: 'Perimeter & Next-Gen Firewall Gateway',
    domain: 'Network & Perimeter',
    capabilities: ['IP block push', 'DNS sinkhole blocklist', 'Rule status sync'],
    notes: 'Requires firewall management HTTPS API endpoint and bearer/API token.',
  },
  {
    connectorType: 'ids_ips',
    label: 'IDS / IPS Sensor Feed',
    domain: 'Network & Perimeter',
    capabilities: ['Suricata/Zeek EVE ingestion', 'Signature match forwarding'],
    notes: 'Connects to IDS/IPS collector API or webhook endpoint.',
  },
  {
    connectorType: 'waf',
    label: 'Web Application Firewall (WAF)',
    domain: 'Web & API',
    capabilities: ['Virtual patching', 'API rate-limit rule deployment'],
    notes: 'External WAF enforcement requires verified WAF control-plane endpoint.',
  },
  {
    connectorType: 'edr_agent',
    label: 'External EDR Platform Orchestrator',
    domain: 'Endpoint Defense',
    capabilities: ['Remote host network isolation', 'Process termination orchestration'],
    notes: 'AWM native awm-protection-agent provides telemetry; hardware host isolation requires EDR/MDM API.',
  },
  {
    connectorType: 'email_gateway',
    label: 'Email Security Gateway / M365 / Workspace',
    domain: 'Email & Collaboration',
    capabilities: ['Message quarantine push', 'Sender block rules'],
    notes: 'Passive SPF/DMARC & phishing analysis runs natively; mailbox mutation requires Email Gateway connector.',
  },
  {
    connectorType: 'identity_provider',
    label: 'Identity Provider (OIDC / Entra / Okta)',
    domain: 'Identity & Access',
    capabilities: ['Global SSO session revocation', 'Account lockout'],
    notes: 'Local AWM sessions revoke directly; external IdP revocation requires connected IdP API.',
  },
  {
    connectorType: 'cloud_aws',
    label: 'AWS Security Posture & GuardDuty Connector',
    domain: 'Cloud Infrastructure',
    capabilities: ['S3 public ACL checks', 'IAM & SecurityGroup posture polling'],
    notes: 'Requires AWS security control-plane proxy or IAM collector endpoint.',
  },
  {
    connectorType: 'cloud_azure',
    label: 'Microsoft Azure Defender Connector',
    domain: 'Cloud Infrastructure',
    capabilities: ['NSG audit', 'KeyVault & storage posture telemetry'],
    notes: 'Requires Azure Defender / Graph relay endpoint.',
  },
  {
    connectorType: 'cloud_gcp',
    label: 'Google Cloud Security Command Connector',
    domain: 'Cloud Infrastructure',
    capabilities: ['VPC firewall audit', 'GKE & Cloud Storage posture'],
    notes: 'Requires GCP Security Command Center relay endpoint.',
  },
  {
    connectorType: 'kubernetes',
    label: 'Kubernetes Admission & Runtime Webhook',
    domain: 'Containers & K8s',
    capabilities: ['Privileged pod admission alerts', 'NetworkPolicy enforcement'],
    notes: 'Requires cluster webhook or runtime agent telemetry.',
  },
  {
    connectorType: 'database_audit',
    label: 'Database Activity Monitoring (DAM) Proxy',
    domain: 'Data & Databases',
    capabilities: ['Slow/anomalous query stream', 'Privileged DDL alerts'],
    notes: 'Requires DB audit log shipper or DAM proxy URL.',
  },
  {
    connectorType: 'dlp',
    label: 'Enterprise Data Loss Prevention Engine',
    domain: 'Data & Databases',
    capabilities: ['Egress content quarantine', 'Endpoint USB/clipboard policy'],
    notes: 'Telemetry secret/PAN scanning runs natively; inline endpoint DLP enforcement requires DLP connector.',
  },
  {
    connectorType: 'backup_vault',
    label: 'Immutable Backup Vault & Snapshot Locker',
    domain: 'Backup & Recovery',
    capabilities: ['WORM/Object-Lock snapshot enforcement', 'Remote archive checksum sync'],
    notes: 'Backup SHA-256 verification & alert checks run natively; cloud vault lock requires connector.',
  },
  {
    connectorType: 'mobile_mdm',
    label: 'Mobile Device Management (Android / iOS MDM)',
    domain: 'Personal & Mobile',
    capabilities: ['Managed app compliance', 'Remote wipe / lock'],
    notes: 'Device safety posture telemetry works natively; remote MDM lock/wipe requires Mobile MDM connector.',
  },
  {
    connectorType: 'ddos_mitigation',
    label: 'Upstream DDoS Scrubbing & Anycast Gateway',
    domain: 'Network & Edge',
    capabilities: ['Scrubbing activation', 'BGP flowspec mitigation trigger'],
    notes: 'Requires upstream scrubbing provider API.',
  },
];

export function ensureCpDefaultsForOrg(organizationId: string, actorEmail = 'system') {
  syncCpEngineCatalog();
  const db = getDb();
  const existing = db
    .prepare('SELECT id FROM cp_protection_policies WHERE organization_id = ? LIMIT 1')
    .get(organizationId) as { id: string } | undefined;
  if (!existing) {
    const now = new Date().toISOString();
    const id = `cppol-default-${crypto.createHash('sha1').update(organizationId).digest('hex').slice(0, 8)}`;
    db.prepare(`
      INSERT OR IGNORE INTO cp_protection_policies (
        id, organization_id, department_id, name, domain_scope, operating_mode,
        auto_respond_low_risk, require_human_approval_high_risk, allowed_actions_json,
        monitoring_interval_sec, heartbeat_timeout_sec, enabled, created_by, created_at, updated_at
      ) VALUES (?, ?, NULL, 'AWM Universal Baseline Protection Policy', 'universal', 'ai_assisted', 1, 1, ?, 300, 180, 1, ?, ?, ?)
    `).run(
      id,
      organizationId,
      JSON.stringify([
        'notify_owner',
        'block_ip',
        'rate_limit_endpoint',
        'dns_sinkhole_blocklist',
        'quarantine_email_rule',
        'revoke_user_session',
        'isolate_host',
        'quarantine_process_notice',
        'waf_virtual_patch',
        'backup_snapshot_lock',
      ]),
      actorEmail,
      now,
      now
    );
  }
}

export function getAuthorizedCpAsset(user: UserRecord, assetId: string): CpProtectedAssetRecord {
  const db = getDb();
  const asset = db.prepare('SELECT * FROM cp_protected_assets WHERE id = ?').get(assetId) as
    | CpProtectedAssetRecord
    | undefined;
  if (!asset) {
    throw new Error('Protected asset not found.');
  }
  const access = canAccessTenantResource(user, {
    organization_id: asset.organization_id,
    department_id: asset.department_id,
  });
  if (!access.allowed) {
    throw new Error(access.reason || 'Access denied.');
  }
  return asset;
}

export function recomputeAssetProtectionStatus(assetId: string): CpProtectionStatus {
  const db = getDb();
  const asset = db.prepare('SELECT * FROM cp_protected_assets WHERE id = ?').get(assetId) as
    | CpProtectedAssetRecord
    | undefined;
  if (!asset) return 'NOT TESTED';

  const openAlerts = db
    .prepare(
      `SELECT severity FROM cp_alerts
       WHERE asset_id = ? AND status IN ('open', 'triaged', 'investigating')`
    )
    .all(assetId) as Array<{ severity: string }>;

  const agent = asset.agent_id
    ? (db
        .prepare('SELECT status FROM cp_protection_agents WHERE id = ?')
        .get(asset.agent_id) as { status: string } | undefined)
    : undefined;

  let nextStatus: CpProtectionStatus = 'NOT TESTED';

  if (agent && agent.status === 'OFFLINE') {
    nextStatus = 'OFFLINE';
  } else if (openAlerts.some((a) => a.severity === 'CRITICAL' || a.severity === 'HIGH')) {
    nextStatus = 'AT RISK';
  } else if (openAlerts.length > 0) {
    nextStatus = 'PARTIALLY PROTECTED';
  } else if (!asset.last_checked_at && !asset.last_heartbeat_at) {
    nextStatus = 'NOT TESTED';
  } else if (agent && agent.status === 'CONNECTED') {
    nextStatus = 'MONITORED';
  } else if (asset.last_checked_at) {
    nextStatus = 'MONITORED';
  }

  db.prepare('UPDATE cp_protected_assets SET protection_status = ?, updated_at = ? WHERE id = ?')
    .run(nextStatus, new Date().toISOString(), assetId);

  return nextStatus;
}

export function listCpWorkspaceData(user: UserRecord) {
  const scope = getTenantScope(user);
  ensureCpDefaultsForOrg(scope.organizationId, user.email);

  const db = getDb();
  const assets = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_protected_assets ORDER BY updated_at DESC LIMIT 200')
      .all() as unknown as CpProtectedAssetRecord[]
  );
  const agents = filterTenantRows(
    user,
    db
      .prepare(
        `SELECT id, organization_id, department_id, asset_id, hostname, os_family, os_version, agent_version,
                capabilities_json, telemetry_summary_json, heartbeat_interval_sec, status, last_heartbeat_at,
                last_ip, enrolled_by, created_at, updated_at
         FROM cp_protection_agents ORDER BY updated_at DESC LIMIT 200`
      )
      .all() as unknown as CpProtectionAgentRecord[]
  );
  const connectors = filterTenantRows(
    user,
    db
      .prepare(
        `SELECT id, organization_id, department_id, connector_type, name, endpoint_url, auth_scheme,
                has_credentials, status, capabilities_json, last_checked_at, last_error, created_by, created_at, updated_at
         FROM cp_connectors ORDER BY updated_at DESC`
      )
      .all() as unknown as CpConnectorRecord[]
  );
  const policies = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_protection_policies ORDER BY updated_at DESC LIMIT 50')
      .all() as unknown as CpProtectionPolicyRecord[]
  );
  const monitoringJobs = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_monitoring_jobs ORDER BY updated_at DESC LIMIT 150')
      .all() as unknown as CpMonitoringJobRecord[]
  );
  const telemetryEvents = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_telemetry_events ORDER BY observed_at DESC LIMIT 150')
      .all() as unknown as CpTelemetryEventRecord[]
  );
  const alerts = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_alerts ORDER BY created_at DESC LIMIT 200')
      .all() as unknown as CpAlertRecord[]
  );
  const incidents = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_incidents ORDER BY updated_at DESC LIMIT 100')
      .all() as unknown as CpIncidentRecord[]
  );
  const responseActions = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_response_actions ORDER BY created_at DESC LIMIT 150')
      .all() as unknown as CpResponseActionRecord[]
  );
  const recoveryPlans = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_recovery_plans ORDER BY updated_at DESC LIMIT 100')
      .all() as unknown as CpRecoveryPlanRecord[]
  );
  const aiInvestigations = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_ai_investigations ORDER BY created_at DESC LIMIT 100')
      .all() as unknown as CpAiInvestigationRecord[]
  );
  const reports = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM cp_reports ORDER BY created_at DESC LIMIT 60')
      .all() as unknown as CpReportRecord[]
  );
  const engines = syncCpEngineCatalog();

  const connectorMatrix = CP_CONNECTOR_CATALOG.map((spec) => {
    const matched = connectors.find((c) => c.connector_type === spec.connectorType);
    return {
      ...spec,
      id: matched?.id || null,
      status: matched?.status || 'NOT CONFIGURED',
      endpointUrl: matched?.endpoint_url || null,
      hasCredentials: Boolean(matched?.has_credentials),
      lastCheckedAt: matched?.last_checked_at || null,
      lastError: matched?.last_error || null,
    };
  });

  const monitoringGaps: Array<{ resource: string; severity: string; issue: string }> = [];
  for (const a of assets) {
    if (a.protection_status === 'NOT TESTED') {
      monitoringGaps.push({
        resource: a.name,
        severity: 'MEDIUM',
        issue: 'Asset registered but never checked or connected to an active telemetry stream.',
      });
    } else if (a.protection_status === 'OFFLINE') {
      monitoringGaps.push({
        resource: a.name,
        severity: 'HIGH',
        issue: 'Endpoint agent missed scheduled heartbeats and is marked OFFLINE.',
      });
    }
    const lims = JSON.parse(a.limitations_json || '[]') as string[];
    for (const l of lims) {
      monitoringGaps.push({ resource: a.name, severity: 'INFO', issue: l });
    }
  }
  const disconnectedCount = connectorMatrix.filter((c) => c.status !== 'CONNECTED').length;
  if (disconnectedCount > 0) {
    monitoringGaps.push({
      resource: 'External Security Integrations',
      severity: 'INFO',
      issue: `${disconnectedCount} of ${connectorMatrix.length} external enforcement connectors are NOT CONFIGURED; external containment defaults to blocked_no_connector.`,
    });
  }
  const hasGemini = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');
  if (!hasGemini) {
    monitoringGaps.push({
      resource: 'AI Protection Agents (Gemini)',
      severity: 'INFO',
      issue: 'GEMINI_API_KEY is not configured; 15 AI agents honestly report UNAVAILABLE while 26 native engines remain fully operational.',
    });
  }

  const blockedKey = `cp_blocked_entities:${scope.organizationId}`;
  const blockedSetting = db.prepare('SELECT value_json FROM platform_settings WHERE key = ?').get(blockedKey) as
    | { value_json: string }
    | undefined;
  const blockedEntities = blockedSetting ? (JSON.parse(blockedSetting.value_json) as Array<Record<string, string>>) : [];

  return {
    scope,
    summary: {
      totalAssets: assets.length,
      protectedCount: assets.filter((a) => a.protection_status === 'PROTECTED').length,
      monitoredCount: assets.filter((a) => a.protection_status === 'MONITORED' || a.protection_status === 'CONNECTED').length,
      partiallyProtectedCount: assets.filter((a) => a.protection_status === 'PARTIALLY PROTECTED').length,
      atRiskCount: assets.filter((a) => a.protection_status === 'AT RISK').length,
      offlineCount: assets.filter((a) => a.protection_status === 'OFFLINE').length,
      notTestedCount: assets.filter((a) => a.protection_status === 'NOT TESTED' || a.protection_status === 'NOT CONFIGURED').length,
      openCriticalHighAlerts: alerts.filter(
        (al) => (al.severity === 'CRITICAL' || al.severity === 'HIGH') && (al.status === 'open' || al.status === 'triaged' || al.status === 'investigating')
      ).length,
      openIncidents: incidents.filter((i) => i.lifecycle_stage !== 'CLOSED' && i.lifecycle_stage !== 'FALSE_POSITIVE').length,
      pendingApprovals: responseActions.filter((r) => r.approval_status === 'pending_approval').length,
      connectedAgents: agents.filter((ag) => ag.status === 'CONNECTED').length,
      geminiConfigured: hasGemini,
    },
    assets,
    agents,
    connectors,
    connectorMatrix,
    policies,
    engines,
    aiAgents: CP_AI_AGENTS,
    monitoringJobs,
    telemetryEvents,
    alerts,
    incidents,
    responseActions,
    recoveryPlans,
    aiInvestigations,
    reports,
    monitoringGaps,
    blockedEntities,
    daemonStatus: {
      initialized: Boolean(globalThis.__awmCpMonitorInitialized),
      running: Boolean(globalThis.__awmCpMonitorTickRunning),
      startedAt: globalThis.__awmCpMonitorStats?.startedAt || null,
      intervalMs: globalThis.__awmCpMonitorStats?.intervalMs || 45_000,
      tickCount: globalThis.__awmCpMonitorStats?.tickCount || 0,
      lastTickAt: globalThis.__awmCpMonitorStats?.lastTickAt || null,
      lastResult: globalThis.__awmCpMonitorStats?.lastResult || null,
    },
  };
}

export async function registerCpAsset(
  user: UserRecord,
  input: {
    domainScope: CpDomainScope;
    assetCategory: CpAssetCategory;
    osFamily?: CpOsFamily;
    name: string;
    targetValue: string;
    environment?: string;
    deploymentMode?: CpDeploymentMode;
    operatingMode?: CpOperatingMode;
    ownerConfirmedAuth: boolean;
    monitorIntervalSec?: number;
    departmentId?: string | null;
  }
): Promise<{ asset: CpProtectedAssetRecord; monitoringJob: CpMonitoringJobRecord | null }> {
  if (!hasPermission(user, 'manage_assets') && !hasPermission(user, 'use_module')) {
    throw new Error('Access denied: missing permission to register protected assets.');
  }
  if (!input.ownerConfirmedAuth) {
    throw new Error('Explicit owner/admin authorization confirmation is mandatory before monitoring or protecting an asset.');
  }

  const target = input.targetValue.trim();
  const allowLocal = input.environment === 'local_fixture' || isLocalFixtureUrl(target);
  if (input.assetCategory === 'website' || input.assetCategory === 'api' || input.assetCategory === 'personal_browser_dns') {
    const safety = validateUrlSafety(target);
    if (!safety.valid) throw new Error(safety.error || 'Invalid URL target.');
    const resolved = await validateResolvedAddressSafety(target, { allowLocalFixture: allowLocal });
    if (!resolved.safe) throw new Error(resolved.error || 'Target blocked by SSRF policy.');
  }

  const scope = getTenantScope(user);
  const deptId = input.departmentId !== undefined ? input.departmentId : scope.departmentId;
  const db = getDb();
  const id = `cpasset-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const interval = Math.max(30, Math.min(86400, Number(input.monitorIntervalSec || 300)));

  const limitations: string[] = [];
  if (input.osFamily === 'android' || input.osFamily === 'ios' || input.assetCategory === 'personal_device') {
    limitations.push('Mobile OS posture relies on uploaded telemetry snapshots or connected Mobile MDM.');
  }
  if (input.assetCategory === 'cloud_infra' || input.assetCategory === 'container_k8s') {
    limitations.push('Live cloud/cluster state changes require an authenticated Cloud/K8s connector.');
  }

  db.prepare(`
    INSERT INTO cp_protected_assets (
      id, organization_id, department_id, domain_scope, asset_category, os_family,
      name, target_value, environment, deployment_mode, operating_mode, owner_confirmed_auth,
      protection_status, agent_id, monitor_interval_sec, baseline_sha256, baseline_json,
      dependencies_json, limitations_json, last_checked_at, last_heartbeat_at, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'NOT TESTED', NULL, ?, NULL, '{}', '[]', ?, NULL, NULL, ?, ?, ?)
  `).run(
    id,
    scope.organizationId,
    deptId ?? null,
    input.domainScope,
    input.assetCategory,
    input.osFamily || 'none',
    input.name.trim(),
    target,
    input.environment || (input.domainScope === 'personal' ? 'personal' : 'production'),
    input.deploymentMode || 'hybrid',
    input.operatingMode || 'ai_assisted',
    interval,
    JSON.stringify(limitations),
    user.email,
    now,
    now
  );

  let monitoringJob: CpMonitoringJobRecord | null = null;
  const jobType: CpMonitoringJobRecord['job_type'] | null =
    input.assetCategory === 'website'
      ? 'continuous_web_check'
      : input.assetCategory === 'api'
        ? 'continuous_api_check'
        : input.assetCategory === 'personal_email' || input.assetCategory === 'org_email' || input.assetCategory === 'personal_browser_dns'
          ? 'continuous_dns_email'
          : input.assetCategory === 'endpoint_workstation' ||
              input.assetCategory === 'physical_server' ||
              input.assetCategory === 'virtual_machine' ||
              input.assetCategory === 'operating_system'
            ? 'agent_heartbeat_watch'
            : null;

  if (jobType) {
    const jobId = `cpjob-${crypto.randomUUID().slice(0, 12)}`;
    const nextRun = new Date(Date.now() + interval * 1000).toISOString();
    db.prepare(`
      INSERT INTO cp_monitoring_jobs (
        id, organization_id, department_id, asset_id, job_type, schedule_interval_sec,
        status, last_run_at, next_run_at, run_count, last_summary, last_error,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'scheduled', NULL, ?, 0, 'Awaiting initial check', NULL, ?, ?, ?)
    `).run(jobId, scope.organizationId, deptId ?? null, id, jobType, interval, nextRun, user.email, now, now);
    monitoringJob = db.prepare('SELECT * FROM cp_monitoring_jobs WHERE id = ?').get(jobId) as CpMonitoringJobRecord;
  }

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: scope.organizationId,
    departmentId: deptId ?? null,
    action: 'CP_ASSET_REGISTERED',
    resourceType: 'cp_protected_asset',
    resourceId: id,
    details: { domainScope: input.domainScope, assetCategory: input.assetCategory, target },
  });

  const asset = db.prepare('SELECT * FROM cp_protected_assets WHERE id = ?').get(id) as CpProtectedAssetRecord;
  return { asset, monitoringJob };
}

export function recordCpTelemetryAndAlerts(params: {
  organizationId: string;
  departmentId?: string | null;
  assetId?: string | null;
  agentId?: string | null;
  engineId?: string | null;
  sourceType: string;
  eventCategory: string;
  severity: CpTelemetryEventRecord['severity'];
  summary: string;
  payload: Record<string, unknown>;
  findings: EngineDetectionFinding[];
  isSyntheticFixture?: boolean;
}): {
  event: CpTelemetryEventRecord;
  alerts: CpAlertRecord[];
} {
  const db = getDb();
  const now = new Date().toISOString();
  const eventId = `cpevt-${crypto.randomUUID().slice(0, 12)}`;
  const rawPayloadJson = JSON.stringify(params.payload || {});
  const evidenceSha256 = crypto.createHash('sha256').update(rawPayloadJson).digest('hex');

  let socEventId: string | null = null;
  try {
    socEventId = `socevt-cp-${crypto.randomUUID().slice(0, 10)}`;
    const sevLower = params.severity.toLowerCase() === 'info' ? 'info' : (params.severity.toLowerCase() as 'critical' | 'high' | 'medium' | 'low');
    db.prepare(`
      INSERT INTO soc_events (
        id, organization_id, department_id, collector_id, engagement_id, asset_id,
        source_type, event_format, raw_log, raw_hash_sha256, timestamp, severity,
        host, user_name, src_ip, dst_ip, dst_port, domain, url, process_name,
        command_line, parent_process, action, outcome, category, mitre_tactic,
        mitre_technique, ioc_matches_json, normalized_json, is_test_data,
        retention_expires_at, ingested_at
      ) VALUES (?, ?, ?, 'collector-api-default', NULL, NULL, 'application', 'awm_cp_bridge', ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?, NULL, 'observed', 'recorded', ?, NULL, NULL, '[]', ?, ?, ?, ?)
    `).run(
      socEventId,
      params.organizationId,
      params.departmentId ?? null,
      rawPayloadJson.slice(0, 8000),
      evidenceSha256,
      now,
      sevLower,
      String(params.payload.hostname || params.payload.host || ''),
      String(params.payload.user_name || params.payload.user || ''),
      String(params.payload.src_ip || ''),
      String(params.payload.process_name || ''),
      String(params.payload.command_line || ''),
      params.eventCategory,
      JSON.stringify({ cpAssetId: params.assetId || null, cpEngineId: params.engineId || null }),
      params.isSyntheticFixture ? 1 : 0,
      new Date(Date.now() + 90 * 86400_000).toISOString(),
      now
    );
  } catch {
    socEventId = null;
  }

  db.prepare(`
    INSERT INTO cp_telemetry_events (
      id, organization_id, department_id, asset_id, agent_id, engine_id,
      source_type, event_category, severity, summary, raw_payload_json,
      normalized_json, evidence_sha256, soc_event_id, is_synthetic_fixture,
      observed_at, ingested_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    eventId,
    params.organizationId,
    params.departmentId ?? null,
    params.assetId ?? null,
    params.agentId ?? null,
    params.engineId ?? null,
    params.sourceType,
    params.eventCategory,
    params.severity,
    params.summary,
    rawPayloadJson,
    JSON.stringify({ sourceType: params.sourceType, eventCategory: params.eventCategory }),
    evidenceSha256,
    socEventId,
    params.isSyntheticFixture ? 1 : 0,
    now,
    now
  );

  markCpEngineExecution({ engineId: 'cp_forensic_evidence_sealer', executionStatus: 'COMPLETED' });

  const createdAlerts: CpAlertRecord[] = [];
  for (const f of params.findings) {
    const alertId = `cpalrt-${crypto.randomUUID().slice(0, 12)}`;
    let socAlertId: string | null = null;
    try {
      socAlertId = `socalrt-cp-${crypto.randomUUID().slice(0, 10)}`;
      const sevLower = f.severity.toLowerCase() === 'info' ? 'info' : (f.severity.toLowerCase() as 'critical' | 'high' | 'medium' | 'low');
      const tier = f.classification === 'confirmed_malicious' ? 'confirmed' : f.classification === 'suspicious' ? 'suspicious_indicator' : 'unverified_hypothesis';
      db.prepare(`
        INSERT INTO soc_alerts (
          id, organization_id, department_id, rule_id, collector_id, asset_id,
          title, description, severity, confidence, verification_tier, status,
          mitre_tactic, mitre_technique, host, user_name, src_ip, event_ids_json,
          linked_finding_ids_json, ioc_ids_json, incident_id, assigned_to,
          ai_triage_json, created_at, updated_at
        ) VALUES (?, ?, ?, NULL, 'collector-api-default', NULL, ?, ?, ?, 'firm', ?, 'new', ?, ?, ?, ?, ?, ?, '[]', '[]', NULL, NULL, '{}', ?, ?)
      `).run(
        socAlertId,
        params.organizationId,
        params.departmentId ?? null,
        f.title,
        f.description,
        sevLower,
        tier,
        f.mitreTactic || null,
        f.mitreTechnique || null,
        String(params.payload.hostname || ''),
        String(params.payload.user_name || ''),
        String(params.payload.src_ip || ''),
        socEventId ? JSON.stringify([socEventId]) : '[]',
        now,
        now
      );
    } catch {
      socAlertId = null;
    }

    db.prepare(`
      INSERT INTO cp_alerts (
        id, organization_id, department_id, asset_id, engine_id, event_id, soc_alert_id,
        title, description, severity, classification, status, mitre_tactic, mitre_technique,
        evidence_json, recommended_action, incident_id, assigned_to, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, NULL, NULL, ?, ?)
    `).run(
      alertId,
      params.organizationId,
      params.departmentId ?? null,
      params.assetId ?? null,
      f.engineId,
      eventId,
      socAlertId,
      f.title,
      f.description,
      f.severity,
      f.classification,
      f.mitreTactic || null,
      f.mitreTechnique || null,
      JSON.stringify(f.evidence),
      f.recommendedAction,
      now,
      now
    );

    createdAlerts.push(db.prepare('SELECT * FROM cp_alerts WHERE id = ?').get(alertId) as CpAlertRecord);

    if (f.severity === 'CRITICAL' || f.severity === 'HIGH') {
      addNotification({
        title: `Cyber Protection ${f.severity}: ${f.title}`,
        message: f.description.slice(0, 180),
        severity: f.severity === 'CRITICAL' ? 'critical' : 'high',
        linkView: 'cyber_protection',
        organizationId: params.organizationId,
        departmentId: params.departmentId ?? null,
      });
    }
  }

  const event = db.prepare('SELECT * FROM cp_telemetry_events WHERE id = ?').get(eventId) as CpTelemetryEventRecord;
  return { event, alerts: createdAlerts };
}

export async function runAssetProtectionCheck(user: UserRecord, assetId: string) {
  if (!hasPermission(user, 'use_module') && !hasPermission(user, 'execute_investigation')) {
    throw new Error('Access denied: missing use_module permission.');
  }
  const asset = getAuthorizedCpAsset(user, assetId);
  const db = getDb();
  const now = new Date().toISOString();
  const prevBaseline = asset.baseline_json ? JSON.parse(asset.baseline_json) : {};

  let checkSummary = '';
  let findings: EngineDetectionFinding[] = [];
  let nextBaseline: Record<string, unknown> = { ...prevBaseline };
  let dependencies: string[] = [];
  const limitations: string[] = [];

  if (asset.asset_category === 'website' || asset.asset_category === 'personal_browser_dns') {
    const res = await runWebsiteProtectionCheck({
      url: asset.target_value,
      previousBodySha256: typeof prevBaseline.bodySha256 === 'string' ? prevBaseline.bodySha256 : null,
      allowLocalFixture: asset.environment === 'local_fixture' || isLocalFixtureUrl(asset.target_value),
      organizationId: asset.organization_id,
      departmentId: asset.department_id,
    });
    findings = res.findings;
    limitations.push(...res.limitations);
    dependencies = res.discoveredPaths;
    nextBaseline = {
      statusCode: res.statusCode,
      latencyMs: res.latencyMs,
      bodySha256: res.bodySha256,
      missingSecurityHeaders: res.missingSecurityHeaders,
      tls: res.tls,
      dnsRecords: res.dnsRecords,
      checkedAt: now,
    };
    checkSummary = `Website check HTTP=${res.statusCode ?? 'ERR'} reachable=${res.reachable} latency=${res.latencyMs}ms findings=${findings.length}`;
  } else if (asset.asset_category === 'api') {
    const res = await runApiProtectionCheck({
      url: asset.target_value,
      allowLocalFixture: asset.environment === 'local_fixture' || isLocalFixtureUrl(asset.target_value),
      organizationId: asset.organization_id,
      departmentId: asset.department_id,
    });
    findings = res.findings;
    nextBaseline = {
      statusCode: res.statusCode,
      latencyMs: res.latencyMs,
      hasRateLimitHeaders: res.hasRateLimitHeaders,
      checkedAt: now,
    };
    checkSummary = `API check HTTP=${res.statusCode ?? 'ERR'} rateLimitHeaders=${res.hasRateLimitHeaders} findings=${findings.length}`;
  } else if (asset.asset_category === 'personal_email' || asset.asset_category === 'org_email') {
    const domain = asset.target_value.includes('@') ? asset.target_value.split('@')[1] : asset.target_value;
    const res = await runEmailSecurityAnalysis({ domain, checkLiveDns: true });
    findings = res.findings;
    limitations.push(...res.limitations);
    nextBaseline = {
      domain,
      spfRecord: res.spfRecord,
      dmarcRecord: res.dmarcRecord,
      checkedAt: now,
    };
    checkSummary = `Email posture check for ${domain}: SPF=${Boolean(res.spfRecord)} DMARC=${Boolean(res.dmarcRecord)} findings=${findings.length}`;
  } else {
    const agent = asset.agent_id
      ? (db.prepare('SELECT * FROM cp_protection_agents WHERE id = ?').get(asset.agent_id) as CpProtectionAgentRecord | undefined)
      : undefined;
    if (!agent || agent.status !== 'CONNECTED') {
      limitations.push(
        `No active CONNECTED agent or telemetry feed attached to ${asset.name}; remote host posture cannot be fabricated.`
      );
      nextBaseline = {
        ...prevBaseline,
        verifiedAt: now,
        agentConnected: false,
      };
      checkSummary = `Baseline check recorded telemetry limitation: no CONNECTED agent on ${asset.name}.`;
    } else {
      const tel = JSON.parse(agent.telemetry_summary_json || '{}') as Record<string, unknown>;
      findings = evaluateTelemetryWithNativeEngines({
        organizationId: asset.organization_id,
        assetId: asset.id,
        assetCategory: asset.asset_category,
        osFamily: asset.os_family,
        sourceType: 'agent_snapshot',
        eventCategory: 'scheduled_baseline_check',
        summary: `Agent baseline evaluation for ${agent.hostname}`,
        payload: tel,
      });
      nextBaseline = { ...tel, agentStatus: agent.status, checkedAt: now };
      checkSummary = `Agent snapshot evaluated on ${agent.hostname}: findings=${findings.length}`;
    }
  }

  const baselineJsonStr = JSON.stringify(nextBaseline);
  const baselineSha = crypto.createHash('sha256').update(baselineJsonStr).digest('hex');

  db.prepare(`
    UPDATE cp_protected_assets
    SET baseline_json = ?,
        baseline_sha256 = ?,
        dependencies_json = CASE WHEN ? != '[]' THEN ? ELSE dependencies_json END,
        limitations_json = ?,
        last_checked_at = ?,
        updated_at = ?
    WHERE id = ?
  `).run(
    baselineJsonStr,
    baselineSha,
    JSON.stringify(dependencies),
    JSON.stringify(dependencies),
    JSON.stringify(limitations),
    now,
    now,
    asset.id
  );

  const recorded = recordCpTelemetryAndAlerts({
    organizationId: asset.organization_id,
    departmentId: asset.department_id,
    assetId: asset.id,
    agentId: asset.agent_id,
    engineId: findings[0]?.engineId || 'cp_policy_compliance_evaluator',
    sourceType: asset.asset_category,
    eventCategory: 'protection_check',
    severity: findings.some((f) => f.severity === 'CRITICAL')
      ? 'CRITICAL'
      : findings.some((f) => f.severity === 'HIGH')
        ? 'HIGH'
        : findings.length > 0
          ? 'MEDIUM'
          : 'INFO',
    summary: checkSummary,
    payload: nextBaseline,
    findings,
    isSyntheticFixture: asset.environment === 'local_fixture',
  });

  const updatedStatus = recomputeAssetProtectionStatus(asset.id);
  markCpEngineExecution({ engineId: 'cp_policy_compliance_evaluator', executionStatus: 'COMPLETED' });

  db.prepare(`
    UPDATE cp_monitoring_jobs
    SET last_run_at = ?,
        next_run_at = ?,
        run_count = run_count + 1,
        status = 'completed',
        last_summary = ?,
        updated_at = ?
    WHERE asset_id = ?
  `).run(
    now,
    new Date(Date.now() + asset.monitor_interval_sec * 1000).toISOString(),
    checkSummary,
    now,
    asset.id
  );

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: asset.organization_id,
    departmentId: asset.department_id,
    action: 'CP_ASSET_CHECK_EXECUTED',
    resourceType: 'cp_protected_asset',
    resourceId: asset.id,
    details: { checkSummary, protectionStatus: updatedStatus, alertCount: recorded.alerts.length },
  });

  return {
    asset: db.prepare('SELECT * FROM cp_protected_assets WHERE id = ?').get(asset.id) as CpProtectedAssetRecord,
    protectionStatus: updatedStatus,
    summary: checkSummary,
    findingsCount: findings.length,
    alerts: recorded.alerts,
    telemetryEvent: recorded.event,
    limitations,
  };
}

export function enrollCpAgent(
  user: UserRecord,
  input: {
    assetId: string;
    hostname: string;
    osFamily: Exclude<CpOsFamily, 'none'>;
    osVersion?: string;
    heartbeatIntervalSec?: number;
  }
): {
  agent: CpProtectionAgentRecord;
  enrollmentToken: string;
  cliCommand: string;
} {
  if (!hasPermission(user, 'manage_assets')) {
    throw new Error('Access denied: missing manage_assets permission.');
  }
  const asset = getAuthorizedCpAsset(user, input.assetId);
  const db = getDb();
  const id = `cpagt-${crypto.randomUUID().slice(0, 12)}`;
  const rawToken = `awmcp_${crypto.randomBytes(24).toString('hex')}`;
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const now = new Date().toISOString();
  const interval = Math.max(15, Math.min(3600, Number(input.heartbeatIntervalSec || 60)));

  db.prepare(`
    INSERT INTO cp_protection_agents (
      id, organization_id, department_id, asset_id, hostname, os_family, os_version,
      agent_version, token_hash, capabilities_json, telemetry_summary_json,
      heartbeat_interval_sec, status, last_heartbeat_at, last_ip, enrolled_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, '1.0.0', ?, ?, '{}', ?, 'PENDING_ENROLLMENT', NULL, NULL, ?, ?, ?)
  `).run(
    id,
    asset.organization_id,
    asset.department_id ?? null,
    asset.id,
    input.hostname.trim(),
    input.osFamily,
    input.osVersion?.trim() || '',
    tokenHash,
    JSON.stringify(['os_metrics', 'process_telemetry', 'fim_sha256', 'hardening_snapshot', 'heartbeat']),
    interval,
    user.email,
    now,
    now
  );

  db.prepare('UPDATE cp_protected_assets SET agent_id = ?, os_family = ?, updated_at = ? WHERE id = ?')
    .run(id, input.osFamily, now, asset.id);

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: asset.organization_id,
    departmentId: asset.department_id,
    action: 'CP_AGENT_ENROLLED',
    resourceType: 'cp_protection_agent',
    resourceId: id,
    details: { assetId: asset.id, hostname: input.hostname, osFamily: input.osFamily },
  });

  const agent = db
    .prepare(
      `SELECT id, organization_id, department_id, asset_id, hostname, os_family, os_version, agent_version,
              capabilities_json, telemetry_summary_json, heartbeat_interval_sec, status, last_heartbeat_at,
              last_ip, enrolled_by, created_at, updated_at
       FROM cp_protection_agents WHERE id = ?`
    )
    .get(id) as CpProtectionAgentRecord;

  const cliCommand = `node agent/awm-protection-agent.mjs --url http://127.0.0.1:3000 --token ${rawToken} --interval ${interval}`;
  return { agent, enrollmentToken: rawToken, cliCommand };
}

export function ingestAgentHeartbeat(params: {
  rawToken: string;
  clientIp?: string | null;
  osVersion?: string;
  hostname?: string;
  eventCategory?: string;
  telemetry: Record<string, unknown>;
}) {
  const tokenHash = crypto.createHash('sha256').update(params.rawToken.trim()).digest('hex');
  const db = getDb();
  const agent = db
    .prepare('SELECT * FROM cp_protection_agents WHERE token_hash = ?')
    .get(tokenHash) as (CpProtectionAgentRecord & { token_hash: string }) | undefined;

  if (!agent) {
    throw new Error('AGENT_UNAUTHORIZED: Invalid protection agent enrollment token.');
  }
  if (agent.status === 'REVOKED') {
    throw new Error('AGENT_REVOKED: Protection agent token has been revoked.');
  }

  const asset = db.prepare('SELECT * FROM cp_protected_assets WHERE id = ?').get(agent.asset_id) as
    | CpProtectedAssetRecord
    | undefined;
  if (!asset) throw new Error('Linked protected asset no longer exists.');

  const now = new Date().toISOString();
  const mergedTelemetry: Record<string, unknown> = {
    hostname: params.hostname || agent.hostname,
    os_family: agent.os_family,
    os_version: params.osVersion || agent.os_version,
    ...params.telemetry,
    heartbeat_at: now,
  };
  const telemetrySha = crypto.createHash('sha256').update(JSON.stringify(mergedTelemetry)).digest('hex');

  db.prepare(`
    UPDATE cp_protection_agents
    SET status = 'CONNECTED',
        os_version = COALESCE(NULLIF(?, ''), os_version),
        hostname = COALESCE(NULLIF(?, ''), hostname),
        telemetry_summary_json = ?,
        last_heartbeat_at = ?,
        last_ip = ?,
        updated_at = ?
    WHERE id = ?
  `).run(
    params.osVersion || '',
    params.hostname || '',
    JSON.stringify(mergedTelemetry),
    now,
    params.clientIp || null,
    now,
    agent.id
  );

  db.prepare(`
    UPDATE cp_protected_assets
    SET last_heartbeat_at = ?,
        last_checked_at = ?,
        baseline_json = CASE WHEN baseline_sha256 IS NULL THEN ? ELSE baseline_json END,
        baseline_sha256 = COALESCE(baseline_sha256, ?),
        updated_at = ?
    WHERE id = ?
  `).run(now, now, JSON.stringify(mergedTelemetry), telemetrySha, now, asset.id);

  const findings = evaluateTelemetryWithNativeEngines({
    organizationId: asset.organization_id,
    assetId: asset.id,
    assetCategory: asset.asset_category,
    osFamily: asset.os_family,
    sourceType: 'protection_agent',
    eventCategory: params.eventCategory || 'agent_heartbeat_telemetry',
    summary: `Agent ${agent.hostname} (${agent.os_family}) telemetry heartbeat`,
    payload: mergedTelemetry,
  });

  const recorded = recordCpTelemetryAndAlerts({
    organizationId: asset.organization_id,
    departmentId: asset.department_id,
    assetId: asset.id,
    agentId: agent.id,
    engineId: findings[0]?.engineId || 'cp_server_vm_health_guard',
    sourceType: 'protection_agent',
    eventCategory: params.eventCategory || 'agent_heartbeat_telemetry',
    severity: findings.some((f) => f.severity === 'CRITICAL')
      ? 'CRITICAL'
      : findings.some((f) => f.severity === 'HIGH')
        ? 'HIGH'
        : findings.length > 0
          ? 'MEDIUM'
          : 'INFO',
    summary: `Agent ${agent.hostname} heartbeat (CPU=${String(mergedTelemetry.cpu_percent ?? 'n/a')}% MEM=${String(mergedTelemetry.memory_percent ?? 'n/a')}%)`,
    payload: mergedTelemetry,
    findings,
  });

  const protectionStatus = recomputeAssetProtectionStatus(asset.id);
  return {
    agentId: agent.id,
    assetId: asset.id,
    protectionStatus,
    alertsCreated: recorded.alerts.length,
    eventId: recorded.event.id,
    heartbeatAt: now,
  };
}

export function sweepStaleHeartbeats(organizationId?: string): { offlinedCount: number } {
  const db = getDb();
  const nowMs = Date.now();
  const agents = (
    organizationId
      ? db.prepare("SELECT * FROM cp_protection_agents WHERE organization_id = ? AND status = 'CONNECTED'").all(organizationId)
      : db.prepare("SELECT * FROM cp_protection_agents WHERE status = 'CONNECTED'").all()
  ) as unknown as CpProtectionAgentRecord[];

  let offlinedCount = 0;
  const nowIso = new Date().toISOString();
  for (const ag of agents) {
    const policy = db
      .prepare('SELECT heartbeat_timeout_sec FROM cp_protection_policies WHERE organization_id = ? AND enabled = 1 LIMIT 1')
      .get(ag.organization_id) as { heartbeat_timeout_sec: number } | undefined;
    const timeoutSec = Math.max(policy?.heartbeat_timeout_sec || 180, ag.heartbeat_interval_sec * 3);
    const lastMs = ag.last_heartbeat_at ? new Date(ag.last_heartbeat_at).getTime() : new Date(ag.created_at).getTime();
    if (nowMs - lastMs > timeoutSec * 1000) {
      db.prepare("UPDATE cp_protection_agents SET status = 'OFFLINE', updated_at = ? WHERE id = ?").run(nowIso, ag.id);
      db.prepare("UPDATE cp_protected_assets SET protection_status = 'OFFLINE', updated_at = ? WHERE id = ?").run(nowIso, ag.asset_id);
      recordCpTelemetryAndAlerts({
        organizationId: ag.organization_id,
        departmentId: ag.department_id,
        assetId: ag.asset_id,
        agentId: ag.id,
        engineId: 'cp_policy_compliance_evaluator',
        sourceType: 'heartbeat_watch',
        eventCategory: 'agent_offline_detected',
        severity: 'HIGH',
        summary: `Protection agent ${ag.hostname} missed heartbeat beyond ${timeoutSec}s -> marked OFFLINE`,
        payload: { agentId: ag.id, hostname: ag.hostname, lastHeartbeatAt: ag.last_heartbeat_at, timeoutSec },
        findings: [
          {
            engineId: 'cp_policy_compliance_evaluator',
            title: `Endpoint Agent OFFLINE: ${ag.hostname}`,
            description: `Agent heartbeat exceeded ${timeoutSec}s threshold (last seen: ${ag.last_heartbeat_at || 'never'}). Continuous visibility interrupted.`,
            severity: 'HIGH',
            classification: 'anomaly',
            recommendedAction: 'Verify host power, network reachability, and awm-protection-agent daemon health.',
            evidence: { agentId: ag.id, hostname: ag.hostname, lastHeartbeatAt: ag.last_heartbeat_at },
          },
        ],
      });
      offlinedCount++;
    }
  }
  return { offlinedCount };
}

export function upsertCpConnector(
  user: UserRecord,
  input: {
    connectorType: CpConnectorType;
    name: string;
    endpointUrl: string;
    authScheme?: string;
    secretToken?: string;
    departmentId?: string | null;
  }
): CpConnectorRecord {
  if (!hasPermission(user, 'manage_integrations')) {
    throw new Error('Access denied: missing manage_integrations permission.');
  }
  const safety = validateUrlSafety(input.endpointUrl);
  if (!safety.valid) throw new Error(safety.error || 'Unsafe connector endpoint URL.');

  const scope = getTenantScope(user);
  const db = getDb();
  const now = new Date().toISOString();

  let encryptedSecretJson: string | null = null;
  let hasCreds = 0;
  if (input.secretToken && input.secretToken.trim().length > 0) {
    const keyStatus = getTelecomKeyStatus();
    if (!keyStatus.configured) {
      throw new Error(`TELECOM_KEY_UNCONFIGURED: ${keyStatus.error}`);
    }
    encryptedSecretJson = encryptProviderSecret(input.secretToken.trim());
    hasCreds = 1;
  }

  const existing = db
    .prepare('SELECT id FROM cp_connectors WHERE organization_id = ? AND connector_type = ? LIMIT 1')
    .get(scope.organizationId, input.connectorType) as { id: string } | undefined;

  const catalog = CP_CONNECTOR_CATALOG.find((c) => c.connectorType === input.connectorType);
  const id = existing?.id || `cpconn-${crypto.randomUUID().slice(0, 12)}`;

  if (existing) {
    db.prepare(`
      UPDATE cp_connectors
      SET name = ?,
          endpoint_url = ?,
          auth_scheme = ?,
          encrypted_secret_json = COALESCE(?, encrypted_secret_json),
          has_credentials = CASE WHEN ? = 1 THEN 1 ELSE has_credentials END,
          status = 'NOT CONFIGURED',
          last_error = 'Configuration updated; run live connectivity test before trusting connector.',
          updated_at = ?
      WHERE id = ?
    `).run(
      input.name.trim(),
      input.endpointUrl.trim(),
      input.authScheme || 'bearer_token',
      encryptedSecretJson,
      hasCreds,
      now,
      id
    );
  } else {
    db.prepare(`
      INSERT INTO cp_connectors (
        id, organization_id, department_id, connector_type, name, endpoint_url,
        auth_scheme, encrypted_secret_json, has_credentials, status, capabilities_json,
        last_checked_at, last_error, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'NOT CONFIGURED', ?, NULL, 'Pending live connectivity verification', ?, ?, ?)
    `).run(
      id,
      scope.organizationId,
      input.departmentId !== undefined ? input.departmentId : scope.departmentId,
      input.connectorType,
      input.name.trim(),
      input.endpointUrl.trim(),
      input.authScheme || 'bearer_token',
      encryptedSecretJson,
      hasCreds,
      JSON.stringify(catalog?.capabilities || []),
      user.email,
      now,
      now
    );
  }

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: scope.organizationId,
    action: 'CP_CONNECTOR_CONFIGURED',
    resourceType: 'cp_connector',
    resourceId: id,
    details: { connectorType: input.connectorType, endpointUrl: input.endpointUrl, hasCredentials: hasCreds === 1 },
  });

  return db
    .prepare(
      `SELECT id, organization_id, department_id, connector_type, name, endpoint_url, auth_scheme,
              has_credentials, status, capabilities_json, last_checked_at, last_error, created_by, created_at, updated_at
       FROM cp_connectors WHERE id = ?`
    )
    .get(id) as CpConnectorRecord;
}

export async function testCpConnector(user: UserRecord, connectorId: string): Promise<CpConnectorRecord> {
  if (!hasPermission(user, 'manage_integrations')) {
    throw new Error('Access denied: missing manage_integrations permission.');
  }
  const db = getDb();
  const conn = db.prepare('SELECT * FROM cp_connectors WHERE id = ?').get(connectorId) as
    | (CpConnectorRecord & { encrypted_secret_json?: string | null })
    | undefined;
  if (!conn) throw new Error('Connector not found.');
  const access = canAccessTenantResource(user, { organization_id: conn.organization_id, department_id: conn.department_id });
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  const now = new Date().toISOString();
  if (!conn.endpoint_url) {
    db.prepare("UPDATE cp_connectors SET status = 'NOT CONFIGURED', last_checked_at = ?, last_error = 'No endpoint URL set', updated_at = ? WHERE id = ?")
      .run(now, now, conn.id);
    return db.prepare('SELECT id, organization_id, department_id, connector_type, name, endpoint_url, auth_scheme, has_credentials, status, capabilities_json, last_checked_at, last_error, created_by, created_at, updated_at FROM cp_connectors WHERE id = ?').get(conn.id) as CpConnectorRecord;
  }

  const allowLocal = isLocalFixtureUrl(conn.endpoint_url);
  const dnsSafe = await validateResolvedAddressSafety(conn.endpoint_url, { allowLocalFixture: allowLocal });
  if (!dnsSafe.safe) {
    db.prepare("UPDATE cp_connectors SET status = 'ERROR', last_checked_at = ?, last_error = ?, updated_at = ? WHERE id = ?")
      .run(now, dnsSafe.error || 'SSRF validation failed', now, conn.id);
    return db.prepare('SELECT id, organization_id, department_id, connector_type, name, endpoint_url, auth_scheme, has_credentials, status, capabilities_json, last_checked_at, last_error, created_by, created_at, updated_at FROM cp_connectors WHERE id = ?').get(conn.id) as CpConnectorRecord;
  }

  try {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (conn.encrypted_secret_json) {
      const token = decryptProviderSecret(conn.encrypted_secret_json);
      headers.Authorization = `Bearer ${token}`;
    }
    const res = await fetch(conn.endpoint_url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(4500),
      redirect: 'manual',
    });
    const nextStatus = res.status >= 200 && res.status < 300 ? 'CONNECTED' : 'ERROR';
    const nextErr = nextStatus === 'CONNECTED' ? null : `HTTP ${res.status} returned by connector endpoint`;
    db.prepare('UPDATE cp_connectors SET status = ?, last_checked_at = ?, last_error = ?, updated_at = ? WHERE id = ?')
      .run(nextStatus, now, nextErr, now, conn.id);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Connector probe failed';
    db.prepare("UPDATE cp_connectors SET status = 'OFFLINE', last_checked_at = ?, last_error = ?, updated_at = ? WHERE id = ?")
      .run(now, msg, now, conn.id);
  }

  return db.prepare('SELECT id, organization_id, department_id, connector_type, name, endpoint_url, auth_scheme, has_credentials, status, capabilities_json, last_checked_at, last_error, created_by, created_at, updated_at FROM cp_connectors WHERE id = ?').get(conn.id) as CpConnectorRecord;
}

export function upsertCpPolicy(
  user: UserRecord,
  input: {
    policyId?: string;
    name: string;
    domainScope: CpProtectionPolicyRecord['domain_scope'];
    operatingMode: CpOperatingMode;
    autoRespondLowRisk: boolean;
    requireHumanApprovalHighRisk: boolean;
    allowedActions: CpResponseActionType[];
    monitoringIntervalSec: number;
    heartbeatTimeoutSec: number;
  }
): CpProtectionPolicyRecord {
  if (!hasPermission(user, 'configure_engine_policies') && !hasPermission(user, 'manage_organization_settings')) {
    throw new Error('Access denied: missing configure_engine_policies permission.');
  }
  const scope = getTenantScope(user);
  const db = getDb();
  const now = new Date().toISOString();
  const id = input.policyId || `cppol-${crypto.randomUUID().slice(0, 10)}`;

  const existing = db.prepare('SELECT * FROM cp_protection_policies WHERE id = ?').get(id) as CpProtectionPolicyRecord | undefined;
  if (existing) {
    const access = canAccessTenantResource(user, { organization_id: existing.organization_id, department_id: existing.department_id });
    if (!access.allowed) throw new Error(access.reason || 'Access denied.');
    db.prepare(`
      UPDATE cp_protection_policies
      SET name = ?, domain_scope = ?, operating_mode = ?, auto_respond_low_risk = ?,
          require_human_approval_high_risk = ?, allowed_actions_json = ?,
          monitoring_interval_sec = ?, heartbeat_timeout_sec = ?, updated_at = ?
      WHERE id = ?
    `).run(
      input.name.trim(),
      input.domainScope,
      input.operatingMode,
      input.autoRespondLowRisk ? 1 : 0,
      input.requireHumanApprovalHighRisk ? 1 : 0,
      JSON.stringify(input.allowedActions),
      Math.max(30, input.monitoringIntervalSec),
      Math.max(30, input.heartbeatTimeoutSec),
      now,
      id
    );
  } else {
    db.prepare(`
      INSERT INTO cp_protection_policies (
        id, organization_id, department_id, name, domain_scope, operating_mode,
        auto_respond_low_risk, require_human_approval_high_risk, allowed_actions_json,
        monitoring_interval_sec, heartbeat_timeout_sec, enabled, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
    `).run(
      id,
      scope.organizationId,
      scope.departmentId,
      input.name.trim(),
      input.domainScope,
      input.operatingMode,
      input.autoRespondLowRisk ? 1 : 0,
      input.requireHumanApprovalHighRisk ? 1 : 0,
      JSON.stringify(input.allowedActions),
      Math.max(30, input.monitoringIntervalSec),
      Math.max(30, input.heartbeatTimeoutSec),
      user.email,
      now,
      now
    );
  }

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: scope.organizationId,
    action: 'CP_POLICY_UPDATED',
    resourceType: 'cp_protection_policy',
    resourceId: id,
    details: { operatingMode: input.operatingMode, autoRespondLowRisk: input.autoRespondLowRisk },
  });

  return db.prepare('SELECT * FROM cp_protection_policies WHERE id = ?').get(id) as CpProtectionPolicyRecord;
}

const HIGH_RISK_ACTIONS = new Set<CpResponseActionType>([
  'isolate_host',
  'quarantine_process_notice',
  'waf_virtual_patch',
  'backup_snapshot_lock',
  'revoke_user_session',
]);

const REVERSIBLE_LOCAL_POLICY_ACTIONS = new Set<CpResponseActionType>([
  'block_ip',
  'rate_limit_endpoint',
  'quarantine_process_notice',
  'isolate_host',
  'quarantine_email_rule',
  'dns_sinkhole_blocklist',
  'waf_virtual_patch',
]);

const CONTAINMENT_ACTIONS = new Set<CpResponseActionType>([
  'block_ip',
  'rate_limit_endpoint',
  'quarantine_process_notice',
  'isolate_host',
  'revoke_user_session',
  'quarantine_email_rule',
  'dns_sinkhole_blocklist',
  'waf_virtual_patch',
]);

function mapConnectorForAction(actionType: CpResponseActionType): CpConnectorType | null {
  switch (actionType) {
    case 'block_ip':
      return 'firewall';
    case 'rate_limit_endpoint':
    case 'waf_virtual_patch':
      return 'waf';
    case 'isolate_host':
    case 'quarantine_process_notice':
      return 'edr_agent';
    case 'revoke_user_session':
      return 'identity_provider';
    case 'quarantine_email_rule':
      return 'email_gateway';
    case 'dns_sinkhole_blocklist':
      return 'firewall';
    case 'backup_snapshot_lock':
      return 'backup_vault';
    default:
      return null;
  }
}

export async function requestCpResponseAction(
  user: UserRecord,
  input: {
    assetId?: string | null;
    incidentId?: string | null;
    alertId?: string | null;
    actionType: CpResponseActionType;
    executionMode?: CpResponseActionRecord['execution_mode'];
    targetEntity: string;
    reason: string;
    rollbackPlan: string;
  }
): Promise<CpResponseActionRecord> {
  if (!hasPermission(user, 'use_module') && !hasPermission(user, 'execute_investigation')) {
    throw new Error('Access denied: missing permission to request response actions.');
  }
  const scope = getTenantScope(user);
  const db = getDb();
  let asset: CpProtectedAssetRecord | undefined;
  if (input.assetId) asset = getAuthorizedCpAsset(user, input.assetId);

  const policy = db
    .prepare(
      `SELECT * FROM cp_protection_policies
       WHERE organization_id = ? AND enabled = 1
       ORDER BY updated_at DESC LIMIT 1`
    )
    .get(scope.organizationId) as CpProtectionPolicyRecord | undefined;

  const isHighRisk = HIGH_RISK_ACTIONS.has(input.actionType);
  const riskLevel: CpResponseActionRecord['risk_level'] =
    input.actionType === 'isolate_host' || input.actionType === 'backup_snapshot_lock'
      ? 'critical'
      : isHighRisk
        ? 'high'
        : input.actionType === 'block_ip' || input.actionType === 'rate_limit_endpoint'
          ? 'medium'
          : 'low';

  const operatingMode: CpOperatingMode = asset?.operating_mode || policy?.operating_mode || 'ai_assisted';
  const requiresHumanApproval =
    isHighRisk ||
    operatingMode === 'human_supervised' ||
    operatingMode === 'human_manual' ||
    !policy?.auto_respond_low_risk;

  const id = `cpresp-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const execMode: CpResponseActionRecord['execution_mode'] = input.executionMode || 'controlled_local';

  db.prepare(`
    INSERT INTO cp_response_actions (
      id, organization_id, department_id, asset_id, incident_id, alert_id, soc_response_id,
      action_type, risk_level, execution_mode, target_entity, reason,
      requires_human_approval, approval_status, execution_status, connector_id,
      rollback_plan, result_notes, requested_by, approved_by, approved_at,
      executed_at, rolled_back_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, '', ?, NULL, NULL, NULL, NULL, ?)
  `).run(
    id,
    scope.organizationId,
    asset?.department_id ?? scope.departmentId,
    asset?.id ?? null,
    input.incidentId ?? null,
    input.alertId ?? null,
    input.actionType,
    riskLevel,
    execMode,
    input.targetEntity.trim(),
    input.reason.trim(),
    requiresHumanApproval ? 1 : 0,
    requiresHumanApproval ? 'pending_approval' : 'auto_approved',
    input.rollbackPlan.trim() || 'Revert blocklist entry or restore policy rule.',
    user.email,
    now
  );

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: scope.organizationId,
    action: 'CP_RESPONSE_ACTION_REQUESTED',
    resourceType: 'cp_response_action',
    resourceId: id,
    details: { actionType: input.actionType, targetEntity: input.targetEntity, requiresHumanApproval },
  });

  if (!requiresHumanApproval) {
    return executeCpResponseAction(user, id);
  }
  return db.prepare('SELECT * FROM cp_response_actions WHERE id = ?').get(id) as CpResponseActionRecord;
}

export async function decideCpResponseAction(
  user: UserRecord,
  actionId: string,
  decision: 'approved' | 'rejected',
  note?: string
): Promise<CpResponseActionRecord> {
  if (!hasPermission(user, 'approve_operation')) {
    throw new Error('Access denied: human approval requires approve_operation permission.');
  }
  const db = getDb();
  const action = db.prepare('SELECT * FROM cp_response_actions WHERE id = ?').get(actionId) as
    | CpResponseActionRecord
    | undefined;
  if (!action) throw new Error('Response action not found.');
  const access = canAccessTenantResource(user, { organization_id: action.organization_id, department_id: action.department_id });
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  if (action.approval_status !== 'pending_approval' || action.execution_status !== 'pending') {
    throw new Error('Response action is no longer awaiting approval.');
  }

  const now = new Date().toISOString();
  db.prepare(`
    UPDATE cp_response_actions
    SET approval_status = ?,
        approved_by = ?,
        approved_at = ?,
        result_notes = CASE WHEN ? != '' THEN ? ELSE result_notes END
    WHERE id = ?
  `).run(decision, user.email, now, note || '', note || '', action.id);

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: action.organization_id,
    action: `CP_RESPONSE_${decision.toUpperCase()}`,
    resourceType: 'cp_response_action',
    resourceId: action.id,
    details: { actionType: action.action_type, targetEntity: action.target_entity, note: note || '' },
  });

  if (decision === 'approved') {
    return executeCpResponseAction(user, action.id);
  }
  return db.prepare('SELECT * FROM cp_response_actions WHERE id = ?').get(action.id) as CpResponseActionRecord;
}

export async function executeCpResponseAction(user: UserRecord, actionId: string): Promise<CpResponseActionRecord> {
  const db = getDb();
  const action = db.prepare('SELECT * FROM cp_response_actions WHERE id = ?').get(actionId) as
    | CpResponseActionRecord
    | undefined;
  if (!action) throw new Error('Response action not found.');
  const access = canAccessTenantResource(user, { organization_id: action.organization_id, department_id: action.department_id });
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  if (action.execution_status !== 'pending') {
    throw new Error('Response action has already reached a final execution state.');
  }

  if (action.approval_status !== 'approved' && action.approval_status !== 'auto_approved') {
    throw new Error('Response action cannot execute before human or policy approval.');
  }

  const now = new Date().toISOString();
  let execStatus: CpResponseActionRecord['execution_status'] = 'executed';
  let resultNotes = '';
  let usedConnectorId: string | null = null;

  if (action.execution_mode === 'dry_run') {
    execStatus = 'simulated';
    resultNotes = `Dry-run validated for ${action.action_type} targeting ${action.target_entity}. No live host or firewall modified.`;
  } else if (action.execution_mode === 'external_connector') {
    const neededType = mapConnectorForAction(action.action_type);
    const conn = neededType
      ? (db
          .prepare("SELECT * FROM cp_connectors WHERE organization_id = ? AND connector_type = ? AND status = 'CONNECTED' LIMIT 1")
          .get(action.organization_id, neededType) as (CpConnectorRecord & { encrypted_secret_json?: string | null }) | undefined)
      : undefined;
    if (!conn || !conn.endpoint_url) {
      execStatus = 'blocked_no_connector';
      resultNotes = `BLOCKED — External connector (${neededType || 'integration'}) is NOT CONFIGURED or not CONNECTED. Configure & verify connector before external orchestration.`;
    } else {
      usedConnectorId = conn.id;
      try {
        const allowLocalFixture = isLocalFixtureUrl(conn.endpoint_url);
        const dnsSafe = await validateResolvedAddressSafety(conn.endpoint_url, { allowLocalFixture });
        if (!dnsSafe.safe) {
          throw new Error(dnsSafe.error || 'Connector endpoint failed address safety validation.');
        }
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (conn.encrypted_secret_json) {
          headers.Authorization = `Bearer ${decryptProviderSecret(conn.encrypted_secret_json)}`;
        }
        const res = await fetch(conn.endpoint_url, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            actionId: action.id,
            actionType: action.action_type,
            targetEntity: action.target_entity,
            reason: action.reason,
          }),
          signal: AbortSignal.timeout(4500),
          redirect: 'manual',
        });
        if (res.status >= 200 && res.status < 300) {
          const confirmation = await res.json().catch(() => null) as
            | { actionId?: unknown; actionType?: unknown; status?: unknown }
            | null;
          if (
            confirmation?.actionId === action.id &&
            confirmation.actionType === action.action_type &&
            confirmation.status === 'executed'
          ) {
            execStatus = 'executed';
            resultNotes = `Connector ${conn.name} confirmed execution of ${action.action_type} (HTTP ${res.status}).`;
          } else {
            execStatus = 'failed';
            resultNotes = `Connector ${conn.name} returned HTTP ${res.status} without a matching execution confirmation.`;
          }
        } else {
          execStatus = 'failed';
          resultNotes = `Connector ${conn.name} returned HTTP ${res.status}.`;
        }
      } catch (err) {
        execStatus = 'failed';
        resultNotes = `Connector call failed: ${err instanceof Error ? err.message : 'network error'}`;
      }
    }
  } else {
    if (action.action_type === 'revoke_user_session') {
      const del = db
        .prepare(
          `DELETE FROM sessions
           WHERE user_id IN (SELECT id FROM users WHERE lower(email) = lower(?) AND organization_id = ?)`
        )
        .run(action.target_entity, action.organization_id);
      resultNotes = `Executed local session revocation for ${action.target_entity} (${Number(del.changes || 0)} active session(s) terminated).`;
    } else if (action.action_type === 'backup_snapshot_lock') {
      if (!action.asset_id) {
        execStatus = 'failed';
        resultNotes = 'A protected asset is required to mark a recovery snapshot action in progress.';
      } else {
        const updated = db.prepare("UPDATE cp_recovery_plans SET verification_status = 'IN_PROGRESS', updated_at = ? WHERE asset_id = ?")
          .run(now, action.asset_id);
        if (Number(updated.changes || 0) === 0) {
          execStatus = 'failed';
          resultNotes = `No recovery plan exists for asset ${action.asset_id}; no snapshot action was recorded.`;
        } else {
          resultNotes = `Marked recovery snapshot lock & restoration verification in progress for asset ${action.asset_id}.`;
        }
      }
    } else if (action.action_type === 'notify_owner') {
      const owner = db.prepare(
        'SELECT id FROM users WHERE lower(email) = lower(?) AND organization_id = ?'
      ).get(action.target_entity, action.organization_id) as { id: string } | undefined;
      if (!owner) {
        execStatus = 'failed';
        resultNotes = `No in-tenant account was found for ${action.target_entity}; no notification was created.`;
      } else {
        addNotification({
          title: 'Cyber Protection response notification',
          message: action.reason,
          severity: action.risk_level,
          linkView: 'cyber-protection',
          organizationId: action.organization_id,
          departmentId: action.department_id,
          userId: owner.id,
        });
        resultNotes = `Created an in-app notification for ${action.target_entity}. No email or external notification was sent.`;
      }
    } else {
      const key = `cp_blocked_entities:${action.organization_id}`;
      const existing = db.prepare('SELECT value_json FROM platform_settings WHERE key = ?').get(key) as { value_json: string } | undefined;
      const list = existing ? (JSON.parse(existing.value_json) as Array<{ actionId: string; type: string; entity: string; createdAt: string }>) : [];
      list.push({ actionId: action.id, type: action.action_type, entity: action.target_entity, createdAt: now });
      db.prepare('INSERT OR REPLACE INTO platform_settings (key, value_json, updated_at) VALUES (?, ?, ?)')
        .run(key, JSON.stringify(list), now);
      resultNotes = `Recorded ${action.action_type} -> ${action.target_entity} in the tenant-scoped AWM policy list only. This does not enforce a host, firewall, endpoint, or network control.`;
    }
  }

  db.prepare(`
    UPDATE cp_response_actions
    SET execution_status = ?, connector_id = ?, result_notes = ?, executed_at = ?
    WHERE id = ?
  `).run(execStatus, usedConnectorId, resultNotes, now, action.id);

  const performedContainment =
    execStatus === 'executed' &&
    CONTAINMENT_ACTIONS.has(action.action_type) &&
    (action.execution_mode === 'external_connector' ||
      (action.execution_mode === 'controlled_local' && action.action_type === 'revoke_user_session'));
  if (action.incident_id && performedContainment) {
    db.prepare(`
      UPDATE cp_incidents
      SET lifecycle_stage = CASE WHEN lifecycle_stage IN ('DETECTED','TELEMETRY_VERIFIED','TRIAGED','AI_EXPLAINED','HUMAN_APPROVED') THEN 'CONTAINED' ELSE lifecycle_stage END,
          containment_summary = ?,
          updated_at = ?
      WHERE id = ?
    `).run(resultNotes, now, action.incident_id);
  }

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: action.organization_id,
    action: `CP_RESPONSE_EXEC_${execStatus.toUpperCase()}`,
    resourceType: 'cp_response_action',
    resourceId: action.id,
    details: { resultNotes },
  });

  return db.prepare('SELECT * FROM cp_response_actions WHERE id = ?').get(action.id) as CpResponseActionRecord;
}

export function rollbackCpResponseAction(user: UserRecord, actionId: string): CpResponseActionRecord {
  if (!hasPermission(user, 'approve_operation')) {
    throw new Error('Access denied: rollback requires approve_operation permission.');
  }
  const db = getDb();
  const action = db.prepare('SELECT * FROM cp_response_actions WHERE id = ?').get(actionId) as
    | CpResponseActionRecord
    | undefined;
  if (!action) throw new Error('Response action not found.');
  const access = canAccessTenantResource(user, { organization_id: action.organization_id, department_id: action.department_id });
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  if (
    action.execution_status !== 'executed' ||
    action.execution_mode !== 'controlled_local' ||
    !REVERSIBLE_LOCAL_POLICY_ACTIONS.has(action.action_type)
  ) {
    throw new Error('This response action has no reversible local policy entry.');
  }

  const now = new Date().toISOString();
  const key = `cp_blocked_entities:${action.organization_id}`;
  const existing = db.prepare('SELECT value_json FROM platform_settings WHERE key = ?').get(key) as { value_json: string } | undefined;
  if (!existing) throw new Error('No local policy entry exists for this response action.');
  const list = JSON.parse(existing.value_json) as Array<{ actionId: string }>;
  if (!list.some((entry) => entry.actionId === action.id)) {
    throw new Error('No local policy entry exists for this response action.');
  }
  const remaining = list.filter((entry) => entry.actionId !== action.id);
  db.prepare('INSERT OR REPLACE INTO platform_settings (key, value_json, updated_at) VALUES (?, ?, ?)').run(key, JSON.stringify(remaining), now);

  db.prepare(`
    UPDATE cp_response_actions
    SET execution_status = 'rolled_back',
        rolled_back_at = ?,
        result_notes = result_notes || ' | Rolled back by ' || ?
    WHERE id = ?
  `).run(now, user.email, action.id);

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: action.organization_id,
    action: 'CP_RESPONSE_ROLLED_BACK',
    resourceType: 'cp_response_action',
    resourceId: action.id,
    details: { targetEntity: action.target_entity },
  });

  return db.prepare('SELECT * FROM cp_response_actions WHERE id = ?').get(action.id) as CpResponseActionRecord;
}

export function createCpIncident(
  user: UserRecord,
  input: {
    assetId?: string | null;
    title: string;
    summary: string;
    severity: CpIncidentRecord['severity'];
    alertIds?: string[];
  }
): CpIncidentRecord {
  if (!hasPermission(user, 'create_investigation') && !hasPermission(user, 'use_module')) {
    throw new Error('Access denied: missing permission to create incidents.');
  }
  const scope = getTenantScope(user);
  const db = getDb();
  let asset: CpProtectedAssetRecord | undefined;
  if (input.assetId) asset = getAuthorizedCpAsset(user, input.assetId);

  const id = `cpinc-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const timeline = [
    {
      timestamp: now,
      stage: 'DETECTED',
      actor: user.email,
      note: input.summary,
    },
  ];

  let socIncId: string | null = null;
  try {
    socIncId = `socinc-cp-${crypto.randomUUID().slice(0, 10)}`;
    const sevLower = input.severity.toLowerCase() === 'info' ? 'info' : (input.severity.toLowerCase() as 'critical' | 'high' | 'medium' | 'low');
    db.prepare(`
      INSERT INTO soc_incidents (
        id, organization_id, department_id, title, summary, severity, status, priority,
        assigned_to, affected_hosts_json, affected_users_json, mitre_techniques_json,
        alert_ids_json, linked_finding_ids_json, timeline_json, evidence_hashes_json,
        created_by, created_at, updated_at, closed_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, '[]', '[]', '[]', '[]', ?, '[]', ?, ?, ?, NULL)
    `).run(
      socIncId,
      scope.organizationId,
      asset?.department_id ?? scope.departmentId,
      input.title.trim(),
      input.summary.trim(),
      sevLower,
      input.severity === 'CRITICAL' ? 'p1' : input.severity === 'HIGH' ? 'p2' : 'p3',
      user.email,
      asset ? JSON.stringify([asset.target_value]) : '[]',
      JSON.stringify(timeline),
      user.email,
      now,
      now
    );
  } catch {
    socIncId = null;
  }

  db.prepare(`
    INSERT INTO cp_incidents (
      id, organization_id, department_id, asset_id, soc_incident_id,
      title, summary, severity, lifecycle_stage, alert_ids_json, timeline_json,
      containment_summary, root_cause_summary, assigned_to, created_by, created_at, updated_at, closed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'DETECTED', ?, ?, '', '', ?, ?, ?, ?, NULL)
  `).run(
    id,
    scope.organizationId,
    asset?.department_id ?? scope.departmentId,
    asset?.id ?? null,
    socIncId,
    input.title.trim(),
    input.summary.trim(),
    input.severity,
    JSON.stringify(input.alertIds || []),
    JSON.stringify(timeline),
    user.email,
    user.email,
    now,
    now
  );

  for (const aid of input.alertIds || []) {
    db.prepare('UPDATE cp_alerts SET incident_id = ?, updated_at = ? WHERE id = ? AND organization_id = ?')
      .run(id, now, aid, scope.organizationId);
  }

  return db.prepare('SELECT * FROM cp_incidents WHERE id = ?').get(id) as CpIncidentRecord;
}

export function advanceCpIncidentStage(
  user: UserRecord,
  incidentId: string,
  stage: CpIncidentLifecycleStage,
  note: string,
  rootCauseSummary?: string
): CpIncidentRecord {
  if (!hasPermission(user, 'use_module') && !hasPermission(user, 'approve_operation')) {
    throw new Error('Access denied.');
  }
  const db = getDb();
  const inc = db.prepare('SELECT * FROM cp_incidents WHERE id = ?').get(incidentId) as CpIncidentRecord | undefined;
  if (!inc) throw new Error('Incident not found.');
  const access = canAccessTenantResource(user, { organization_id: inc.organization_id, department_id: inc.department_id });
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  if (stage === 'HUMAN_APPROVED' && !hasPermission(user, 'approve_operation')) {
    throw new Error('Stage HUMAN_APPROVED requires approve_operation permission.');
  }

  const now = new Date().toISOString();
  const timeline = JSON.parse(inc.timeline_json || '[]') as Array<Record<string, string>>;
  timeline.push({ timestamp: now, stage, actor: user.email, note: note.trim() });

  db.prepare(`
    UPDATE cp_incidents
    SET lifecycle_stage = ?,
        timeline_json = ?,
        root_cause_summary = COALESCE(NULLIF(?, ''), root_cause_summary),
        closed_at = CASE WHEN ? IN ('CLOSED', 'FALSE_POSITIVE') THEN ? ELSE closed_at END,
        updated_at = ?
    WHERE id = ?
  `).run(stage, JSON.stringify(timeline), rootCauseSummary || '', stage, now, now, inc.id);

  if (stage === 'CLOSED' || stage === 'FALSE_POSITIVE') {
    const alertIds = JSON.parse(inc.alert_ids_json || '[]') as string[];
    for (const aid of alertIds) {
      db.prepare('UPDATE cp_alerts SET status = ?, updated_at = ? WHERE id = ?')
        .run(stage === 'FALSE_POSITIVE' ? 'false_positive' : 'resolved', now, aid);
    }
    if (inc.asset_id) recomputeAssetProtectionStatus(inc.asset_id);
  }

  return db.prepare('SELECT * FROM cp_incidents WHERE id = ?').get(inc.id) as CpIncidentRecord;
}

export function createCpRecoveryPlan(
  user: UserRecord,
  input: {
    assetId: string;
    incidentId?: string | null;
    planName: string;
    backupSource: string;
    backupSha256: string;
    rpoMinutes?: number;
    rtoMinutes?: number;
    verificationSteps?: string[];
  }
): CpRecoveryPlanRecord {
  if (!hasPermission(user, 'manage_assets') && !hasPermission(user, 'use_module')) {
    throw new Error('Access denied.');
  }
  const asset = getAuthorizedCpAsset(user, input.assetId);
  const db = getDb();
  const id = `cprec-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO cp_recovery_plans (
      id, organization_id, department_id, asset_id, incident_id, plan_name,
      backup_source, backup_sha256, rpo_minutes, rto_minutes, verification_steps_json,
      verification_evidence_json, verification_status, last_verified_at, verified_by,
      created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 'NOT TESTED', NULL, NULL, ?, ?, ?)
  `).run(
    id,
    asset.organization_id,
    asset.department_id,
    asset.id,
    input.incidentId ?? null,
    input.planName.trim(),
    input.backupSource.trim(),
    input.backupSha256.trim().toLowerCase(),
    Number(input.rpoMinutes || 60),
    Number(input.rtoMinutes || 240),
    JSON.stringify(
      input.verificationSteps?.length
        ? input.verificationSteps
        : ['Verify SHA-256 backup archive integrity', 'Verify active critical threat alerts contained/resolved', 'Confirm restored service availability']
    ),
    user.email,
    now,
    now
  );

  return db.prepare('SELECT * FROM cp_recovery_plans WHERE id = ?').get(id) as CpRecoveryPlanRecord;
}

export function verifyCpRecoveryPlan(
  user: UserRecord,
  planId: string,
  input: {
    observedBackupSha256: string;
    serviceHealthyConfirmed: boolean;
    notes?: string;
  }
): { plan: CpRecoveryPlanRecord; passed: boolean; reasons: string[] } {
  if (!hasPermission(user, 'approve_operation') && !hasPermission(user, 'use_module')) {
    throw new Error('Access denied.');
  }
  const db = getDb();
  const plan = db.prepare('SELECT * FROM cp_recovery_plans WHERE id = ?').get(planId) as CpRecoveryPlanRecord | undefined;
  if (!plan) throw new Error('Recovery plan not found.');
  const access = canAccessTenantResource(user, { organization_id: plan.organization_id, department_id: plan.department_id });
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  const reasons: string[] = [];
  const expected = (plan.backup_sha256 || '').trim().toLowerCase();
  const observed = input.observedBackupSha256.trim().toLowerCase();

  const hashMatched = Boolean(expected && observed && expected === observed && /^[a-f0-9]{64}$/i.test(observed));
  if (!hashMatched) {
    reasons.push('Backup SHA-256 checksum verification failed or checksum is not a valid 64-char SHA-256 digest.');
  }

  const openCritical = db
    .prepare(
      `SELECT COUNT(*) as c FROM cp_alerts
       WHERE asset_id = ? AND severity = 'CRITICAL' AND status IN ('open', 'triaged', 'investigating')`
    )
    .get(plan.asset_id) as { c: number };

  if (openCritical.c > 0) {
    reasons.push(`Cannot verify clean restoration while ${openCritical.c} CRITICAL open/uncontained alert(s) remain active on asset.`);
  }

  if (!input.serviceHealthyConfirmed) {
    reasons.push('Restored service availability probe was not confirmed.');
  }

  const passed = reasons.length === 0;
  const now = new Date().toISOString();
  const nextStatus: CpRecoveryPlanRecord['verification_status'] = passed ? 'VERIFIED_RESTORED' : 'FAILED';

  const evidence = {
    expectedSha256: expected,
    observedSha256: observed,
    hashMatched,
    openCriticalAlertsOnAsset: openCritical.c,
    serviceHealthyConfirmed: input.serviceHealthyConfirmed,
    failureReasons: reasons,
    notes: input.notes || '',
    checkedAt: now,
  };

  db.prepare(`
    UPDATE cp_recovery_plans
    SET verification_status = ?,
        verification_evidence_json = ?,
        last_verified_at = ?,
        verified_by = ?,
        updated_at = ?
    WHERE id = ?
  `).run(nextStatus, JSON.stringify(evidence), now, user.email, now, plan.id);

  markCpEngineExecution({
    engineId: 'cp_backup_recovery_verifier',
    executionStatus: passed ? 'COMPLETED' : 'FAILED',
    error: passed ? null : reasons.join('; '),
  });

  if (passed && plan.incident_id) {
    advanceCpIncidentStage(
      user,
      plan.incident_id,
      'VERIFIED_RESTORED',
      `Backup SHA-256 ${observed.slice(0, 16)}... verified and clean restoration confirmed.`
    );
  }

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: plan.organization_id,
    action: passed ? 'CP_RECOVERY_VERIFIED' : 'CP_RECOVERY_FAILED',
    resourceType: 'cp_recovery_plan',
    resourceId: plan.id,
    details: evidence,
  });

  return {
    plan: db.prepare('SELECT * FROM cp_recovery_plans WHERE id = ?').get(plan.id) as CpRecoveryPlanRecord,
    passed,
    reasons,
  };
}

export function generateCpReport(
  user: UserRecord,
  input: {
    customerMode?: AccountCategory;
    reportType: CpReportRecord['report_type'];
    title?: string;
  }
): CpReportRecord {
  if (!hasPermission(user, 'export_reports') && !hasPermission(user, 'view_module')) {
    throw new Error('Access denied: missing export_reports permission.');
  }
  const ws = listCpWorkspaceData(user);
  const customerMode: AccountCategory = input.customerMode || user.account_category || 'enterprise';
  const now = new Date().toISOString();
  const id = `cpreport-${crypto.randomUUID().slice(0, 12)}`;
  const title =
    input.title?.trim() ||
    `AWM Cyber Protection ${customerMode.toUpperCase()} Report — ${input.reportType.replace(/_/g, ' ')}`;

  const payload = {
    generatedAt: now,
    generatedBy: user.email,
    organizationId: ws.scope.organizationId,
    customerMode,
    summary: ws.summary,
    monitoringGaps: ws.monitoringGaps,
    enginesOperational: ws.engines.filter((e) => e.health_status === 'OPERATIONAL').length,
    totalEngines: ws.engines.length,
    connectorsConnected: ws.connectors.filter((c) => c.status === 'CONNECTED').length,
    connectorsTotal: ws.connectorMatrix.length,
  };

  const md = [
    `# ${title}`,
    `- Organization: \`${ws.scope.organizationId}\` | Customer Profile: \`${customerMode.toUpperCase()}\``,
    `- Generated At: ${now} by ${user.email}`,
    '',
    '## Protection Posture Summary (Verified Telemetry Only)',
    `- Total Registered Assets: ${ws.summary.totalAssets}`,
    `- PROTECTED: ${ws.summary.protectedCount}`,
    `- MONITORED / CONNECTED: ${ws.summary.monitoredCount}`,
    `- PARTIALLY PROTECTED: ${ws.summary.partiallyProtectedCount}`,
    `- AT RISK: ${ws.summary.atRiskCount}`,
    `- OFFLINE: ${ws.summary.offlineCount}`,
    `- NOT TESTED / NOT CONFIGURED: ${ws.summary.notTestedCount}`,
    `- Open Critical/High Alerts: ${ws.summary.openCriticalHighAlerts}`,
    `- Pending Human Approvals: ${ws.summary.pendingApprovals}`,
    `- External Connectors Connected: ${payload.connectorsConnected} / ${payload.connectorsTotal}`,
    '',
    '## Explicit Monitoring Gaps & Limitations',
    ...(ws.monitoringGaps.length === 0
      ? ['- Zero active monitoring gaps recorded across current tenant assets.']
      : ws.monitoringGaps.map((g) => `- **[${g.severity}] ${g.resource}**: ${g.issue}`)),
    '',
    '## Active Protected Assets',
    ...(ws.assets.length === 0
      ? ['- No assets registered yet.']
      : ws.assets.map((a) => `- \`${a.name}\` (${a.asset_category} / ${a.os_family}) -> **${a.protection_status}** (last check: ${a.last_checked_at || 'never'})`)),
  ].join('\n');

  const sha256 = crypto.createHash('sha256').update(`${md}\n${JSON.stringify(payload)}`).digest('hex');

  const db = getDb();
  db.prepare(`
    INSERT INTO cp_reports (
      id, organization_id, department_id, customer_mode, report_type,
      title, markdown_content, json_payload, integrity_sha256, generated_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    ws.scope.organizationId,
    ws.scope.departmentId,
    customerMode,
    input.reportType,
    title,
    md,
    JSON.stringify(payload),
    sha256,
    user.email,
    now
  );

  writeAuditLog({
    userId: user.id,
    userEmail: user.email,
    organizationId: ws.scope.organizationId,
    action: 'CP_REPORT_GENERATED',
    resourceType: 'cp_report',
    resourceId: id,
    details: { customerMode, reportType: input.reportType, integritySha256: sha256 },
  });

  return db.prepare('SELECT * FROM cp_reports WHERE id = ?').get(id) as CpReportRecord;
}

export async function runCpAiAgentAction(
  user: UserRecord,
  input: {
    agentId: string;
    targetType: 'asset' | 'alert' | 'incident' | 'telemetry_batch' | 'phishing' | 'recovery';
    targetId: string;
    operatingMode?: CpOperatingMode;
    extraContext?: Record<string, unknown>;
  }
) {
  if (!hasPermission(user, 'use_module') && !hasPermission(user, 'execute_investigation')) {
    throw new Error('Access denied.');
  }
  const scope = getTenantScope(user);
  const db = getDb();
  const policy = db
    .prepare('SELECT operating_mode FROM cp_protection_policies WHERE organization_id = ? AND enabled = 1 LIMIT 1')
    .get(scope.organizationId) as { operating_mode: CpOperatingMode } | undefined;

  return runCpAiProtectionAnalysis({
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    agentId: input.agentId,
    targetType: input.targetType,
    targetId: input.targetId,
    operatingMode: input.operatingMode || policy?.operating_mode || 'ai_assisted',
    extraContext: input.extraContext,
    actorEmail: user.email,
  });
}

export async function analyzeEmailOrPhishing(
  user: UserRecord,
  input: {
    assetId?: string | null;
    domain?: string;
    sender?: string;
    replyTo?: string;
    subject?: string;
    bodyText?: string;
    attachmentNames?: string[];
    checkLiveDns?: boolean;
  }
) {
  if (!hasPermission(user, 'use_module')) {
    throw new Error('Access denied.');
  }
  const scope = getTenantScope(user);
  let asset: CpProtectedAssetRecord | undefined;
  if (input.assetId) asset = getAuthorizedCpAsset(user, input.assetId);

  const res = await runEmailSecurityAnalysis({
    domain: input.domain,
    sender: input.sender,
    replyTo: input.replyTo,
    subject: input.subject,
    bodyText: input.bodyText,
    attachmentNames: input.attachmentNames,
    checkLiveDns: input.checkLiveDns,
  });

  const recorded = recordCpTelemetryAndAlerts({
    organizationId: scope.organizationId,
    departmentId: asset?.department_id ?? scope.departmentId,
    assetId: asset?.id ?? null,
    engineId: 'cp_email_phishing_guard',
    sourceType: 'email_inspection',
    eventCategory: 'phishing_analysis',
    severity: res.findings.some((f) => f.severity === 'CRITICAL')
      ? 'CRITICAL'
      : res.findings.some((f) => f.severity === 'HIGH')
        ? 'HIGH'
        : res.findings.length > 0
          ? 'MEDIUM'
          : 'INFO',
    summary: `Email/phishing check sender=${input.sender || 'n/a'} domain=${input.domain || 'n/a'} findings=${res.findings.length}`,
    payload: {
      domain: input.domain || null,
      sender: input.sender || null,
      replyTo: input.replyTo || null,
      subject: input.subject || null,
      spfRecord: res.spfRecord,
      dmarcRecord: res.dmarcRecord,
    },
    findings: res.findings,
  });

  if (asset) recomputeAssetProtectionStatus(asset.id);
  return { ...res, telemetryEvent: recorded.event, alerts: recorded.alerts };
}
