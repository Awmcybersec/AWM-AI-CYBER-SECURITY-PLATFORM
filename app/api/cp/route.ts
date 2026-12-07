import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { canAccessTenantResource, getEngineErrorStatus, hasPermission } from '@/lib/tenant/rbac';
import { initCpMonitorWorker, runCpMonitorTick } from '@/lib/cp/monitor-worker';
import {
  advanceCpIncidentStage,
  analyzeEmailOrPhishing,
  createCpIncident,
  createCpRecoveryPlan,
  decideCpResponseAction,
  enrollCpAgent,
  executeCpResponseAction,
  generateCpReport,
  getAuthorizedCpAsset,
  listCpWorkspaceData,
  recomputeAssetProtectionStatus,
  recordCpTelemetryAndAlerts,
  registerCpAsset,
  requestCpResponseAction,
  rollbackCpResponseAction,
  runAssetProtectionCheck,
  runCpAiAgentAction,
  sweepStaleHeartbeats,
  testCpConnector,
  upsertCpConnector,
  upsertCpPolicy,
  verifyCpRecoveryPlan,
} from '@/lib/cp/service';
import { evaluateTelemetryWithNativeEngines } from '@/lib/cp/engines';

const CpActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('register_asset'),
    domainScope: z.enum(['personal', 'enterprise', 'infrastructure']),
    assetCategory: z.enum([
      'personal_identity',
      'personal_email',
      'personal_device',
      'personal_browser_dns',
      'home_network',
      'website',
      'api',
      'org_email',
      'endpoint_workstation',
      'network_perimeter',
      'database',
      'data_dlp',
      'org_identity',
      'physical_server',
      'virtual_machine',
      'cloud_infra',
      'container_k8s',
      'backup_recovery',
      'operating_system',
    ]),
    osFamily: z
      .enum([
        'windows_server',
        'windows_desktop',
        'linux',
        'macos',
        'android',
        'ios',
        'container_os',
        'appliance',
        'none',
      ])
      .optional(),
    name: z.string().min(2).max(160),
    targetValue: z.string().min(2).max(500),
    environment: z.enum(['production', 'staging', 'development', 'personal', 'local_fixture']).optional(),
    deploymentMode: z.enum(['local', 'cloud', 'hybrid']).optional(),
    operatingMode: z.enum(['autonomous_policy', 'ai_assisted', 'human_supervised', 'human_manual']).optional(),
    ownerConfirmedAuth: z.boolean(),
    monitorIntervalSec: z.number().int().min(30).max(86400).optional(),
    departmentId: z.string().nullable().optional(),
  }),
  z.object({
    action: z.literal('run_asset_check'),
    assetId: z.string().min(3),
  }),
  z.object({
    action: z.literal('enroll_agent'),
    assetId: z.string().min(3),
    hostname: z.string().min(1).max(160),
    osFamily: z.enum([
      'windows_server',
      'windows_desktop',
      'linux',
      'macos',
      'android',
      'ios',
      'container_os',
      'appliance',
    ]),
    osVersion: z.string().max(120).optional(),
    heartbeatIntervalSec: z.number().int().min(15).max(3600).optional(),
  }),
  z.object({
    action: z.literal('ingest_telemetry'),
    assetId: z.string().optional().nullable(),
    sourceType: z.string().min(2).max(80),
    eventCategory: z.string().min(2).max(80),
    summary: z.string().min(2).max(400),
    payload: z.record(z.string(), z.unknown()),
    isSyntheticFixture: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('analyze_email_phishing'),
    assetId: z.string().optional().nullable(),
    domain: z.string().max(255).optional(),
    sender: z.string().max(255).optional(),
    replyTo: z.string().max(255).optional(),
    subject: z.string().max(400).optional(),
    bodyText: z.string().max(32000).optional(),
    attachmentNames: z.array(z.string().max(255)).max(25).optional(),
    checkLiveDns: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('upsert_connector'),
    connectorType: z.enum([
      'firewall',
      'ids_ips',
      'waf',
      'edr_agent',
      'email_gateway',
      'identity_provider',
      'cloud_aws',
      'cloud_azure',
      'cloud_gcp',
      'kubernetes',
      'database_audit',
      'dlp',
      'backup_vault',
      'mobile_mdm',
      'ddos_mitigation',
    ]),
    name: z.string().min(2).max(160),
    endpointUrl: z.string().min(4).max(500),
    authScheme: z.string().max(64).optional(),
    secretToken: z.string().max(4096).optional(),
    departmentId: z.string().nullable().optional(),
  }),
  z.object({
    action: z.literal('test_connector'),
    connectorId: z.string().min(3),
  }),
  z.object({
    action: z.literal('upsert_policy'),
    policyId: z.string().optional(),
    name: z.string().min(2).max(160),
    domainScope: z.enum(['personal', 'enterprise', 'infrastructure', 'universal']),
    operatingMode: z.enum(['autonomous_policy', 'ai_assisted', 'human_supervised', 'human_manual']),
    autoRespondLowRisk: z.boolean(),
    requireHumanApprovalHighRisk: z.boolean(),
    allowedActions: z.array(
      z.enum([
        'block_ip',
        'rate_limit_endpoint',
        'quarantine_process_notice',
        'isolate_host',
        'revoke_user_session',
        'quarantine_email_rule',
        'dns_sinkhole_blocklist',
        'waf_virtual_patch',
        'backup_snapshot_lock',
        'notify_owner',
      ])
    ),
    monitoringIntervalSec: z.number().int().min(30).max(86400),
    heartbeatTimeoutSec: z.number().int().min(30).max(86400),
  }),
  z.object({
    action: z.literal('request_response'),
    assetId: z.string().optional().nullable(),
    incidentId: z.string().optional().nullable(),
    alertId: z.string().optional().nullable(),
    actionType: z.enum([
      'block_ip',
      'rate_limit_endpoint',
      'quarantine_process_notice',
      'isolate_host',
      'revoke_user_session',
      'quarantine_email_rule',
      'dns_sinkhole_blocklist',
      'waf_virtual_patch',
      'backup_snapshot_lock',
      'notify_owner',
    ]),
    executionMode: z.enum(['dry_run', 'controlled_local', 'external_connector']).optional(),
    targetEntity: z.string().min(1).max(300),
    reason: z.string().min(2).max(1000),
    rollbackPlan: z.string().min(2).max(1000),
  }),
  z.object({
    action: z.literal('decide_response'),
    actionId: z.string().min(3),
    decision: z.enum(['approved', 'rejected']),
    note: z.string().max(1000).optional(),
  }),
  z.object({
    action: z.literal('execute_response'),
    actionId: z.string().min(3),
  }),
  z.object({
    action: z.literal('rollback_response'),
    actionId: z.string().min(3),
  }),
  z.object({
    action: z.literal('update_alert_status'),
    alertId: z.string().min(3),
    status: z.enum(['open', 'triaged', 'investigating', 'contained', 'resolved', 'false_positive']),
  }),
  z.object({
    action: z.literal('create_incident'),
    assetId: z.string().optional().nullable(),
    title: z.string().min(2).max(200),
    summary: z.string().min(2).max(2000),
    severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']),
    alertIds: z.array(z.string()).max(50).optional(),
  }),
  z.object({
    action: z.literal('advance_incident'),
    incidentId: z.string().min(3),
    stage: z.enum([
      'DETECTED',
      'TELEMETRY_VERIFIED',
      'TRIAGED',
      'AI_EXPLAINED',
      'HUMAN_APPROVED',
      'CONTAINED',
      'ERADICATED',
      'RECOVERING',
      'VERIFIED_RESTORED',
      'POST_INCIDENT_REVIEW',
      'CLOSED',
      'FAILED',
      'FALSE_POSITIVE',
    ]),
    note: z.string().min(2).max(1000),
    rootCauseSummary: z.string().max(2000).optional(),
  }),
  z.object({
    action: z.literal('create_recovery_plan'),
    assetId: z.string().min(3),
    incidentId: z.string().optional().nullable(),
    planName: z.string().min(2).max(160),
    backupSource: z.string().min(2).max(300),
    backupSha256: z.string().length(64),
    rpoMinutes: z.number().int().min(1).max(43200).optional(),
    rtoMinutes: z.number().int().min(1).max(43200).optional(),
    verificationSteps: z.array(z.string().max(300)).max(20).optional(),
  }),
  z.object({
    action: z.literal('verify_recovery'),
    planId: z.string().min(3),
    observedBackupSha256: z.string().min(8).max(128),
    serviceHealthyConfirmed: z.boolean(),
    notes: z.string().max(1000).optional(),
  }),
  z.object({
    action: z.literal('run_ai_agent'),
    agentId: z.string().min(3),
    targetType: z.enum(['asset', 'alert', 'incident', 'telemetry_batch', 'phishing', 'recovery']),
    targetId: z.string().min(1),
    operatingMode: z.enum(['autonomous_policy', 'ai_assisted', 'human_supervised', 'human_manual']).optional(),
    extraContext: z.record(z.string(), z.unknown()).optional(),
  }),
  z.object({
    action: z.literal('generate_report'),
    customerMode: z.enum(['personal', 'enterprise', 'government']).optional(),
    reportType: z.enum(['protection_posture', 'incident_response', 'recovery_audit', 'executive_summary']),
    title: z.string().max(200).optional(),
  }),
  z.object({
    action: z.literal('sweep_heartbeats'),
  }),
  z.object({
    action: z.literal('run_monitor_tick'),
  }),
  z.object({
    action: z.literal('toggle_monitoring_job'),
    jobId: z.string().min(3),
    status: z.enum(['scheduled', 'paused', 'cancelled']),
  }),
]);

function mapCpErrorStatus(err: unknown): number {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes('TELECOM_KEY_UNCONFIGURED')) return 503;
  if (
    msg.includes('Access denied') ||
    msg.includes('missing ') ||
    msg.includes('requires approve_operation') ||
    msg.includes('Cross-organization') ||
    msg.includes('Department isolation')
  ) {
    return 403;
  }
  return getEngineErrorStatus(err);
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req);
  if (auth.errorResponse) return auth.errorResponse;
  const user = auth.ctx.user;
  if (!hasPermission(user, 'view_module')) {
    return NextResponse.json({ error: 'Access denied: missing view_module permission.' }, { status: 403 });
  }
  try {
    initCpMonitorWorker();
    const workspace = listCpWorkspaceData(user);
    return NextResponse.json(workspace);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Failed to load Cyber Protection workspace' },
      { status: mapCpErrorStatus(err) }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req);
  if (auth.errorResponse) return auth.errorResponse;
  const user = auth.ctx.user;

  try {
    const body = await req.json();
    const parsed = CpActionSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Validation error', details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const input = parsed.data;
    const db = getDb();

    switch (input.action) {
      case 'register_asset': {
        const res = await registerCpAsset(user, input);
        return NextResponse.json(res, { status: 201 });
      }
      case 'run_asset_check': {
        const res = await runAssetProtectionCheck(user, input.assetId);
        return NextResponse.json(res);
      }
      case 'enroll_agent': {
        const res = enrollCpAgent(user, input);
        return NextResponse.json(res, { status: 201 });
      }
      case 'ingest_telemetry': {
        if (!hasPermission(user, 'use_module')) {
          return NextResponse.json({ error: 'Access denied: missing use_module permission.' }, { status: 403 });
        }
        let asset;
        if (input.assetId) asset = getAuthorizedCpAsset(user, input.assetId);
        const orgId = asset?.organization_id || user.organization_id || 'org-default-enterprise';
        const deptId = asset ? asset.department_id : user.department_id ?? null;
        const findings = evaluateTelemetryWithNativeEngines({
          organizationId: orgId,
          assetId: asset?.id ?? null,
          assetCategory: asset?.asset_category,
          osFamily: asset?.os_family,
          sourceType: input.sourceType,
          eventCategory: input.eventCategory,
          summary: input.summary,
          payload: input.payload,
        });
        const recorded = recordCpTelemetryAndAlerts({
          organizationId: orgId,
          departmentId: deptId,
          assetId: asset?.id ?? null,
          engineId: findings[0]?.engineId || 'cp_policy_compliance_evaluator',
          sourceType: input.sourceType,
          eventCategory: input.eventCategory,
          severity: findings.some((f) => f.severity === 'CRITICAL')
            ? 'CRITICAL'
            : findings.some((f) => f.severity === 'HIGH')
              ? 'HIGH'
              : findings.length > 0
                ? 'MEDIUM'
                : 'INFO',
          summary: input.summary,
          payload: input.payload,
          findings,
          isSyntheticFixture: Boolean(input.isSyntheticFixture),
        });
        if (asset) recomputeAssetProtectionStatus(asset.id);
        return NextResponse.json({ ...recorded, findingsCount: findings.length }, { status: 201 });
      }
      case 'analyze_email_phishing': {
        const res = await analyzeEmailOrPhishing(user, input);
        return NextResponse.json(res);
      }
      case 'upsert_connector': {
        const connector = upsertCpConnector(user, input);
        return NextResponse.json({ connector }, { status: 201 });
      }
      case 'test_connector': {
        const connector = await testCpConnector(user, input.connectorId);
        return NextResponse.json({ connector });
      }
      case 'upsert_policy': {
        const policy = upsertCpPolicy(user, input);
        return NextResponse.json({ policy });
      }
      case 'request_response': {
        const responseAction = await requestCpResponseAction(user, input);
        return NextResponse.json({ responseAction }, { status: 201 });
      }
      case 'decide_response': {
        const responseAction = await decideCpResponseAction(user, input.actionId, input.decision, input.note);
        return NextResponse.json({ responseAction });
      }
      case 'execute_response': {
        const responseAction = await executeCpResponseAction(user, input.actionId);
        return NextResponse.json({ responseAction });
      }
      case 'rollback_response': {
        const responseAction = rollbackCpResponseAction(user, input.actionId);
        return NextResponse.json({ responseAction });
      }
      case 'update_alert_status': {
        if (!hasPermission(user, 'use_module')) {
          return NextResponse.json({ error: 'Access denied.' }, { status: 403 });
        }
        const alert = db.prepare('SELECT * FROM cp_alerts WHERE id = ?').get(input.alertId) as
          | { id: string; organization_id: string; department_id: string | null; asset_id: string | null }
          | undefined;
        if (!alert) return NextResponse.json({ error: 'Alert not found.' }, { status: 404 });
        const access = canAccessTenantResource(user, alert);
        if (!access.allowed) return NextResponse.json({ error: access.reason }, { status: 403 });
        const now = new Date().toISOString();
        db.prepare('UPDATE cp_alerts SET status = ?, assigned_to = ?, updated_at = ? WHERE id = ?')
          .run(input.status, user.email, now, alert.id);
        if (alert.asset_id) recomputeAssetProtectionStatus(alert.asset_id);
        return NextResponse.json({ alert: db.prepare('SELECT * FROM cp_alerts WHERE id = ?').get(alert.id) });
      }
      case 'create_incident': {
        const incident = createCpIncident(user, input);
        return NextResponse.json({ incident }, { status: 201 });
      }
      case 'advance_incident': {
        const incident = advanceCpIncidentStage(user, input.incidentId, input.stage, input.note, input.rootCauseSummary);
        return NextResponse.json({ incident });
      }
      case 'create_recovery_plan': {
        const plan = createCpRecoveryPlan(user, input);
        return NextResponse.json({ plan }, { status: 201 });
      }
      case 'verify_recovery': {
        const result = verifyCpRecoveryPlan(user, input.planId, input);
        return NextResponse.json(result);
      }
      case 'run_ai_agent': {
        const investigation = await runCpAiAgentAction(user, input);
        return NextResponse.json({ investigation });
      }
      case 'generate_report': {
        const report = generateCpReport(user, input);
        return NextResponse.json({ report }, { status: 201 });
      }
      case 'sweep_heartbeats': {
        const res = sweepStaleHeartbeats(user.organization_id || undefined);
        return NextResponse.json(res);
      }
      case 'run_monitor_tick': {
        const res = await runCpMonitorTick();
        return NextResponse.json(res);
      }
      case 'toggle_monitoring_job': {
        if (!hasPermission(user, 'manage_assets')) {
          return NextResponse.json({ error: 'Access denied.' }, { status: 403 });
        }
        const job = db.prepare('SELECT id, organization_id, department_id FROM cp_monitoring_jobs WHERE id = ?').get(input.jobId) as
          | { id: string; organization_id: string; department_id: string | null }
          | undefined;
        if (!job) return NextResponse.json({ error: 'Monitoring job not found.' }, { status: 404 });
        const access = canAccessTenantResource(user, job);
        if (!access.allowed) return NextResponse.json({ error: access.reason }, { status: 403 });
        db.prepare('UPDATE cp_monitoring_jobs SET status = ?, updated_at = ? WHERE id = ?')
          .run(input.status, new Date().toISOString(), job.id);
        return NextResponse.json({ job: db.prepare('SELECT * FROM cp_monitoring_jobs WHERE id = ?').get(job.id) });
      }
    }
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Cyber Protection operation failed' },
      { status: mapCpErrorStatus(err) }
    );
  }
}

export async function DELETE(req: NextRequest) {
  const auth = requireAuth(req);
  if (auth.errorResponse) return auth.errorResponse;
  const user = auth.ctx.user;

  try {
    const assetId = req.nextUrl.searchParams.get('assetId');
    const connectorId = req.nextUrl.searchParams.get('connectorId');
    const db = getDb();

    if (assetId) {
      if (!hasPermission(user, 'manage_assets')) {
        return NextResponse.json({ error: 'Access denied: missing manage_assets permission.' }, { status: 403 });
      }
      const asset = getAuthorizedCpAsset(user, assetId);
      db.prepare('DELETE FROM cp_monitoring_jobs WHERE asset_id = ?').run(asset.id);
      db.prepare('DELETE FROM cp_protected_assets WHERE id = ?').run(asset.id);
      writeAuditLog({
        userId: user.id,
        userEmail: user.email,
        organizationId: asset.organization_id,
        action: 'CP_ASSET_DELETED',
        resourceType: 'cp_protected_asset',
        resourceId: asset.id,
      });
      return NextResponse.json({ deleted: true, assetId: asset.id });
    }

    if (connectorId) {
      if (!hasPermission(user, 'manage_integrations')) {
        return NextResponse.json({ error: 'Access denied: missing manage_integrations permission.' }, { status: 403 });
      }
      const conn = db.prepare('SELECT id, organization_id, department_id FROM cp_connectors WHERE id = ?').get(connectorId) as
        | { id: string; organization_id: string; department_id: string | null }
        | undefined;
      if (!conn) return NextResponse.json({ error: 'Connector not found.' }, { status: 404 });
      const access = canAccessTenantResource(user, conn);
      if (!access.allowed) return NextResponse.json({ error: access.reason }, { status: 403 });
      db.prepare('DELETE FROM cp_connectors WHERE id = ?').run(conn.id);
      return NextResponse.json({ deleted: true, connectorId: conn.id });
    }

    return NextResponse.json({ error: 'assetId or connectorId query param is required.' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Delete failed' },
      { status: mapCpErrorStatus(err) }
    );
  }
}
