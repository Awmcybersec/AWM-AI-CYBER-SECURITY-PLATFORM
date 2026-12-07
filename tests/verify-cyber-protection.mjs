import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const PORT = 3014;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const RUN_ID = Date.now();
const DB_PATH = `/tmp/awm-cp-verify-${RUN_ID}.db`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function api(route, token = null, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (!headers['Content-Type']) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE_URL}${route}`, { ...opts, headers });
  const text = await res.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json, text, res };
}

async function approveResponseAction(token, responseAction) {
  if (responseAction.approval_status !== 'pending_approval') {
    return { status: 200, json: { responseAction } };
  }
  return api('/api/cp', token, {
    method: 'POST',
    body: JSON.stringify({
      action: 'decide_response',
      actionId: responseAction.id,
      decision: 'approved',
    }),
  });
}

async function run() {
  console.log('=== AWM Cyber Protection Infrastructure Verification ===');
  const standaloneServer = path.resolve('.next/standalone/server.js');
  assert.ok(fs.existsSync(standaloneServer), 'Standalone server missing — run build first.');

  const server = spawn('node', [standaloneServer], {
    env: {
      ...process.env,
      PORT: String(PORT),
      HOSTNAME: '127.0.0.1',
      AWM_DB_PATH: DB_PATH,
      AWM_PROJECT_ROOT: process.cwd(),
      AWM_SECRET_KEY: 'awm-cp-verify-secret-key-for-32-bytes!',
      AWM_SECRET_KEY_VERSION: '1',
      GEMINI_API_KEY: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let logs = '';
  server.stdout.on('data', (d) => {
    logs += d.toString();
  });
  server.stderr.on('data', (d) => {
    logs += d.toString();
  });

  try {
    let healthy = false;
    for (let i = 0; i < 60; i++) {
      try {
        const r = await fetch(`${BASE_URL}/api/health`);
        if (r.ok) {
          healthy = true;
          break;
        }
      } catch {
        // retry
      }
      await wait(250);
    }
    assert.ok(healthy, `Server failed health check on port ${PORT}. Logs:\n${logs}`);

    // 1. Setup Admin, Enterprise Analyst (same org, lacking approve_operation), and Isolated Org B User
    const setupRes = await api('/api/auth/setup', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Eng. Abdulkadir Mohamud',
        email: 'admin@awm.local',
        password: 'SuperSecurePassword!2026',
        confirmPassword: 'SuperSecurePassword!2026',
      }),
    });
    assert.equal(setupRes.status, 200, `Setup failed: ${setupRes.text}`);
    const adminToken = setupRes.json.token;

    const analystARes = await api('/api/admin/users', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Org A Analyst',
        email: 'analyst-a@awm.local',
        password: 'AnalystSecurePassword!2026',
        role: 'analyst',
        accountCategory: 'enterprise',
        organizationId: setupRes.json.user.organization_id || 'org-default-enterprise',
        granularRole: 'enterprise_analyst',
      }),
    });
    assert.ok(analystARes.status === 200 || analystARes.status === 201, `Create Org A Analyst failed: ${analystARes.text}`);

    const loginAnalystA = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'analyst-a@awm.local', password: 'AnalystSecurePassword!2026' }),
    });
    assert.equal(loginAnalystA.status, 200);
    const analystAToken = loginAnalystA.json.token;

    const orgBRes = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_organization',
        name: 'Gamma Isolated Corp',
        category: 'enterprise',
        deploymentMode: 'private_cloud',
      }),
    });
    assert.equal(orgBRes.status, 201, `Create org B failed: ${orgBRes.text}`);
    const orgBId = orgBRes.json.organization.id;

    const verifyOrgB = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_organization',
        organizationId: orgBId,
        decision: 'verified',
      }),
    });
    assert.equal(verifyOrgB.status, 200);

    const userBRes = await api('/api/admin/users', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Tenant B Admin',
        email: 'admin@gammacorp.local',
        password: 'GammaCorpSecurePassword!2026',
        role: 'admin',
        accountCategory: 'enterprise',
        organizationId: orgBId,
        granularRole: 'org_admin',
      }),
    });
    assert.ok(userBRes.status === 200 || userBRes.status === 201, `Create Tenant B user failed: ${userBRes.text}`);

    const loginB = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'admin@gammacorp.local', password: 'GammaCorpSecurePassword!2026' }),
    });
    assert.equal(loginB.status, 200);
    const tenantBToken = loginB.json.token;
    console.log('[PASS] 1. Auth actors (Org A Admin, Org A Analyst, Isolated Org B Admin) initialized.');

    // 2. Reject asset registration without ownerConfirmedAuth: true; verify honest NOT TESTED default + catalogs
    const rejectUnauth = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_asset',
        domainScope: 'enterprise',
        assetCategory: 'website',
        name: 'Unauthorized Target',
        targetValue: `http://127.0.0.1:${PORT}/api/fixtures/site`,
        environment: 'local_fixture',
        ownerConfirmedAuth: false,
      }),
    });
    assert.equal(rejectUnauth.status, 400, `Expected 400 without ownerConfirmedAuth, got ${rejectUnauth.status}`);

    const siteReg = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_asset',
        domainScope: 'enterprise',
        assetCategory: 'website',
        name: 'AWM Protected Fixture Portal',
        targetValue: `http://127.0.0.1:${PORT}/api/fixtures/site`,
        environment: 'local_fixture',
        operatingMode: 'ai_assisted',
        ownerConfirmedAuth: true,
        monitorIntervalSec: 120,
      }),
    });
    assert.equal(siteReg.status, 201, `Website register failed: ${siteReg.text}`);
    assert.equal(siteReg.json.asset.protection_status, 'NOT TESTED', 'New unverified asset MUST start at NOT TESTED');
    const siteAssetId = siteReg.json.asset.id;

    const apiReg = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_asset',
        domainScope: 'enterprise',
        assetCategory: 'api',
        name: 'AWM Protected Fixture API',
        targetValue: `http://127.0.0.1:${PORT}/api/fixtures/api`,
        environment: 'local_fixture',
        ownerConfirmedAuth: true,
      }),
    });
    assert.equal(apiReg.status, 201);
    assert.equal(apiReg.json.asset.protection_status, 'NOT TESTED');

    const personalReg = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_asset',
        domainScope: 'personal',
        assetCategory: 'personal_identity',
        name: 'Citizen Identity Watch',
        targetValue: 'citizen@example.org',
        ownerConfirmedAuth: true,
      }),
    });
    assert.equal(personalReg.status, 201);
    assert.equal(personalReg.json.asset.protection_status, 'NOT TESTED');

    const srvReg = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_asset',
        domainScope: 'infrastructure',
        assetCategory: 'physical_server',
        osFamily: 'linux',
        name: 'Core Linux Protection Host',
        targetValue: 'prod-core-01.internal',
        environment: 'production',
        operatingMode: 'ai_assisted',
        ownerConfirmedAuth: true,
      }),
    });
    assert.equal(srvReg.status, 201);
    assert.equal(srvReg.json.asset.protection_status, 'NOT TESTED');
    const srvAssetId = srvReg.json.asset.id;

    const wsInitial = await api('/api/cp', adminToken);
    assert.equal(wsInitial.status, 200, `Workspace GET failed: ${wsInitial.text}`);
    assert.equal(wsInitial.json.engines.length, 26, `Expected 26 native protection engines, got ${wsInitial.json.engines.length}`);
    assert.equal(wsInitial.json.aiAgents.length, 15, `Expected 15 specialized AI protection agents, got ${wsInitial.json.aiAgents.length}`);
    assert.equal(wsInitial.json.connectorMatrix.length, 15, 'Expected 15 integration connectors in honest matrix');
    assert.ok(wsInitial.json.connectorMatrix.every((c) => c.status === 'NOT CONFIGURED'), 'Unprovisioned connectors must report NOT CONFIGURED');
    console.log('[PASS] 2. Ownership guard, NOT TESTED honest default, 26 engines, 15 AI agents & 15 connectors verified.');

    // 3. Run Real Website & API Protection Checks
    const siteCheck = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'run_asset_check', assetId: siteAssetId }),
    });
    assert.equal(siteCheck.status, 200, `Website check failed: ${siteCheck.text}`);
    assert.ok(siteCheck.json.asset.baseline_sha256?.length === 64, 'Expected SHA-256 baseline hash captured');
    assert.notEqual(siteCheck.json.protectionStatus, 'NOT TESTED', 'Website status must update from real check');

    const apiCheck = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'run_asset_check', assetId: apiReg.json.asset.id }),
    });
    assert.equal(apiCheck.status, 200);
    console.log(`[PASS] 3. Live local website & API protection checks computed real SHA-256 baselines (${siteCheck.json.protectionStatus}).`);

    // 4. Email & Phishing Analyzer + SOC Bridge
    const phishRes = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'analyze_email_phishing',
        assetId: personalReg.json.asset.id,
        sender: 'cfo@company.com',
        replyTo: 'wire-transfer@lookalike-evil.invalid',
        subject: 'URGENT wire transfer invoice overdue',
        bodyText: 'Verify your account immediately via https://198.51.100.10/login and approve payment.',
        attachmentNames: ['invoice_payment.pdf.exe'],
        checkLiveDns: false,
      }),
    });
    assert.equal(phishRes.status, 200, `Phishing analysis failed: ${phishRes.text}`);
    assert.ok(phishRes.json.alerts.length >= 2, 'Expected Reply-To mismatch + dangerous .exe attachment alerts');
    assert.ok(phishRes.json.telemetryEvent.soc_event_id, 'Expected bridged SOC telemetry event ID');
    assert.ok(phishRes.json.alerts.every((a) => Boolean(a.soc_alert_id)), 'Expected bridged SOC alerts');
    console.log(`[PASS] 4. Email/BEC phishing analysis raised ${phishRes.json.alerts.length} real alert(s) bridged to SOC/SIEM.`);

    // 5. Endpoint Agent Enrollment, Token Enforcement (401), Ransomware/Anomalous Telemetry -> AT RISK
    const enrollRes = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'enroll_agent',
        assetId: srvAssetId,
        hostname: 'prod-core-01',
        osFamily: 'linux',
        osVersion: 'Ubuntu 24.04 LTS',
        heartbeatIntervalSec: 30,
      }),
    });
    assert.equal(enrollRes.status, 201, `Enroll agent failed: ${enrollRes.text}`);
    const agentId = enrollRes.json.agent.id;
    const agentToken = enrollRes.json.enrollmentToken;
    assert.ok(agentToken.startsWith('awmcp_'));

    const unauthAgent = await api('/api/cp/agent', null, {
      method: 'POST',
      body: JSON.stringify({ telemetry: { cpu_percent: 12 } }),
    });
    assert.equal(unauthAgent.status, 401, 'Agent route must reject missing token with 401');

    const badAgent = await api('/api/cp/agent', 'awmcp_invalid_token_12345', {
      method: 'POST',
      body: JSON.stringify({ telemetry: { cpu_percent: 12 } }),
    });
    assert.equal(badAgent.status, 401, 'Agent route must reject forged token with 401');

    const healthyHb = await api('/api/cp/agent', agentToken, {
      method: 'POST',
      body: JSON.stringify({
        hostname: 'prod-core-01',
        osVersion: 'Ubuntu 24.04.1 LTS',
        telemetry: {
          cpu_percent: 18,
          memory_percent: 42,
          disk_percent: 51,
          firewall_enabled: true,
          ssh_password_auth: false,
          audit_logging_enabled: true,
        },
      }),
    });
    assert.equal(healthyHb.status, 200, `Agent healthy heartbeat failed: ${healthyHb.text}`);

    // Execute real CLI agent once (--once) to verify POSIX posture & FIM digest ingestion
    await new Promise((resolve, reject) => {
      const cliAgent = spawn(
        'node',
        ['agent/awm-protection-agent.mjs', '--url', BASE_URL, '--token', agentToken, '--once'],
        { stdio: ['ignore', 'pipe', 'pipe'] }
      );
      let cliOut = '';
      cliAgent.stdout.on('data', (d) => {
        cliOut += d.toString();
      });
      cliAgent.stderr.on('data', (d) => {
        cliOut += d.toString();
      });
      cliAgent.on('exit', (code) => {
        if (code === 0 && cliOut.includes('Heartbeat OK')) resolve();
        else reject(new Error(`awm-protection-agent.mjs --once exited ${code}: ${cliOut}`));
      });
    });

    // Trigger extended CP native engines (Identity, Mobile, Home Network, Perimeter IDS, DDoS, Ransomware)
    const attackHb = await api('/api/cp/agent', agentToken, {
      method: 'POST',
      body: JSON.stringify({
        hostname: 'prod-core-01',
        eventCategory: 'process_alert',
        telemetry: {
          cpu_percent: 98,
          memory_percent: 88,
          process_name: 'vssadmin',
          command_line: 'vssadmin delete shadows /all /quiet',
          src_ip: '203.0.113.77',
          user_name: 'svc-backup',
          breach_exposed: true,
          mfa_enabled: false,
          root_detected: true,
          exposed_router_admin: true,
          port_sweep_detected: true,
          exposed_ports: [445, 3389],
          http_429_503_spike: true,
          requests_per_sec: 1200,
        },
      }),
    });
    assert.equal(attackHb.status, 200, `Agent attack heartbeat failed: ${attackHb.text}`);
    assert.equal(attackHb.json.protectionStatus, 'AT RISK', `Expected AT RISK on ransomware command, got ${attackHb.json.protectionStatus}`);
    assert.ok(attackHb.json.alertsCreated >= 6, `Expected >= 6 native CP engine alerts, got ${attackHb.json.alertsCreated}`);
    const wsEnginesCheck = await api('/api/cp', adminToken);
    assert.ok(wsEnginesCheck.json.daemonStatus?.initialized, 'Expected CP daemon initialized in workspace bundle');
    const healthRes = await api('/api/health', adminToken);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.json.registeredCpEngines, 26);
    assert.ok(healthRes.json.cyberProtectionDaemon?.initialized, 'Expected CP daemon status in /api/health');
    console.log('[PASS] 5. Agent enrollment (401), real CLI --once telemetry, extended CP native engines & daemon status verified.');

    // 6. Stale Heartbeat Sweep -> OFFLINE
    const db = new DatabaseSync(DB_PATH);
    const staleIso = new Date(Date.now() - 20 * 60_000).toISOString();
    db.prepare('UPDATE cp_protection_agents SET last_heartbeat_at = ? WHERE id = ?').run(staleIso, agentId);
    db.close();

    const sweepRes = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'sweep_heartbeats' }),
    });
    assert.equal(sweepRes.status, 200);
    assert.ok(sweepRes.json.offlinedCount >= 1, 'Expected stale agent marked OFFLINE');

    const wsAfterSweep = await api('/api/cp', adminToken);
    const sweptSrv = wsAfterSweep.json.assets.find((a) => a.id === srvAssetId);
    assert.equal(sweptSrv.protection_status, 'OFFLINE', 'Stale agent asset must report OFFLINE honestly');
    console.log('[PASS] 6. Missed heartbeat sweep transitioned stale agent & asset to OFFLINE.');

    // 7. AI Agent Offline Honesty & human_manual Mode Enforcement
    const aiUnavailable = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'run_ai_agent',
        agentId: 'ai_cp_ransomware_early_warning',
        targetType: 'asset',
        targetId: srvAssetId,
        operatingMode: 'ai_assisted',
      }),
    });
    assert.equal(aiUnavailable.status, 200, `AI unavailable test failed: ${aiUnavailable.text}`);
    assert.equal(aiUnavailable.json.investigation.ai_status, 'unavailable', 'Must report unavailable when GEMINI_API_KEY missing');

    const aiManualDisabled = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'run_ai_agent',
        agentId: 'ai_cp_ransomware_early_warning',
        targetType: 'asset',
        targetId: srvAssetId,
        operatingMode: 'human_manual',
      }),
    });
    assert.equal(aiManualDisabled.status, 200);
    assert.equal(aiManualDisabled.json.investigation.ai_status, 'disabled', 'human_manual mode must disable AI execution');
    console.log('[PASS] 7. AI agents honestly report unavailable (no key) & disabled (human_manual).');

    // 8. Policy-Controlled Response, Analyst RBAC Gate, Blocked External Connector, Controlled Local Block + Rollback
    const lowRiskResp = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'request_response',
        assetId: srvAssetId,
        actionType: 'notify_owner',
        executionMode: 'controlled_local',
        targetEntity: 'admin@awm.local',
        reason: 'Low-risk owner notification test',
        rollbackPlan: 'Dismiss notification.',
      }),
    });
    assert.equal(lowRiskResp.status, 201);
    assert.equal(lowRiskResp.json.responseAction.approval_status, 'auto_approved');
    assert.equal(lowRiskResp.json.responseAction.execution_status, 'executed');
    assert.match(lowRiskResp.json.responseAction.result_notes, /in-app notification/);
    const ownerNotifications = await api('/api/notifications', adminToken);
    assert.ok(
      ownerNotifications.json.notifications.some((notification) =>
        notification.message === 'Low-risk owner notification test'
      ),
      'notify_owner must create a tenant-scoped in-app notification for the owner'
    );

    const missingRecoveryRequest = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'request_response',
        assetId: srvAssetId,
        actionType: 'backup_snapshot_lock',
        executionMode: 'controlled_local',
        targetEntity: 'prod-core-01',
        reason: 'Ensure absent recovery plans do not produce success-shaped results',
        rollbackPlan: 'No local rollback is available.',
      }),
    });
    const missingRecoveryResult = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'decide_response',
        actionId: missingRecoveryRequest.json.responseAction.id,
        decision: 'approved',
      }),
    });
    assert.equal(missingRecoveryResult.json.responseAction.execution_status, 'failed');
    assert.match(missingRecoveryResult.json.responseAction.result_notes, /No recovery plan exists/);

    const highRiskExt = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'request_response',
        assetId: srvAssetId,
        actionType: 'isolate_host',
        executionMode: 'external_connector',
        targetEntity: 'prod-core-01',
        reason: 'Isolate host after vssadmin shadow deletion',
        rollbackPlan: 'Unisolate host in EDR console after cleanup.',
      }),
    });
    assert.equal(highRiskExt.status, 201);
    assert.equal(highRiskExt.json.responseAction.approval_status, 'pending_approval', 'High-risk containment MUST wait for human approval');
    const isolateId = highRiskExt.json.responseAction.id;

    // Analyst lacks approve_operation -> 403
    const analystApproveAttempt = await api('/api/cp', analystAToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'decide_response',
        actionId: isolateId,
        decision: 'approved',
      }),
    });
    assert.equal(analystApproveAttempt.status, 403, `Expected 403 for analyst without approve_operation, got ${analystApproveAttempt.status}`);

    // Admin approves external isolate_host without connected EDR -> blocked_no_connector
    const adminApproveExt = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'decide_response',
        actionId: isolateId,
        decision: 'approved',
        note: 'Attempt external isolation',
      }),
    });
    assert.equal(adminApproveExt.status, 200);
    assert.equal(
      adminApproveExt.json.responseAction.execution_status,
      'blocked_no_connector',
      'Must fail closed as blocked_no_connector when EDR connector is NOT CONFIGURED'
    );

    // Controlled local IP block -> rollback
    const localBlockReq = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'request_response',
        assetId: srvAssetId,
        actionType: 'block_ip',
        executionMode: 'controlled_local',
        targetEntity: '203.0.113.77',
        reason: 'Block attacker C2 IP in tenant blocklist',
        rollbackPlan: 'Remove 203.0.113.77 from tenant blocklist.',
      }),
    });
    assert.equal(localBlockReq.status, 201);
    const localBlockId = localBlockReq.json.responseAction.id;
    const localBlockExec = await approveResponseAction(adminToken, localBlockReq.json.responseAction);
    assert.equal(localBlockExec.status, 200);
    assert.equal(localBlockExec.json.responseAction.execution_status, 'executed');
    assert.match(localBlockExec.json.responseAction.result_notes, /does not enforce a host, firewall, endpoint, or network control/);

    const duplicateLocalExec = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'execute_response', actionId: localBlockId }),
    });
    assert.equal(duplicateLocalExec.status, 400, 'A response action must not execute more than once');

    const repeatedDecision = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'decide_response', actionId: localBlockId, decision: 'approved' }),
    });
    assert.equal(repeatedDecision.status, 400, 'A finalized response action must not be approved again');

    const localRollback = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'rollback_response', actionId: localBlockId }),
    });
    assert.equal(localRollback.status, 200);
    assert.equal(localRollback.json.responseAction.execution_status, 'rolled_back');
    const repeatedRollback = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'rollback_response', actionId: localBlockId }),
    });
    assert.equal(repeatedRollback.status, 400, 'A rolled-back action must not be rolled back again');
    console.log('[PASS] 8. Approval gates, analyst RBAC 403, local-only policy disclosure, and response-action state transitions verified.');

    // 9. Incident 13-Stage Lifecycle + Recovery SHA-256 Verification Gate
    const alertsForSrv = wsAfterSweep.json.alerts.filter((a) => a.asset_id === srvAssetId);
    const incRes = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_incident',
        assetId: srvAssetId,
        title: 'Ransomware Shadow Copy Deletion Attempt',
        summary: 'Detected vssadmin delete shadows on prod-core-01',
        severity: 'CRITICAL',
        alertIds: alertsForSrv.map((a) => a.id),
      }),
    });
    assert.equal(incRes.status, 201);
    const incidentId = incRes.json.incident.id;

    const analystHumanStage = await api('/api/cp', analystAToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'advance_incident',
        incidentId,
        stage: 'HUMAN_APPROVED',
        note: 'Attempting unauthorized human approval transition',
      }),
    });
    assert.equal(analystHumanStage.status, 403);

    const backupDigest = crypto.createHash('sha256').update('clean-backup-snapshot-2026').digest('hex');
    const recPlanRes = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_recovery_plan',
        assetId: srvAssetId,
        incidentId,
        planName: 'Immutable Vault Restore Verification',
        backupSource: 's3://awm-immutable-backups/prod-core-01/2026-12-06.tar.zst',
        backupSha256: backupDigest,
      }),
    });
    assert.equal(recPlanRes.status, 201);
    const planId = recPlanRes.json.plan.id;

    // Must FAIL while CRITICAL alert is open & mismatched SHA-256
    const failRec = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_recovery',
        planId,
        observedBackupSha256: '0'.repeat(64),
        serviceHealthyConfirmed: true,
      }),
    });
    assert.equal(failRec.status, 200);
    assert.equal(failRec.json.passed, false);
    assert.equal(failRec.json.plan.verification_status, 'FAILED');
    assert.ok(failRec.json.reasons.length >= 2, 'Expected both checksum mismatch and open CRITICAL alert blockers');

    // Resolve alerts on asset & verify with matching SHA-256
    for (const al of alertsForSrv) {
      const upd = await api('/api/cp', adminToken, {
        method: 'POST',
        body: JSON.stringify({ action: 'update_alert_status', alertId: al.id, status: 'resolved' }),
      });
      assert.equal(upd.status, 200);
    }

    const passRec = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_recovery',
        planId,
        observedBackupSha256: backupDigest,
        serviceHealthyConfirmed: true,
        notes: 'Checksum verified and service probe green',
      }),
    });
    assert.equal(passRec.status, 200);
    assert.equal(passRec.json.passed, true, `Expected recovery pass, got reasons: ${JSON.stringify(passRec.json.reasons)}`);
    assert.equal(passRec.json.plan.verification_status, 'VERIFIED_RESTORED');
    console.log('[PASS] 9. Incident RBAC lifecycle & SHA-256 + open-alert recovery verification gates passed.');

    // 10. Connector Secret Encryption + SHA-256 Report Generation
    const connRes = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'upsert_connector',
        connectorType: 'firewall',
        name: 'Enterprise Edge Firewall',
        endpointUrl: 'https://fw-api.internal.invalid/v1/health',
        authScheme: 'bearer_token',
        secretToken: 'super-secret-fw-token-2026',
      }),
    });
    assert.equal(connRes.status, 201);
    assert.equal(connRes.json.connector.status, 'NOT CONFIGURED', 'Must require live connectivity verification before CONNECTED');
    assert.equal(connRes.json.connector.has_credentials, 1);

    const db2 = new DatabaseSync(DB_PATH, { readOnly: true });
    const rawConnRow = db2.prepare('SELECT encrypted_secret_json FROM cp_connectors WHERE id = ?').get(connRes.json.connector.id);
    assert.ok(rawConnRow.encrypted_secret_json && !rawConnRow.encrypted_secret_json.includes('super-secret-fw-token-2026'));

    const fixtureConnectorUrl = `http://127.0.0.1:${PORT}/api/fixtures/api/cp-connector`;
    const fixtureConnector = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'upsert_connector',
        connectorType: 'firewall',
        name: 'Controlled Firewall Fixture',
        endpointUrl: fixtureConnectorUrl,
      }),
    });
    assert.equal(fixtureConnector.status, 201);
    const connectorTest = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'test_connector', connectorId: fixtureConnector.json.connector.id }),
    });
    assert.equal(connectorTest.status, 200);
    assert.equal(connectorTest.json.connector.status, 'CONNECTED');

    const confirmedExternalRequest = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'request_response',
        actionType: 'block_ip',
        executionMode: 'external_connector',
        targetEntity: '203.0.113.88',
        reason: 'Confirm external connector acknowledgment',
        rollbackPlan: 'Remove the rule through the external firewall.',
      }),
    });
    assert.equal(confirmedExternalRequest.status, 201);
    const confirmedExternal = await approveResponseAction(adminToken, confirmedExternalRequest.json.responseAction);
    assert.equal(confirmedExternal.status, 200);
    assert.equal(confirmedExternal.json.responseAction.execution_status, 'executed');
    assert.match(confirmedExternal.json.responseAction.result_notes, /confirmed execution/);

    const externalRollback = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'rollback_response', actionId: confirmedExternal.json.responseAction.id }),
    });
    assert.equal(externalRollback.status, 400, 'Internal rollback must not claim to undo an external connector action');

    const unconfirmedUrl = `http://127.0.0.1:${PORT}/api/fixtures/api/cp-connector-unconfirmed`;
    await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'upsert_connector',
        connectorType: 'firewall',
        name: 'Unconfirmed Firewall Fixture',
        endpointUrl: unconfirmedUrl,
      }),
    });
    const unconfirmedTest = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'test_connector', connectorId: fixtureConnector.json.connector.id }),
    });
    assert.equal(unconfirmedTest.json.connector.status, 'CONNECTED');
    const unconfirmedRequest = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'request_response',
        actionType: 'block_ip',
        executionMode: 'external_connector',
        targetEntity: '203.0.113.89',
        reason: 'Reject unconfirmed external connector response',
        rollbackPlan: 'No external action should be considered complete.',
      }),
    });
    const unconfirmedExecution = await approveResponseAction(adminToken, unconfirmedRequest.json.responseAction);
    assert.equal(unconfirmedExecution.json.responseAction.execution_status, 'failed');
    assert.match(unconfirmedExecution.json.responseAction.result_notes, /without a matching execution confirmation/);

    const db3 = new DatabaseSync(DB_PATH);
    db3.prepare("UPDATE cp_connectors SET endpoint_url = 'http://169.254.169.254/latest/meta-data/' WHERE id = ?")
      .run(fixtureConnector.json.connector.id);
    db3.close();
    const unsafeRequest = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'request_response',
        actionType: 'block_ip',
        executionMode: 'external_connector',
        targetEntity: '203.0.113.90',
        reason: 'Ensure connector address is revalidated at execution',
        rollbackPlan: 'No external action should be considered complete.',
      }),
    });
    const unsafeExecution = await approveResponseAction(adminToken, unsafeRequest.json.responseAction);
    assert.equal(unsafeExecution.json.responseAction.execution_status, 'failed');
    assert.match(unsafeExecution.json.responseAction.result_notes, /metadata addresses are strictly blocked/i);

    const rptRes = await api('/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'generate_report',
        customerMode: 'enterprise',
        reportType: 'protection_posture',
      }),
    });
    assert.equal(rptRes.status, 201);
    assert.equal(rptRes.json.report.integrity_sha256.length, 64);
    assert.ok(rptRes.json.report.markdown_content.includes('Explicit Monitoring Gaps & Limitations'));
    console.log('[PASS] 10. Connector secret encryption, explicit action acknowledgment, execution-time URL safety, rollback boundaries, and report integrity verified.');

    // 11. Multi-Tenant Cross-Org Isolation (403 on read/check/delete + isolated GET list)
    const crossCheck = await api('/api/cp', tenantBToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'run_asset_check', assetId: siteAssetId }),
    });
    assert.equal(crossCheck.status, 403, `Expected cross-tenant 403 on run_asset_check, got ${crossCheck.status}`);

    const crossDel = await api(`/api/cp?assetId=${siteAssetId}`, tenantBToken, { method: 'DELETE' });
    assert.equal(crossDel.status, 403, `Expected cross-tenant 403 on DELETE, got ${crossDel.status}`);

    const wsOrgB = await api('/api/cp', tenantBToken);
    assert.equal(wsOrgB.status, 200);
    assert.equal(wsOrgB.json.assets.length, 0, 'Tenant B MUST NOT see Tenant A protected assets');
    console.log('[PASS] 11. Multi-tenant strict 403 & zero data leakage verified.');

    // 12. SQLite Integrity + Migration v14 Verification
    const integ = db2.prepare('PRAGMA integrity_check').get();
    assert.equal(integ.integrity_check, 'ok');
    const mig = db2.prepare('SELECT version FROM schema_migrations WHERE version = 14').get();
    assert.equal(mig?.version, 14, 'Expected schema migration v14 recorded');
    db2.close();
    console.log('[PASS] 12. SQLite PRAGMA integrity_check === ok & v14 migration verified.');

    console.log('\nALL AWM CYBER PROTECTION INFRASTRUCTURE CHECKS PASSED.');
  } finally {
    server.kill('SIGTERM');
    await wait(300);
    try {
      fs.unlinkSync(DB_PATH);
    } catch {
      // ignore
    }
  }
}

run().catch((err) => {
  console.error('\nCYBER PROTECTION VERIFICATION FAILED:', err);
  process.exit(1);
});
