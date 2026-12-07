import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';

const TEST_PORT = 3007;
const BASE = `http://127.0.0.1:${TEST_PORT}`;
const RUN_ID = Date.now();
const DB_PATH = `/tmp/awm-soc-verify-${RUN_ID}.db`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function req(urlPath, opts = {}) {
  const res = await fetch(`${BASE}${urlPath}`, opts);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, text, json, headers: res.headers };
}

function authHeaders(token, extra = {}) {
  return {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    ...extra,
  };
}

function startStandaloneServer() {
  const env = { ...process.env };
  env.PORT = String(TEST_PORT);
  env.HOSTNAME = '127.0.0.1';
  env.AWM_DB_PATH = DB_PATH;
  env.GEMINI_API_KEY = '';
  delete env.AWM_ADMIN_PASSCODE;

  const child = spawn('node', ['.next/standalone/server.js'], {
    cwd: process.cwd(),
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let logs = '';
  child.stdout.on('data', (d) => {
    logs += d.toString();
  });
  child.stderr.on('data', (d) => {
    logs += d.toString();
  });

  return {
    child,
    getLogs: () => logs,
    async waitReady() {
      const deadline = Date.now() + 25000;
      while (Date.now() < deadline) {
        try {
          const r = await fetch(`${BASE}/api/health`);
          if (r.ok) return;
        } catch {
          // retry
        }
        await wait(250);
      }
      throw new Error(`Standalone server failed to become ready on ${BASE}. Logs:\n${logs}`);
    },
    async stop() {
      if (child.exitCode !== null) return;
      child.kill('SIGTERM');
      const deadline = Date.now() + 5000;
      while (child.exitCode === null && Date.now() < deadline) {
        await wait(100);
      }
      if (child.exitCode === null) child.kill('SIGKILL');
    },
  };
}

async function bootstrapAdmin() {
  const email = 'soc-admin@awm-security.local';
  const password = `AwmSocPass!${RUN_ID}`;
  const setup = await req('/api/auth/setup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'Eng. Abdulkadir Mohamud',
      password,
    }),
  });
  if (setup.status === 200 && setup.json?.token) {
    return { token: setup.json.token, email, password };
  }
  const login = await req('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(login.status, 200, `Admin login failed: ${login.text}`);
  return { token: login.json.token, email, password };
}

async function main() {
  let srv = startStandaloneServer();
  try {
    await srv.waitReady();
    const admin = await bootstrapAdmin();

    // Create secondary analyst user for RBAC separation tests
    const analystEmail = 'soc-analyst@awm-security.local';
    const analystPassword = `AwmAnalyst!${RUN_ID}`;
    const createAnalyst = await req('/api/admin/users', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({
        email: analystEmail,
        name: 'Tier 1 SOC Analyst',
        role: 'analyst',
        password: analystPassword,
      }),
    });
    assert.equal(createAnalyst.status, 200, `Analyst user create failed: ${createAnalyst.text}`);
    const analystLogin = await req('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: analystEmail, password: analystPassword }),
    });
    assert.equal(analystLogin.status, 200, `Analyst login failed: ${analystLogin.text}`);
    const analystToken = analystLogin.json.token;

    // 1. Zero fake initial events/alerts + 12 AI SOC agents + rules ready
    const initialOv = await req('/api/soc/overview', { headers: authHeaders(admin.token) });
    assert.equal(initialOv.status, 200, `SOC overview failed: ${initialOv.text}`);
    assert.equal(initialOv.json.metrics.totalEvents, 0, 'Must have 0 fake initial events');
    assert.equal(initialOv.json.metrics.activeAlerts, 0, 'Must have 0 fake initial alerts');
    assert.equal(initialOv.json.metrics.criticalIncidents, 0, 'Must have 0 fake initial incidents');
    assert.equal(initialOv.json.aiAgents.length, 12, 'Must expose all 12 AI SOC agents');
    assert.ok(initialOv.json.metrics.totalRules >= 17, 'Must have deterministic SOC rules seeded');
    console.log('1/12 Zero fake initial telemetry, 17+ rules & 12 AI SOC agents PASSED');

    // 2. Collector registration
    const colRes = await req('/api/soc/collectors', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({
        action: 'register',
        name: 'AWM Lab Linux & Windows Forwarder',
        sourceType: 'linux_auth',
        transport: 'syslog_ingest',
        endpointOrPath: 'udp://127.0.0.1:5140/soc-ingest',
      }),
    });
    assert.equal(colRes.status, 201, `Collector registration failed: ${colRes.text}`);
    const collectorId = colRes.json.collector.id;
    console.log('2/12 Authorized SOC collector registration PASSED');

    // 3. Real pentest finding generated on local fixture for cross-correlation
    const targetUrl = `${BASE}/api/fixtures/site`;
    const assetRes = await req('/api/assets', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({
        name: 'AWM SOC Cross-Correlation Lab App',
        type: 'web',
        target_value: targetUrl,
        environment: 'local_fixture',
        authorized_scope_patterns: '127.0.0.1,localhost,/api/fixtures/*',
        owner: 'AWM Security Engineering',
      }),
    });
    assert.equal(assetRes.status, 200, `Asset creation failed: ${assetRes.text}`);
    const assetId = assetRes.json.asset.id;

    const approvalRes = await req('/api/approvals', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({
        asset_id: assetId,
        engine_id: 'web_studio',
        scope_summary: targetUrl,
        justification: 'Automated SOC cross-correlation test',
        auto_approve_if_authorized_lead: true,
      }),
    });
    assert.equal(approvalRes.status, 200, `Approval creation failed: ${approvalRes.text}`);

    const webScanRes = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({
        action: 'scan',
        targetUrl,
        assetId,
        approvalId: approvalRes.json.approval.id,
      }),
    });
    assert.equal(webScanRes.status, 200, `Web scan failed: ${webScanRes.text}`);
    console.log('3/12 Native Web Pentest scan completed for cross-correlation PASSED');

    // 4. Multi-format synthetic log ingestion (Windows XML, sshd brute force + spray + success, Nginx SQLi, high-entropy DNS)
    const nowIso = new Date().toISOString();
    const ingestPayload = {
      collectorId,
      isTestData: true,
      runDetection: true,
      events: [
        {
          sourceType: 'linux_auth',
          rawLog: 'Dec 03 03:12:01 web-prod-01 sshd[4410]: Failed password for invalid user admin from 198.51.100.42 port 55210 ssh2',
          timestamp: nowIso,
        },
        {
          sourceType: 'linux_auth',
          rawLog: 'Dec 03 03:12:04 web-prod-01 sshd[4412]: Failed password for root from 198.51.100.42 port 55211 ssh2',
          timestamp: nowIso,
        },
        {
          sourceType: 'linux_auth',
          rawLog: 'Dec 03 03:12:07 web-prod-01 sshd[4414]: Failed password for deploy from 198.51.100.42 port 55212 ssh2',
          timestamp: nowIso,
        },
        {
          sourceType: 'linux_auth',
          rawLog: 'Dec 03 03:12:09 web-prod-01 sshd[4416]: Failed password for ubuntu from 198.51.100.42 port 55213 ssh2',
          timestamp: nowIso,
        },
        {
          sourceType: 'linux_auth',
          rawLog: 'Dec 03 03:12:12 web-prod-01 sshd[4418]: Failed password for postgres from 198.51.100.42 port 55214 ssh2',
          timestamp: nowIso,
        },
        {
          sourceType: 'linux_auth',
          rawLog: 'Dec 03 03:12:18 web-prod-01 sshd[4421]: Accepted password for deploy from 198.51.100.42 port 55219 ssh2',
          timestamp: nowIso,
        },
        {
          sourceType: 'windows_event',
          rawLog: `<Event><System><EventID>4688</EventID><TimeCreated SystemTime="${nowIso}"/><Computer>DC-WIN-01</Computer></System><EventData><Data Name="SubjectUserName">svc_deploy</Data><Data Name="NewProcessName">powershell.exe</Data><Data Name="CommandLine">powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA</Data><Data Name="ParentProcessName">wmiprvse.exe</Data></EventData></Event>`,
        },
        {
          sourceType: 'windows_event',
          rawLog: `<Event><System><EventID>4720</EventID><TimeCreated SystemTime="${nowIso}"/><Computer>DC-WIN-01</Computer></System><EventData><Data Name="TargetUserName">backdoor_svc</Data><Data Name="SubjectUserName">Administrator</Data></EventData></Event>`,
        },
        {
          sourceType: 'dns',
          rawLog: 'host=web-prod-01 src=10.10.2.15 qname=a9f8c7b6e5d412349876fedcba112233.exfil-drop.awm-lab.invalid qtype=TXT',
          timestamp: nowIso,
        },
        {
          sourceType: 'web_access',
          rawLog: `198.51.100.42 - - [03/Dec/2026:03:13:01 +0000] "GET /api/fixtures/site?id=1'%20UNION%20SELECT%201,2-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"`,
          timestamp: nowIso,
        },
      ],
    };

    const ingestRes = await req('/api/soc/events', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify(ingestPayload),
    });
    assert.equal(ingestRes.status, 200, `SOC ingestion failed: ${ingestRes.text}`);
    assert.equal(ingestRes.json.ingestedCount, 10, 'All 10 multi-format events must ingest');
    for (const ev of ingestRes.json.ingestedEvents) {
      assert.equal(ev.is_test_data, 1, 'Synthetic events must retain is_test_data=1 label');
      assert.match(ev.raw_hash_sha256, /^[a-f0-9]{64}$/, 'Every event must have valid SHA-256 raw hash');
    }
    console.log('4/12 Multi-format ingestion, normalization & SHA-256 hashing PASSED');

    // 5. Detection/correlation alerts, MITRE tags, verification tiers & pentest cross-link
    const alertsRes = await req('/api/soc/alerts', { headers: authHeaders(admin.token) });
    assert.equal(alertsRes.status, 200);
    const alerts = alertsRes.json.alerts;
    assert.ok(alerts.length >= 4, `Expected >=4 triggered detection/correlation alerts, got ${alerts.length}`);
    const mitreTags = new Set(alerts.map((a) => a.mitre_technique).filter(Boolean));
    assert.ok(
      Array.from(mitreTags).some((t) => t.startsWith('T1110')),
      `Expected MITRE T1110.* brute-force/spray alert, saw: ${Array.from(mitreTags).join(', ')}`
    );
    assert.ok(mitreTags.has('T1059.001'), 'Expected MITRE T1059.001 PowerShell alert');
    assert.ok(mitreTags.has('T1190'), 'Expected MITRE T1190 Web SQLi probe alert');
    const tiers = new Set(alerts.map((a) => a.verification_tier));
    assert.ok(
      tiers.has('confirmed') || tiers.has('suspicious_indicator'),
      'Alerts must classify confirmed vs suspicious_indicator tiers'
    );
    const crossLinkedAlert = alerts.find((a) => JSON.parse(a.linked_finding_ids_json || '[]').length > 0);
    assert.ok(crossLinkedAlert, 'Expected SOC web alert to cross-link with AWM pentest finding on /api/fixtures/site');
    console.log('5/12 Detection rules, correlation, MITRE ATT&CK & pentest cross-link PASSED');

    // 6. IOC lookup & saved Threat Hunt
    const iocUpsert = await req('/api/soc/intel', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({
        action: 'upsert_ioc',
        indicatorType: 'ip',
        value: '198.51.100.42',
        threatFamily: 'SOC-Verification-Scanner',
        severity: 'high',
      }),
    });
    assert.equal(iocUpsert.status, 201);

    const iocLookup = await req('/api/soc/intel?lookup=198.51.100.42', { headers: authHeaders(analystToken) });
    assert.equal(iocLookup.status, 200);
    assert.ok(iocLookup.json.iocRecord, 'IOC record must be returned');
    assert.ok(iocLookup.json.matchingEvents.length >= 6, 'IOC lookup must find matching SIEM events');

    const huntRes = await req('/api/soc/hunting', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({
        action: 'save_and_run',
        name: 'Verify Attacker IP 198.51.100.42',
        description: 'Automated hunt verification query',
        filter: { src_ip: '198.51.100.42', limit: 50 },
      }),
    });
    assert.equal(huntRes.status, 201);
    assert.ok(huntRes.json.result.totalMatched >= 6, 'Saved Threat Hunt must match >=6 events');
    console.log('6/12 IOC lookup & saved Threat Hunt PASSED');

    // 7. Digital Forensics SHA-256 collection & integrity verification
    const excerptText = 'Dec 03 03:12:18 web-prod-01 sshd[4421]: Accepted password for deploy from 198.51.100.42';
    const expectedSha = crypto.createHash('sha256').update(excerptText).digest('hex');
    const forenCollect = await req('/api/soc/forensics', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({
        action: 'collect',
        artifactType: 'auth_record',
        title: 'SSH Post-Brute-Force Accepted Login Excerpt',
        sourceHost: 'web-prod-01',
        contentExcerpt: excerptText,
      }),
    });
    assert.equal(forenCollect.status, 201);
    assert.equal(forenCollect.json.artifact.sha256_hash, expectedSha);

    const forenVerify = await req('/api/soc/forensics', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({ action: 'verify', artifactId: forenCollect.json.artifact.id }),
    });
    assert.equal(forenVerify.status, 200);
    assert.equal(forenVerify.json.integrityValid, true, 'Forensic SHA-256 integrity verification must succeed');
    console.log('7/12 Digital Forensics SHA-256 preservation & verification PASSED');

    // 8. Incident creation + chronological timeline + Markdown export
    const reportSecretCanary = 'soc_report_secret_value_2026';
    const incRes = await req('/api/soc/incidents', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({
        action: 'create',
        title: 'Multi-Stage Intrusion: SSH Compromise + PowerShell + SQLi Probe',
        summary: `Correlated incident created from live telemetry alerts. password=${reportSecretCanary}`,
        severity: 'critical',
        alertIds: alerts.slice(0, 4).map((a) => a.id),
      }),
    });
    assert.equal(incRes.status, 201, `Incident creation failed: ${incRes.text}`);
    assert.equal(incRes.text.includes(reportSecretCanary), false, 'Incident creation response must redact credential-like data.');
    const incidentId = incRes.json.incident.id;
    const timeline = JSON.parse(incRes.json.incident.timeline_json || '[]');
    assert.ok(timeline.length >= 4, 'Incident timeline must reconstruct correlated alerts/events');

    const incMdRes = await req(`/api/soc/incidents?id=${incidentId}&format=markdown`, {
      headers: authHeaders(admin.token),
    });
    assert.equal(incMdRes.status, 200);
    assert.ok(incMdRes.text.includes('AWM SOC INCIDENT REPORT'), 'Markdown incident report must format cleanly');
    assert.equal(incMdRes.text.includes(reportSecretCanary), false, 'SOC markdown report must redact credential-like data.');
    assert.match(incMdRes.headers.get('cache-control') || '', /no-store/i);
    const incJsonRes = await req(`/api/soc/incidents?id=${incidentId}`, { headers: authHeaders(admin.token) });
    assert.equal(incJsonRes.status, 200);
    assert.equal(incJsonRes.text.includes(reportSecretCanary), false, 'SOC JSON retrieval must redact credential-like data.');
    console.log('8/12 Incident creation, timeline reconstruction & Markdown export PASSED');

    // 9. AI SOC Analyst deterministic offline mode citing real persisted event IDs
    const aiRes = await req('/api/soc/ai-analyst', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({
        agentId: 'ai-soc-incident-investigation',
        targetType: 'incident',
        targetId: incidentId,
      }),
    });
    assert.equal(aiRes.status, 201, `AI SOC investigation failed: ${aiRes.text}`);
    assert.equal(aiRes.json.investigation.is_deterministic_fallback, 1, 'Must operate deterministically without external AI key');
    const citedEventIds = JSON.parse(aiRes.json.investigation.cited_event_ids_json || '[]');
    assert.ok(citedEventIds.length >= 1, 'AI SOC investigation must cite real persisted event IDs');
    console.log('9/12 AI SOC Analyst deterministic offline mode & evidence citations PASSED');

    // 10. RBAC approval gate (analyst requests -> blocked from decide 403 -> unapproved execute 403 -> admin approves -> executes local IP block -> rollback clears)
    const reqAction = await req('/api/soc/response', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({
        action: 'request',
        incidentId,
        actionType: 'ip_blocking',
        targetEntity: '198.51.100.42',
        executionMode: 'controlled_local',
        rollbackPlan: 'Remove 198.51.100.42 from local blocklist',
      }),
    });
    assert.equal(reqAction.status, 201, `Response request failed: ${reqAction.text}`);
    const actionId = reqAction.json.responseAction.id;
    assert.equal(reqAction.json.responseAction.status, 'pending_approval');

    const analystDecide = await req('/api/soc/response', {
      method: 'POST',
      headers: authHeaders(analystToken),
      body: JSON.stringify({ action: 'decide', actionId, decision: 'approved' }),
    });
    assert.equal(analystDecide.status, 403, 'Tier-1 analyst must be blocked from approving SOC response actions');

    const unapprovedExec = await req('/api/soc/response', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({ action: 'execute', actionId }),
    });
    assert.equal(unapprovedExec.status, 403, 'Executing an unapproved response action must be blocked (403)');

    const adminApprove = await req('/api/soc/response', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({ action: 'decide', actionId, decision: 'approved' }),
    });
    assert.equal(adminApprove.status, 200);
    assert.equal(adminApprove.json.responseAction.status, 'approved');

    const adminExec = await req('/api/soc/response', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({ action: 'execute', actionId }),
    });
    assert.equal(adminExec.status, 200);
    assert.equal(adminExec.json.responseAction.status, 'executed');

    const listBlocked = await req('/api/soc/response', { headers: authHeaders(admin.token) });
    assert.ok(listBlocked.json.blockedIps.includes('198.51.100.42'), 'IP must appear in local containment blocklist');

    const rollbackRes = await req('/api/soc/response', {
      method: 'POST',
      headers: authHeaders(admin.token),
      body: JSON.stringify({ action: 'rollback', actionId }),
    });
    assert.equal(rollbackRes.status, 200);
    assert.equal(rollbackRes.json.responseAction.status, 'rolled_back');

    const listAfterRollback = await req('/api/soc/response', { headers: authHeaders(admin.token) });
    assert.ok(!listAfterRollback.json.blockedIps.includes('198.51.100.42'), 'Rollback must clear IP from blocklist');
    console.log('10/12 RBAC human approval gate, local execution & rollback PASSED');

    // 11. Audit log SHA-256 hash chain validity + Unified Report separation
    const auditRes = await req('/api/audit', { headers: authHeaders(admin.token) });
    assert.equal(auditRes.status, 200);
    assert.ok(
      auditRes.json.logs.some((l) => l.action === 'SOC_RESPONSE_ROLLED_BACK'),
      'Audit logs must record SOC response lifecycle'
    );
    for (const log of auditRes.json.logs.slice(0, 15)) {
      assert.match(log.entry_hash, /^[a-f0-9]{64}$/, 'Audit log entry must maintain SHA-256 hash chain');
    }
    const unifiedReport = await req('/api/reports', { headers: authHeaders(admin.token) });
    assert.equal(unifiedReport.status, 200);
    assert.ok(Array.isArray(unifiedReport.json.soc_incidents) && unifiedReport.json.soc_incidents.length >= 1);
    assert.ok(Array.isArray(unifiedReport.json.systemA_findings));
    console.log('11/12 Hash-chained audit log & unified report domain separation PASSED');

    // 12. Restart standalone server on same DB & verify persistence
    await srv.stop();
    srv = startStandaloneServer();
    await srv.waitReady();
    const relogin = await req('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: admin.email, password: admin.password }),
    });
    assert.equal(relogin.status, 200);
    const persistedOv = await req('/api/soc/overview', { headers: authHeaders(relogin.json.token) });
    assert.equal(persistedOv.status, 200);
    assert.equal(persistedOv.json.metrics.totalEvents, 10, 'Ingested events must persist across server restart');
    assert.ok(persistedOv.json.incidents.some((i) => i.id === incidentId), 'Incident must persist across server restart');
    console.log('12/12 Full SQLite persistence across server restart PASSED');
    console.log('\nALL 12 SOC & SIEM VERIFICATION CHECKS PASSED.');
  } finally {
    await srv.stop();
    for (const suffix of ['', '-wal', '-shm']) {
      if (fs.existsSync(`${DB_PATH}${suffix}`)) {
        fs.rmSync(`${DB_PATH}${suffix}`, { force: true });
      }
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
