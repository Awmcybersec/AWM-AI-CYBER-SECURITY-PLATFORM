import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const BASE_PORT = 3011;
const RUN_ID = Date.now();
const MAIN_DB = `/tmp/awm-phase1-remed-${RUN_ID}.db`;
const OUTBOX_FILE = `/tmp/awm-phase1-outbox-${RUN_ID}.jsonl`;
const LEGACY_SRC_DB = `/tmp/awm-legacy-v9-src-${RUN_ID}.db`;
const LEGACY_COPY_DB = `/tmp/awm-legacy-v9-copy-${RUN_ID}.db`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readLatestOutboxToken(email) {
  if (!fs.existsSync(OUTBOX_FILE)) return null;
  const lines = fs.readFileSync(OUTBOX_FILE, 'utf8').trim().split(/\r?\n/).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const rec = JSON.parse(lines[i]);
      if (rec.to === email.toLowerCase()) return rec.token;
    } catch {
      // skip
    }
  }
  return null;
}

async function api(baseUrl, route, token = null, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${baseUrl}${route}`, { ...opts, headers });
  const text = await res.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json, text };
}

function startStandalone(port, dbPath, extraEnv = {}) {
  const standaloneServer = path.resolve('.next/standalone/server.js');
  assert.ok(fs.existsSync(standaloneServer), 'Standalone build missing — run npm run build first.');

  const env = {
    ...process.env,
    PORT: String(port),
    HOSTNAME: '127.0.0.1',
    AWM_DB_PATH: dbPath,
    AWM_PROJECT_ROOT: process.cwd(),
    AWM_LOCAL_OUTBOX_FILE: OUTBOX_FILE,
    GEMINI_API_KEY: '',
    ...extraEnv,
  };
  if (!('AWM_SECRET_KEY' in extraEnv)) delete env.AWM_SECRET_KEY;
  if (!('AWM_SECRET_KEY_V1' in extraEnv)) delete env.AWM_SECRET_KEY_V1;
  if (!('AWM_SECRET_KEY_VERSION' in extraEnv)) delete env.AWM_SECRET_KEY_VERSION;
  delete env.AWM_ADMIN_PASSCODE;

  const child = spawn('node', [standaloneServer], {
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

  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    getLogs: () => logs,
    async waitReady() {
      const deadline = Date.now() + 25000;
      while (Date.now() < deadline) {
        try {
          const r = await fetch(`${baseUrl}/api/health`);
          if (r.ok) return;
        } catch {
          // retry
        }
        await wait(250);
      }
      throw new Error(`Standalone server failed to become ready on ${baseUrl}. Logs:\n${logs}`);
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

async function verifyAndLogin(baseUrl, email, password) {
  const token = readLatestOutboxToken(email);
  assert.ok(token, `Expected verification token in outbox for ${email}`);
  const ver = await api(baseUrl, '/api/auth/verify-email', null, {
    method: 'POST',
    body: JSON.stringify({ token }),
  });
  assert.equal(ver.status, 200, `verify-email failed for ${email}: ${ver.text}`);
  return ver.json;
}

async function run() {
  console.log('=== AWM Phase 1 Remediation Comprehensive Verification ===');

  // -------------------------------------------------------------------------
  // TEST 1: Fail-Closed Telecom Key Check -> Configure v1 -> Key Rotation v2
  // -------------------------------------------------------------------------
  let adminToken = '';
  const srv1 = startStandalone(BASE_PORT, MAIN_DB, {});
  try {
    await srv1.waitReady();

    // Ensure no legacy hardcoded passcode backdoor works
    const fakeBackdoor = await api(srv1.baseUrl, '/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'admin@awm.local', password: 'AWM-LAB-PASSWORD' }),
    });
    assert.equal(fakeBackdoor.status, 401, 'Hardcoded passcode backdoor must never work');

    const setup = await api(srv1.baseUrl, '/api/auth/setup', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Eng. Abdulkadir Mohamud',
        email: 'superadmin@awm-phase1.test',
        password: 'Phase1SuperPassword!2026',
      }),
    });
    assert.equal(setup.status, 200, `Setup failed: ${setup.text}`);
    adminToken = setup.json.token;

    const healthNoKey = await api(srv1.baseUrl, '/api/health', adminToken);
    assert.equal(healthNoKey.status, 200);
    assert.equal(healthNoKey.json.secretKeyConfigured, false);

    const backupWithoutKey = await api(srv1.baseUrl, '/api/admin/backup', adminToken);
    assert.equal(backupWithoutKey.status, 503, 'Encrypted backup export must fail closed without an encryption key');
    assert.match(backupWithoutKey.text, /BACKUP_KEY_UNAVAILABLE/);

    // Telecom credential encryption must fail closed with 503 when AWM_SECRET_KEY is unset
    const failClosed = await api(srv1.baseUrl, '/api/telecom', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'configure_provider',
        name: 'Fail-Closed Gateway',
        endpointUrl: 'https://gateway.example.org/api',
        authScheme: 'bearer_token',
        apiCredential: 'secret-token-without-key',
      }),
    });
    assert.equal(failClosed.status, 503, `Expected 503 fail-closed when AWM_SECRET_KEY unset, got ${failClosed.status}: ${failClosed.text}`);
    console.log('[1/6] Fail-closed AWM_SECRET_KEY check (503) & no backdoor passcode PASSED');
  } finally {
    await srv1.stop();
  }

  // Restart with AWM_SECRET_KEY v1
  const KEY_V1 = 'awm-phase1-key-v1-material-32bytes-!!';
  const KEY_V2 = 'awm-phase1-key-v2-rotated-32bytes-!!';
  let rootCaBefore;
  let cpConnectorId;
  const srv2 = startStandalone(BASE_PORT + 1, MAIN_DB, {
    AWM_SECRET_KEY: KEY_V1,
    AWM_SECRET_KEY_VERSION: '1',
  });
  try {
    await srv2.waitReady();
    const cfgOk = await api(srv2.baseUrl, '/api/telecom', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'configure_provider',
        name: 'Encrypted Gateway v1',
        endpointUrl: 'https://carrier-v1.example.org/api',
        authScheme: 'bearer_token',
        apiCredential: 'CARRIER_SECRET_V1_VALUE',
      }),
    });
    assert.equal(cfgOk.status, 201, `Configure telecom provider with v1 key failed: ${cfgOk.text}`);
    assert.equal(cfgOk.json.provider.has_credentials, 1);
    assert.equal(cfgOk.text.includes('CARRIER_SECRET_V1_VALUE'), false);

    const queued = await api(srv2.baseUrl, '/api/engines/web', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'proxy_enqueue',
        assetId: 'asset-local-fixture',
        url: `http://127.0.0.1:${BASE_PORT + 1}/api/fixtures/site`,
        method: 'POST',
        headers: { 'X-Rotation-Test': 'rotation-header-marker' },
        body: 'rotation-roundtrip-marker',
      }),
    });
    assert.equal(queued.status, 200, `Proxy queue fixture creation failed: ${queued.text}`);

    rootCaBefore = await api(srv2.baseUrl, '/api/engines/web/proxy?download=ca', adminToken);
    assert.equal(rootCaBefore.status, 200, `Proxy Root CA setup failed: ${rootCaBefore.text}`);
    assert.match(rootCaBefore.text, /BEGIN CERTIFICATE/);

    const cpConnector = await api(srv2.baseUrl, '/api/cp', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'upsert_connector',
        connectorType: 'firewall',
        name: 'Key Rotation Fixture Connector',
        endpointUrl: 'https://firewall-fixture.example.invalid/health',
        authScheme: 'bearer_token',
        secretToken: 'CP_CONNECTOR_V1_SECRET_FIXTURE',
      }),
    });
    assert.equal(cpConnector.status, 201, `Protection connector fixture creation failed: ${cpConnector.text}`);
    cpConnectorId = cpConnector.json.connector.id;
  } finally {
    await srv2.stop();
  }

  // A v2 key must never be treated as an absent historical v1 key.
  const srvMissingHistoryKey = startStandalone(BASE_PORT + 4, MAIN_DB, {
    AWM_SECRET_KEY: KEY_V2,
    AWM_SECRET_KEY_V2: KEY_V2,
    AWM_SECRET_KEY_VERSION: '2',
  });
  try {
    await srvMissingHistoryKey.waitReady();
    const missingHistoricalKeyRotation = await api(
      srvMissingHistoryKey.baseUrl,
      '/api/telecom',
      adminToken,
      { method: 'POST', body: JSON.stringify({ action: 'rotate_secrets' }) }
    );
    assert.equal(missingHistoricalKeyRotation.status, 200);
    assert.ok(
      missingHistoricalKeyRotation.json.rotation.failedIds.some((id) => id.startsWith('provider_integration:')),
      'Rotation must report records that require an unavailable historical key'
    );
    assert.ok(missingHistoricalKeyRotation.json.rotation.failedIds.some((id) => id.startsWith('proxy_queue:')));
    assert.ok(missingHistoricalKeyRotation.json.rotation.failedIds.includes('platform_settings:proxy_root_ca'));
    assert.equal(missingHistoricalKeyRotation.text.includes('CARRIER_SECRET_V1_VALUE'), false);
  } finally {
    await srvMissingHistoryKey.stop();
  }

  // Restart with AWM_SECRET_KEY v2 + AWM_SECRET_KEY_V1 and rotate secrets cleanly
  const srv3 = startStandalone(BASE_PORT + 2, MAIN_DB, {
    AWM_SECRET_KEY: KEY_V2,
    AWM_SECRET_KEY_V1: KEY_V1,
    AWM_SECRET_KEY_VERSION: '2',
  });
  try {
    await srv3.waitReady();

    const rotRes = await api(srv3.baseUrl, '/api/telecom', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'rotate_secrets' }),
    });
    assert.equal(rotRes.status, 200, `Secret rotation failed: ${rotRes.text}`);
    assert.ok(rotRes.json.rotation?.rotatedCount >= 1);
    assert.equal(rotRes.json.rotation?.activeVersion, 2);
    assert.deepEqual(rotRes.json.rotation?.failedIds, []);
    assert.equal(rotRes.json.rotation?.walCheckpointed, true);

    const queueAfterRotation = await api(srv3.baseUrl, '/api/engines/web', adminToken);
    assert.equal(queueAfterRotation.status, 200);
    assert.equal(
      queueAfterRotation.json.proxyQueue.find((row) => row.body === 'rotation-roundtrip-marker')?.body,
      'rotation-roundtrip-marker',
      'Rotated proxy queue value must remain readable'
    );
    const rootCaAfter = await api(srv3.baseUrl, '/api/engines/web/proxy?download=ca', adminToken);
    assert.equal(rootCaAfter.status, 200);
    assert.equal(rootCaAfter.text, rootCaBefore.text, 'Rotated Root CA must remain readable and unchanged');

    const rotatedDb = new DatabaseSync(MAIN_DB, { readOnly: true });
    const queueRecord = rotatedDb.prepare(
      "SELECT url FROM proxy_queue WHERE url LIKE 'AWM-PQ:v1:%' LIMIT 1"
    ).get();
    const rootCaRecord = rotatedDb.prepare(
      "SELECT value_json FROM platform_settings WHERE key = 'proxy_root_ca'"
    ).get();
    const cpConnectorRecord = rotatedDb
      .prepare('SELECT encrypted_secret_json FROM cp_connectors WHERE id = ?')
      .get(cpConnectorId);
    rotatedDb.close();
    assert.equal(JSON.parse(queueRecord.url.slice('AWM-PQ:v1:'.length)).keyVersion, 2);
    const storedCa = JSON.parse(rootCaRecord.value_json);
    assert.equal(storedCa.privateKeyEncrypted, true);
    assert.equal(JSON.parse(storedCa.keyPem).keyVersion, 2);
    assert.equal(JSON.parse(cpConnectorRecord.encrypted_secret_json).keyVersion, 2);
    console.log('[2/6] AES-256-GCM encryption + AWM_SECRET_KEY_V1 -> V2 rotation PASSED');

    // -----------------------------------------------------------------------
    // TEST 2: Email Verification, Resend Invalidation, Logout & User Suspension
    // -----------------------------------------------------------------------
    const persReg = await api(srv3.baseUrl, '/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Personal Analyst',
        email: 'pers1@awm-phase1.test',
        password: 'PersonalPassword!2026',
        accountCategory: 'personal',
      }),
    });
    assert.equal(persReg.status, 201);
    assert.equal(persReg.json.token, null);
    const oldToken = readLatestOutboxToken('pers1@awm-phase1.test');
    const appRef = persReg.json.applicationRef;

    const statusPre = await api(
      srv3.baseUrl,
      `/api/auth/application-status?email=${encodeURIComponent('pers1@awm-phase1.test')}&applicationRef=${encodeURIComponent(appRef)}`
    );
    assert.equal(statusPre.status, 200);
    assert.equal(statusPre.json.application.status, 'PENDING_EMAIL_VERIFICATION');

    // Resend verification -> invalidates old token
    const resend = await api(srv3.baseUrl, '/api/auth/resend-verification', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'pers1@awm-phase1.test' }),
    });
    assert.equal(resend.status, 200);
    const oldVerifyAttempt = await api(srv3.baseUrl, '/api/auth/verify-email', null, {
      method: 'POST',
      body: JSON.stringify({ token: oldToken }),
    });
    assert.equal(oldVerifyAttempt.status, 400, 'Previously issued token must be invalidated upon resend');

    const persVer = await verifyAndLogin(srv3.baseUrl, 'pers1@awm-phase1.test', 'PersonalPassword!2026');
    assert.equal(persVer.canLoginNow, true);

    const persLogin = await api(srv3.baseUrl, '/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'pers1@awm-phase1.test', password: 'PersonalPassword!2026' }),
    });
    assert.equal(persLogin.status, 200);
    const persToken = persLogin.json.token;

    // Logout must immediately revoke the bearer session token
    const logoutRes = await api(srv3.baseUrl, '/api/auth/logout', persToken, { method: 'POST' });
    assert.equal(logoutRes.status, 200);
    const postLogoutDash = await api(srv3.baseUrl, '/api/dashboard', persToken);
    assert.equal(postLogoutDash.status, 401, 'Logged-out token must immediately fail with 401');

    // Re-login personal account for later cross-tenant checks
    const persLogin2 = await api(srv3.baseUrl, '/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'pers1@awm-phase1.test', password: 'PersonalPassword!2026' }),
    });
    assert.equal(persLogin2.status, 200);
    const persToken2 = persLogin2.json.token;

    // Enterprise Organization onboarding + Invitation + Instant Suspension Revocation
    const entReg = await api(srv3.baseUrl, '/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Enterprise Lead',
        email: 'lead@ent-alpha.test',
        password: 'EntPassword!2026',
        accountCategory: 'enterprise',
        organizationName: 'Alpha Defense Corp',
      }),
    });
    assert.equal(entReg.status, 201);
    const entOrgId = entReg.json.user.organization_id;
    const entVer = await verifyAndLogin(srv3.baseUrl, 'lead@ent-alpha.test', 'EntPassword!2026');
    assert.equal(entVer.nextStatus, 'PENDING_ORGANIZATION_VERIFICATION');

    const approveEntOrg = await api(srv3.baseUrl, '/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_organization', organizationId: entOrgId, decision: 'verified' }),
    });
    assert.equal(approveEntOrg.status, 200);

    const entLogin = await api(srv3.baseUrl, '/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'lead@ent-alpha.test', password: 'EntPassword!2026' }),
    });
    assert.equal(entLogin.status, 200);
    const entToken = entLogin.json.token;

    // Invite analyst into Alpha Defense Corp -> verify email -> login -> suspend -> immediate 401
    const entInv = await api(srv3.baseUrl, '/api/tenants/invitations', entToken, {
      method: 'POST',
      body: JSON.stringify({
        organizationId: entOrgId,
        email: 'analyst@ent-alpha.test',
        invitedRole: 'analyst',
        granularRole: 'enterprise_analyst',
      }),
    });
    assert.equal(entInv.status, 201);

    const entAnalystReg = await api(srv3.baseUrl, '/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Alpha Analyst',
        email: 'analyst@ent-alpha.test',
        password: 'EntPassword!2026',
        accountCategory: 'enterprise',
        invitationToken: entInv.json.invitationToken,
      }),
    });
    assert.equal(entAnalystReg.status, 201);
    const entAnalystId = entAnalystReg.json.user.id;
    const entAnalystVer = await verifyAndLogin(srv3.baseUrl, 'analyst@ent-alpha.test', 'EntPassword!2026');
    assert.equal(entAnalystVer.canLoginNow, true);

    const entAnalystLogin = await api(srv3.baseUrl, '/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'analyst@ent-alpha.test', password: 'EntPassword!2026' }),
    });
    assert.equal(entAnalystLogin.status, 200);
    const entAnalystToken = entAnalystLogin.json.token;

    // Suspend user -> active session MUST be revoked immediately
    const suspRes = await api(srv3.baseUrl, '/api/tenants', entToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_user', userId: entAnalystId, decision: 'SUSPENDED' }),
    });
    assert.equal(suspRes.status, 200);
    const postSuspCheck = await api(srv3.baseUrl, '/api/dashboard', entAnalystToken);
    assert.equal(postSuspCheck.status, 401, 'Suspended user active session must be revoked immediately');
    console.log('[3/6] Email verification, resend token invalidation, logout & suspension revocation PASSED');

    // -----------------------------------------------------------------------
    // TEST 3: Government Department Isolation + Multi-Org Tenant Switch
    // -----------------------------------------------------------------------
    const govReg = await api(srv3.baseUrl, '/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Gov Inst Admin',
        email: 'admin@gov-agency.test',
        password: 'GovPassword!2026',
        accountCategory: 'government',
        organizationName: 'Federal Cyber Directorate',
        departmentName: 'Department Alpha',
        departmentType: 'cyber_crime_unit',
      }),
    });
    assert.equal(govReg.status, 201);
    const govOrgId = govReg.json.user.organization_id;
    const deptAId = govReg.json.user.department_id;
    await verifyAndLogin(srv3.baseUrl, 'admin@gov-agency.test', 'GovPassword!2026');
    await api(srv3.baseUrl, '/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_organization', organizationId: govOrgId, decision: 'verified' }),
    });
    const govAdminLogin = await api(srv3.baseUrl, '/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'admin@gov-agency.test', password: 'GovPassword!2026' }),
    });
    assert.equal(govAdminLogin.status, 200);
    const govAdminToken = govAdminLogin.json.token;

    const deptBRes = await api(srv3.baseUrl, '/api/government', govAdminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_department',
        name: 'Department Beta',
        departmentType: 'digital_forensics',
      }),
    });
    assert.equal(deptBRes.status, 201);
    const deptBId = deptBRes.json.department.id;

    // Invite Dept A & Dept B analysts
    const makeGovMember = async (email, deptId) => {
      const inv = await api(srv3.baseUrl, '/api/tenants/invitations', govAdminToken, {
        method: 'POST',
        body: JSON.stringify({
          organizationId: govOrgId,
          email,
          invitedRole: 'lead_analyst',
          granularRole: 'gov_lead_investigator',
          departmentId: deptId,
          departmentRole: 'dept_lead',
        }),
      });
      assert.equal(inv.status, 201);
      const reg = await api(srv3.baseUrl, '/api/auth/register', null, {
        method: 'POST',
        body: JSON.stringify({
          name: email,
          email,
          password: 'GovPassword!2026',
          accountCategory: 'government',
          invitationToken: inv.json.invitationToken,
        }),
      });
      assert.equal(reg.status, 201);
      await verifyAndLogin(srv3.baseUrl, email, 'GovPassword!2026');
      const act = await api(srv3.baseUrl, '/api/tenants', govAdminToken, {
        method: 'POST',
        body: JSON.stringify({
          action: 'verify_user',
          userId: reg.json.user.id,
          decision: 'APPROVED',
          assignDepartmentId: deptId,
          assignGranularRole: 'gov_lead_investigator',
        }),
      });
      assert.equal(act.status, 200);
      const login = await api(srv3.baseUrl, '/api/auth/login', null, {
        method: 'POST',
        body: JSON.stringify({ email, password: 'GovPassword!2026' }),
      });
      assert.equal(login.status, 200);
      return login.json.token;
    };

    const deptAToken = await makeGovMember('depta@gov-agency.test', deptAId);
    const deptBToken = await makeGovMember('deptb@gov-agency.test', deptBId);

    // Dept B creates restricted case & geo consent session
    const caseB = await api(srv3.baseUrl, '/api/government', deptBToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_case',
        title: 'Dept B Restricted Warrant',
        purpose: 'Department isolation validation',
        legalAuthReference: 'GOV-DEPTB-2026-01',
        departmentId: deptBId,
        restricted: true,
      }),
    });
    assert.equal(caseB.status, 201);
    const caseBId = caseB.json.case.id;

    const geoB = await api(srv3.baseUrl, '/api/geo', deptBToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_session',
        caseId: caseBId,
        subjectLabel: 'Dept B Field Asset',
        consentBasis: 'government_legal_authorization',
        legalAuthReference: 'GOV-DEPTB-2026-01',
      }),
    });
    assert.equal(geoB.status, 201);

    // Dept A CANNOT read Dept B's restricted case OR Geo session
    const crossDeptCase = await api(srv3.baseUrl, `/api/intelligence/cases?caseId=${caseBId}`, deptAToken);
    assert.equal(crossDeptCase.status, 403, 'Dept A must receive 403 reading Dept B restricted case');
    const crossDeptGeo = await api(srv3.baseUrl, `/api/geo?sessionId=${geoB.json.session.id}`, deptAToken);
    assert.equal(crossDeptGeo.status, 403, 'Dept A must receive 403 reading Dept B geo session');

    // Enterprise creates asset + scan + SOC collector + alert + terminal session; Personal CANNOT cancel/mutate/read
    const entAsset = await api(srv3.baseUrl, '/api/assets', entToken, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Enterprise Scope Lab',
        type: 'web',
        target_value: `${srv3.baseUrl}/api/fixtures/site`,
        environment: 'local_fixture',
        authorized_scope_patterns: '127.0.0.1,localhost,/api/fixtures/*',
        owner: 'Alpha Defense Security',
      }),
    });
    assert.equal(entAsset.status, 200);
    const entSast = await api(srv3.baseUrl, '/api/engines/sast', entToken, {
      method: 'POST',
      body: JSON.stringify({
        projectName: 'ent-alpha-repo',
        files: [{ filename: 'index.js', content: 'const k = "AIzaSyDummyExampleKey1234567890123456789"; eval(req.query.q);' }],
      }),
    });
    assert.equal(entSast.status, 200);

    // Cross-org scan cancel must fail with 403
    const crossCancel = await api(srv3.baseUrl, `/api/scans/${entSast.json.scanId}/cancel`, persToken2, {
      method: 'POST',
    });
    assert.equal(crossCancel.status, 403, 'Personal user must receive 403 cancelling Enterprise scan');

    // Non-super-admin blocked from shared host Kali lifecycle
    const nonSuperKali = await api(srv3.baseUrl, '/api/runtimes', entToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'kali_start' }),
    });
    assert.equal(nonSuperKali.status, 403, 'Non-super-admin must receive 403 managing host Kali runtime');

    // Cross-org local_agent runtime token rotation blocked for another tenant
    const entAgent = await api(srv3.baseUrl, '/api/runtimes', entToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'register_agent', name: 'Alpha Workstation Agent' }),
    });
    assert.equal(entAgent.status, 201);
    const crossRotate = await api(srv3.baseUrl, '/api/runtimes', persToken2, {
      method: 'POST',
      body: JSON.stringify({ action: 'rotate_token', runtimeId: entAgent.json.runtime.id }),
    });
    assert.equal(crossRotate.status, 403, 'Cross-tenant user must receive 403 rotating another org agent token');

    // Multi-org switch test: Admin switches to Enterprise Org, then unauthorized user blocked
    const switchOk = await api(srv3.baseUrl, '/api/tenants/switch', adminToken, {
      method: 'POST',
      body: JSON.stringify({ organizationId: entOrgId }),
    });
    assert.equal(switchOk.status, 200);
    assert.equal(switchOk.json.user.organization_id, entOrgId);

    const switchDenied = await api(srv3.baseUrl, '/api/tenants/switch', persToken2, {
      method: 'POST',
      body: JSON.stringify({ organizationId: govOrgId }),
    });
    assert.equal(switchDenied.status, 403, 'Unauthorized tenant switch must return 403');
    console.log('[4/6] Cross-org (403), cross-dept (403), scan cancel & tenant switch PASSED');

    // -----------------------------------------------------------------------
    // TEST 4: AI Intelligence Engine End-to-End, Entities run_id & Blocked Scope
    // -----------------------------------------------------------------------
    const intelCodeRun = await api(srv3.baseUrl, '/api/intelligence/center', entToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'execute',
        prompt: 'Inspect handler for injection or exposed credentials.',
        targetInput: 'handler.ts',
        attachments: [
          {
            filename: 'handler.ts',
            content: 'const secret = "AIzaSyDummyExampleKey1234567890123456789"; export const f = (x: string) => eval(x);',
          },
        ],
      }),
    });
    assert.equal(intelCodeRun.status, 201, `Intel center code run failed: ${intelCodeRun.text}`);
    const runId = intelCodeRun.json.run.id;
    const intelDetail = await api(srv3.baseUrl, `/api/intelligence/center?runId=${runId}`, entToken);
    assert.equal(intelDetail.status, 200);
    assert.ok(intelDetail.json.capabilityRegistry.length >= 20, 'Expected 20-domain capability registry');
    const matchedRun = intelDetail.json.runs.find((r) => r.id === runId);
    assert.ok(matchedRun, 'Expected created run in intelligence center GET response');
    const plan = JSON.parse(matchedRun.plan_json || '{}');
    assert.equal(plan.stages?.length, 9, 'Expected 9 intelligence pipeline stages');
    assert.ok(intelDetail.json.entities.length >= 1, 'Expected persisted intelligence_entities');
    for (const ent of intelDetail.json.entities) {
      assert.equal(ent.run_id, runId, 'intelligence_entities.run_id must match parent run_id');
    }

    // Out-of-scope URL target must fail/block honestly with zero fabricated findings
    const blockedUrlRun = await api(srv3.baseUrl, '/api/intelligence/center', entToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'execute',
        prompt: 'Run active web assessment on unregistered target.',
        targetInput: 'https://unregistered-scope-test.example.org',
      }),
    });
    assert.equal(blockedUrlRun.status, 201);
    const runLimitations = JSON.parse(blockedUrlRun.json.run.limitations_json || '[]');
    const runExecuted = JSON.parse(blockedUrlRun.json.run.executed_engines_json || '[]');
    const runFindings = JSON.parse(blockedUrlRun.json.run.findings_summary_json || '[]');
    assert.ok(runLimitations.length >= 1, 'Out-of-scope target must record honest limitation reason');
    assert.ok(runExecuted.some((e) => e.status === 'BLOCKED'), 'Out-of-scope target engine status must be BLOCKED');
    assert.equal(runFindings.length, 0, 'Out-of-scope blocked target must produce 0 findings');
    console.log('[5/6] AI Intelligence Engine 9 stages, 20 domains, entities run_id & honest scope block PASSED');
  } finally {
    await srv3.stop();
  }

  // -------------------------------------------------------------------------
  // TEST 5: Legacy Pre-v10 DB Copy Upgrade & Quarantine Test
  // -------------------------------------------------------------------------
  const seedScript = `
    import { DatabaseSync } from 'node:sqlite';
    import { MIGRATIONS } from './lib/db/migrations.ts';
    const db = new DatabaseSync(${JSON.stringify(LEGACY_SRC_DB)});
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec(\`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);\`);
    const now = new Date().toISOString();
    for (const m of MIGRATIONS.filter((x) => x.version <= 9)) {
      db.exec('BEGIN IMMEDIATE;');
      db.exec(m.sql);
      db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(m.version, m.name, now);
      db.exec('COMMIT;');
    }
    db.prepare(\`
      INSERT INTO users (id, email, name, role, account_category, organization_id, account_status, password_hash, password_salt, created_at)
      VALUES ('legacy-u1', 'legacy-orphan@old-awm.local', 'Legacy Operator', 'analyst', 'enterprise', 'org-default-enterprise', 'active', 'aa', 'bb', ?)
    \`).run(now);
    db.prepare(\`
      INSERT INTO assets (id, name, type, target_value, environment, authorized_scope_patterns, authorization_status, owner, created_at, updated_at)
      VALUES ('legacy-asset-1', 'Legacy Orphan Asset', 'web', 'https://legacy.example.local', 'staging', 'legacy.example.local', 'authorized', 'unknown-legacy-owner@other.test', ?, ?)
    \`).run(now, now);
    db.prepare(\`
      INSERT INTO engagements (id, name, description, status, target_scope, created_by, created_at, updated_at)
      VALUES ('legacy-eng-1', 'Legacy Engagement', 'Pre-v10 engagement', 'active', 'legacy.example.local', 'unknown-legacy-owner@other.test', ?, ?)
    \`).run(now, now);
    db.prepare(\`
      INSERT INTO scan_jobs (id, asset_id, engine_id, engine_name, mode, status, progress, target_summary, config_json, started_by, created_at)
      VALUES ('legacy-scan-1', 'legacy-asset-1', 'sast', 'AWM SAST Studio', 'static', 'completed', 100, 'legacy-src', '{}', 'unknown-legacy-owner@other.test', ?)
    \`).run(now);
    db.prepare(\`
      INSERT INTO findings (id, scan_id, asset_id, engine_id, title, category, severity, confidence, affected_component, detection_method, verification_instructions, remediation_guidance, status, fingerprint, created_at, updated_at)
      VALUES ('legacy-find-1', 'legacy-scan-1', 'legacy-asset-1', 'sast', 'Legacy Pre-v10 SQLi', 'SQL Injection', 'high', 'confirmed', 'legacy.js', 'static', 'Check', 'Fix', 'open', 'fp-legacy-1', ?, ?)
    \`).run(now, now);
    db.close();
  `;
  execFileSync('node', ['--experimental-strip-types', '--input-type=module', '-e', seedScript], {
    cwd: process.cwd(),
    stdio: 'pipe',
  });
  fs.copyFileSync(LEGACY_SRC_DB, LEGACY_COPY_DB);

  const srvLegacy = startStandalone(BASE_PORT + 3, LEGACY_COPY_DB, {
    AWM_SECRET_KEY: KEY_V2,
    AWM_SECRET_KEY_VERSION: '2',
  });
  try {
    await srvLegacy.waitReady();

    // Register & log in a fresh personal user on upgraded legacy DB -> must NOT see legacy quarantined records
    const freshReg = await api(srvLegacy.baseUrl, '/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Post-Migration User',
        email: 'post-mig@awm-phase1.test',
        password: 'FreshPassword!2026',
        accountCategory: 'personal',
      }),
    });
    assert.equal(freshReg.status, 201);
    await verifyAndLogin(srvLegacy.baseUrl, 'post-mig@awm-phase1.test', 'FreshPassword!2026');
    const freshLogin = await api(srvLegacy.baseUrl, '/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'post-mig@awm-phase1.test', password: 'FreshPassword!2026' }),
    });
    assert.equal(freshLogin.status, 200);

    const freshAssets = await api(srvLegacy.baseUrl, '/api/assets', freshLogin.json.token);
    assert.equal(freshAssets.status, 200);
    assert.equal(
      freshAssets.json.assets.some((a) => a.id === 'legacy-asset-1'),
      false,
      'Newly registered user must not see quarantined legacy asset'
    );
    const freshFindings = await api(srvLegacy.baseUrl, '/api/findings', freshLogin.json.token);
    assert.equal(freshFindings.status, 200);
    assert.equal(
      freshFindings.json.findings.some((f) => f.id === 'legacy-find-1'),
      false,
      'Newly registered user must not see quarantined legacy finding'
    );
  } finally {
    await srvLegacy.stop();
  }

  // Inspect upgraded DB copy directly to confirm v10 applied, legacy rows preserved & quarantined
  const verifyDb = new DatabaseSync(LEGACY_COPY_DB);
  try {
    const ic = verifyDb.prepare('PRAGMA integrity_check').get();
    assert.equal(ic.integrity_check, 'ok');
    const ver = verifyDb.prepare('SELECT MAX(version) as v FROM schema_migrations').get();
    assert.ok(ver.v >= 11, `Expected migrated schema version >= 11, got ${ver.v}`);
    const legAsset = verifyDb.prepare("SELECT organization_id FROM assets WHERE id = 'legacy-asset-1'").get();
    const legFind = verifyDb.prepare("SELECT organization_id FROM findings WHERE id = 'legacy-find-1'").get();
    const legEng = verifyDb.prepare("SELECT organization_id FROM engagements WHERE id = 'legacy-eng-1'").get();
    assert.equal(legAsset?.organization_id, 'org-legacy-unassigned');
    assert.equal(legFind?.organization_id, 'org-legacy-unassigned');
    assert.equal(legEng?.organization_id, 'org-legacy-unassigned');
  } finally {
    verifyDb.close();
  }
  console.log('[6/6] Legacy pre-v10 DB copy Migration v10 upgrade & quarantine isolation PASSED');

  console.log('✅ ALL PHASE 1 REMEDIATION VERIFICATIONS PASSED');
}

run()
  .catch((err) => {
    console.error('❌ Phase 1 remediation verification failed:', err);
    process.exitCode = 1;
  })
  .finally(() => {
    for (const p of [
      MAIN_DB,
      `${MAIN_DB}-wal`,
      `${MAIN_DB}-shm`,
      OUTBOX_FILE,
      LEGACY_SRC_DB,
      `${LEGACY_SRC_DB}-wal`,
      `${LEGACY_SRC_DB}-shm`,
      LEGACY_COPY_DB,
      `${LEGACY_COPY_DB}-wal`,
      `${LEGACY_COPY_DB}-shm`,
    ]) {
      if (fs.existsSync(p)) fs.rmSync(p, { force: true });
    }
  });
