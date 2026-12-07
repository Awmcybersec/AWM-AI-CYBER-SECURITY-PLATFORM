import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const PORT = 3008;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const RUN_TS = Date.now();
const DB_PATH = `/tmp/awm-intel-verify-${RUN_TS}.db`;
const OUTBOX_PATH = `/tmp/awm-intel-outbox-${RUN_TS}.jsonl`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readOutboxToken(email) {
  if (!fs.existsSync(OUTBOX_PATH)) return null;
  const lines = fs.readFileSync(OUTBOX_PATH, 'utf8').trim().split(/\r?\n/).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const rec = JSON.parse(lines[i]);
      if (rec.to === email.toLowerCase()) return rec.token;
    } catch {
      // ignore malformed
    }
  }
  return null;
}

async function api(route, token = null, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE_URL}${route}`, { ...opts, headers });
  const text = await res.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json };
}

async function run() {
  const standaloneServer = path.resolve('.next/standalone/server.js');
  assert.ok(fs.existsSync(standaloneServer), 'Standalone server missing — run npm run build first.');

  const server = spawn('node', [standaloneServer], {
    env: {
      ...process.env,
      PORT: String(PORT),
      HOSTNAME: '127.0.0.1',
      AWM_DB_PATH: DB_PATH,
      AWM_PROJECT_ROOT: process.cwd(),
      AWM_SECRET_KEY: 'awm-verify-intelligence-platform-32byte-key!!',
      AWM_SECRET_KEY_VERSION: '1',
      AWM_LOCAL_OUTBOX_FILE: OUTBOX_PATH,
      GEMINI_API_KEY: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    let healthy = false;
    for (let i = 0; i < 40; i++) {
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
    assert.ok(healthy, 'Standalone server failed health check on port 3008.');

    // 1. Setup Platform Super Admin
    const setupRes = await api('/api/auth/setup', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Eng. Abdulkadir Mohamud',
        email: 'admin@awm.local',
        password: 'SuperSecurePassword!2026',
      }),
    });
    assert.equal(setupRes.status, 200, 'Platform admin setup should succeed');
    const adminToken = setupRes.json.token;
    assert.equal(setupRes.json.user.granular_role, 'platform_super_admin');

    // 2. Register Personal account -> must verify email before login (zero session token at register)
    const persRes = await api('/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Personal Researcher',
        email: 'researcher@personal.test',
        password: 'Password!2026',
        accountCategory: 'personal',
      }),
    });
    assert.equal(persRes.status, 201);
    assert.equal(persRes.json.token, null, 'Registration must not issue session token before email verification');
    assert.equal(persRes.json.user.account_status, 'PENDING_EMAIL_VERIFICATION');

    const persPreVerifyLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'researcher@personal.test', password: 'Password!2026' }),
    });
    assert.equal(persPreVerifyLogin.status, 403, 'Login must be blocked before email verification');

    const persEmailToken = readOutboxToken('researcher@personal.test');
    assert.ok(persEmailToken, 'Expected email verification token in local outbox');
    const persVerify = await api('/api/auth/verify-email', null, {
      method: 'POST',
      body: JSON.stringify({ token: persEmailToken }),
    });
    assert.equal(persVerify.status, 200);
    assert.equal(persVerify.json.canLoginNow, true);

    const persLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'researcher@personal.test', password: 'Password!2026' }),
    });
    assert.equal(persLogin.status, 200);
    const persToken = persLogin.json.token;
    assert.equal(persLogin.json.user.account_status, 'APPROVED');

    // Personal account blocked from Government Intelligence Center (403)
    const persGovBlock = await api('/api/government', persToken);
    assert.equal(persGovBlock.status, 403, 'Personal account must be blocked from Government Intelligence Center');

    // 3. Register Government account -> MUST verify email AND await admin organization verification
    const govRegRes = await api('/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Director Cyber Crime',
        email: 'director@gov.test',
        password: 'GovPassword!2026',
        accountCategory: 'government',
        organizationName: 'National Cyber Intelligence Agency',
        departmentName: 'Cyber Crime Investigation Unit',
        departmentType: 'cyber_crime_unit',
      }),
    });
    assert.equal(govRegRes.status, 201);
    assert.equal(govRegRes.json.verificationRequired, true);
    assert.equal(govRegRes.json.token, null);
    assert.equal(govRegRes.json.user.account_status, 'PENDING_EMAIL_VERIFICATION');
    const govOrgId = govRegRes.json.user.organization_id;

    const govEmailToken = readOutboxToken('director@gov.test');
    assert.ok(govEmailToken, 'Expected gov verification token in outbox');
    const govEmailVerify = await api('/api/auth/verify-email', null, {
      method: 'POST',
      body: JSON.stringify({ token: govEmailToken }),
    });
    assert.equal(govEmailVerify.status, 200);
    assert.equal(govEmailVerify.json.nextStatus, 'PENDING_ORGANIZATION_VERIFICATION');
    assert.equal(govEmailVerify.json.canLoginNow, false);

    // Login while pending org verification must return 403
    const pendingLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'director@gov.test', password: 'GovPassword!2026' }),
    });
    assert.equal(pendingLogin.status, 403, 'Unverified gov institution must not issue login token');

    // 4. Platform Super Admin verifies Government Institution & activates Director
    const verifyRes = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_organization',
        organizationId: govOrgId,
        decision: 'verified',
      }),
    });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.json.organization.verification_status, 'verified');

    const govLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'director@gov.test', password: 'GovPassword!2026' }),
    });
    assert.equal(govLogin.status, 200, 'Verified gov director login should succeed');
    const govToken = govLogin.json.token;

    // Now verified gov user can access Government Intelligence Center!
    const govAllowed = await api('/api/government', govToken);
    assert.equal(govAllowed.status, 200, 'Verified gov user should access Government Center');
    assert.ok(govAllowed.json.departmentPresets.length >= 18, 'Must include 18+ government department presets');

    // 5. Create another Government Department & Restricted Case & Test Department Isolation
    const dept2Res = await api('/api/government', govToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_department',
        name: 'Digital Forensics Lab',
        departmentType: 'digital_forensics',
      }),
    });
    assert.equal(dept2Res.status, 201);
    const dept2Id = dept2Res.json.department.id;

    // Direct self-join into existingOrganizationId without invitation must fail (403)
    const uninvitedJoin = await api('/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Uninvited Actor',
        email: 'uninvited@gov.test',
        password: 'GovPassword!2026',
        accountCategory: 'government',
        existingOrganizationId: govOrgId,
      }),
    });
    assert.equal(uninvitedJoin.status, 403, 'Direct org registration without invitationToken must be blocked');

    // Create administrator invitation for second gov member
    const inviteRes = await api('/api/tenants/invitations', govToken, {
      method: 'POST',
      body: JSON.stringify({
        organizationId: govOrgId,
        email: 'forensics@gov.test',
        invitedRole: 'lead_analyst',
        granularRole: 'gov_lead_investigator',
        departmentId: dept2Id,
        departmentRole: 'dept_lead',
      }),
    });
    assert.equal(inviteRes.status, 201);
    const invitationToken = inviteRes.json.invitationToken;

    // Register & verify second gov member inside Dept 2 via invitation
    const govUser2Reg = await api('/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Forensic Analyst',
        email: 'forensics@gov.test',
        password: 'GovPassword!2026',
        accountCategory: 'government',
        invitationToken,
      }),
    });
    assert.equal(govUser2Reg.status, 201);
    const govUser2Id = govUser2Reg.json.user.id;

    const gov2EmailToken = readOutboxToken('forensics@gov.test');
    assert.ok(gov2EmailToken);
    const gov2VerifyEmail = await api('/api/auth/verify-email', null, {
      method: 'POST',
      body: JSON.stringify({ token: gov2EmailToken }),
    });
    assert.equal(gov2VerifyEmail.status, 200);
    assert.equal(gov2VerifyEmail.json.nextStatus, 'PENDING_ADMIN_APPROVAL');

    const act2 = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_user',
        userId: govUser2Id,
        decision: 'APPROVED',
        assignDepartmentId: dept2Id,
        assignGranularRole: 'gov_lead_investigator',
      }),
    });
    assert.equal(act2.status, 200);

    const gov2Login = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'forensics@gov.test', password: 'GovPassword!2026' }),
    });
    assert.equal(gov2Login.status, 200);
    const govUser2Token = gov2Login.json.token;

    // Create Restricted Case inside Dept 2
    const caseRes = await api('/api/government', govUser2Token, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_case',
        title: 'National Telemetry Warrant Case 2026',
        purpose: 'Authorized forensic chain-of-custody verification',
        legalAuthReference: 'WARRANT-NAT-2026-901',
        departmentId: dept2Id,
        restricted: true,
      }),
    });
    assert.equal(caseRes.status, 201);
    const restrictedCaseId = caseRes.json.case.id;

    // Export Government Case Report & verify evidence_access_logs recorded
    const exportRes = await api('/api/government', govUser2Token, {
      method: 'POST',
      body: JSON.stringify({ action: 'export_case_report', caseId: restrictedCaseId }),
    });
    assert.equal(exportRes.status, 200);
    assert.ok(exportRes.json.reportMarkdown.includes('WARRANT-NAT-2026-901'));
    assert.equal(exportRes.json.accessLog.action, 'EXPORT');

    // Cross-tenant isolation: Personal researcher CANNOT read Gov restricted case!
    const crossTenantCase = await api(`/api/intelligence/cases?caseId=${restrictedCaseId}`, persToken);
    assert.equal(crossTenantCase.status, 403, 'Personal tenant must receive 403 accessing gov case');

    // 6. AI Intelligence Center: Offline Classification + SAST/Secrets execution + Emergency Stop
    const sastRun = await api('/api/intelligence/center', persToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'execute',
        prompt: 'Audit this Node.js source code snippet for security flaws and hardcoded secrets.',
        targetInput: 'vulnerable-handler.ts',
        attachments: [
          {
            filename: 'vulnerable-handler.ts',
            content:
              'const apiKey = "AIzaSyDummyExampleKey1234567890123456789";\nexport function runCmd(userInput: string) { return eval(userInput); }',
          },
        ],
      }),
    });
    assert.equal(sastRun.status, 201);
    assert.equal(sastRun.json.run.classified_target_type, 'source_code_snippet');
    assert.equal(sastRun.json.run.status, 'completed');
    assert.equal(sastRun.json.run.is_deterministic_fallback, 1, 'Must run offline deterministically without GEMINI_API_KEY');
    assert.ok(sastRun.json.run.report_markdown.includes('## 22. Sign-Off & Operator Attribution'));

    // 7. Lawful People & Public OSINT Policy Gate
    const badOsint = await api('/api/intelligence/osint', persToken, {
      method: 'POST',
      body: JSON.stringify({
        subjectType: 'person_public',
        subjectQuery: 'hack private gmail password of john doe',
        purpose: 'steal account credentials',
        authorizationRef: 'NONE',
      }),
    });
    assert.equal(badOsint.status, 403, 'Disallowed private OSINT intrusion must return 403');

    const goodOsint = await api('/api/intelligence/osint', persToken, {
      method: 'POST',
      body: JSON.stringify({
        subjectType: 'domain_footprint',
        subjectQuery: 'example.com',
        purpose: 'Public DNS footprint security verification',
        authorizationRef: 'LAB-AUTH-2026',
      }),
    });
    assert.equal(goodOsint.status, 201);
    assert.equal(goodOsint.json.investigation.status, 'completed');

    // 8. Telecom Governance: Anti-abuse 403, Encrypted Provider Config, Unconfigured Banner
    const badTelecom = await api('/api/telecom', govUser2Token, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_case',
        phoneOrImsi: '001010123456789',
        carrierName: 'TestCarrier',
        requestType: 'official_data_request',
        legalAuthReference: 'TEST-123',
        purpose: 'Perform SIM cloning and SS7 live call interception',
      }),
    });
    assert.equal(badTelecom.status, 403, 'SIM cloning / SS7 interception must return 403');

    const provCfg = await api('/api/telecom', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'configure_provider',
        name: 'Official Lawful Gateway',
        endpointUrl: 'https://carrier-portal.example.org/api',
        authScheme: 'bearer_token',
        apiCredential: 'SUPER_SECRET_CARRIER_TOKEN_XYZ',
      }),
    });
    assert.equal(provCfg.status, 201);
    assert.equal(provCfg.json.provider.has_credentials, 1);
    assert.equal(JSON.stringify(provCfg.json).includes('SUPER_SECRET_CARRIER_TOKEN_XYZ'), false, 'Plaintext secret must NEVER appear in API response');

    const telList = await api('/api/telecom', govUser2Token);
    assert.equal(telList.status, 200);
    assert.ok(telList.json.statusBanner.includes('BLOCKED — AUTHORIZED TELECOM PROVIDER INTEGRATION NOT CONFIGURED.'));

    // 9. Geospatial Consent Session + Ingestion + Instant Revocation Blocking Writes & Reads
    const geoSess = await api('/api/geo', govUser2Token, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_session',
        caseId: restrictedCaseId,
        subjectLabel: 'Field Search Unit Alpha',
        consentBasis: 'government_legal_authorization',
        legalAuthReference: 'WARRANT-NAT-2026-901',
      }),
    });
    assert.equal(geoSess.status, 201);
    const sessionId = geoSess.json.session.id;

    const geoIngest1 = await api('/api/geo', govUser2Token, {
      method: 'POST',
      body: JSON.stringify({
        action: 'ingest_location',
        sessionId,
        latitude: 37.7749,
        longitude: -122.4194,
        sourceProvenance: 'field_device_gps',
        isSyntheticFixture: true,
      }),
    });
    assert.equal(geoIngest1.status, 201);

    // Revoke Consent
    const revokeRes = await api('/api/geo', govUser2Token, {
      method: 'POST',
      body: JSON.stringify({ action: 'revoke_session', sessionId }),
    });
    assert.equal(revokeRes.status, 200);
    assert.equal(revokeRes.json.session.status, 'revoked');

    // Both subsequent coordinate WRITE and coordinate READ must fail with 403
    const geoWriteBlocked = await api('/api/geo', govUser2Token, {
      method: 'POST',
      body: JSON.stringify({
        action: 'ingest_location',
        sessionId,
        latitude: 37.78,
        longitude: -122.41,
        sourceProvenance: 'field_device_gps',
      }),
    });
    assert.equal(geoWriteBlocked.status, 403, 'Write after consent revocation must return 403');

    const geoReadBlocked = await api(`/api/geo?sessionId=${sessionId}`, govUser2Token);
    assert.equal(geoReadBlocked.status, 403, 'Read after consent revocation must return 403');

    // 10. Retention Policy API
    const retRes = await api('/api/admin/retention', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'upsert_policy',
        resourceDomain: 'intelligence_runs',
        retainDays: 180,
      }),
    });
    assert.equal(retRes.status, 200);

    console.log('✅ ALL AWM AI INTELLIGENCE ENGINE INTEGRATION & SECURITY CHECKS PASSED');
  } finally {
    server.kill('SIGTERM');
    for (const p of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`, OUTBOX_PATH]) {
      if (fs.existsSync(p)) {
        fs.rmSync(p, { force: true });
      }
    }
  }
}

run().catch((err) => {
  console.error('❌ Verification failed:', err);
  process.exit(1);
});
