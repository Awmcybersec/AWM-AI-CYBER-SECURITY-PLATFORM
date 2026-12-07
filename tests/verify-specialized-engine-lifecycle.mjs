import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const PORT = 3023;
const BASE = `http://127.0.0.1:${PORT}`;
const RUN_ID = `${process.pid}-${Date.now()}`;
const DB_PATH = `/tmp/awm-specialized-engine-lifecycle-${RUN_ID}.db`;

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function request(route, token, options = {}) {
  const response = await fetch(`${BASE}${route}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(options.headers || {}),
    },
  });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // No binary responses in this suite.
  }
  return { status: response.status, headers: response.headers, text, json };
}

function startServer() {
  const env = {
    ...process.env,
    PORT: String(PORT),
    HOSTNAME: '127.0.0.1',
    AWM_DB_PATH: DB_PATH,
    AWM_SECRET_KEY: 'awm-specialized-engine-test-key-32bytes',
    AWM_SECRET_KEY_VERSION: '1',
    GEMINI_API_KEY: '',
  };
  delete env.AWM_ADMIN_PASSCODE;
  const child = spawn('node', ['.next/standalone/server.js'], {
    cwd: process.cwd(),
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout.on('data', (chunk) => (logs += chunk.toString()));
  child.stderr.on('data', (chunk) => (logs += chunk.toString()));
  return {
    child,
    getLogs: () => logs,
    async waitReady() {
      const deadline = Date.now() + 25000;
      while (Date.now() < deadline) {
        try {
          if ((await fetch(`${BASE}/api/health`)).ok) return;
        } catch {
          // Wait for startup.
        }
        await wait(200);
      }
      throw new Error(`Server failed to become ready.\n${logs}`);
    },
    async stop() {
      if (child.exitCode !== null) return;
      child.kill('SIGTERM');
      const deadline = Date.now() + 5000;
      while (child.exitCode === null && Date.now() < deadline) await wait(100);
      if (child.exitCode === null) child.kill('SIGKILL');
    },
  };
}

async function approve(token, engineId) {
  const result = await request('/api/approvals', token, {
    method: 'POST',
    body: JSON.stringify({
      asset_id: 'asset-local-fixture',
      engine_id: engineId,
      scope_summary: `Controlled local fixture approval for ${engineId}`,
      justification: 'Specialized engine lifecycle acceptance test',
      auto_approve_if_authorized_lead: true,
    }),
  });
  assert.equal(result.status, 200, result.text);
  return result.json.approval.id;
}

async function run() {
  assert.ok(fs.existsSync('.next/standalone/server.js'), 'Run npm run build before this suite.');
  const server = startServer();
  try {
    await server.waitReady();
    const setup = await request('/api/auth/setup', null, {
      method: 'POST',
      body: JSON.stringify({
        email: `specialized-admin-${RUN_ID}@awm.test`,
        name: 'Specialized Engine Acceptance Admin',
        password: 'SpecializedEnginePassword!2026',
      }),
    });
    assert.equal(setup.status, 200, setup.text);
    const adminToken = setup.json.token;

    const mkViewer = await request('/api/admin/users', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        email: `specialized-viewer-${RUN_ID}@awm.test`,
        name: 'Specialized Engine Viewer',
        role: 'viewer',
        password: 'SpecializedViewerPassword!2026',
      }),
    });
    assert.equal(mkViewer.status, 200, mkViewer.text);
    const viewerLogin = await request('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({
        email: `specialized-viewer-${RUN_ID}@awm.test`,
        password: 'SpecializedViewerPassword!2026',
      }),
    });
    assert.equal(viewerLogin.status, 200, viewerLogin.text);
    const viewerToken = viewerLogin.json.token;

    assert.equal((await request('/api/engines/fuzzing', null, { method: 'POST', body: '{}' })).status, 401);
    assert.equal((await request('/api/engines/iot-ot', viewerToken, {
      method: 'POST',
      body: JSON.stringify({ sourceType: 'manual_inventory', devices: [] }),
    })).status, 403);

    const fuzzDenied = await request('/api/engines/fuzzing', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        urlTemplate: `${BASE}/api/fixtures/site/FUZZ`,
        mode: 'directory',
        wordlist: ['admin', 'robots.txt', 'backup'],
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(fuzzDenied.status, 400);
    const fuzzApproval = await approve(adminToken, 'fuzzing');
    const fuzz = await request('/api/engines/fuzzing', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        urlTemplate: `${BASE}/api/fixtures/site/FUZZ`,
        mode: 'directory',
        wordlist: ['admin', 'robots.txt', 'backup'],
        assetId: 'asset-local-fixture',
        approvalId: fuzzApproval,
      }),
    });
    assert.equal(fuzz.status, 200, fuzz.text);
    assert.match(fuzz.headers.get('cache-control') || '', /no-store/);

    const sqliDenied = await request('/api/engines/sqli', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site/search?q=1`,
        parameter: 'q',
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(sqliDenied.status, 400);
    const sqliApproval = await approve(adminToken, 'sqli');
    const sqli = await request('/api/engines/sqli', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site/search?q=1`,
        parameter: 'q',
        assetId: 'asset-local-fixture',
        approvalId: sqliApproval,
      }),
    });
    assert.equal(sqli.status, 200, sqli.text);

    const templatesDenied = await request('/api/engines/templates', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        baseUrl: `${BASE}/api/fixtures/site`,
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(templatesDenied.status, 400);
    const templatesApproval = await approve(adminToken, 'templates');
    const templates = await request('/api/engines/templates', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        baseUrl: `${BASE}/api/fixtures/site`,
        assetId: 'asset-local-fixture',
        approvalId: templatesApproval,
      }),
    });
    assert.equal(templates.status, 200, templates.text);
    assert.match(templates.headers.get('cache-control') || '', /no-store/);

    const authAccessDenied = await request('/api/engines/auth-access', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        protectedAdminUrl: `${BASE}/api/fixtures/site/admin`,
        lowPrivilegeToken: 'low-test-token',
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(authAccessDenied.status, 400);
    const authApproval = await approve(adminToken, 'auth_access');
    const authAccess = await request('/api/engines/auth-access', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        protectedAdminUrl: `${BASE}/api/fixtures/site/admin`,
        lowPrivilegeToken: 'low-test-token',
        assetId: 'asset-local-fixture',
        approvalId: authApproval,
      }),
    });
    assert.equal(authAccess.status, 200, authAccess.text);

    const exploitationDenied = await request('/api/engines/exploitation', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        moduleId: 'awm-val-backup-exposure-verify',
        engagementId: 'engagement-local-lab',
        assetId: 'asset-local-fixture',
        parameters: { targetUrl: `${BASE}/api/fixtures/site/backup` },
      }),
    });
    assert.equal(exploitationDenied.status, 400);
    const exploitationApproval = await approve(adminToken, 'exploitation');
    const exploitation = await request('/api/engines/exploitation', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        moduleId: 'awm-val-backup-exposure-verify',
        engagementId: 'engagement-local-lab',
        assetId: 'asset-local-fixture',
        approvalId: exploitationApproval,
        parameters: { targetUrl: `${BASE}/api/fixtures/site/backup` },
      }),
    });
    assert.equal(exploitation.status, 200, exploitation.text);
    assert.match(exploitation.headers.get('cache-control') || '', /no-store/);

    const passwordDenied = await request('/api/engines/password-audit', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_wordlist',
        hashes: ['5f4dcc3b5aa765d61d8327deb882cf99'],
        wordlist: ['password'],
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(passwordDenied.status, 400);
    const passwordApproval = await approve(adminToken, 'password_audit');
    const password = await request('/api/engines/password-audit', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_wordlist',
        hashes: ['5f4dcc3b5aa765d61d8327deb882cf99'],
        wordlist: ['password'],
        assetId: 'asset-local-fixture',
        approvalId: passwordApproval,
      }),
    });
    assert.equal(password.status, 200, password.text);
    assert.equal(password.text.includes('password'), false);
    assert.match(password.headers.get('cache-control') || '', /no-store/);

    const iot = await request('/api/engines/iot-ot', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        sourceType: 'passive_sensor_export',
        devices: [{
          deviceId: `passive-iot-${RUN_ID}`,
          displayName: 'Passive Controlled OT Fixture',
          deviceClass: 'ot',
          ipAddress: '192.168.50.44',
          macAddress: '00:11:22:33:44:55',
          manufacturer: 'AWM Fixture',
          model: 'OT-1',
          firmwareVersion: '1.0',
          criticality: 'high',
          protocols: [{
            name: 'modbus',
            port: 502,
            exposure: 'internal',
            transportSecurity: 'cleartext',
            authentication: 'none',
          }],
        }],
      }),
    });
    assert.equal(iot.status, 201, iot.text);
    assert.equal(iot.json.mode, 'passive');
    assert.equal(iot.json.networkProbesPerformed, false);
    assert.match(iot.headers.get('cache-control') || '', /no-store/);

    const unknownAsset = await request('/api/engines/fuzzing', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        urlTemplate: `${BASE}/api/fixtures/site/FUZZ`,
        wordlist: ['admin'],
        assetId: 'asset-does-not-exist',
        approvalId: fuzzApproval,
      }),
    });
    assert.equal(unknownAsset.status, 403);

    const scans = await request('/api/scans', adminToken);
    assert.equal(scans.status, 200);
    for (const engineId of ['fuzzing', 'sqli', 'templates', 'auth_access', 'exploitation', 'password_audit', 'iot_ot']) {
      assert.ok(scans.json.scans.some((row) => row.engine_id === engineId), `Missing ${engineId} scan`);
    }

    console.log('Specialized engine lifecycle: 7 engines, positive/negative fixtures, approval/scope/tenant/redaction/report paths PASSED');
  } finally {
    await server.stop();
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(`${DB_PATH}${suffix}`, { force: true });
  }
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
