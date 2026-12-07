import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const PORT = 3022;
const BASE = `http://127.0.0.1:${PORT}`;
const RUN_ID = `${process.pid}-${Date.now()}`;
const DB_PATH = `/tmp/awm-network-engine-lifecycle-${RUN_ID}.db`;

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
    // Text responses are handled as text.
  }
  return { status: response.status, headers: response.headers, text, json };
}

function startServer() {
  const env = {
    ...process.env,
    PORT: String(PORT),
    HOSTNAME: '127.0.0.1',
    AWM_DB_PATH: DB_PATH,
    AWM_SECRET_KEY: 'awm-network-engine-test-key-32bytes',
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

async function approve(adminToken, engineId) {
  const result = await request('/api/approvals', adminToken, {
    method: 'POST',
    body: JSON.stringify({
      asset_id: 'asset-local-fixture',
      engine_id: engineId,
      scope_summary: `Controlled local fixture approval for ${engineId}`,
      justification: 'Network engine lifecycle acceptance test',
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
        email: `network-admin-${RUN_ID}@awm.test`,
        name: 'Network Engine Acceptance Admin',
        password: 'NetworkEnginePassword!2026',
      }),
    });
    assert.equal(setup.status, 200, setup.text);
    const adminToken = setup.json.token;

    const viewer = await request('/api/admin/users', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        email: `network-viewer-${RUN_ID}@awm.test`,
        name: 'Network Engine Viewer',
        role: 'viewer',
        password: 'NetworkViewerPassword!2026',
      }),
    });
    assert.equal(viewer.status, 200, viewer.text);
    const viewerLogin = await request('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({
        email: `network-viewer-${RUN_ID}@awm.test`,
        password: 'NetworkViewerPassword!2026',
      }),
    });
    assert.equal(viewerLogin.status, 200, viewerLogin.text);
    const viewerToken = viewerLogin.json.token;

    assert.equal((await request('/api/engines/network', null, { method: 'POST', body: '{}' })).status, 401);
    assert.equal((await request('/api/engines/recon', viewerToken, {
      method: 'POST',
      body: JSON.stringify({ domain: 'localhost', assetId: 'asset-local-fixture' }),
    })).status, 403);

    const rejectedOutOfScope = await request('/api/engines/dast', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetUrl: 'https://evil.example/',
        mode: 'passive',
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(rejectedOutOfScope.status, 400);

    const unknownAsset = await request('/api/engines/dast', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site`,
        mode: 'passive',
        assetId: 'asset-does-not-exist',
      }),
    });
    assert.equal(unknownAsset.status, 403);

    const dastPassive = await request('/api/engines/dast', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site`,
        mode: 'passive',
        assetId: 'asset-local-fixture',
        maxDepth: 2,
        maxPages: 6,
      }),
    });
    assert.equal(dastPassive.status, 200, dastPassive.text);
    assert.match(dastPassive.headers.get('cache-control') || '', /no-store/);

    const dastActiveDenied = await request('/api/engines/dast', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site`,
        mode: 'active',
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(dastActiveDenied.status, 400);
    const dastApprovalId = await approve(adminToken, 'dast');
    const dastActive = await request('/api/engines/dast', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site`,
        mode: 'active',
        assetId: 'asset-local-fixture',
        approvalId: dastApprovalId,
      }),
    });
    assert.equal(dastActive.status, 200, dastActive.text);

    const networkDenied = await request('/api/engines/network', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetHost: '127.0.0.1',
        profile: 'custom',
        customPorts: [PORT],
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(networkDenied.status, 400);
    const networkApprovalId = await approve(adminToken, 'network');
    const network = await request('/api/engines/network', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetHost: '127.0.0.1',
        profile: 'custom',
        customPorts: [PORT],
        timeoutMs: 800,
        assetId: 'asset-local-fixture',
        approvalId: networkApprovalId,
      }),
    });
    assert.equal(network.status, 200, network.text);
    assert.ok(network.json.results.find((row) => row.port === PORT)?.state === 'open');

    const dnsTls = await request('/api/engines/dns-tls', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetHost: '127.0.0.1',
        port: PORT,
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(dnsTls.status, 200, dnsTls.text);
    assert.equal(dnsTls.json.port, PORT);

    const badDnsPort = await request('/api/engines/dns-tls', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        targetHost: '127.0.0.1',
        port: 70000,
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(badDnsPort.status, 400);

    const apiDenied = await request('/api/engines/api-security', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        baseUrl: `${BASE}/api/fixtures/site`,
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(apiDenied.status, 400);
    const apiApprovalId = await approve(adminToken, 'api_security');
    const apiSecurity = await request('/api/engines/api-security', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        baseUrl: `${BASE}/api/fixtures/site`,
        assetId: 'asset-local-fixture',
        approvalId: apiApprovalId,
      }),
    });
    assert.equal(apiSecurity.status, 200, apiSecurity.text);

    const websocketDenied = await request('/api/engines/websocket', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        wsUrl: `ws://127.0.0.1:${PORT}/api/fixtures/ws`,
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(websocketDenied.status, 400);
    const websocketApprovalId = await approve(adminToken, 'websocket');
    const websocket = await request('/api/engines/websocket', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        wsUrl: `ws://127.0.0.1:${PORT}/api/fixtures/ws`,
        assetId: 'asset-local-fixture',
        approvalId: websocketApprovalId,
      }),
    });
    assert.equal(websocket.status, 200, websocket.text);

    const oast = await request('/api/engines/oast', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'self_test',
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(oast.status, 200, oast.text);
    assert.match(oast.headers.get('cache-control') || '', /no-store/);

    const recon = await request('/api/engines/recon', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        domain: 'localhost',
        includeSubdomains: false,
        includeCtLogs: false,
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(recon.status, 200, recon.text);

    const webRepeater = await request('/api/engines/web', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'repeater',
        url: `${BASE}/api/fixtures/site`,
        method: 'GET',
        assetId: 'asset-local-fixture',
      }),
    });
    assert.equal(webRepeater.status, 200, webRepeater.text);
    assert.match(webRepeater.headers.get('cache-control') || '', /no-store/);

    const unknownWebAsset = await request('/api/engines/web', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'repeater',
        url: `${BASE}/api/fixtures/site`,
        method: 'GET',
        assetId: 'asset-does-not-exist',
      }),
    });
    assert.equal(unknownWebAsset.status, 403);

    const scans = await request('/api/scans', adminToken);
    assert.equal(scans.status, 200);
    const networkScan = scans.json.scans.find((row) => row.engine_id === 'network');
    assert.ok(networkScan);
    assert.equal(networkScan.status, 'completed');

    console.log('Network/protocol lifecycle: 8 engines, positive local fixtures, negative scope/approval/asset/port/role checks PASSED');
  } finally {
    await server.stop();
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(`${DB_PATH}${suffix}`, { force: true });
  }
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
