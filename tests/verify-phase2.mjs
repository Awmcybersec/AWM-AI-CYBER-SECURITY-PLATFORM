import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import tls from 'node:tls';
import { promisify } from 'node:util';
import JSZip from 'jszip';

const execFileAsync = promisify(execFile);
const TEST_PORT = 3005;
const BASE = `http://127.0.0.1:${TEST_PORT}`;
const RUN_ID = Date.now();
const DB_PATH = `/tmp/awm-phase2-verify-${RUN_ID}.db`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function req(urlPath, opts = {}) {
  const res = await fetch(`${BASE}${urlPath}`, opts);
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, text, buf, json, headers: res.headers };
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
  env.AWM_SECRET_KEY = 'awm-phase2-verify-secret-key-for-32-bytes!';
  env.AWM_SECRET_KEY_VERSION = '1';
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
      const deadline = Date.now() + 20000;
      while (Date.now() < deadline) {
        try {
          const r = await fetch(`${BASE}/api/health`);
          if (r.ok) return;
        } catch {
          // retry
        }
        await wait(200);
      }
      throw new Error(`Standalone server failed to become ready.\nLogs:\n${logs}`);
    },
    async stop() {
      if (child.exitCode !== null) return;
      child.kill('SIGTERM');
      const deadline = Date.now() + 5000;
      while (child.exitCode === null && Date.now() < deadline) {
        await wait(100);
      }
      if (child.exitCode === null) {
        child.kill('SIGKILL');
      }
    },
  };
}

async function createSelfSignedLocalServer() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'awm-tls-fixture-'));
  const keyPath = path.join(tmpDir, 'srv.key');
  const certPath = path.join(tmpDir, 'srv.crt');
  await execFileAsync('openssl', [
    'req',
    '-x509',
    '-new',
    '-nodes',
    '-newkey',
    'rsa:2048',
    '-days',
    '1',
    '-keyout',
    keyPath,
    '-out',
    certPath,
    '-subj',
    '/CN=localhost',
    '-addext',
    'subjectAltName=DNS:localhost,IP:127.0.0.1',
  ]);
  const key = fs.readFileSync(keyPath, 'utf8');
  const cert = fs.readFileSync(certPath, 'utf8');
  fs.rmSync(tmpDir, { recursive: true, force: true });

  const server = https.createServer({ key, cert }, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      tlsMitmTarget: 'verified',
      apiToken: 'proxy-secret-fixture-only',
      echoApiKey: req.headers['x-api-key'] || '',
      path: req.url,
    }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    server,
    port: addr.port,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function sendViaHttpProxy(proxyPort, targetUrl, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: 'GET',
        path: targetUrl,
        headers: { Host: new URL(targetUrl).host, ...extraHeaders },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') });
        });
      }
    );
    r.on('error', reject);
    r.end();
  });
}

function openConnectTunnel(proxyPort, host, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, '127.0.0.1', () => {
      sock.write(`CONNECT ${host}:${targetPort} HTTP/1.1\r\nHost: ${host}:${targetPort}\r\n\r\n`);
    });
    let buffer = '';
    const onData = (chunk) => {
      buffer += chunk.toString('utf8');
      const idx = buffer.indexOf('\r\n\r\n');
      if (idx !== -1) {
        sock.removeListener('data', onData);
        const headerPart = buffer.slice(0, idx);
        const statusMatch = /^HTTP\/1\.[01]\s+(\d+)/.exec(headerPart);
        resolve({ status: statusMatch ? Number(statusMatch[1]) : 0, headerPart, socket: sock });
      }
    };
    sock.on('data', onData);
    sock.on('error', reject);
  });
}

async function run() {
  const results = [];
  const record = async (name, fn) => {
    try {
      const detail = await fn();
      results.push({ name, status: 'PASS', detail: detail || 'ok' });
      console.log(`PASS: ${name}${detail ? ` (${detail})` : ''}`);
    } catch (err) {
      results.push({ name, status: 'FAIL', detail: err instanceof Error ? err.message : String(err) });
      console.error(`FAIL: ${name}`);
      console.error(err);
      process.exitCode = 1;
    }
  };

  let srv1 = startStandaloneServer();
  let srv2 = null;
  let localHttpsFixture = null;

  try {
    await srv1.waitReady();

    let adminToken = '';
    let viewerToken = '';
    let secondaryTenantId = '';

    await record('1. Liveness /api/health minimalism & security headers', async () => {
      const h = await req('/api/health');
      assert.equal(h.status, 200);
      assert.equal(h.json.ok, true);
      assert.equal(h.json.dbIntegrity, undefined);
      assert.equal(h.json.schemaVersion, undefined);
      assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
      assert.match(h.headers.get('cache-control') || '', /no-store/);
      return 'minimal unauth payload + headers verified';
    });

    await record('2. Auth setup, RBAC boundaries, Admin Readiness & Rate Limiting (429)', async () => {
      const setup = await req('/api/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'eng.abdulkadir@awm.security',
          name: 'Eng. Abdulkadir Mohamud',
          password: 'AwmPhase2StrongPassword!',
        }),
      });
      assert.equal(setup.status, 200, setup.text);
      adminToken = setup.json.token;

      const setup2 = await req('/api/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'rogue@evil.test', name: 'Rogue', password: 'Password1234!' }),
      });
      assert.equal(setup2.status, 403);

      const mkViewer = await req('/api/admin/users', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          email: 'viewer@awm.security',
          name: 'Security Viewer',
          role: 'viewer',
          password: 'ViewerPhase2Password!',
        }),
      });
      assert.equal(mkViewer.status, 200);

      const vLogin = await req('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'viewer@awm.security', password: 'ViewerPhase2Password!' }),
      });
      assert.equal(vLogin.status, 200);
      viewerToken = vLogin.json.token;

      const newTenant = await req('/api/tenants', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'create_organization',
          name: 'Encrypted Backup Isolation Fixture',
          category: 'enterprise',
          deploymentMode: 'on_premises',
        }),
      });
      assert.equal(newTenant.status, 201, newTenant.text);
      secondaryTenantId = newTenant.json.organization.id;
      const verifiedTenant = await req('/api/tenants', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'verify_organization',
          organizationId: secondaryTenantId,
          decision: 'verified',
          note: 'Synthetic tenant for backup access-control acceptance',
        }),
      });
      assert.equal(verifiedTenant.status, 200, verifiedTenant.text);

      const wrongTenantAdmin = await req('/api/admin/users', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          email: 'legacy-admin@awm.security',
          name: 'Legacy Tenant Administrator',
          role: 'admin',
          organizationId: secondaryTenantId,
          password: 'LegacyTenantPhase2Password!',
        }),
      });
      assert.equal(wrongTenantAdmin.status, 200, wrongTenantAdmin.text);
      const wrongTenantLogin = await req('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'legacy-admin@awm.security',
          password: 'LegacyTenantPhase2Password!',
        }),
      });
      assert.equal(wrongTenantLogin.status, 200, wrongTenantLogin.text);

      // RBAC checks
      assert.equal((await req('/api/admin/backup', { headers: authHeaders(viewerToken) })).status, 403);
      assert.equal(
        (
          await req('/api/admin/backup/restore-verify', {
            method: 'POST',
            headers: authHeaders(viewerToken, { 'Content-Type': 'application/vnd.awm.encrypted-backup' }),
            body: Buffer.from('not-a-backup'),
          })
        ).status,
        403
      );
      assert.equal(
        (await req('/api/admin/backup', { headers: authHeaders(wrongTenantLogin.json.token) })).status,
        403,
        'An administrator in a non-platform tenant must not export the full database'
      );
      assert.equal(
        (
          await req('/api/admin/backup/restore-verify', {
            method: 'POST',
            headers: authHeaders(wrongTenantLogin.json.token, {
              'Content-Type': 'application/vnd.awm.encrypted-backup',
            }),
            body: Buffer.from('not-a-backup'),
          })
        ).status,
        403,
        'An administrator in a non-platform tenant must not verify a full database restore'
      );
      assert.equal(
        (
          await req('/api/engines/web/proxy', {
            method: 'POST',
            headers: authHeaders(viewerToken),
            body: JSON.stringify({ action: 'start', port: 0 }),
          })
        ).status,
        403
      );
      const unknownEngineHealth = await req('/api/engines/health', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ engineId: 'not_a_registered_engine' }),
      });
      assert.equal(unknownEngineHealth.status, 400);

      const nonexistentAssetSast = await req('/api/engines/sast', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          assetId: 'asset-does-not-exist',
          files: [{ filename: 'scope-regression.js', content: 'eval(userInput)' }],
        }),
      });
      assert.equal(nonexistentAssetSast.status, 403);

      const nonexistentRuntimeNetwork = await req('/api/engines/network', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          runtimeId: 'runtime-does-not-exist',
          targetHost: '127.0.0.1',
          profile: 'quick',
          assetId: 'asset-local-fixture',
        }),
      });
      assert.equal(nonexistentRuntimeNetwork.status, 403);
      assert.equal(
        (
          await req('/api/engines/password-audit', {
            method: 'POST',
            headers: authHeaders(viewerToken),
            body: JSON.stringify({ action: 'identify_and_policy', hashes: ['not-a-hash'] }),
          })
        ).status,
        403
      );
      assert.equal(
        (
          await req('/api/engines/exploitation', {
            method: 'POST',
            headers: authHeaders(viewerToken),
            body: JSON.stringify({ moduleId: 'awm-val-backup-exposure-verify' }),
          })
        ).status,
        403
      );

      // Health readiness for viewer vs admin
      const vh = await req('/api/health', { headers: authHeaders(viewerToken) });
      assert.equal(vh.json.dbIntegrity, undefined);
      const ah = await req('/api/health', { headers: authHeaders(adminToken) });
      assert.equal(ah.json.dbIntegrity, 'ok');
      assert.ok(ah.json.schemaVersion >= 5, `Expected schemaVersion >= 5, got ${ah.json.schemaVersion}`);
      assert.ok(ah.json.registeredEngines >= 22, `Expected >= 22 registeredEngines, got ${ah.json.registeredEngines}`);

      // Login brute-force rate limit (16 failed attempts from attacker IP -> 429)
      let got429 = false;
      let retryAfter = '';
      for (let i = 0; i < 16; i++) {
        const bf = await req('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.77' },
          body: JSON.stringify({ email: 'viewer@awm.security', password: 'WrongPassword!' }),
        });
        if (bf.status === 429) {
          got429 = true;
          retryAfter = bf.headers.get('retry-after') || '';
          break;
        }
      }
      assert.equal(got429, true, 'Expected 429 rate-limit response on brute force');
      assert.ok(Number(retryAfter) >= 1, 'Expected Retry-After header');
      return `RBAC + schema v${ah.json.schemaVersion} + 429 Retry-After verified`;
    });

    await record('3. System B Disabled & GEMINI_API_KEY empty verification', async () => {
      const dis = await req('/api/ai/providers', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'toggle', id: 'provider-gemini-default', enabled: false }),
      });
      assert.equal(dis.status, 200);
      assert.equal(dis.json.provider.enabled, 0);

      const an = await req('/api/ai/analyze', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ analysisType: 'executive_summary', findingIds: [] }),
      });
      assert.equal(an.status, 400);

      const testAi = await req('/api/ai/providers', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'test', id: 'provider-gemini-default' }),
      });
      assert.equal(testAi.status, 200);
      assert.equal(testAi.json.operational, false);
      return 'AI disabled and GEMINI_API_KEY unset verified';
    });

    await record('4. Security Audit PoCs (SSRF, IP Normalization, Cross-Engine Approval, ZIP Bomb, ReDoS)', async () => {
      const ssrfUrls = [
        'http://169.254.169.254/latest/meta-data/',
        `http://0x7f000001:${TEST_PORT}/api/admin/users`,
        `http://2130706433:${TEST_PORT}/api/admin/users`,
        'http://[::ffff:169.254.169.254]/',
        'http://127.0.0.1:6379/',
        'https://evil.com/api/fixtures/site',
      ];
      for (const u of ssrfUrls) {
        const res = await req('/api/engines/web', {
          method: 'POST',
          headers: authHeaders(adminToken),
          body: JSON.stringify({ action: 'repeater', url: u, method: 'GET' }),
        });
        assert.equal(res.status, 400, `SSRF URL was NOT blocked: ${u}`);
      }

      // AI provider custom endpoint SSRF block
      const aiSsrf = await req('/api/ai/providers', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'save',
          name: 'Evil SSRF Provider',
          provider_type: 'openai_compatible',
          model_id: 'gpt-test',
          endpoint_url: 'http://169.254.169.254/latest/meta-data/',
        }),
      });
      assert.equal(aiSsrf.status, 400);

      // Cross-engine approval isolation: approve web_studio ONLY, verify sqli still blocked!
      const apWeb = await req('/api/approvals', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          asset_id: 'asset-local-fixture',
          engine_id: 'web_studio',
          scope_summary: 'web_studio only',
          justification: 'Phase 2 isolation check',
          auto_approve_if_authorized_lead: true,
        }),
      });
      assert.equal(apWeb.status, 200);

      const crossSqli = await req('/api/engines/sqli', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ targetUrl: `${BASE}/api/fixtures/site/search?q=1`, parameter: 'q' }),
      });
      assert.equal(crossSqli.status, 400);
      assert.match(crossSqli.text, /Human Approval/i);

      // Approve remaining active engines
      for (const eng of ['dast', 'network', 'fuzzing', 'sqli', 'templates', 'api_security', 'auth_access', 'websocket']) {
        const ap = await req('/api/approvals', {
          method: 'POST',
          headers: authHeaders(adminToken),
          body: JSON.stringify({
            asset_id: 'asset-local-fixture',
            engine_id: eng,
            scope_summary: 'Phase 2 verification',
            justification: 'Phase 2 test suite',
            auto_approve_if_authorized_lead: true,
          }),
        });
        assert.equal(ap.status, 200, `Approval failed for ${eng}`);
      }

      // Template YAML SSRF escape blocked
      const tplSsrf = await req('/api/engines/templates', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          baseUrl: `${BASE}/api/fixtures/site`,
          customTemplateYaml: `id: evil-ssrf\ninfo:\n  name: SSRF\n  severity: high\nhttp:\n  - method: GET\n    path: http://169.254.169.254/latest/meta-data/\n    matchers:\n      - type: status\n        values: [200]`,
        }),
      });
      assert.equal(tplSsrf.status, 400);

      // ReDoS regex rejection
      const redosSecrets = await req('/api/engines/secrets', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          files: [{ filename: 'a.txt', content: 'hello' }],
          customRegex: '(a+)+$',
        }),
      });
      assert.equal(redosSecrets.status, 400);
      assert.match(redosSecrets.text, /ReDoS|Regular expression/i);

      const redosTpl = await req('/api/engines/templates', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'validate',
          yamlContent: `id: bad-rx\ninfo:\n  name: BadRx\n  severity: low\nhttp:\n  - method: GET\n    path: /api/fixtures/site\n    matchers:\n      - type: regex\n        values: ['(a+)+$']`,
        }),
      });
      assert.equal(redosTpl.status, 200);
      assert.equal(redosTpl.json.valid, false);

      // ZIP path traversal & ZIP bomb protection in Mobile APK engine
      const travZip = new JSZip();
      travZip.file('../../etc/passwd', 'root:x:0:0:root:/root:/bin/bash');
      const travRes = await req('/api/engines/mobile', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ apkBase64: (await travZip.generateAsync({ type: 'nodebuffer' })).toString('base64') }),
      });
      assert.equal(travRes.status, 400);
      assert.match(travRes.text, /traversal/i);

      const bombZip = new JSZip();
      // 6 entries x 9MB zeros (compresses tiny in DEFLATE, expands >50MB)
      const nineMb = Buffer.alloc(9 * 1024 * 1024, 0x41);
      for (let i = 0; i < 6; i++) {
        bombZip.file(`assets/pad_${i}.bin`, nineMb);
      }
      const bombBuf = await bombZip.generateAsync({
        type: 'nodebuffer',
        compression: 'DEFLATE',
        compressionOptions: { level: 9 },
      });
      const bombRes = await req('/api/engines/mobile', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ apkBase64: bombBuf.toString('base64') }),
      });
      assert.equal(bombRes.status, 400);
      assert.match(bombRes.text, /ZIP bomb|uncompressed/i);

      return 'All SSRF, cross-approval, template escape, ReDoS, traversal, and ZIP bomb checks blocked';
    });

    await record('5. All 21 Non-IoT Engine Fixture Runs, Selected Negative Inputs & Direct SQLite Checks', async () => {
      // Negative input checks on static & active engines
      assert.equal((await req('/api/engines/jwt', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ token: 'not-a-jwt' }) })).status, 400);
      assert.equal((await req('/api/engines/sast', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ files: [] }) })).status, 400);
      assert.equal((await req('/api/engines/sca', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ manifestType: 'npm', manifestContent: '{}' }) })).status, 400);
      assert.equal((await req('/api/engines/container', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ dockerfileContent: '   ' }) })).status, 400);
      assert.equal((await req('/api/engines/cloud-iac', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ content: '' }) })).status, 400);
      assert.equal((await req('/api/engines/websocket', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ wsUrl: 'http://not-ws' }) })).status, 400);
      assert.equal((await req('/api/engines/password-audit', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ action: 'runtime_crack', tool: 'john', hashes: [] }) })).status, 400);
      const noHashcatAudit = await req('/api/engines/password-audit', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'runtime_crack', tool: 'hashcat', hashes: ['a'.repeat(64)] }),
      });
      assert.equal(noHashcatAudit.status, 400);
      assert.match(noHashcatAudit.text, /not implemented/i);
      assert.equal(
        (await req('/api/engines/password-audit', {
          method: 'POST',
          headers: authHeaders(adminToken),
          body: JSON.stringify({ action: 'identify_and_policy', hashes: [{ invalid: true }] }),
        })).status,
        400
      );
      assert.equal(
        (await req('/api/engines/password-audit', {
          method: 'POST',
          headers: authHeaders(adminToken),
          body: 'x'.repeat(1024 * 1024 + 1),
        })).status,
        413
      );

      // Execute all previously covered engine fixtures.
      // 1. web_studio
      assert.equal((await req('/api/engines/web', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ action: 'scan', targetUrl: `${BASE}/api/fixtures/site` }) })).status, 200);
      assert.equal((await req('/api/engines/web', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ action: 'intruder', urlTemplate: `${BASE}/api/fixtures/site/§p§`, method: 'GET', payloads: ['admin', 'backup'], matchRegex: 'lab-admin|lab-backup' }) })).status, 200);
      // 2. dast
      assert.equal((await req('/api/engines/dast', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ targetUrl: `${BASE}/api/fixtures/site`, mode: 'active', maxDepth: 2, maxPages: 6 }) })).status, 200);
      // 3. network
      const netRes = await req('/api/engines/network', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ targetHost: '127.0.0.1', profile: 'custom', customPorts: [TEST_PORT, 59998], timeoutMs: 800 }) });
      assert.equal(netRes.status, 200);
      assert.equal(netRes.json.results.find((r) => r.port === TEST_PORT)?.state, 'open');
      // 4. fuzzing
      assert.equal((await req('/api/engines/fuzzing', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ urlTemplate: `${BASE}/api/fixtures/site/FUZZ`, mode: 'directory', wordlist: ['backup', 'admin', 'robots.txt'] }) })).status, 200);
      // 5. sqli
      assert.equal((await req('/api/engines/sqli', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ targetUrl: `${BASE}/api/fixtures/site/search?q=1`, parameter: 'q', method: 'GET' }) })).status, 200);
      // 6. templates
      assert.equal((await req('/api/engines/templates', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ baseUrl: `${BASE}/api/fixtures/site` }) })).status, 200);
      // 7. recon
      assert.equal((await req('/api/engines/recon', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ domain: 'localhost', includeSubdomains: false, includeCtLogs: false }) })).status, 200);
      // 8. dns_tls
      assert.equal((await req('/api/engines/dns-tls', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ targetHost: 'localhost', port: TEST_PORT }) })).status, 200);
      // 9. api_security
      const openApiSpecText = (await req('/api/fixtures/api/openapi.json')).text;
      const apiSecurity = await req('/api/engines/api-security', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          baseUrl: `${BASE}/api/fixtures/api`,
          openApiSpecText,
          graphqlEndpoint: `${BASE}/api/fixtures/api/graphql`,
          bolaTemplateUrl: `${BASE}/api/fixtures/api/users/102`,
          tokenA: 'Bearer u101',
          tokenB: 'Bearer u102',
        }),
      });
      assert.equal(apiSecurity.status, 200, apiSecurity.text);
      // 10. auth_access
      const authAccess = await req('/api/engines/auth-access', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          protectedAdminUrl: `${BASE}/api/fixtures/api/admin/config`,
          lowPrivilegeToken: 'Bearer user-token',
          highPrivilegeToken: 'Bearer admin-token',
        }),
      });
      assert.equal(authAccess.status, 200, authAccess.text);
      // 11. jwt
      const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
      const jwtSecretCanary = 'jwt-sensitive-claim-fixture-only';
      const jwtResult = await req('/api/engines/jwt', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          token: `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u({ sub: '1', password: jwtSecretCanary })}.`,
        }),
      });
      assert.equal(jwtResult.status, 200, jwtResult.text);
      assert.equal(jwtResult.json.payload.password, '[REDACTED]');
      assert.equal(jwtResult.text.includes(jwtSecretCanary), false);
      // 12. sast
      assert.equal((await req('/api/engines/sast', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ files: [{ filename: 'app.js', content: 'function f(req){ return eval(req.query.q); }' }] }) })).status, 200);
      // 13. sca
      assert.equal((await req('/api/engines/sca', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ manifestType: 'npm', enableLiveOsv: false, manifestContent: JSON.stringify({ dependencies: { lodash: '4.17.15' } }) }) })).status, 200);
      // 14. secrets
      const syntheticAws = ['AKIA', 'IOSFODNN7PHASE2A'].join('');
      const secRes = await req('/api/engines/secrets', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ files: [{ filename: '.env', content: `AWS_KEY=${syntheticAws}\n` }] }) });
      assert.equal(secRes.status, 200);
      assert.ok(secRes.json.matches.length > 0, 'Valid synthetic AWS fixture must produce a secret finding.');
      assert.equal(secRes.text.includes(syntheticAws), false);
      // 15. container
      assert.equal((await req('/api/engines/container', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ dockerfileContent: 'FROM alpine:latest\nUSER root\nEXPOSE 22\n' }) })).status, 200);
      // 16. cloud_iac
      assert.equal((await req('/api/engines/cloud-iac', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ iacFormat: 'terraform', content: 'resource "aws_s3_bucket" "b" { acl = "public-read" }' }) })).status, 200);
      // 17. mobile
      const apkZip = new JSZip();
      apkZip.file('AndroidManifest.xml', '<manifest package="com.awm.p2"><application android:debuggable="true"></application></manifest>');
      const apkRes = await req('/api/engines/mobile', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ apkBase64: (await apkZip.generateAsync({ type: 'nodebuffer' })).toString('base64') }) });
      assert.equal(apkRes.status, 200);
      // 18. websocket
      assert.equal((await req('/api/engines/websocket', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ wsUrl: `ws://127.0.0.1:${TEST_PORT}/api/fixtures/site` }) })).status, 200);
      // 19. oast
      const oastRes = await req('/api/engines/oast', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ action: 'self_test' }) });
      assert.equal(oastRes.status, 200);
      assert.equal(oastRes.json.verified, true);

      // 20. password_audit classification with synthetic-only credential material
      const syntheticAuditWord = 'phase2-password-audit-fixture-only';
      const syntheticAuditHash = crypto.createHash('sha256').update(syntheticAuditWord).digest('hex');
      const policyCanary = 'POLICY-CANARY-NOT-FOR-PERSISTENCE-2026';
      const passwordClassify = await req('/api/engines/password-audit', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'identify_and_policy',
          hashes: [syntheticAuditHash],
          policyCandidate: policyCanary,
        }),
      });
      assert.equal(passwordClassify.status, 200, passwordClassify.text);
      assert.equal(passwordClassify.json.classifications[0].inputPreview, '[REDACTED HASH]');
      assert.equal(passwordClassify.text.includes(syntheticAuditHash), false);
      assert.equal(passwordClassify.text.includes(policyCanary), false);

      // The active local wordlist verifier requires an engine-specific approval.
      const scansBeforePasswordApproval = await req('/api/scans?engine_id=password_audit', {
        headers: authHeaders(adminToken),
      });
      const unapprovedPasswordCheck = await req('/api/engines/password-audit', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'verify_wordlist',
          engagementId: 'engagement-local-lab',
          assetId: 'asset-local-fixture',
          hashes: [syntheticAuditHash],
          wordlist: [syntheticAuditWord],
        }),
      });
      assert.equal(unapprovedPasswordCheck.status, 400);
      assert.match(unapprovedPasswordCheck.text, /Human Approval/i);
      const scansAfterPasswordDenial = await req('/api/scans?engine_id=password_audit', {
        headers: authHeaders(adminToken),
      });
      assert.equal(scansAfterPasswordDenial.json.scans.length, scansBeforePasswordApproval.json.scans.length);

      const passwordApproval = await req('/api/approvals', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          asset_id: 'asset-local-fixture',
          engine_id: 'password_audit',
          scope_summary: 'Synthetic local password-audit fixture only',
          justification: 'Verify the bounded local acceptance fixture.',
          auto_approve_if_authorized_lead: true,
        }),
      });
      assert.equal(passwordApproval.status, 200, passwordApproval.text);
      assert.equal(passwordApproval.json.approval.status, 'approved');
      const approvedPasswordCheck = await req('/api/engines/password-audit', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'verify_wordlist',
          engagementId: 'engagement-local-lab',
          assetId: 'asset-local-fixture',
          approvalId: passwordApproval.json.approval.id,
          hashes: [syntheticAuditHash],
          wordlist: [syntheticAuditWord],
        }),
      });
      assert.equal(approvedPasswordCheck.status, 200, approvedPasswordCheck.text);
      assert.equal(approvedPasswordCheck.json.matches.length, 1);
      assert.equal(approvedPasswordCheck.json.matches[0].maskedMatch, '[REDACTED]');
      assert.equal(approvedPasswordCheck.text.includes(syntheticAuditHash), false);
      assert.equal(approvedPasswordCheck.text.includes(syntheticAuditWord), false);

      // 21. exploitation: local fixture only and engine-specific approval required
      const exploitationTarget = `${BASE}/api/fixtures/site/backup`;
      const unapprovedValidation = await req('/api/engines/exploitation', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          moduleId: 'awm-val-backup-exposure-verify',
          engagementId: 'engagement-local-lab',
          assetId: 'asset-local-fixture',
          parameters: { targetUrl: exploitationTarget },
        }),
      });
      assert.equal(unapprovedValidation.status, 400);
      assert.match(unapprovedValidation.text, /Human Approval/i);
      const invalidValidationModule = await req('/api/engines/exploitation', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          moduleId: 'not-a-validation-module',
          engagementId: 'engagement-local-lab',
          assetId: 'asset-local-fixture',
          parameters: { targetUrl: exploitationTarget },
        }),
      });
      assert.equal(invalidValidationModule.status, 400);

      const exploitationApproval = await req('/api/approvals', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          asset_id: 'asset-local-fixture',
          engine_id: 'exploitation',
          scope_summary: 'Local fixture backup-path validation only',
          justification: 'Verify a non-destructive local fixture check.',
          auto_approve_if_authorized_lead: true,
        }),
      });
      assert.equal(exploitationApproval.status, 200, exploitationApproval.text);
      assert.equal(exploitationApproval.json.approval.status, 'approved');
      const localValidation = await req('/api/engines/exploitation', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          moduleId: 'awm-val-backup-exposure-verify',
          engagementId: 'engagement-local-lab',
          assetId: 'asset-local-fixture',
          approvalId: exploitationApproval.json.approval.id,
          parameters: { targetUrl: exploitationTarget },
        }),
      });
      assert.equal(localValidation.status, 200, localValidation.text);
      assert.ok(localValidation.json.scanId && localValidation.json.evidenceId);

      // Direct SQLite verification: all 21 non-IoT engines retained their own completed scan evidence.
      const roDb = new DatabaseSync(DB_PATH, { readOnly: true });
      const engineCoverage = roDb.prepare(`
        SELECT s.engine_id,
          COUNT(DISTINCT s.id) AS completed_scans,
          COUNT(e.id) AS evidence_records,
          SUM(CASE WHEN e.engine_id IS NOT NULL AND e.engine_id != s.engine_id THEN 1 ELSE 0 END) AS mismatched_evidence
        FROM scan_jobs s
        LEFT JOIN evidence e ON e.scan_id = s.id
        WHERE s.status = 'completed'
        GROUP BY s.engine_id
      `).all();
      assert.equal(engineCoverage.length, 21, `Expected all 21 non-IoT engines with completed scan_jobs, got ${engineCoverage.length}`);
      const expectedNonIotEngines = [
        'web_studio', 'dast', 'network', 'fuzzing', 'sqli', 'templates', 'recon', 'dns_tls',
        'api_security', 'auth_access', 'jwt', 'sast', 'sca', 'secrets', 'container',
        'cloud_iac', 'mobile', 'websocket', 'oast', 'password_audit', 'exploitation',
      ];
      assert.deepEqual(
        engineCoverage.map((engine) => engine.engine_id).sort(),
        expectedNonIotEngines.sort(),
        'Every currently registered non-IoT engine must have an explicit completed fixture run.'
      );
      const missingEvidence = engineCoverage.filter((engine) => engine.evidence_records < engine.completed_scans);
      assert.deepEqual(
        missingEvidence.map((engine) => engine.engine_id),
        [],
        'Each completed engine scan must retain at least one evidence record.'
      );
      const mismatchedEvidence = engineCoverage.filter((engine) => engine.mismatched_evidence > 0);
      assert.deepEqual(
        mismatchedEvidence.map((engine) => engine.engine_id),
        [],
        'Evidence engine IDs must match their parent scan.'
      );
      const findingSummary = roDb.prepare(`
        SELECT COUNT(*) AS count,
          COUNT(DISTINCT engine_id) AS engine_count,
          SUM(CASE WHEN scan_id IN (SELECT id FROM scan_jobs WHERE status = 'completed') THEN 0 ELSE 1 END) AS detached_count
        FROM findings
      `).get();
      assert.ok(findingSummary.count > 0, 'Positive fixtures must persist findings.');
      assert.ok(findingSummary.engine_count > 0, 'Persisted findings must retain engine attribution.');
      assert.equal(findingSummary.detached_count, 0, 'Findings must link to completed scans.');
      const unmaskedCheck = roDb.prepare(`
        SELECT COUNT(*) AS count
        FROM evidence e
        LEFT JOIN findings f ON f.evidence_id = e.id
        WHERE e.content_json LIKE ? OR e.raw_excerpt LIKE ? OR f.title LIKE ? OR f.affected_component LIKE ?
      `).get(
        `%${syntheticAws}%`,
        `%${syntheticAws}%`,
        `%${syntheticAws}%`,
        `%${syntheticAws}%`
      );
      assert.equal(unmaskedCheck.count, 0, 'Unmasked secret found in SQLite evidence or finding fields!');
      const credentialLeak = roDb.prepare(`
        SELECT COUNT(*) AS count
        FROM evidence e
        LEFT JOIN findings f ON f.evidence_id = e.id
        WHERE e.scan_id IN (?, ?) AND (
          e.content_json LIKE ? OR e.raw_excerpt LIKE ? OR f.title LIKE ? OR f.affected_component LIKE ? OR f.verification_instructions LIKE ?
          OR e.content_json LIKE ? OR e.raw_excerpt LIKE ? OR f.title LIKE ? OR f.affected_component LIKE ? OR f.verification_instructions LIKE ?
        )
      `).get(
        passwordClassify.json.scanId,
        approvedPasswordCheck.json.scanId,
        `%${syntheticAuditHash}%`,
        `%${syntheticAuditHash}%`,
        `%${syntheticAuditHash}%`,
        `%${syntheticAuditHash}%`,
        `%${syntheticAuditHash}%`,
        `%${policyCanary}%`,
        `%${policyCanary}%`,
        `%${policyCanary}%`,
        `%${policyCanary}%`,
        `%${policyCanary}%`
      );
      assert.equal(credentialLeak.count, 0, 'Password audit evidence or findings persisted raw credential material.');
      const apiEvidence = roDb.prepare(`
        SELECT content_json, raw_excerpt FROM evidence
        WHERE scan_id = ? AND evidence_type = 'api_sensitive_data'
        LIMIT 1
      `).get(apiSecurity.json.scanId);
      assert.ok(apiEvidence, 'API security fixture should persist sensitive-field exposure evidence.');
      assert.ok(apiEvidence.content_json.includes('\\"internalSecretToken\\":\\"[REDACTED]\\"'));
      assert.equal(apiEvidence.content_json.includes('lab_synthetic_token_0000'), false);
      assert.equal(apiEvidence.raw_excerpt.includes('lab_synthetic_token_0000'), false);
      const storedHttp = roDb.prepare(`
        SELECT request_headers_json, request_body, response_headers_json, response_body, url, path
        FROM http_history WHERE scan_id IN (?, ?)
      `).all(apiSecurity.json.scanId, authAccess.json.scanId);
      assert.ok(storedHttp.length > 0, 'Expected API and authorization HTTP exchanges in history.');
      const storedHttpText = JSON.stringify(storedHttp);
      for (const rawCredential of ['Bearer u101', 'Bearer u102', 'Bearer user-token', 'Bearer admin-token']) {
        assert.equal(storedHttpText.includes(rawCredential), false, `HTTP history persisted raw credential: ${rawCredential}`);
      }
      assert.equal(storedHttpText.includes('lab_synthetic_token_0000'), false);
      assert.equal(storedHttpText.includes('awm_lab_hint_xxxx'), false);
      const jwtEvidence = roDb.prepare(`
        SELECT content_json, raw_excerpt FROM evidence WHERE scan_id = ? LIMIT 1
      `).get(jwtResult.json.scanId);
      assert.ok(jwtEvidence, 'JWT scan must retain evidence.');
      assert.equal(jwtEvidence.content_json.includes(jwtSecretCanary), false);
      assert.equal(jwtEvidence.raw_excerpt.includes(jwtSecretCanary), false);
      roDb.close();

      const report = await req('/api/reports?format=json&include_ai=false', { headers: authHeaders(adminToken) });
      assert.equal(report.status, 200);
      assert.match(report.headers.get('cache-control') || '', /no-store/i);
      const reportedEngineIds = new Set(report.json.systemA_scans.map((scan) => scan.engine_id));
      assert.ok(engineCoverage.every((engine) => reportedEngineIds.has(engine.engine_id)), 'Unified report must include every verified engine.');
      assert.ok(report.json.systemA_findings.some((finding) => finding.engine_id === 'secrets'), 'Unified report must include the secret finding.');
      assert.equal(report.text.includes(syntheticAws), false, 'Unified report must not expose the synthetic secret value.');
      assert.ok(report.json.systemA_scans.some((scan) => scan.engine_id === 'exploitation'));
      assert.ok(report.json.systemA_scans.some((scan) => scan.engine_id === 'password_audit'));
      assert.equal(report.text.includes(syntheticAuditHash), false);
      assert.equal(report.text.includes(syntheticAuditWord), false);
      assert.equal(report.text.includes(jwtSecretCanary), false);

      for (const format of ['markdown', 'html']) {
        const exported = await req(`/api/reports?format=${format}&include_ai=true`, { headers: authHeaders(adminToken) });
        assert.equal(exported.status, 200, `${format} report should be supported.`);
        assert.match(exported.headers.get('cache-control') || '', /no-store/i);
        for (const secret of [syntheticAws, syntheticAuditHash, syntheticAuditWord, jwtSecretCanary]) {
          assert.equal(exported.text.includes(secret), false, `${format} report exposed a sensitive value.`);
        }
      }
      for (const format of ['csv', 'pdf']) {
        const unsupported = await req(`/api/reports?format=${format}`, { headers: authHeaders(adminToken) });
        assert.equal(unsupported.status, 400, `${format} must not be advertised as an implemented report format.`);
        assert.match(unsupported.headers.get('cache-control') || '', /no-store/i);
      }

      const sensitiveReadRoutes = [
        '/api/scans',
        '/api/findings',
        '/api/evidence',
        '/api/audit',
        '/api/notifications',
        '/api/dashboard',
        '/api/engines/web',
      ];
      for (const route of sensitiveReadRoutes) {
        const response = await req(route, { headers: authHeaders(adminToken) });
        assert.equal(response.status, 200, `${route} retrieval should remain available.`);
        for (const secret of [syntheticAws, syntheticAuditHash, syntheticAuditWord, jwtSecretCanary]) {
          assert.equal(response.text.includes(secret), false, `${route} exposed a persisted sensitive value.`);
        }
      }

      return '21/21 non-IoT engines executed positive local fixtures; selected negative cases, IoT/OT suite, evidence, approval, report, and redaction checks verified';
    });

    await record('6. Active Mid-Flight Scan Cancellation & Cleanup', async () => {
      const words = Array.from({ length: 35 }, (_, i) => `item_${i}`);
      const fuzzPromise = req('/api/engines/fuzzing', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          urlTemplate: `${BASE}/api/fixtures/site/FUZZ`,
          mode: 'directory',
          wordlist: words,
          concurrency: 1,
          delayMs: 120,
        }),
      });

      let runningId = null;
      const pollDeadline = Date.now() + 4000;
      while (Date.now() < pollDeadline && !runningId) {
        await wait(100);
        const sList = await req('/api/scans', { headers: authHeaders(adminToken) });
        const running = (sList.json?.scans || []).find((s) => s.engine_id === 'fuzzing' && s.status === 'running');
        if (running) runningId = running.id;
      }
      assert.ok(runningId, 'Could not observe running fuzzing scan in /api/scans');

      const cancelRes = await req(`/api/scans/${runningId}/cancel`, {
        method: 'POST',
        headers: authHeaders(adminToken),
      });
      assert.equal(cancelRes.status, 200);

      const fuzzDone = await fuzzPromise;
      assert.equal(fuzzDone.status, 400);

      const roDb = new DatabaseSync(DB_PATH, { readOnly: true });
      const row = roDb.prepare('SELECT status FROM scan_jobs WHERE id = ?').get(runningId);
      roDb.close();
      assert.equal(row.status, 'cancelled');
      return `scan ${runningId.slice(0, 8)} aborted cleanly`;
    });

    await record('7. Web Security Studio: Live HTTP/CONNECT Proxy, Root CA, Intercept Queue & Verified TLS MITM', async () => {
      localHttpsFixture = await createSelfSignedLocalServer();

      // Start live proxy listener on ephemeral port
      const startP = await req('/api/engines/web/proxy', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'start', port: 0, interceptEnabled: false, mitmEnabled: false }),
      });
      assert.equal(startP.status, 200, startP.text);
      assert.equal(startP.json.running, true);
      const proxyPort = startP.json.port;

      // Download X.509 Root CA & validate
      const caRes = await req('/api/engines/web/proxy?download=ca', { headers: authHeaders(adminToken) });
      assert.equal(caRes.status, 200);
      const caCert = new crypto.X509Certificate(caRes.text);
      assert.equal(caCert.ca, true);
      assert.equal(caCert.fingerprint256, startP.json.ca.fingerprintSha256);
      const caDb = new DatabaseSync(DB_PATH, { readOnly: true });
      const storedCa = caDb.prepare("SELECT value_json FROM platform_settings WHERE key = 'proxy_root_ca'").get();
      caDb.close();
      const caRecord = JSON.parse(storedCa.value_json);
      assert.equal(caRecord.privateKeyEncrypted, true, 'Proxy Root CA private key must be encrypted at rest.');
      assert.equal(storedCa.value_json.includes('PRIVATE KEY'), false, 'Database must not store the Root CA private key in plaintext.');

      // Real HTTP request via proxy
      const p1 = await sendViaHttpProxy(proxyPort, `${BASE}/api/fixtures/site`);
      assert.equal(p1.status, 200);
      assert.match(p1.body, /AWM Controlled Security Lab Target/);

      // Proxy SSRF policy enforcement
      const blockedMeta = await sendViaHttpProxy(proxyPort, 'http://169.254.169.254/latest/meta-data/');
      assert.equal(blockedMeta.status, 403);
      const blockedAdmin = await sendViaHttpProxy(proxyPort, `${BASE}/api/admin/users`);
      assert.equal(blockedAdmin.status, 403);
      const blockedConnect = await openConnectTunnel(proxyPort, '127.0.0.1', 6379);
      assert.equal(blockedConnect.status, 403);
      blockedConnect.socket.destroy();

      // Live Intercept Hold -> Modify -> Forward
      await req('/api/engines/web/proxy', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'toggle_intercept', enabled: true }),
      });

      const proxyQueueSecretCanary = 'proxy_queue_secret_canary_2026';
      const heldReqPromise = sendViaHttpProxy(
        proxyPort,
        `${BASE}/api/fixtures/site/search?q=before_mod&token=${proxyQueueSecretCanary}`,
        { Authorization: `Bearer ${proxyQueueSecretCanary}` }
      );
      let heldItem = null;
      for (let i = 0; i < 30 && !heldItem; i++) {
        await wait(80);
        const w = await req('/api/engines/web', { headers: authHeaders(adminToken) });
        heldItem = (w.json?.proxyQueue || []).find(
          (q) => q.status === 'pending' && q.url.includes('before_mod')
        );
      }
      assert.ok(heldItem, 'Live proxied request did not enter proxy_queue');
      assert.equal(heldItem.url.includes(proxyQueueSecretCanary), false, 'Proxy queue API must redact URL credentials.');
      assert.equal(heldItem.headers_json.includes(proxyQueueSecretCanary), false, 'Proxy queue API must redact authorization headers.');
      const queueDb = new DatabaseSync(DB_PATH, { readOnly: true });
      const storedQueue = queueDb
        .prepare('SELECT url, headers_json, body FROM proxy_queue WHERE id = ?')
        .get(heldItem.id);
      queueDb.close();
      assert.equal(JSON.stringify(storedQueue).includes(proxyQueueSecretCanary), false, 'Proxy queue fields must be encrypted at rest.');
      assert.equal(storedQueue.url.startsWith('AWM-PQ:v1:'), true);

      const fwd = await req('/api/engines/web', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          action: 'proxy_resolve',
          queueId: heldItem.id,
          resolveAction: 'forward',
          modifiedUrl: `${BASE}/api/fixtures/site/search?q=after_mod_verified`,
        }),
      });
      assert.equal(fwd.status, 200);
      const heldResp = await heldReqPromise;
      assert.equal(heldResp.status, 200);
      assert.match(heldResp.body, /after_mod_verified/);

      await req('/api/engines/web/proxy', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'toggle_intercept', enabled: false }),
      });

      // Blind CONNECT passthrough test (MITM off)
      const blindConn = await openConnectTunnel(proxyPort, '127.0.0.1', TEST_PORT);
      assert.equal(blindConn.status, 200);
      blindConn.socket.destroy();

      // Enable TLS MITM + Strict Root CA verification against local HTTPS fixture
      await req('/api/engines/web/proxy', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'toggle_mitm', enabled: true }),
      });

      const mitmTunnel = await openConnectTunnel(proxyPort, 'localhost', localHttpsFixture.port);
      assert.equal(mitmTunnel.status, 200);

      const mitmResponse = await new Promise((resolve, reject) => {
        const tlsSock = tls.connect(
          {
            socket: mitmTunnel.socket,
            servername: 'localhost',
            ca: caRes.text,
            rejectUnauthorized: true,
          },
          () => {
            tlsSock.write(
              `GET /api/fixtures/tls-echo?access_token=proxy-url-fixture-only HTTP/1.1\r\nHost: localhost:${localHttpsFixture.port}\r\nX-Api-Key: proxy-header-fixture-only\r\nConnection: close\r\n\r\n`
            );
          }
        );
        let raw = '';
        tlsSock.on('data', (c) => {
          raw += c.toString('utf8');
        });
        tlsSock.on('end', () => resolve(raw));
        tlsSock.on('error', reject);
      });

      assert.match(mitmResponse, /"tlsMitmTarget":"verified"/);
      assert.match(mitmResponse, /proxy-secret-fixture-only/);
      assert.match(mitmResponse, /proxy-header-fixture-only/);

      const roDb = new DatabaseSync(DB_PATH, { readOnly: true });
      const mitmRow = roDb
        .prepare("SELECT url, path, request_headers_json, response_body, intercept_action, status_code FROM http_history WHERE intercept_action = 'mitm_forwarded' ORDER BY created_at DESC LIMIT 1")
        .get();
      roDb.close();
      assert.ok(mitmRow && mitmRow.status_code === 200, 'Expected decrypted MITM exchange logged in http_history');
      const mitmHistoryText = JSON.stringify(mitmRow);
      for (const rawValue of [
        'proxy-secret-fixture-only',
        'proxy-header-fixture-only',
        'proxy-url-fixture-only',
      ]) {
        assert.equal(mitmHistoryText.includes(rawValue), false, `Proxy history persisted ${rawValue}`);
      }
      assert.match(mitmHistoryText, /\[REDACTED\]/);

      const stopP = await req('/api/engines/web/proxy', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'stop' }),
      });
      assert.equal(stopP.json.running, false);

      return `proxy:${proxyPort} HTTP+Intercept+CONNECT+MITM CA verified`;
    });

    await record('8. Concurrency, Performance & Repeated Determinism', async () => {
      const rssBefore = process.memoryUsage().rss;
      const t0 = performance.now();

      const batch = await Promise.all([
        req('/api/engines/sast', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ files: [{ filename: 'c1.js', content: 'function g(req){ return eval(req.body.x); }' }] }) }),
        req('/api/engines/sca', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ manifestType: 'npm', manifestContent: JSON.stringify({ dependencies: { axios: '0.21.1' } }) }) }),
        req('/api/engines/secrets', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ files: [{ filename: 'c.env', content: 'STRIPE_KEY=sk_live_51TestSyntheticAbcdef123456\n' }] }) }),
        req('/api/engines/container', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ dockerfileContent: 'FROM node:latest\nEXPOSE 6379\n' }) }),
        req('/api/engines/cloud-iac', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ iacFormat: 'docker_compose', content: 'services:\n  api:\n    image: alpine\n    privileged: true\n' }) }),
      ]);
      for (const r of batch) assert.equal(r.status, 200, r.text);

      // Determinism: repeat SAST twice
      const sA = await req('/api/engines/sast', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ files: [{ filename: 'det.js', content: 'function d(req){ eval(req.query.a); }' }] }) });
      const sB = await req('/api/engines/sast', { method: 'POST', headers: authHeaders(adminToken), body: JSON.stringify({ files: [{ filename: 'det.js', content: 'function d(req){ eval(req.query.a); }' }] }) });
      assert.equal(sA.json.issues.length, sB.json.issues.length);

      const elapsedMs = Math.round(performance.now() - t0);
      const rssDeltaMb = ((process.memoryUsage().rss - rssBefore) / (1024 * 1024)).toFixed(2);
      return `5 concurrent scans + determinism in ${elapsedMs}ms (client RSS delta ${rssDeltaMb}MB)`;
    });

    await record('9. Audit Chain, Encrypted Backup, Isolated Restore Verification & Server Restart Recovery', async () => {
      const verify = await req('/api/admin/backup', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'verify' }),
      });
      assert.equal(verify.status, 200);
      assert.equal(verify.json.dbIntegrity.ok, true);
      assert.equal(verify.json.auditChain.valid, true, `Audit chain broken: ${JSON.stringify(verify.json.auditChain)}`);
      assert.ok(verify.json.auditChain.checked > 0);

      // Download full atomic, authenticated-encrypted SQLite backup.
      const bkpRes = await req('/api/admin/backup', { headers: authHeaders(adminToken) });
      assert.equal(bkpRes.status, 200);
      assert.equal(bkpRes.headers.get('content-type'), 'application/vnd.awm.encrypted-backup');
      assert.equal(bkpRes.buf.subarray(0, 8).toString('ascii'), 'AWMBKUP1');
      assert.notEqual(bkpRes.buf.subarray(0, 16).toString('ascii'), 'SQLite format 3\u0000');

      const catalog = await req('/api/admin/backup', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ action: 'catalog' }),
      });
      assert.equal(catalog.status, 200);
      assert.ok(catalog.json.catalog.length >= 1);
      assert.equal(catalog.json.catalog[0].status, 'EXPORTED');
      assert.equal(catalog.json.catalog[0].key_version, 1);

      const restore = await req('/api/admin/backup/restore-verify', {
        method: 'POST',
        headers: authHeaders(adminToken, { 'Content-Type': 'application/vnd.awm.encrypted-backup' }),
        body: bkpRes.buf,
      });
      assert.equal(restore.status, 200, restore.text);
      assert.equal(restore.json.verification.ok, true);
      assert.equal(restore.json.verification.integrity, 'ok');
      assert.equal(restore.json.verification.foreignKeyViolations, 0);
      assert.equal(restore.json.verification.tenantIsolation.valid, true);
      assert.ok(restore.json.verification.tableCounts.findings > 0);
      assert.equal(restore.json.verification.sha256.length, 64);
      assert.ok(
        restore.json.verification.tenantIsolation.recordCountsByOrganization['org-default-enterprise'].users > 0
      );
      assert.ok(
        restore.json.verification.tenantIsolation.recordCountsByOrganization[secondaryTenantId].users > 0,
        'Isolated recovery must preserve records under their separate tenant IDs'
      );

      const tampered = Buffer.from(bkpRes.buf);
      tampered[tampered.length - 1] ^= 0x01;
      const tamperResult = await req('/api/admin/backup/restore-verify', {
        method: 'POST',
        headers: authHeaders(adminToken, { 'Content-Type': 'application/vnd.awm.encrypted-backup' }),
        body: tampered,
      });
      assert.equal(tamperResult.status, 400);
      assert.match(tamperResult.text, /BACKUP_AUTHENTICATION_FAILED/);

      // Inject simulated interrupted running scan, stop srv1, start srv2 -> verify session survival + orphan recovery
      const rwDb = new DatabaseSync(DB_PATH);
      const orphanId = crypto.randomUUID();
      rwDb.prepare(`
        INSERT INTO scan_jobs (
          id, asset_id, engine_id, engine_name, mode, status, progress,
          target_summary, config_json, started_by, started_at, created_at
        ) VALUES (?, NULL, 'dast', 'Simulated Interrupted Scan', 'passive', 'running', 50, 'orphan', '{}', 'eng.abdulkadir@awm.security', ?, ?)
      `).run(orphanId, new Date().toISOString(), new Date().toISOString());
      rwDb.close();

      await srv1.stop();
      srv2 = startStandaloneServer();
      await srv2.waitReady();

      // Verify existing admin token survived restart
      const dashAfter = await req('/api/dashboard', { headers: authHeaders(adminToken) });
      assert.equal(dashAfter.status, 200, 'Session token did not survive server restart');

      // Verify orphaned scan recovered cleanly
      const roDb2 = new DatabaseSync(DB_PATH, { readOnly: true });
      const orphanRow = roDb2.prepare('SELECT status, error_message FROM scan_jobs WHERE id = ?').get(orphanId);
      roDb2.close();
      assert.equal(orphanRow.status, 'failed');
      assert.match(orphanRow.error_message, /Interrupted by server restart/i);

      return `hash-chain (${verify.json.auditChain.checked} entries), encrypted backup (${bkpRes.buf.byteLength}B), isolated restore and restart recovery verified`;
    });

    const passed = results.filter((r) => r.status === 'PASS').length;
    console.log(`\nPhase 2 Verification Complete: ${passed}/${results.length} sections PASSED.`);
  } finally {
    if (localHttpsFixture) await localHttpsFixture.close().catch(() => {});
    await srv1.stop().catch(() => {});
    if (srv2) await srv2.stop().catch(() => {});
    for (const p of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
      fs.rmSync(p, { force: true });
    }
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
