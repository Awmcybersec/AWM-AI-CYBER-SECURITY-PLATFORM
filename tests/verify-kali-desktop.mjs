import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import JSZip from 'jszip';
import WebSocket from 'ws';

const execFileAsync = promisify(execFile);
const TEST_PORT = 3006;
const BASE = `http://127.0.0.1:${TEST_PORT}`;
const WS_BASE = `ws://127.0.0.1:${TEST_PORT}`;
const RUN_ID = Date.now();
const DB_PATH = `/tmp/awm-kali-desktop-verify-${RUN_ID}.db`;
const ZIP_CHECK_PATH = `/tmp/awm-project-export-check-${RUN_ID}.zip`;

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
    // non-json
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

function startCustomServer() {
  const env = { ...process.env };
  env.PORT = String(TEST_PORT);
  env.HOSTNAME = '127.0.0.1';
  env.NODE_ENV = 'production';
  env.AWM_DB_PATH = DB_PATH;
  env.GEMINI_API_KEY = '';
  delete env.AWM_ADMIN_PASSCODE;

  const child = spawn('node', ['server.ts'], {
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
      throw new Error(`Custom server.ts failed to become ready.\nLogs:\n${logs}`);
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

function testDirectLoopbackVncAuth(port) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port });
    let buf = Buffer.alloc(0);
    let stage = 'ver';
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error('Direct VNC check timed out'));
    }, 5000);

    sock.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'ver' && buf.length >= 12) {
        const banner = buf.subarray(0, 12).toString('ascii');
        buf = buf.subarray(12);
        assert.ok(banner.startsWith('RFB 003.'), `Expected RFB banner, got ${banner}`);
        sock.write(Buffer.from('RFB 003.008\n', 'ascii'));
        stage = 'sec';
      }
      if (stage === 'sec' && buf.length >= 2) {
        const count = buf[0];
        if (buf.length >= 1 + count) {
          const types = Array.from(buf.subarray(1, 1 + count));
          clearTimeout(timer);
          sock.destroy();
          resolve(types);
        }
      }
    });
  });
}

function performWsRfbHandshake(wsUrl, originHeader) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl, {
      headers: originHeader ? { Origin: originHeader } : undefined,
    });
    let stage = 'banner';
    let rx = Buffer.alloc(0);
    const timer = setTimeout(() => {
      ws.terminate();
      reject(new Error(`WS RFB handshake timed out at stage=${stage}`));
    }, 8000);

    ws.on('unexpected-response', (_req, res) => {
      clearTimeout(timer);
      reject(new Error(`HTTP_${res.statusCode}`));
    });

    ws.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    ws.on('message', (data) => {
      const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
      rx = Buffer.concat([rx, chunk]);

      if (stage === 'banner' && rx.length >= 12) {
        const banner = rx.subarray(0, 12).toString('ascii');
        rx = rx.subarray(12);
        assert.ok(banner.startsWith('RFB 003.'), `Unexpected WS RFB banner: ${banner}`);
        ws.send(Buffer.from('RFB 003.008\n', 'ascii'));
        stage = 'sec_types';
      }

      if (stage === 'sec_types' && rx.length >= 2) {
        const count = rx[0];
        if (rx.length >= 1 + count) {
          const types = Array.from(rx.subarray(1, 1 + count));
          rx = rx.subarray(1 + count);
          assert.ok(types.includes(1), `Expected WS bridge security type 1 (None), got ${types}`);
          ws.send(Buffer.from([1]));
          stage = 'sec_result';
        }
      }

      if (stage === 'sec_result' && rx.length >= 4) {
        const status = rx.readUInt32BE(0);
        rx = rx.subarray(4);
        assert.equal(status, 0, `Expected RFB SecurityResult 0, got ${status}`);
        // Send ClientInit (shared = 1)
        ws.send(Buffer.from([1]));
        stage = 'server_init';
      }

      if (stage === 'server_init' && rx.length >= 24) {
        const width = rx.readUInt16BE(0);
        const height = rx.readUInt16BE(2);
        const nameLen = rx.readUInt32BE(20);
        if (rx.length >= 24 + nameLen) {
          const desktopName = rx.subarray(24, 24 + nameLen).toString('utf8');
          clearTimeout(timer);
          ws.close();
          resolve({ width, height, desktopName });
        }
      }
    });
  });
}

async function run() {
  console.log('=== AWM Kali Full XFCE Desktop & Deliverable Verification ===');
  const srv = startCustomServer();
  let uploadedFilePath = null;
  let persistTestPath = null;

  try {
    await srv.waitReady();
    console.log('[1/9] Custom server.ts ready on port', TEST_PORT);

    // 1. Setup Admin + RBAC users
    const setupRes = await req('/api/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Eng. Abdulkadir Mohamud',
        email: 'admin-kali@awm.local',
        password: 'AwmStrongAdmin!2026',
      }),
    });
    assert.ok(setupRes.status === 200 || setupRes.status === 201, `Admin setup failed: ${setupRes.text}`);
    const adminToken = setupRes.json.token;

    const createRoleUser = async (name, email, role) => {
      const r = await req('/api/admin/users', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({ name, email, role, password: 'AwmUserPass!2026' }),
      });
      assert.ok(r.status === 200 || r.status === 201, `Create ${role} failed: ${r.text}`);
      const login = await req('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password: 'AwmUserPass!2026' }),
      });
      assert.equal(login.status, 200, `Login ${role} failed: ${login.text}`);
      return login.json.token;
    };

    const viewerToken = await createRoleUser('Viewer Op', 'viewer@awm.local', 'viewer');
    const analystToken = await createRoleUser('Analyst Op', 'analyst@awm.local', 'analyst');
    const leadToken = await createRoleUser('Lead Op', 'lead@awm.local', 'lead_analyst');
    console.log('[2/9] Admin + Viewer + Analyst + Lead Analyst authenticated');

    // 2. RBAC verification
    assert.equal((await req('/api/kali/desktop')).status, 401);
    assert.equal(
      (await req('/api/kali/desktop', { method: 'POST', headers: authHeaders(viewerToken), body: JSON.stringify({ action: 'start' }) })).status,
      403
    );
    assert.equal(
      (await req('/api/kali/desktop', { method: 'POST', headers: authHeaders(analystToken), body: JSON.stringify({ action: 'start' }) })).status,
      403
    );
    assert.equal(
      (await req('/api/kali/desktop', { method: 'POST', headers: authHeaders(leadToken), body: JSON.stringify({ action: 'reset_workspace' }) })).status,
      403
    );
    assert.equal(
      (await req('/api/admin/export-zip', { headers: { Authorization: `Bearer ${leadToken}` } })).status,
      403
    );
    assert.equal(
      (await req('/api/kali/desktop/files', { headers: { Authorization: `Bearer ${analystToken}` } })).status,
      403
    );
    console.log('[3/9] RBAC authorization gates enforced cleanly (401/403 verified)');

    // 3. Host resource telemetry & admin policy update
    const rtGet = await req('/api/runtimes', { headers: { Authorization: `Bearer ${adminToken}` } });
    assert.equal(rtGet.status, 200);
    assert.ok(rtGet.json.hostResources.effectiveMemLimitMb > 512);
    assert.ok(rtGet.json.hostResources.diskTotalGb > 1);
    const kaliPolicy = rtGet.json.resourcePolicies.find((p) => p.runtime_id === 'runtime-awm-kali');
    assert.ok(kaliPolicy, 'Seeded runtime-awm-kali policy missing');
    assert.equal(kaliPolicy.max_ram_mb, null, 'Default max_ram_mb must be null (uncapped)');

    const badCap = await req('/api/runtimes', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'update_resource_policy',
        runtimeId: 'runtime-awm-kali',
        maxRamMb: 9999999,
        maxCpuPercent: null,
        maxDiskMb: null,
        desktopResolution: '1280x800',
      }),
    });
    assert.equal(badCap.status, 400, 'Should reject RAM cap exceeding host ceiling');
    console.log('[4/9] Dynamic host/cgroup telemetry & uncapped resource policy verified');

    // 4. Start Real Kali Full Desktop
    const startRes = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'start', resolution: '1280x800' }),
    });
    assert.equal(startRes.status, 200, `Desktop start failed: ${startRes.text}`);
    assert.equal(startRes.json.desktop.status, 'running');
    assert.equal(startRes.json.desktop.vncRunning, true);
    assert.equal(startRes.json.desktop.xfceRunning, true);
    assert.equal(startRes.json.desktop.display, ':1');
    assert.equal(startRes.json.desktop.vncPort, 5901);

    const { stdout: pgrepOut } = await execFileAsync('pgrep', ['-u', '10001', '-af', 'Xtigervnc|xfwm4|xfce4-panel']);
    assert.ok(pgrepOut.includes('Xtigervnc'), 'Xtigervnc process missing');
    assert.ok(pgrepOut.includes('xfwm4') || pgrepOut.includes('xfce4-panel'), 'XFCE4 desktop process missing');

    // Verify TigerVNC enforces VncAuth on 127.0.0.1:5901 directly
    const directSecTypes = await testDirectLoopbackVncAuth(5901);
    assert.ok(directSecTypes.includes(2) && !directSecTypes.includes(1), `Expected strict VncAuth (type 2), got ${directSecTypes}`);
    console.log('[5/9] Real Xtigervnc + XFCE4 running as uid=10001 with strict loopback VncAuth');

    // 5. WebSocket Origin guard + Single-Use Ticket + Live RFB Handshake via server.ts
    await assert.rejects(
      () => performWsRfbHandshake(`${WS_BASE}/api/kali/desktop/ws?ticket=invalid`, BASE),
      /HTTP_401/
    );

    const tkt1 = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'ws_ticket' }),
    });
    assert.equal(tkt1.status, 200);
    await assert.rejects(
      () => performWsRfbHandshake(`${WS_BASE}${tkt1.json.wsPath}`, 'https://evil-attacker.invalid'),
      /HTTP_403/
    );

    const tkt2 = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'ws_ticket' }),
    });
    assert.equal(tkt2.status, 200);
    const rfbInfo = await performWsRfbHandshake(`${WS_BASE}${tkt2.json.wsPath}`, BASE);
    assert.equal(rfbInfo.width, 1280);
    assert.equal(rfbInfo.height, 800);
    assert.ok(rfbInfo.desktopName.length > 0, 'Expected non-empty RFB ServerInit desktop name');

    // Replay of tkt2 must be rejected (single-use)
    await assert.rejects(
      () => performWsRfbHandshake(`${WS_BASE}${tkt2.json.wsPath}`, BASE),
      /HTTP_401/
    );

    // Viewer disconnected — XFCE4 desktop MUST remain running
    const afterDisconnect = await req('/api/kali/desktop', { headers: { Authorization: `Bearer ${leadToken}` } });
    assert.equal(afterDisconnect.status, 200);
    assert.equal(afterDisconnect.json.desktop.vncRunning, true);
    assert.equal(afterDisconnect.json.desktop.xfceRunning, true);
    console.log(`[6/9] Authenticated WS RFB stream verified (${rfbInfo.width}x${rfbInfo.height}, "${rfbInfo.desktopName}"), Origin/replay rejected, session persists across disconnect`);

    // 6. Clipboard + xdotool + App Inventory + Launch
    const clipPayload = `AWM-CLIPBOARD-TEST-${RUN_ID}`;
    const clipSet = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'clipboard_set', text: clipPayload }),
    });
    assert.equal(clipSet.status, 200);
    const clipGet = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'clipboard_get' }),
    });
    assert.equal(clipGet.status, 200);
    assert.equal(clipGet.json.text, clipPayload, 'xclip clipboard roundtrip mismatch');

    const installedIds = new Set(
      afterDisconnect.json.apps.filter((a) => a.status === 'Installed').map((a) => a.id)
    );
    for (const reqApp of ['xfce4-terminal', 'firefox-esr', 'thunar', 'nmap', 'nuclei', 'ffuf']) {
      assert.ok(installedIds.has(reqApp), `Expected ${reqApp} Installed inside Kali rootfs`);
    }

    const launchRes = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'launch_app', appId: 'xfce4-terminal' }),
    });
    assert.equal(launchRes.status, 200);
    assert.equal(launchRes.json.ok, true);

    const keyRes = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'send_key', key: 'Return' }),
    });
    assert.equal(keyRes.status, 200);
    console.log('[7/9] X11 clipboard (xclip), xdotool input, and GUI app launch verified');

    // 7. Confined File Transfer + Path Traversal Guard + Persistence across restart
    const travRes = await req('/api/kali/desktop/files?scope=home&path=../../etc', {
      headers: { Authorization: `Bearer ${leadToken}` },
    });
    assert.equal(travRes.status, 400, 'Expected traversal rejection');

    const form = new FormData();
    const uploadName = `awm-upload-test-${RUN_ID}.txt`;
    const uploadBody = `AWM Kali Persistent File Test ${RUN_ID}\n`;
    form.append('scope', 'home');
    form.append('path', '');
    form.append('file', new Blob([uploadBody], { type: 'text/plain' }), uploadName);

    const upRes = await fetch(`${BASE}/api/kali/desktop/files`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${leadToken}` },
      body: form,
    });
    assert.equal(upRes.status, 200);
    uploadedFilePath = path.resolve(process.cwd(), 'data', 'kali-home', uploadName);
    assert.ok(fs.existsSync(uploadedFilePath), 'Uploaded file missing on host persistent home');

    const dlRes = await req(`/api/kali/desktop/files?scope=home&download=${encodeURIComponent(uploadName)}`, {
      headers: { Authorization: `Bearer ${leadToken}` },
    });
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.text, uploadBody);

    persistTestPath = path.resolve(process.cwd(), 'data', 'kali-home', `persist-marker-${RUN_ID}.txt`);
    fs.writeFileSync(persistTestPath, `PERSISTENT-${RUN_ID}`, 'utf8');

    const restartRes = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'restart', resolution: '1280x800' }),
    });
    assert.equal(restartRes.status, 200);
    assert.equal(restartRes.json.desktop.vncRunning, true);
    assert.ok(fs.existsSync(persistTestPath), 'Persistent /home/awmkali marker lost on restart');
    console.log('[8/9] Confined file transfer, traversal guard, and /home/awmkali persistence verified');

    // 8. Admin Full Project ZIP Export & Integrity Verification
    const zipRes = await req('/api/admin/export-zip', {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(zipRes.status, 200, `Export ZIP failed: ${zipRes.text}`);
    assert.ok(zipRes.headers.get('content-type')?.includes('application/zip'));
    assert.match(zipRes.headers.get('cache-control') || '', /no-store/i);
    fs.writeFileSync(ZIP_CHECK_PATH, zipRes.buf);

    const zipObj = await JSZip.loadAsync(zipRes.buf);
    const names = Object.keys(zipObj.files);
    assert.ok(names.includes('package.json'), 'package.json missing from ZIP');
    assert.ok(names.includes('server.ts'), 'server.ts missing from ZIP');
    assert.ok(names.includes('components/studios/KaliDesktopStudio.tsx'), 'KaliDesktopStudio.tsx missing from ZIP');
    assert.ok(names.includes('scripts/bootstrap-kali.sh'), 'bootstrap-kali.sh missing from ZIP');
    assert.ok(names.includes('public/assets/aistudio/FB_IMG_1785710602404_b413568f.jpg'), 'AWM logo missing from ZIP');
    assert.ok(!names.some((n) => n.startsWith('node_modules/')), 'node_modules leaked into ZIP');
    assert.ok(!names.some((n) => n.startsWith('.next/')), '.next leaked into ZIP');
    assert.ok(!names.some((n) => n.startsWith('data/awm-platform.db')), 'live DB leaked into ZIP');
    assert.ok(!names.some((n) => n.startsWith('data/')), 'Runtime data directory leaked into ZIP');
    assert.ok(!names.some((n) => /\.(?:pem|key|p12|pfx|jks|keystore|kdbx|sqlite|sqlite3|db)$/i.test(n)), 'Private key or database file leaked into ZIP');

    await execFileAsync('unzip', ['-t', ZIP_CHECK_PATH]);
    console.log(`[9/9] Project ZIP archive verified (${names.length} files, ${Math.round(zipRes.buf.length / 1024)} KB, unzip -t PASS)`);

    // Stop desktop cleanly
    const stopRes = await req('/api/kali/desktop', {
      method: 'POST',
      headers: authHeaders(leadToken),
      body: JSON.stringify({ action: 'stop' }),
    });
    assert.equal(stopRes.status, 200);
    assert.equal(stopRes.json.desktop.vncRunning, false);

    console.log('ALL KALI FULL DESKTOP & DELIVERABLE VERIFICATIONS PASSED.');
  } finally {
    await srv.stop();
    if (uploadedFilePath && fs.existsSync(uploadedFilePath)) fs.rmSync(uploadedFilePath, { force: true });
    if (persistTestPath && fs.existsSync(persistTestPath)) fs.rmSync(persistTestPath, { force: true });
    for (const p of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`, ZIP_CHECK_PATH]) {
      if (fs.existsSync(p)) fs.rmSync(p, { force: true });
    }
  }
}

run().catch((err) => {
  console.error('KALI DESKTOP VERIFICATION FAILED:', err);
  process.exit(1);
});
