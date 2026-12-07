import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import JSZip from 'jszip';

const PORT = 3020;
const BASE = `http://127.0.0.1:${PORT}`;
const DB_PATH = `/tmp/awm-export-security-${Date.now()}.db`;

async function request(path, options = {}) {
  const response = await fetch(`${BASE}${path}`, options);
  const bytes = Buffer.from(await response.arrayBuffer());
  return { response, bytes, text: bytes.toString('utf8') };
}

async function run() {
  const server = spawn('node', ['.next/standalone/server.js'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PORT: String(PORT),
      HOSTNAME: '127.0.0.1',
      AWM_DB_PATH: DB_PATH,
      AWM_PROJECT_ROOT: process.cwd(),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  server.stdout.on('data', (data) => (logs += data.toString()));
  server.stderr.on('data', (data) => (logs += data.toString()));

  try {
    const deadline = Date.now() + 20000;
    let ready = false;
    while (Date.now() < deadline) {
      try {
        if ((await fetch(`${BASE}/api/health`)).ok) {
          ready = true;
          break;
        }
      } catch {
        // Wait for the standalone server to start.
      }
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    assert.ok(ready, `Server failed to start. ${logs}`);

    const setup = await request('/api/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'archive-admin@awm.local',
        name: 'Archive Admin',
        password: 'ArchiveSecurity!2026',
      }),
    });
    const setupJson = JSON.parse(setup.text);
    assert.equal(setup.response.status, 200, setup.text);

    const archive = await request('/api/admin/export-zip', {
      headers: { Authorization: `Bearer ${setupJson.token}` },
    });
    assert.equal(archive.response.status, 200, archive.text);
    assert.match(archive.response.headers.get('cache-control') || '', /no-store/i);

    const zip = await JSZip.loadAsync(archive.bytes);
    const names = Object.keys(zip.files);
    assert.ok(names.includes('package.json'));
    assert.ok(names.includes('DEPLOYMENT.md'));
    assert.ok(!names.some((name) => name.startsWith('data/')));
    assert.ok(!names.some((name) => name === '.env' || name.startsWith('.env.')));
    assert.ok(!names.some((name) => /(?:^|\/)(?:\.ssh|\.aws|\.gnupg)(?:\/|$)/i.test(name)));
    assert.ok(
      !names.some((name) => /\.(?:pem|key|p12|pfx|jks|keystore|kdbx|sqlite|sqlite3|db)$/i.test(name)),
      'Private-key or database file was included in the project archive.'
    );
    for (const name of names) {
      if (!zip.files[name].dir) await zip.files[name].async('nodebuffer');
    }

    console.log(`Project ZIP security PASS (${names.length} files, integrity read verified).`);
  } finally {
    if (server.exitCode === null) {
      server.kill('SIGTERM');
      await new Promise((resolve) => setTimeout(resolve, 300));
      if (server.exitCode === null) server.kill('SIGKILL');
    }
    for (const file of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
      fs.rmSync(file, { force: true });
    }
  }
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
