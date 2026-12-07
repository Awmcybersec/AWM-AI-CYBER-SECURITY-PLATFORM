import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const RUN_ID = `${process.pid}-${Date.now()}`;
const SOURCE_DB = `/tmp/awm-secure-backup-source-${RUN_ID}.db`;
const VERIFY_DB = `/tmp/awm-secure-backup-verify-${RUN_ID}.db`;
const SOURCE_TMP = fs.mkdtempSync(path.join(os.tmpdir(), `awm-backup-test-source-${RUN_ID}-`));
const VERIFY_TMP = fs.mkdtempSync(path.join(os.tmpdir(), `awm-backup-test-verify-${RUN_ID}-`));
const PORT = 35000 + (process.pid % 20000);
const SOURCE_KEY = 'awm-secure-backup-test-key-version-one-32bytes';
const ROTATED_KEY = 'awm-secure-backup-test-key-version-two-32bytes';
const WRONG_KEY = 'awm-secure-backup-test-incorrect-key-v1-32bytes';
const TEMP_MARKER = '.awm-secure-temp';
const SECRET_CANARY = `SYNTHETIC_BACKUP_SECRET_${RUN_ID}`;
const ADMIN_EMAIL = `backup-admin-${RUN_ID}@awm.test`;
const ADMIN_PASSWORD = 'SecureBackupTestPassword!2026';

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function startServer(port, dbPath, tempDir, secretEnv) {
  const env = {
    ...process.env,
    PORT: String(port),
    HOSTNAME: '127.0.0.1',
    AWM_DB_PATH: dbPath,
    TMPDIR: tempDir,
    GEMINI_API_KEY: '',
    ...secretEnv,
  };
  delete env.AWM_ADMIN_PASSCODE;
  for (const name of ['AWM_SECRET_KEY', 'AWM_SECRET_KEY_VERSION', 'AWM_SECRET_KEY_V1', 'AWM_SECRET_KEY_V2']) {
    if (!(name in secretEnv)) delete env[name];
  }
  const child = spawn('node', ['.next/standalone/server.js'], {
    cwd: process.cwd(),
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout.on('data', (data) => (logs += data.toString()));
  child.stderr.on('data', (data) => (logs += data.toString()));
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    child,
    baseUrl,
    getLogs: () => logs,
    async waitReady() {
      const deadline = Date.now() + 25000;
      while (Date.now() < deadline) {
        try {
          if ((await fetch(`${baseUrl}/api/health`)).ok) return;
        } catch {
          // Wait for the standalone server to bind.
        }
        await wait(200);
      }
      throw new Error(`Server did not become ready at ${baseUrl}.\n${logs}`);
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

async function request(baseUrl, route, token, options = {}) {
  const headers = {
    ...(options.body instanceof Buffer
      ? { 'Content-Type': 'application/vnd.awm.encrypted-backup' }
      : { 'Content-Type': 'application/json' }),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };
  const response = await fetch(`${baseUrl}${route}`, { ...options, headers });
  const buffer = Buffer.from(await response.arrayBuffer());
  const text = buffer.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // Encrypted backup downloads are binary.
  }
  return { status: response.status, headers: response.headers, buffer, text, json };
}

async function createAdmin(baseUrl) {
  const setup = await request(baseUrl, '/api/auth/setup', null, {
    method: 'POST',
    body: JSON.stringify({
      email: ADMIN_EMAIL,
      name: 'Encrypted Backup Acceptance Admin',
      password: ADMIN_PASSWORD,
    }),
  });
  assert.equal(setup.status, 200, setup.text);
  return setup.json.token;
}

async function verifyArtifact(baseUrl, token, artifact) {
  return request(baseUrl, '/api/admin/backup/restore-verify', token, {
    method: 'POST',
    body: artifact,
  });
}

function getTenantReferenceFailures(dbPath) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
      .all();
    const failures = [];
    for (const { name } of tables) {
      const escaped = `"${name.replace(/"/g, '""')}"`;
      const columns = db.prepare(`PRAGMA table_info(${escaped})`).all();
      if (!columns.some((column) => column.name === 'organization_id')) continue;
      const row = db
        .prepare(
          `SELECT organization_id, COUNT(*) AS count FROM ${escaped}
           WHERE organization_id IS NOT NULL
             AND organization_id != 'platform'
             AND (organization_id = '' OR organization_id NOT IN (SELECT id FROM organizations))
           GROUP BY organization_id`
        )
        .all();
      for (const invalid of row) failures.push(`${name}:${invalid.organization_id}:${invalid.count}`);
    }
    return failures;
  } finally {
    db.close();
  }
}

async function run() {
  assert.ok(fs.existsSync('.next/standalone/server.js'), 'Build standalone output before running this acceptance test.');
  fs.chmodSync(SOURCE_TMP, 0o700);
  fs.chmodSync(VERIFY_TMP, 0o700);
  let sourceServer;
  let verifyServer;
  let artifact;
  let sourceToken;
  let verifyToken;

  try {
    sourceServer = startServer(PORT, SOURCE_DB, SOURCE_TMP, {
      AWM_SECRET_KEY: SOURCE_KEY,
      AWM_SECRET_KEY_VERSION: '1',
    });
    await sourceServer.waitReady();
    sourceToken = await createAdmin(sourceServer.baseUrl);
    const secondTenantUser = await request(sourceServer.baseUrl, '/api/admin/users', sourceToken, {
      method: 'POST',
      body: JSON.stringify({
        email: `legacy-tenant-${RUN_ID}@awm.test`,
        name: 'Synthetic Legacy Tenant User',
        role: 'viewer',
        organizationId: 'org-legacy-unassigned',
        password: 'LegacyTenantBackupPassword!2026',
      }),
    });
    assert.equal(secondTenantUser.status, 200, secondTenantUser.text);
    const providerCredential = await request(sourceServer.baseUrl, '/api/telecom', sourceToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'configure_provider',
        name: 'Encrypted Backup Synthetic Provider',
        endpointUrl: 'https://carrier.example.org/api',
        authScheme: 'bearer_token',
        apiCredential: SECRET_CANARY,
      }),
    });
    assert.equal(providerCredential.status, 201, providerCredential.text);
    assert.equal(providerCredential.text.includes(SECRET_CANARY), false);
    const auditResponse = await request(sourceServer.baseUrl, '/api/audit', sourceToken);
    assert.equal(auditResponse.status, 200);
    assert.equal(auditResponse.text.includes(SECRET_CANARY), false, 'Audit retrieval must not expose provider credentials.');

    const unauthenticated = await request(sourceServer.baseUrl, '/api/admin/backup', null);
    assert.equal(unauthenticated.status, 401);

    const interruptedBackupPath = path.join(SOURCE_TMP, 'awm-secure-backup-interrupted-fixture');
    fs.mkdirSync(interruptedBackupPath, { mode: 0o700 });
    fs.writeFileSync(path.join(interruptedBackupPath, TEMP_MARKER), 'AWM_SECURE_TEMP_V1');
    fs.writeFileSync(path.join(interruptedBackupPath, 'partial.sqlite'), 'synthetic interrupted backup');
    const staleTime = new Date(Date.now() - 25 * 60 * 60 * 1000);
    fs.utimesSync(interruptedBackupPath, staleTime, staleTime);
    const download = await request(sourceServer.baseUrl, '/api/admin/backup', sourceToken);
    assert.equal(download.status, 200, download.text);
    assert.equal(download.headers.get('content-type'), 'application/vnd.awm.encrypted-backup');
    artifact = download.buffer;
    assert.equal(artifact.subarray(0, 8).toString('ascii'), 'AWMBKUP1');
    assert.notEqual(artifact.subarray(0, 16).toString('ascii'), 'SQLite format 3\u0000');
    assert.equal(artifact.includes(Buffer.from(SECRET_CANARY)), false, 'Encrypted backup must not contain plaintext credentials.');
    assert.equal(fs.existsSync(interruptedBackupPath), false, 'Stale interrupted private backup directories must be pruned.');

    const recovered = await verifyArtifact(sourceServer.baseUrl, sourceToken, artifact);
    if (recovered.status !== 200) {
      console.error(`Tenant references in source fixture: ${getTenantReferenceFailures(SOURCE_DB).join(', ')}`);
    }
    assert.equal(recovered.status, 200, recovered.text);
    assert.match(recovered.headers.get('cache-control') || '', /no-store/);
    assert.equal(recovered.json.verification.integrity, 'ok');
    assert.equal(recovered.json.verification.keyVersion, 1);
    assert.equal(recovered.json.verification.tenantIsolation.valid, true);
    assert.ok(
      recovered.json.verification.tenantIsolation.recordCountsByOrganization['org-default-enterprise'].users > 0
    );
    assert.equal(
      recovered.json.verification.tenantIsolation.recordCountsByOrganization['org-legacy-unassigned'].users,
      1
    );
    assert.ok(
      Object.keys(recovered.json.verification.tenantIsolation.platformScopedRecordCounts).length > 0,
      'Platform-owned shared records must remain distinguishable from tenant-owned data'
    );
    assert.equal(fs.readdirSync(SOURCE_TMP).length, 0, 'Isolated plaintext restore files must be removed.');

    const interruptedRestorePath = path.join(SOURCE_TMP, 'awm-restore-verify-interrupted-fixture');
    fs.mkdirSync(interruptedRestorePath, { mode: 0o700 });
    fs.writeFileSync(path.join(interruptedRestorePath, TEMP_MARKER), 'AWM_SECURE_TEMP_V1');
    fs.writeFileSync(path.join(interruptedRestorePath, 'restored.sqlite'), 'synthetic interrupted restore');
    fs.utimesSync(interruptedRestorePath, staleTime, staleTime);
    const recoveryAfterInterruption = await verifyArtifact(sourceServer.baseUrl, sourceToken, artifact);
    assert.equal(recoveryAfterInterruption.status, 200, recoveryAfterInterruption.text);
    assert.equal(fs.existsSync(interruptedRestorePath), false, 'Stale interrupted restore directories must be pruned.');
    assert.equal(fs.readdirSync(SOURCE_TMP).length, 0);

    const tampered = Buffer.from(artifact);
    tampered[tampered.length - 1] ^= 0x80;
    const rejectedTamper = await verifyArtifact(sourceServer.baseUrl, sourceToken, tampered);
    assert.equal(rejectedTamper.status, 400);
    assert.match(rejectedTamper.text, /BACKUP_AUTHENTICATION_FAILED/);
    assert.equal(fs.readdirSync(SOURCE_TMP).length, 0);

    await sourceServer.stop();
    sourceServer = undefined;

    verifyServer = startServer(PORT + 1, VERIFY_DB, VERIFY_TMP, {
      AWM_SECRET_KEY: WRONG_KEY,
      AWM_SECRET_KEY_VERSION: '1',
    });
    await verifyServer.waitReady();
    verifyToken = await createAdmin(verifyServer.baseUrl);
    const wrongKey = await verifyArtifact(verifyServer.baseUrl, verifyToken, artifact);
    assert.equal(wrongKey.status, 400);
    assert.match(wrongKey.text, /BACKUP_AUTHENTICATION_FAILED/);
    assert.equal(fs.readdirSync(VERIFY_TMP).length, 0);
    await verifyServer.stop();

    verifyServer = startServer(PORT + 1, VERIFY_DB, VERIFY_TMP, {
      AWM_SECRET_KEY: ROTATED_KEY,
      AWM_SECRET_KEY_VERSION: '2',
      AWM_SECRET_KEY_V2: ROTATED_KEY,
    });
    await verifyServer.waitReady();
    const missingHistoricalKey = await verifyArtifact(verifyServer.baseUrl, verifyToken, artifact);
    assert.equal(missingHistoricalKey.status, 503);
    assert.match(missingHistoricalKey.text, /BACKUP_KEY_UNAVAILABLE/);
    assert.equal(fs.readdirSync(VERIFY_TMP).length, 0);
    await verifyServer.stop();

    verifyServer = startServer(PORT + 1, VERIFY_DB, VERIFY_TMP, {
      AWM_SECRET_KEY: ROTATED_KEY,
      AWM_SECRET_KEY_VERSION: '2',
      AWM_SECRET_KEY_V1: SOURCE_KEY,
      AWM_SECRET_KEY_V2: ROTATED_KEY,
    });
    await verifyServer.waitReady();
    const historicalKeyRestore = await verifyArtifact(verifyServer.baseUrl, verifyToken, artifact);
    assert.equal(historicalKeyRestore.status, 200, historicalKeyRestore.text);
    assert.equal(historicalKeyRestore.json.verification.keyVersion, 1);
    assert.equal(historicalKeyRestore.json.verification.integrity, 'ok');
    assert.equal(fs.readdirSync(VERIFY_TMP).length, 0);
    console.log('Encrypted backup acceptance: authentication, tamper rejection, missing/wrong/historical keys, isolated restore, cleanup PASSED');
  } finally {
    await sourceServer?.stop();
    await verifyServer?.stop();
    for (const file of [
      SOURCE_DB,
      `${SOURCE_DB}-wal`,
      `${SOURCE_DB}-shm`,
      VERIFY_DB,
      `${VERIFY_DB}-wal`,
      `${VERIFY_DB}-shm`,
    ]) {
      fs.rmSync(file, { force: true });
    }
    fs.rmSync(SOURCE_TMP, { recursive: true, force: true });
    fs.rmSync(VERIFY_TMP, { recursive: true, force: true });
  }
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
