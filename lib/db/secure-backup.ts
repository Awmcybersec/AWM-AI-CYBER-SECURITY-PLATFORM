import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { backupDatabaseToFile, migrateDatabaseConnection } from '@/lib/db';
import { decryptBackupArtifact, encryptBackupArtifact, getAwmSecretKeyStatus } from '@/lib/security/secret-keyring';

export const MAX_BACKUP_PLAINTEXT_BYTES = 256 * 1024 * 1024;
export const MAX_BACKUP_ARTIFACT_BYTES = MAX_BACKUP_PLAINTEXT_BYTES + 1024;
const STALE_TEMP_DIRECTORY_AGE_MS = 24 * 60 * 60 * 1000;
const TEMP_DIRECTORY_MARKER = '.awm-secure-temp';
const TEMP_DIRECTORY_MARKER_CONTENT = 'AWM_SECURE_TEMP_V1';

export interface EncryptedBackupResult {
  artifact: Buffer;
  plaintextBytes: number;
  artifactBytes: number;
  sha256: string;
  keyVersion: number;
}

export interface IsolatedRestoreVerification {
  ok: true;
  integrity: 'ok';
  foreignKeyViolations: 0;
  tenantIsolation: {
    valid: true;
    organizationCount: number;
    orphanedRows: 0;
    recordCountsByOrganization: Record<string, Record<string, number>>;
    platformScopedRecordCounts: Record<string, number>;
  };
  schemaVersion: number;
  sourceSchemaVersion: number;
  tableCounts: Record<string, number>;
  plaintextBytes: number;
  sha256: string;
  keyVersion: number;
}

const COUNTED_TABLES = ['organizations', 'users', 'assets', 'scan_jobs', 'findings', 'evidence'] as const;
const TENANT_COUNTED_TABLES = ['users', 'assets', 'scan_jobs', 'findings', 'evidence'] as const;

function quoteIdentifier(identifier: string): string {
  return `"${identifier.replace(/"/g, '""')}"`;
}

function removeStalePrivateTempDirectories(prefix: string): void {
  const tempRoot = fs.realpathSync(os.tmpdir());
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
  for (const entry of fs.readdirSync(tempRoot, { withFileTypes: true })) {
    if (!entry.name.startsWith(prefix)) continue;
    const candidate = path.resolve(tempRoot, entry.name);
    if (path.dirname(candidate) !== tempRoot) continue;
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(candidate);
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === 'ENOENT') continue;
      throw error;
    }
    if (
      !stat.isDirectory() ||
      stat.isSymbolicLink() ||
      (currentUid !== null && stat.uid !== currentUid) ||
      Date.now() - stat.mtimeMs <= STALE_TEMP_DIRECTORY_AGE_MS
    ) {
      continue;
    }
    const markerPath = path.join(candidate, TEMP_DIRECTORY_MARKER);
    let markerStat: fs.Stats;
    try {
      markerStat = fs.lstatSync(markerPath);
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === 'ENOENT') continue;
      throw error;
    }
    if (
      !markerStat.isFile() ||
      markerStat.isSymbolicLink() ||
      (currentUid !== null && markerStat.uid !== currentUid) ||
      fs.readFileSync(markerPath, 'utf8') !== TEMP_DIRECTORY_MARKER_CONTENT
    ) {
      continue;
    }
    fs.rmSync(candidate, { recursive: true, force: false });
  }
}

function getTableCount(db: DatabaseSync, table: string): number {
  const row = db.prepare(`SELECT COUNT(*) AS count FROM ${quoteIdentifier(table)}`).get() as { count: number };
  return Number(row.count);
}

function getSchemaVersion(db: DatabaseSync): number {
  const row = db.prepare('SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations').get() as {
    version: number;
  };
  return Number(row.version);
}

function getTenantIsolationStatus(db: DatabaseSync): {
  organizationCount: number;
  orphanedRows: number;
  orphanedTables: Array<{ table: string; count: number }>;
  recordCountsByOrganization: Record<string, Record<string, number>>;
  platformScopedRecordCounts: Record<string, number>;
} {
  const organizationCount = getTableCount(db, 'organizations');
  const organizations = db.prepare('SELECT id FROM organizations').all() as Array<{ id: string }>;
  const recordCountsByOrganization = Object.fromEntries(
    organizations.map(({ id }) => [id, Object.fromEntries(TENANT_COUNTED_TABLES.map((table) => [table, 0]))])
  );
  const tables = db
    .prepare(
      `SELECT m.name AS table_name
       FROM sqlite_master m
       WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'
       ORDER BY m.name`
    )
    .all() as Array<{ table_name: string }>;
  let orphanedRows = 0;
  const orphanedTables: Array<{ table: string; count: number }> = [];
  const platformScopedRecordCounts: Record<string, number> = {};

  for (const { table_name: table } of tables) {
    const quotedTable = quoteIdentifier(table);
    const columns = db.prepare(`PRAGMA table_info(${quotedTable})`).all() as Array<{ name: string }>;
    if (!columns.some((column) => column.name === 'organization_id')) continue;
    const row = db
      .prepare(
        `SELECT COUNT(*) AS count FROM ${quotedTable}
         WHERE organization_id IS NOT NULL
           AND organization_id != 'platform'
           AND (organization_id = '' OR organization_id NOT IN (SELECT id FROM organizations))`
      )
      .get() as { count: number };
    const count = Number(row.count);
    orphanedRows += count;
    if (count > 0) orphanedTables.push({ table, count });
  }
  for (const table of TENANT_COUNTED_TABLES) {
    const quotedTable = quoteIdentifier(table);
    const columns = db.prepare(`PRAGMA table_info(${quotedTable})`).all() as Array<{ name: string }>;
    if (!columns.some((column) => column.name === 'organization_id')) continue;
    const rows = db
      .prepare(
        `SELECT organization_id, COUNT(*) AS count FROM ${quotedTable}
         WHERE organization_id IS NOT NULL GROUP BY organization_id`
      )
      .all() as Array<{ organization_id: string; count: number }>;
    for (const row of rows) {
      if (recordCountsByOrganization[row.organization_id]) {
        recordCountsByOrganization[row.organization_id][table] = Number(row.count);
      }
    }
  }
  for (const { table_name: table } of tables) {
    const quotedTable = quoteIdentifier(table);
    const columns = db.prepare(`PRAGMA table_info(${quotedTable})`).all() as Array<{ name: string }>;
    if (!columns.some((column) => column.name === 'organization_id')) continue;
    const row = db
      .prepare(`SELECT COUNT(*) AS count FROM ${quotedTable} WHERE organization_id = 'platform'`)
      .get() as { count: number };
    if (Number(row.count) > 0) platformScopedRecordCounts[table] = Number(row.count);
  }
  return {
    organizationCount,
    orphanedRows,
    orphanedTables,
    recordCountsByOrganization,
    platformScopedRecordCounts,
  };
}

export function createEncryptedDatabaseBackup(): EncryptedBackupResult {
  const keyStatus = getAwmSecretKeyStatus();
  if (!keyStatus.configured) {
    throw new Error(`BACKUP_KEY_UNAVAILABLE: ${keyStatus.error || 'Backup encryption key is unavailable.'}`);
  }

  removeStalePrivateTempDirectories('awm-secure-backup-');
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'awm-secure-backup-'));
  const plaintextPath = path.join(tempDir, 'snapshot.sqlite');
  try {
    fs.chmodSync(tempDir, 0o700);
    fs.writeFileSync(
      path.join(tempDir, TEMP_DIRECTORY_MARKER),
      TEMP_DIRECTORY_MARKER_CONTENT,
      { flag: 'wx', mode: 0o600 }
    );
    backupDatabaseToFile(plaintextPath);
    fs.chmodSync(plaintextPath, 0o600);
    const plaintextBytes = fs.statSync(plaintextPath).size;
    if (plaintextBytes > MAX_BACKUP_PLAINTEXT_BYTES) {
      throw new Error(`BACKUP_SIZE_LIMIT: Database snapshot exceeds ${MAX_BACKUP_PLAINTEXT_BYTES} bytes.`);
    }

    const plaintext = fs.readFileSync(plaintextPath);
    const encrypted = encryptBackupArtifact(plaintext);
    return {
      artifact: encrypted,
      plaintextBytes,
      artifactBytes: encrypted.byteLength,
      sha256: crypto.createHash('sha256').update(plaintext).digest('hex'),
      keyVersion: keyStatus.activeVersion,
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

export function verifyEncryptedBackupInIsolation(artifact: Buffer): IsolatedRestoreVerification {
  if (artifact.byteLength === 0 || artifact.byteLength > MAX_BACKUP_ARTIFACT_BYTES) {
    throw new Error(`BACKUP_SIZE_INVALID: Encrypted backup must be between 1 and ${MAX_BACKUP_ARTIFACT_BYTES} bytes.`);
  }
  const decrypted = decryptBackupArtifact(artifact);
  if (decrypted.plaintext.byteLength > MAX_BACKUP_PLAINTEXT_BYTES) {
    throw new Error(`BACKUP_SIZE_LIMIT: Decrypted backup exceeds ${MAX_BACKUP_PLAINTEXT_BYTES} bytes.`);
  }
  if (!decrypted.plaintext.subarray(0, 16).equals(Buffer.from('SQLite format 3\0', 'ascii'))) {
    throw new Error('BACKUP_DATABASE_INVALID: Decrypted artifact is not a SQLite database.');
  }

  removeStalePrivateTempDirectories('awm-restore-verify-');
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'awm-restore-verify-'));
  const restorePath = path.join(tempDir, 'restored.sqlite');
  let db: DatabaseSync | undefined;
  try {
    fs.chmodSync(tempDir, 0o700);
    fs.writeFileSync(
      path.join(tempDir, TEMP_DIRECTORY_MARKER),
      TEMP_DIRECTORY_MARKER_CONTENT,
      { flag: 'wx', mode: 0o600 }
    );
    fs.writeFileSync(restorePath, decrypted.plaintext, { flag: 'wx', mode: 0o600 });
    const restoredDb = new DatabaseSync(restorePath);
    db = restoredDb;
    restoredDb.exec('PRAGMA foreign_keys = ON;');
    restoredDb.exec('PRAGMA journal_mode = DELETE;');

    const sourceSchemaVersion = getSchemaVersion(restoredDb);
    migrateDatabaseConnection(restoredDb);

    const integrityRows = restoredDb.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
    if (integrityRows.length !== 1 || integrityRows[0]?.integrity_check !== 'ok') {
      throw new Error('BACKUP_DATABASE_INTEGRITY_FAILED: Restored SQLite integrity check failed.');
    }
    const foreignKeyViolations = restoredDb.prepare('PRAGMA foreign_key_check').all();
    if (foreignKeyViolations.length > 0) {
      throw new Error('BACKUP_FOREIGN_KEY_CHECK_FAILED: Restored database contains foreign key violations.');
    }

    const tenantIsolation = getTenantIsolationStatus(restoredDb);
    if (tenantIsolation.orphanedRows > 0) {
      throw new Error(
        `BACKUP_TENANT_ISOLATION_FAILED: ${tenantIsolation.orphanedRows} records reference unknown organizations (${tenantIsolation.orphanedTables.map(({ table, count }) => `${table}:${count}`).join(', ')}).`
      );
    }

    const tableCounts = Object.fromEntries(
      COUNTED_TABLES.map((table) => [table, getTableCount(restoredDb, table)])
    );
    return {
      ok: true,
      integrity: 'ok',
      foreignKeyViolations: 0,
      tenantIsolation: {
        valid: true,
        organizationCount: tenantIsolation.organizationCount,
        orphanedRows: 0,
        recordCountsByOrganization: tenantIsolation.recordCountsByOrganization,
        platformScopedRecordCounts: tenantIsolation.platformScopedRecordCounts,
      },
      schemaVersion: getSchemaVersion(restoredDb),
      sourceSchemaVersion,
      tableCounts,
      plaintextBytes: decrypted.plaintext.byteLength,
      sha256: decrypted.sha256,
      keyVersion: decrypted.keyVersion,
    };
  } finally {
    db?.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}
