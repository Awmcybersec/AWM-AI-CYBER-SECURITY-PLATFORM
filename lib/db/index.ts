import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { MIGRATIONS } from './migrations';
import { seedSocDefaults } from '@/lib/soc/defaults';
import { seedTenantDefaults } from '@/lib/tenant/rbac';
import type { EngineId, EngineOperationalStatus } from '@/lib/types';

declare global {
  var __awmDb: DatabaseSync | undefined;
  var __awmDbInitialized: boolean | undefined;
}

const DEFAULT_ENGINES: Array<{
  engine_id: EngineId;
  name: string;
  category: string;
  version: string;
  status: EngineOperationalStatus;
  capabilities: string[];
  required_permissions: string;
  runtime_limitations: string;
}> = [
  {
    engine_id: 'web_studio',
    name: 'AWM Web Security Studio',
    category: 'Web & Proxy',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Local HTTP/CONNECT Proxy Listener', 'X.509 Root CA & TLS MITM', 'Intercept Queue', 'HTTP History', 'Repeater', 'Intruder', 'Decoder', 'Comparer', 'Site Map', 'Web Vuln Scanner'],
    required_permissions: 'Authorized scope asset + Human approval for active scanner/intruder',
    runtime_limitations: 'Live Node HTTP/CONNECT proxy binds locally (127.0.0.1); remote cloud ingress browsers use server-mediated Proxy Queue & Repeater; HTTPS MITM requires trusting the AWM Root CA.',
  },
  {
    engine_id: 'dast',
    name: 'AWM DAST Studio',
    category: 'Web & Proxy',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Web Spider', 'JS Endpoint Extraction', 'OpenAPI Import', 'Passive Analysis', 'Controlled Active Scanning', 'False-Positive Review'],
    required_permissions: 'Passive allowed on authorized assets; Active requires explicit Human Approval',
    runtime_limitations: 'Headless browser DOM execution disabled in lightweight Node sandbox; uses deterministic HTML/JS parser.',
  },
  {
    engine_id: 'network',
    name: 'AWM Network Discovery Studio',
    category: 'Network & Recon',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['TCP Connect Port Scan', 'Banner Grabbing', 'Service Estimation', 'Scan Profiles', 'Cancellation'],
    required_permissions: 'Authorized target + Human approval',
    runtime_limitations: 'Userspace TCP connect only; raw SYN/ICMP/UDP packet crafting requires CAP_NET_RAW.',
  },
  {
    engine_id: 'fuzzing',
    name: 'AWM Fuzzing Studio',
    category: 'Web & Proxy',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Directory Discovery', 'File Discovery', 'Parameter Fuzzing', 'Virtual Host Fuzzing', 'Status/Size/Time Filters', 'Rate Limiting'],
    required_permissions: 'Authorized scope asset + Human approval',
    runtime_limitations: 'Concurrency capped safely per job to avoid target saturation.',
  },
  {
    engine_id: 'sqli',
    name: 'AWM SQL Security Studio',
    category: 'Web & Proxy',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Error-Based Indicators', 'Boolean Differential Analysis', 'Time-Based Differential Check', 'Safe ORDER BY Column Probe'],
    required_permissions: 'Authorized scope asset + Human approval',
    runtime_limitations: 'Non-destructive indicators only; data dumping and schema exfiltration are strictly disabled.',
  },
  {
    engine_id: 'templates',
    name: 'AWM Vulnerability Template Scanner',
    category: 'Vulnerability Intelligence',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['YAML Template Engine', 'HTTP/DNS/TLS Matchers', 'Custom AWM Templates', 'Template Validation', 'Multi-Signal Verification'],
    required_permissions: 'Authorized target for active HTTP templates',
    runtime_limitations: 'Curated local vulnerability catalog bundled; live CVE feed sync requires outbound network.',
  },
  {
    engine_id: 'recon',
    name: 'AWM Reconnaissance Studio',
    category: 'Network & Recon',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['DNS Record Enumeration', 'Wildcard Detection', 'Subdomain Probing', 'CT Log Query (crt.sh)', 'Asset Deduplication'],
    required_permissions: 'Authorized domain scope',
    runtime_limitations: 'Certificate Transparency lookup depends on external outbound HTTPS access to crt.sh.',
  },
  {
    engine_id: 'dns_tls',
    name: 'AWM DNS & TLS Analyzer',
    category: 'Network & Recon',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['TLS Handshake Inspection', 'Certificate Expiry & Chain', 'Cipher & Protocol Audit', 'HSTS Verification', 'SPF/DMARC/CAA Checks'],
    required_permissions: 'Standard DNS/TLS outbound connectivity',
    runtime_limitations: 'TLS inspection operates on reachable TCP 443 or custom port endpoints.',
  },
  {
    engine_id: 'api_security',
    name: 'AWM API Security Studio',
    category: 'API & Auth',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['OpenAPI 3.x / Swagger Parsing', 'GraphQL Introspection Check', 'Auth & Rate-Limit Checks', 'BOLA/IDOR Boundary Probes', 'Sensitive Field Detection'],
    required_permissions: 'Authorized API target + Human approval for active probes',
    runtime_limitations: 'Schema parsing works offline; live endpoint checks require network reachability.',
  },
  {
    engine_id: 'auth_access',
    name: 'AWM Authentication & Access Control',
    category: 'API & Auth',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Cookie & Session Audit', 'RBAC Privilege Boundary Testing', 'IDOR Assessment', 'CORS Credential Check'],
    required_permissions: 'Authorized test accounts + Human approval',
    runtime_limitations: 'Requires analyst-supplied test tokens/sessions for multi-role boundary checks.',
  },
  {
    engine_id: 'jwt',
    name: 'AWM JWT Security Analyzer',
    category: 'API & Auth',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Header & Claims Inspection', 'Algorithm Confusion & None Check', 'Expiry/Lifetime Audit', 'Sensitive Payload Detection'],
    required_permissions: 'None (local deterministic token inspection)',
    runtime_limitations: 'Does not crack weak secrets by brute force or forge signed tokens.',
  },
  {
    engine_id: 'sast',
    name: 'AWM SAST Studio',
    category: 'White-Box & Supply Chain',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Acorn JS/TS AST Analysis', 'Taint Source-to-Sink Tracking', 'Multi-Language Pattern/Flow Rules (JS/TS/Py/Java/PHP/Go/C)', 'Line-Range Evidence'],
    required_permissions: 'None (local sandboxed static parser)',
    runtime_limitations: 'Full AST parsing for JS/TS via Acorn; structural lexer/taint patterns for Python/Java/PHP/Go/C.',
  },
  {
    engine_id: 'sca',
    name: 'AWM SCA Studio',
    category: 'White-Box & Supply Chain',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['npm/PyPI/Maven/NuGet Manifest Parsing', 'Advisory CVE Matching', 'SPDX License Risk', 'CycloneDX 1.5 SBOM Export'],
    required_permissions: 'None for local catalog; outbound HTTPS for optional live OSV lookup',
    runtime_limitations: 'Includes local advisory database; live OSV enrichment requires internet connectivity.',
  },
  {
    engine_id: 'secrets',
    name: 'AWM Secrets Scanner',
    category: 'White-Box & Supply Chain',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Credential & Private Key Detection', 'Git Diff/History Scanning', 'Shannon Entropy Verification', 'Automatic Secret Masking'],
    required_permissions: 'None (local static analysis)',
    runtime_limitations: 'Never stores or displays unmasked secrets in findings or evidence.',
  },
  {
    engine_id: 'container',
    name: 'AWM Container Security Studio',
    category: 'Infrastructure & Mobile',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Dockerfile Security Linting', 'Image Package Manifest Vulnerability Check', 'Exposed Port & Root Audit', 'Container SBOM'],
    required_permissions: 'None for static Dockerfile/manifest inspection',
    runtime_limitations: 'Static analysis operational; local Docker daemon socket scanning disabled in sandbox.',
  },
  {
    engine_id: 'cloud_iac',
    name: 'AWM Cloud & Infrastructure Security',
    category: 'Infrastructure & Mobile',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Terraform HCL Audit', 'Kubernetes YAML Audit', 'Docker Compose Audit', 'IAM & Public Storage Checks', 'Encryption & Logging Audit'],
    required_permissions: 'None for local IaC static analysis',
    runtime_limitations: 'Cloud provider live API connectors disabled until explicitly configured.',
  },
  {
    engine_id: 'mobile',
    name: 'AWM Mobile Security Studio',
    category: 'Infrastructure & Mobile',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['APK ZIP Archive Extraction', 'Binary & XML AndroidManifest Parsing', 'Permissions & Exported Component Audit', 'Network Security Config & Signing Cert Check'],
    required_permissions: 'None for APK static analysis',
    runtime_limitations: 'Dynamic Android instrumentation requires an authorized ADB/emulator runtime (not attached).',
  },
  {
    engine_id: 'iot_ot',
    name: 'AWM IoT & OT Passive Inventory Assessment',
    category: 'IoT & OT Security',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Passive Inventory Import', 'Tenant-Scoped Device Inventory', 'Reported OT Protocol Exposure Assessment', 'Evidence-Linked Findings'],
    required_permissions: 'Analyst role to import and assess authorized inventory data',
    runtime_limitations: 'Analyzes supplied passive exports and reviewed inventory only; performs no network probes, device commands, or independent reachability verification.',
  },
  {
    engine_id: 'websocket',
    name: 'AWM WebSocket Security Studio',
    category: 'API & Auth',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['RFC 6455 Upgrade Handshake Inspection', 'Origin Validation (CSWSH) Test', 'Unauthenticated Upgrade Check', 'Message Fuzz/Echo Probe'],
    required_permissions: 'Authorized WebSocket endpoint + Human approval',
    runtime_limitations: 'Tests WebSocket handshake and frame exchange directly via Node sockets.',
  },
  {
    engine_id: 'oast',
    name: 'AWM OAST Engine',
    category: 'Vulnerability Intelligence',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['HTTP Callback Token Generation', 'Real HTTP Callback Ingestion (/api/oast/cb/[token])', 'Correlation & Timestamped Evidence', 'Self-Test Verification'],
    required_permissions: 'Authenticated analyst to generate tokens; public callback route accepts probes',
    runtime_limitations: 'HTTP callbacks operational on platform URL; raw UDP/53 authoritative DNS listener not bound in container.',
  },
  {
    engine_id: 'exploitation',
    name: 'AWM Exploitation & Validation Studio',
    category: 'Offensive Validation',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Exploit Compatibility Matching', 'Non-Destructive Vulnerability Validation', 'Mandatory Human Approval Gate', 'Metasploit msfconsole/msfrpcd Runtime Adapter'],
    required_permissions: 'Lead Analyst / Admin role + Authorized Engagement Scope + Mandatory Human Approval',
    runtime_limitations: 'Weaponized payload generation and arbitrary exploitation are disabled. External msfconsole modules require Kali/Agent runtime.',
  },
  {
    engine_id: 'password_audit',
    name: 'AWM Password & Hash Auditing Studio',
    category: 'Offensive Validation',
    version: '1.0.0',
    status: 'OPERATIONAL',
    capabilities: ['Cryptographic Hash Classifier (20+ formats)', 'Offline Policy & Shannon Entropy Audit', 'Safe PBKDF2/SHA256 Wordlist Verification', 'Hashcat & John the Ripper Runtime Adapter'],
    required_permissions: 'Authorized offline audit engagement + Human Approval for runtime cracking jobs',
    runtime_limitations: 'Local container runs deterministic hash classification, entropy checks, and bounded test verification; full GPU/CPU Hashcat/John requires Workstation Agent or Cloud Kali.',
  },
];

function resolveProjectRoot(): string {
  if (process.env.AWM_PROJECT_ROOT) return path.resolve(process.env.AWM_PROJECT_ROOT);
  const cwd = process.cwd();
  const standaloneSuffix = `${path.sep}.next${path.sep}standalone`;
  return cwd.endsWith(standaloneSuffix) ? path.resolve(cwd, '..', '..') : cwd;
}

function getDbPath(): string {
  const customPath = process.env.AWM_DB_PATH;
  if (customPath) {
    const dir = path.dirname(customPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    return customPath;
  }
  const dir = path.resolve(resolveProjectRoot(), 'data');
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  return path.join(dir, 'awm-platform.db');
}

export function getDb(): DatabaseSync {
  if (!globalThis.__awmDb) {
    const dbPath = getDbPath();
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA busy_timeout = 5000;');
    db.exec('PRAGMA synchronous = NORMAL;');
    db.exec('PRAGMA foreign_keys = ON;');
    globalThis.__awmDb = db;
  }

  if (!globalThis.__awmDbInitialized) {
    runMigrations(globalThis.__awmDb);
    seedDefaults(globalThis.__awmDb);
    recoverOrphanedScans(globalThis.__awmDb);
    globalThis.__awmDbInitialized = true;
  }

  return globalThis.__awmDb;
}

function recoverOrphanedScans(db: DatabaseSync) {
  const now = new Date().toISOString();
  db.prepare(
    `UPDATE scan_jobs
     SET status = 'failed',
         error_message = COALESCE(error_message, 'Interrupted by server restart'),
         completed_at = COALESCE(completed_at, ?)
     WHERE status IN ('running', 'queued')`
  ).run(now);
  try {
    db.prepare(
      `UPDATE terminal_executions
       SET status = 'failed',
           stderr_log = stderr_log || '\n[AWM Runtime] Process terminated due to server restart.',
           completed_at = COALESCE(completed_at, ?)
       WHERE status IN ('running', 'queued')`
    ).run(now);
  } catch {
    // ignore before migration v4
  }
  try {
    const runningDesktops = db
      .prepare("SELECT id, pid FROM desktop_sessions WHERE status = 'running'")
      .all() as Array<{ id: string; pid: number | null }>;
    for (const d of runningDesktops) {
      let alive = false;
      if (d.pid && d.pid > 0) {
        try {
          process.kill(d.pid, 0);
          alive = true;
        } catch {
          alive = false;
        }
      }
      if (!alive) {
        db.prepare(
          `UPDATE desktop_sessions
           SET status = 'stopped',
               stopped_at = COALESCE(stopped_at, ?),
               recovery_note = 'X11/XFCE display server exited during platform restart; persistent /home/awmkali and /workspace files preserved.'
           WHERE id = ?`
        ).run(now, d.id);
      }
    }
  } catch {
    // ignore before migration v6
  }
}

function runMigrations(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>;
  const applied = new Set(appliedRows.map((r) => r.version));

  for (const m of MIGRATIONS) {
    if (!applied.has(m.version)) {
      db.exec('BEGIN;');
      try {
        db.exec(m.sql);
        db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)')
          .run(m.version, m.name, new Date().toISOString());
        db.exec('COMMIT;');
      } catch (err) {
        db.exec('ROLLBACK;');
        throw err;
      }
    }
  }
}

export function migrateDatabaseConnection(db: DatabaseSync): void {
  runMigrations(db);
}

function seedDefaults(db: DatabaseSync) {
  const now = new Date().toISOString();

  // Seed or sync engine health definitions without overwriting historical execution timestamps
  const insertEngine = db.prepare(`
    INSERT INTO engine_health (
      engine_id, name, category, version, status, capabilities_json,
      required_permissions, last_execution_at, last_test_status,
      runtime_limitations, error_details, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?)
    ON CONFLICT(engine_id) DO UPDATE SET
      name = excluded.name,
      category = excluded.category,
      version = excluded.version,
      capabilities_json = excluded.capabilities_json,
      required_permissions = excluded.required_permissions,
      runtime_limitations = excluded.runtime_limitations
  `);

  for (const e of DEFAULT_ENGINES) {
    insertEngine.run(
      e.engine_id,
      e.name,
      e.category,
      e.version,
      e.status,
      JSON.stringify(e.capabilities),
      e.required_permissions,
      e.runtime_limitations,
      now
    );
  }

  // Seed safe local target fixture asset so authorized testing works immediately out-of-the-box
  const fixtureAsset = db
    .prepare('SELECT id FROM assets WHERE id = ?')
    .get('asset-local-fixture') as { id: string } | undefined;

  if (!fixtureAsset) {
    db.prepare(`
      INSERT INTO assets (
        id, name, type, target_value, environment, authorized_scope_patterns,
        authorization_status, owner, organization_id, department_id, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'org-default-enterprise', NULL, ?, ?)
    `).run(
      'asset-local-fixture',
      'AWM Local Controlled Lab Target',
      'web',
      'http://127.0.0.1:3000/api/fixtures/site',
      'local_fixture',
      '127.0.0.1,localhost,/api/fixtures/*',
      'authorized',
      'AWM Security Lab',
      now,
      now
    );
  }

  // Seed Gemini provider metadata (AI remains optional; status reflects server GEMINI_API_KEY presence)
  const hasGemini = db
    .prepare('SELECT id FROM ai_providers WHERE id = ?')
    .get('provider-gemini-default') as { id: string } | undefined;
  const geminiConfigured = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');

  if (!hasGemini) {
    db.prepare(`
      INSERT INTO ai_providers (
        id, name, provider_type, model_id, endpoint_url, enabled,
        is_default, status, last_tested_at, last_error, organization_id, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'platform', ?)
    `).run(
      'provider-gemini-default',
      'Google Gemini Intelligence',
      'gemini',
      'gemini-4-hydrogen',
      null,
      geminiConfigured ? 1 : 0,
      1,
      geminiConfigured ? 'OPERATIONAL' : 'NOT CONFIGURED',
      now
    );
  }

  // Seed default controlled lab engagement
  const hasDefaultEngagement = db
    .prepare('SELECT id FROM engagements WHERE id = ?')
    .get('engagement-local-lab') as { id: string } | undefined;
  if (!hasDefaultEngagement) {
    db.prepare(`
      INSERT INTO engagements (
        id, name, description, status, target_scope, exclusions,
        rules_of_engagement, assigned_users_json, default_runtime_id,
        organization_id, department_id, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, 'active', ?, ?, ?, '[]', 'runtime-local-server', 'org-default-enterprise', NULL, 'system', ?, ?)
    `).run(
      'engagement-local-lab',
      'AWM Local Security Lab Engagement',
      'Default authorized local testing workspace covering 127.0.0.1:3000/api/fixtures/* and local static/dynamic verification.',
      '127.0.0.1,localhost,/api/fixtures/*',
      '169.254.169.254,metadata.google.internal,10.0.0.0/8',
      'Non-destructive testing only. Keep all payloads within /api/fixtures/* and workspace bounds.',
      now,
      now
    );
  }

  // Seed Local Server Runtime, AWM Managed Kali Runtime, and Optional Cloud Kali Runtime
  const hasLocalRuntime = db
    .prepare('SELECT id FROM execution_runtimes WHERE id = ?')
    .get('runtime-local-server') as { id: string } | undefined;
  if (!hasLocalRuntime) {
    db.prepare(`
      INSERT INTO execution_runtimes (
        id, name, runtime_type, status, endpoint_url, pairing_token_hash,
        os_info, cpu_cores, memory_mb, workspace_root, installed_tools_json,
        last_heartbeat_at, last_error, created_by, created_at
      ) VALUES (?, ?, 'local_server', 'OPERATIONAL', NULL, NULL, NULL, 0, 0, ?, '[]', ?, NULL, 'system', ?)
    `).run(
      'runtime-local-server',
      'AWM Local Server Runtime',
      path.resolve(resolveProjectRoot(), 'data', 'workspaces'),
      now,
      now
    );
  }

  const hasManagedKali = db
    .prepare('SELECT id FROM execution_runtimes WHERE id = ?')
    .get('runtime-awm-kali') as { id: string } | undefined;
  if (!hasManagedKali) {
    db.prepare(`
      INSERT INTO execution_runtimes (
        id, name, runtime_type, status, endpoint_url, pairing_token_hash,
        os_info, cpu_cores, memory_mb, workspace_root, installed_tools_json,
        last_heartbeat_at, last_error, created_by, created_at
      ) VALUES (?, ?, 'managed_kali', 'DEGRADED', NULL, NULL, 'Kali GNU/Linux Rolling 2026.3 (x86_64 Container Chroot)', 0, 0, '/workspace', '[]', ?, 'Initializing health probe', 'system', ?)
    `).run(
      'runtime-awm-kali',
      'AWM Managed Kali Linux (2026.3 Rolling)',
      now,
      now
    );
  }

  const hasCloudKali = db
    .prepare('SELECT id FROM execution_runtimes WHERE id = ?')
    .get('runtime-cloud-kali') as { id: string } | undefined;
  const cloudUrl = process.env.AWM_CLOUD_KALI_URL?.trim() || null;
  const cloudConfigured = Boolean(cloudUrl && process.env.AWM_CLOUD_KALI_TOKEN?.trim());
  if (!hasCloudKali) {
    db.prepare(`
      INSERT INTO execution_runtimes (
        id, name, runtime_type, status, endpoint_url, pairing_token_hash,
        os_info, cpu_cores, memory_mb, workspace_root, installed_tools_json,
        last_heartbeat_at, last_error, created_by, created_at
      ) VALUES (?, ?, 'cloud_kali', ?, ?, NULL, 'Kali Linux Rolling (Remote)', 0, 0, '/workspace', '[]', NULL, ?, 'system', ?)
    `).run(
      'runtime-cloud-kali',
      'AWM Cloud Kali Linux Runtime',
      cloudConfigured ? 'DEGRADED' : 'NOT DEPLOYED',
      cloudUrl,
      cloudConfigured ? 'Pending health check' : 'AWM_CLOUD_KALI_URL / AWM_CLOUD_KALI_TOKEN not configured',
      now
    );
  }

  try {
    const insertPolicy = db.prepare(`
      INSERT OR IGNORE INTO runtime_resource_policies (
        runtime_id, max_ram_mb, max_cpu_percent, max_disk_mb, desktop_resolution, auto_recover, updated_by, updated_at
      ) VALUES (?, NULL, NULL, NULL, '1280x800', 1, 'system', ?)
    `);
    insertPolicy.run('runtime-awm-kali', now);
    insertPolicy.run('runtime-local-server', now);
  } catch {
    // ignore before migration v6
  }

  seedSocDefaults(db, now);
  seedTenantDefaults(db, now);
}

export function verifyDatabaseIntegrity(): {
  ok: boolean;
  result: string;
  schemaVersion: number;
} {
  const db = getDb();
  const row = db.prepare('PRAGMA integrity_check').get() as { integrity_check: string } | undefined;
  const verRow = db.prepare('SELECT MAX(version) as v FROM schema_migrations').get() as { v: number | null };
  const result = row?.integrity_check || 'unknown';
  return {
    ok: result === 'ok',
    result,
    schemaVersion: verRow?.v || 0,
  };
}

export function backupDatabaseToFile(destPath: string): { path: string; sizeBytes: number } {
  const db = getDb();
  const resolved = path.resolve(destPath);
  const dir = path.dirname(resolved);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  if (fs.existsSync(resolved)) fs.rmSync(resolved, { force: true });
  // Safe SQL-quoted path for VACUUM INTO
  const escaped = resolved.replace(/'/g, "''");
  db.exec(`VACUUM INTO '${escaped}'`);
  const stats = fs.statSync(resolved);
  return { path: resolved, sizeBytes: stats.size };
}

export function pruneDatabaseRetention(daysToKeep = 30): {
  deletedHistory: number;
  deletedSessions: number;
  deletedNotifications: number;
} {
  const db = getDb();
  const cutoff = new Date(Date.now() - Math.max(1, daysToKeep) * 86400_000).toISOString();
  const h = db.prepare('DELETE FROM http_history WHERE created_at < ?').run(cutoff);
  const s = db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(new Date().toISOString());
  const n = db.prepare('DELETE FROM notifications WHERE read = 1 AND created_at < ?').run(cutoff);
  return {
    deletedHistory: Number(h.changes || 0),
    deletedSessions: Number(s.changes || 0),
    deletedNotifications: Number(n.changes || 0),
  };
}

export function resetDbForTesting() {
  if (globalThis.__awmDb) {
    try {
      globalThis.__awmDb.close();
    } catch {
      // ignore
    }
  }
  globalThis.__awmDb = undefined;
  globalThis.__awmDbInitialized = false;
}
