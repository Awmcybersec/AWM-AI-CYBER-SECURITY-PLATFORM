import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import type {
  Confidence,
  EngineId,
  EngineOperationalStatus,
  ScanMode,
  ScanStatus,
  Severity,
} from '@/lib/types';
import { redactSensitiveData, redactSensitiveText } from '@/lib/security/redaction';

export const MAX_CONCURRENT_SCANS = 8;
const MAX_SCAN_DURATION_MS = 90_000;

declare global {
  var __awmAbortControllers: Map<string, AbortController> | undefined;
  var __awmScanTimers: Map<string, NodeJS.Timeout> | undefined;
}

function getAbortMap(): Map<string, AbortController> {
  if (!globalThis.__awmAbortControllers) {
    globalThis.__awmAbortControllers = new Map<string, AbortController>();
  }
  return globalThis.__awmAbortControllers;
}

function getTimerMap(): Map<string, NodeJS.Timeout> {
  if (!globalThis.__awmScanTimers) {
    globalThis.__awmScanTimers = new Map<string, NodeJS.Timeout>();
  }
  return globalThis.__awmScanTimers;
}

export function getActiveScanCount(): number {
  return getAbortMap().size;
}

export function registerScanAbortController(scanId: string, timeoutMs = MAX_SCAN_DURATION_MS): AbortController {
  const controller = new AbortController();
  getAbortMap().set(scanId, controller);
  const timer = setTimeout(() => {
    controller.abort('Scan execution timeout limit reached');
  }, timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();
  getTimerMap().set(scanId, timer);
  return controller;
}

export function unregisterScanAbortController(scanId: string) {
  const timer = getTimerMap().get(scanId);
  if (timer) {
    clearTimeout(timer);
    getTimerMap().delete(scanId);
  }
  getAbortMap().delete(scanId);
}

export function cancelScanJob(scanId: string, cancelledBy: string): boolean {
  const db = getDb();
  const job = db.prepare('SELECT id, status FROM scan_jobs WHERE id = ?').get(scanId) as
    | { id: string; status: ScanStatus }
    | undefined;
  if (!job) return false;

  const controller = getAbortMap().get(scanId);
  if (controller) {
    controller.abort('Cancelled by user');
    getAbortMap().delete(scanId);
  }

  if (job.status === 'queued' || job.status === 'running') {
    db.prepare(
      "UPDATE scan_jobs SET status = 'cancelled', completed_at = ?, error_message = ? WHERE id = ?"
    ).run(new Date().toISOString(), `Cancelled by ${cancelledBy}`, scanId);
  }
  return true;
}

export function isScanCancelled(scanId: string): boolean {
  const db = getDb();
  const job = db.prepare('SELECT status FROM scan_jobs WHERE id = ?').get(scanId) as
    | { status: ScanStatus }
    | undefined;
  return job?.status === 'cancelled';
}

function resolveJobTenantContext(params: {
  organizationId?: string | null;
  departmentId?: string | null;
  assetId?: string | null;
  engagementId?: string | null;
  scanId?: string | null;
}): { organizationId: string; departmentId: string | null } {
  const db = getDb();
  if (params.organizationId) {
    return {
      organizationId: params.organizationId,
      departmentId: params.departmentId ?? null,
    };
  }
  if (params.scanId) {
    const s = db
      .prepare('SELECT organization_id, department_id FROM scan_jobs WHERE id = ?')
      .get(params.scanId) as { organization_id?: string; department_id?: string | null } | undefined;
    if (s?.organization_id) {
      return {
        organizationId: s.organization_id,
        departmentId: params.departmentId ?? s.department_id ?? null,
      };
    }
  }
  if (params.assetId) {
    const a = db
      .prepare('SELECT organization_id, department_id FROM assets WHERE id = ?')
      .get(params.assetId) as { organization_id?: string; department_id?: string | null } | undefined;
    if (a?.organization_id) {
      return {
        organizationId: a.organization_id,
        departmentId: params.departmentId ?? a.department_id ?? null,
      };
    }
  }
  if (params.engagementId) {
    const e = db
      .prepare('SELECT organization_id, department_id FROM engagements WHERE id = ?')
      .get(params.engagementId) as { organization_id?: string; department_id?: string | null } | undefined;
    if (e?.organization_id) {
      return {
        organizationId: e.organization_id,
        departmentId: params.departmentId ?? e.department_id ?? null,
      };
    }
  }
  return {
    organizationId: 'org-default-enterprise',
    departmentId: params.departmentId ?? null,
  };
}

export function createScanJob(params: {
  assetId?: string | null;
  engagementId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  engineId: EngineId;
  engineName: string;
  mode: ScanMode;
  targetSummary: string;
  config: Record<string, unknown>;
  startedBy: string;
  approvalId?: string | null;
}): string {
  if (getActiveScanCount() >= MAX_CONCURRENT_SCANS) {
    throw new Error(
      `Concurrency limit reached (${MAX_CONCURRENT_SCANS} active scans). Wait for a running job to finish or cancel an active scan.`
    );
  }

  const db = getDb();
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const tenant = resolveJobTenantContext(params);

  db.prepare(`
    INSERT INTO scan_jobs (
      id, asset_id, engagement_id, organization_id, department_id, engine_id, engine_name, mode, status, progress,
      target_summary, config_json, started_by, approval_id,
      error_message, started_at, completed_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'running', 5, ?, ?, ?, ?, NULL, ?, NULL, ?)
  `).run(
    id,
    params.assetId ?? null,
    params.engagementId ?? null,
    tenant.organizationId,
    tenant.departmentId,
    params.engineId,
    params.engineName,
    params.mode,
    redactSensitiveText(params.targetSummary),
    JSON.stringify(redactSensitiveData(params.config)),
    params.startedBy,
    params.approvalId ?? null,
    now,
    now
  );

  return id;
}

export function updateScanProgress(scanId: string, progress: number) {
  const db = getDb();
  db.prepare("UPDATE scan_jobs SET progress = ? WHERE id = ? AND status = 'running'").run(
    Math.max(0, Math.min(99, Math.round(progress))),
    scanId
  );
}

export function completeScanJob(scanId: string) {
  const db = getDb();
  const current = db.prepare('SELECT status FROM scan_jobs WHERE id = ?').get(scanId) as
    | { status: ScanStatus }
    | undefined;
  if (!current || current.status === 'cancelled') return;

  db.prepare(
    "UPDATE scan_jobs SET status = 'completed', progress = 100, completed_at = ? WHERE id = ?"
  ).run(new Date().toISOString(), scanId);
}

export function failScanJob(scanId: string, errorMessage: string) {
  const db = getDb();
  const current = db.prepare('SELECT status FROM scan_jobs WHERE id = ?').get(scanId) as
    | { status: ScanStatus }
    | undefined;
  if (current?.status === 'cancelled') return;

  db.prepare(
    "UPDATE scan_jobs SET status = 'failed', error_message = ?, completed_at = ? WHERE id = ?"
  ).run(errorMessage, new Date().toISOString(), scanId);
}

export function recordEvidence(params: {
  scanId: string;
  assetId?: string | null;
  engagementId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  engineId: EngineId;
  evidenceType: string;
  title: string;
  content: unknown;
  rawExcerpt: string;
}): string {
  const db = getDb();
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const tenant = resolveJobTenantContext(params);

  db.prepare(`
    INSERT INTO evidence (
      id, scan_id, asset_id, engagement_id, organization_id, department_id, engine_id, evidence_type, title, content_json, raw_excerpt, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.scanId,
    params.assetId ?? null,
    params.engagementId ?? null,
    tenant.organizationId,
    tenant.departmentId,
    params.engineId,
    params.evidenceType,
    redactSensitiveText(params.title),
    JSON.stringify(redactSensitiveData(params.content)),
    redactSensitiveText(params.rawExcerpt).slice(0, 12000),
    now
  );

  return id;
}

export function recordFinding(params: {
  scanId: string;
  assetId?: string | null;
  engagementId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  engineId: EngineId;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  affectedComponent: string;
  detectionMethod: string;
  evidenceId?: string | null;
  verificationInstructions: string;
  remediationGuidance: string;
}): { id: string; deduplicated: boolean } {
  const db = getDb();
  const now = new Date().toISOString();
  const tenant = resolveJobTenantContext(params);
  const fingerprint = crypto
    .createHash('sha256')
    .update(
      `${tenant.organizationId}|${params.assetId ?? 'unassigned'}|${params.engineId}|${redactSensitiveText(params.title)}|${redactSensitiveText(params.affectedComponent)}`
    )
    .digest('hex');

  const existing = db
    .prepare("SELECT id FROM findings WHERE fingerprint = ? AND organization_id = ? AND status != 'remediated' LIMIT 1")
    .get(fingerprint, tenant.organizationId) as { id: string } | undefined;

  if (existing) {
    db.prepare(
      'UPDATE findings SET scan_id = ?, engagement_id = COALESCE(?, engagement_id), evidence_id = COALESCE(?, evidence_id), updated_at = ? WHERE id = ?'
    ).run(params.scanId, params.engagementId ?? null, params.evidenceId ?? null, now, existing.id);
    return { id: existing.id, deduplicated: true };
  }

  const validationTier = !params.evidenceId
    ? 'not_verified'
    : params.severity === 'info'
      ? 'informational'
      : params.confidence === 'confirmed'
        ? 'confirmed'
        : params.confidence === 'firm'
          ? 'probable'
          : 'potential';

  const catLower = `${params.category} ${params.title}`.toLowerCase();
  const owaspCategory = catLower.includes('sql') || catLower.includes('xss') || catLower.includes('injection') || catLower.includes('eval')
    ? 'A03:2021-Injection'
    : catLower.includes('auth') || catLower.includes('jwt') || catLower.includes('session') || catLower.includes('password')
      ? 'A07:2021-Identification and Authentication Failures'
      : catLower.includes('access') || catLower.includes('cors') || catLower.includes('idor') || catLower.includes('bola')
        ? 'A01:2021-Broken Access Control'
        : catLower.includes('tls') || catLower.includes('secret') || catLower.includes('crypto')
          ? 'A02:2021-Cryptographic Failures'
          : catLower.includes('cve') || catLower.includes('dependency') || catLower.includes('sca')
            ? 'A06:2021-Vulnerable and Outdated Components'
            : 'A05:2021-Security Misconfiguration';

  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO findings (
      id, scan_id, asset_id, engagement_id, organization_id, department_id, engine_id, title, category, severity, confidence,
      affected_component, detection_method, evidence_id, verification_instructions,
      remediation_guidance, status, validation_tier, owasp_category, assigned_to, fingerprint, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, NULL, ?, ?, ?)
  `).run(
    id,
    params.scanId,
    params.assetId ?? null,
    params.engagementId ?? null,
    tenant.organizationId,
    tenant.departmentId,
    params.engineId,
    redactSensitiveText(params.title),
    params.category,
    params.severity,
    params.confidence,
    redactSensitiveText(params.affectedComponent),
    redactSensitiveText(params.detectionMethod),
    params.evidenceId ?? null,
    redactSensitiveText(params.verificationInstructions),
    redactSensitiveText(params.remediationGuidance),
    validationTier,
    owaspCategory,
    fingerprint,
    now,
    now
  );

  if (params.severity === 'critical' || params.severity === 'high') {
    addNotification({
      title: `${params.severity.toUpperCase()} Finding Detected`,
      message:       `${redactSensitiveText(params.title)} on ${redactSensitiveText(params.affectedComponent)}`,
      severity: params.severity,
      linkView: 'findings',
      organizationId: tenant.organizationId,
      departmentId: tenant.departmentId,
    });
  }

  return { id, deduplicated: false };
}

export function updateEngineHealth(params: {
  engineId: EngineId;
  status: EngineOperationalStatus;
  lastTestStatus: string;
  errorDetails?: string | null;
}) {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(`
    UPDATE engine_health
    SET status = ?, last_execution_at = ?, last_test_status = ?, error_details = ?, updated_at = ?
    WHERE engine_id = ?
  `).run(
    params.status,
    now,
    params.lastTestStatus,
    params.errorDetails ?? null,
    now,
    params.engineId
  );
}

function computeAuditEntryHash(params: {
  prevHash: string;
  id: string;
  userEmail: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  detailsJson: string;
  ipAddress: string;
  createdAt: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(
      [
        params.prevHash,
        params.id,
        params.userEmail,
        params.action,
        params.resourceType,
        params.resourceId ?? '',
        params.detailsJson,
        params.ipAddress,
        params.createdAt,
      ].join('|')
    )
    .digest('hex');
}

export function writeAuditLog(params: {
  userId?: string | null;
  userEmail: string;
  organizationId?: string | null;
  departmentId?: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  details?: unknown;
  ipAddress?: string;
}) {
  const db = getDb();
  const id = crypto.randomUUID();
  const detailsJson = JSON.stringify(redactSensitiveData(params.details ?? {}));
  const ipAddress = params.ipAddress ?? '127.0.0.1';
  const createdAt = new Date().toISOString();

  let orgId = params.organizationId ?? null;
  let deptId = params.departmentId ?? null;
  if (!orgId && (params.userId || params.userEmail)) {
    const u = db
      .prepare('SELECT organization_id, department_id FROM users WHERE id = ? OR email = ? LIMIT 1')
      .get(params.userId ?? '', params.userEmail) as
      | { organization_id?: string; department_id?: string | null }
      | undefined;
    orgId = u?.organization_id || 'org-default-enterprise';
    deptId = deptId ?? u?.department_id ?? null;
  }

  const lastRow = db
    .prepare('SELECT entry_hash FROM audit_logs ORDER BY rowid DESC LIMIT 1')
    .get() as { entry_hash: string | null } | undefined;
  const prevHash = lastRow?.entry_hash || 'GENESIS';
  const entryHash = computeAuditEntryHash({
    prevHash,
    id,
    userEmail: params.userEmail,
    action: params.action,
    resourceType: params.resourceType,
    resourceId: params.resourceId ?? null,
    detailsJson,
    ipAddress,
    createdAt,
  });

  db.prepare(`
    INSERT INTO audit_logs (
      id, user_id, user_email, organization_id, department_id, action, resource_type, resource_id, details_json, ip_address, created_at, prev_hash, entry_hash
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.userId ?? null,
    params.userEmail,
    orgId || 'org-default-enterprise',
    deptId,
    params.action,
    params.resourceType,
    params.resourceId ?? null,
    detailsJson,
    ipAddress,
    createdAt,
    prevHash,
    entryHash
  );
}

export function verifyAuditLogChain(): { valid: boolean; checked: number; brokenAtId?: string } {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT id, user_email, action, resource_type, resource_id, details_json, ip_address, created_at, prev_hash, entry_hash
       FROM audit_logs ORDER BY rowid ASC`
    )
    .all() as Array<{
    id: string;
    user_email: string;
    action: string;
    resource_type: string;
    resource_id: string | null;
    details_json: string;
    ip_address: string;
    created_at: string;
    prev_hash: string | null;
    entry_hash: string | null;
  }>;

  let expectedPrev = 'GENESIS';
  let checked = 0;

  for (const row of rows) {
    if (!row.entry_hash) continue;
    checked++;
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, checked, brokenAtId: row.id };
    }
    const recomputed = computeAuditEntryHash({
      prevHash: row.prev_hash,
      id: row.id,
      userEmail: row.user_email,
      action: row.action,
      resourceType: row.resource_type,
      resourceId: row.resource_id,
      detailsJson: row.details_json,
      ipAddress: row.ip_address,
      createdAt: row.created_at,
    });
    if (recomputed !== row.entry_hash) {
      return { valid: false, checked, brokenAtId: row.id };
    }
    expectedPrev = row.entry_hash;
  }

  return { valid: true, checked };
}

export function addNotification(params: {
  title: string;
  message: string;
  severity: string;
  linkView?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  userId?: string | null;
}) {
  const db = getDb();
  db.prepare(`
    INSERT INTO notifications (id, title, message, severity, read, link_view, organization_id, department_id, user_id, created_at)
    VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
  `).run(
    crypto.randomUUID(),
    params.title,
    params.message,
    params.severity,
    params.linkView ?? null,
    params.organizationId || 'org-default-enterprise',
    params.departmentId ?? null,
    params.userId ?? null,
    new Date().toISOString()
  );
}
