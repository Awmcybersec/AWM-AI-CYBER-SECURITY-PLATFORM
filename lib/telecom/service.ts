import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  decryptProviderSecret,
  encryptProviderSecret,
  getAwmSecretKeyStatus,
} from '@/lib/security/secret-keyring';
import { validateUrlSafety } from '@/lib/security/scope';
import {
  canAccessTenantResource,
  filterTenantRows,
  hasPermission,
  isPlatformSuperAdmin,
  logEvidenceAccess,
} from '@/lib/tenant/rbac';
import type {
  ProviderIntegrationRecord,
  TelecomCaseRecord,
  UserRecord,
} from '@/lib/types';

export const TELECOM_UNCONFIGURED_BANNER =
  'BLOCKED — AUTHORIZED TELECOM PROVIDER INTEGRATION NOT CONFIGURED.';

export { decryptProviderSecret, encryptProviderSecret };

const DISALLOWED_TELECOM_PATTERNS = [
  /\b(clone|cloning|duplicate\s+sim|sim\s*swap|imsi\s*catcher|stingray)\b/i,
  /\b(ss7|diameter|sigtran|map\s+exploit|intercept\s+call|wiretap|sms\s+intercept)\b/i,
  /\b(covert\s+track|unauthorized\s+location|spoof\s+caller|spoof\s+imei)\b/i,
];

export function getTelecomKeyStatus(): { configured: boolean; activeVersion: number; error?: string } {
  const status = getAwmSecretKeyStatus();
  return status.configured
    ? status
    : {
        ...status,
        error: status.error?.startsWith('SECRET_KEY_VERSION_INVALID')
          ? status.error
          : 'NOT CONFIGURED (503): Server-side AWM_SECRET_KEY is required before encrypting or rotating telecom credentials.',
      };
}

export function rotateTelecomSecrets(actor: UserRecord): {
  rotatedCount: number;
  skippedCount: number;
  activeVersion: number;
  failedIds: string[];
  walCheckpointed: boolean;
} {
  if (!hasPermission(actor, 'manage_credentials') && !hasPermission(actor, 'manage_integrations')) {
    throw new Error('Missing manage_credentials or manage_integrations permission to rotate telecom secrets.');
  }

  const keyStatus = getTelecomKeyStatus();
  if (!keyStatus.configured) {
    throw new Error(`TELECOM_KEY_UNCONFIGURED: ${keyStatus.error}`);
  }

  const db = getDb();
  const isSuper = isPlatformSuperAdmin(actor);
  const orgId = actor.organization_id || 'org-default-enterprise';
  const rows = (
    isSuper
      ? db
          .prepare(
            `SELECT id, organization_id, encrypted_secret_json, key_version
             FROM provider_integrations
             WHERE has_credentials = 1 AND encrypted_secret_json IS NOT NULL`
          )
          .all()
      : db
          .prepare(
            `SELECT id, organization_id, encrypted_secret_json, key_version
             FROM provider_integrations
             WHERE organization_id = ? AND has_credentials = 1 AND encrypted_secret_json IS NOT NULL`
          )
          .all(orgId)
  ) as Array<{ id: string; organization_id: string; encrypted_secret_json: string; key_version: number | null }>;

  let rotatedCount = 0;
  let skippedCount = 0;
  const failedIds: string[] = [];
  const now = new Date().toISOString();
  const proxyColumns = [
    'url',
    'headers_json',
    'body',
    'response_headers_json',
    'response_body',
  ] as const;

  db.exec('BEGIN IMMEDIATE;');
  try {
    const updateStmt = db.prepare(
      `UPDATE provider_integrations
       SET encrypted_secret_json = ?, key_version = ?, last_checked_at = ?,
           status_message = 'Credentials rotated and encrypted at rest (AES-256-GCM). External gateway verification required.'
       WHERE id = ?`
    );

    for (const row of rows) {
      try {
        const plaintext = decryptProviderSecret(row.encrypted_secret_json, row.key_version || 1);
        const reEncrypted = encryptProviderSecret(plaintext);
        if (decryptProviderSecret(reEncrypted) !== plaintext) {
          throw new Error('Secret read-back verification failed.');
        }
        updateStmt.run(reEncrypted, keyStatus.activeVersion, now, row.id);
        rotatedCount++;
      } catch {
        failedIds.push(`provider_integration:${row.id}`);
        skippedCount++;
      }
    }

    const connectorRows = (
      isSuper
        ? db
            .prepare(
              `SELECT id, encrypted_secret_json FROM cp_connectors
               WHERE has_credentials = 1 AND encrypted_secret_json IS NOT NULL`
            )
            .all()
        : db
            .prepare(
              `SELECT id, encrypted_secret_json FROM cp_connectors
               WHERE organization_id = ? AND has_credentials = 1 AND encrypted_secret_json IS NOT NULL`
            )
            .all(orgId)
    ) as Array<{ id: string; encrypted_secret_json: string }>;
    const updateConnectorStmt = db.prepare(
      'UPDATE cp_connectors SET encrypted_secret_json = ?, updated_at = ? WHERE id = ?'
    );
    for (const row of connectorRows) {
      try {
        const plaintext = decryptProviderSecret(row.encrypted_secret_json);
        const reEncrypted = encryptProviderSecret(plaintext);
        if (decryptProviderSecret(reEncrypted) !== plaintext) {
          throw new Error('Protection connector read-back verification failed.');
        }
        updateConnectorStmt.run(reEncrypted, now, row.id);
        rotatedCount++;
      } catch {
        failedIds.push(`cp_connector:${row.id}`);
        skippedCount++;
      }
    }

    if (isSuper) {
      const queueRows = db
        .prepare(
          `SELECT id, url, headers_json, body, response_headers_json, response_body
           FROM proxy_queue`
        )
        .all() as Array<Record<string, string | null> & { id: string }>;
      for (const row of queueRows) {
        try {
          const replacements = proxyColumns.map((column) => {
            const stored = row[column];
            if (stored === null) return null;
            const plaintext = stored.startsWith('AWM-PQ:v1:')
              ? decryptProviderSecret(stored.slice('AWM-PQ:v1:'.length))
              : stored;
            const encrypted = `AWM-PQ:v1:${encryptProviderSecret(plaintext)}`;
            if (decryptProviderSecret(encrypted.slice('AWM-PQ:v1:'.length)) !== plaintext) {
              throw new Error('Proxy queue read-back verification failed.');
            }
            return encrypted;
          });
          db.prepare(
            `UPDATE proxy_queue
             SET url = ?, headers_json = ?, body = ?, response_headers_json = ?, response_body = ?
             WHERE id = ?`
          ).run(...replacements, row.id);
          rotatedCount++;
        } catch {
          failedIds.push(`proxy_queue:${row.id}`);
          skippedCount++;
        }
      }

      const rootCaRow = db
        .prepare("SELECT value_json FROM platform_settings WHERE key = 'proxy_root_ca'")
        .get() as { value_json: string } | undefined;
      if (rootCaRow) {
        try {
          const ca = JSON.parse(rootCaRow.value_json) as {
            keyPem?: string;
            privateKeyEncrypted?: boolean;
            [key: string]: unknown;
          };
          if (typeof ca.keyPem !== 'string' || ca.keyPem.length === 0) {
            throw new Error('Stored proxy Root CA private key is missing.');
          }
          const plaintext = ca.privateKeyEncrypted
            ? decryptProviderSecret(ca.keyPem)
            : ca.keyPem;
          const encrypted = encryptProviderSecret(plaintext);
          if (decryptProviderSecret(encrypted) !== plaintext) {
            throw new Error('Proxy Root CA read-back verification failed.');
          }
          db.prepare(
            `UPDATE platform_settings SET value_json = ?, updated_at = ?
             WHERE key = 'proxy_root_ca'`
          ).run(
            JSON.stringify({ ...ca, keyPem: encrypted, privateKeyEncrypted: true }),
            now
          );
          rotatedCount++;
        } catch {
          failedIds.push('platform_settings:proxy_root_ca');
          skippedCount++;
        }
      }
    }
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  let walCheckpointed = false;
  try {
    const checkpoint = db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as
      | { busy?: number; log?: number; checkpointed?: number }
      | undefined;
    walCheckpointed = checkpoint?.busy === 0;
  } catch {
    failedIds.push('sqlite:wal_checkpoint');
  }

  writeAuditLog({
    userId: actor.id,
    userEmail: actor.email,
    organizationId: orgId,
    departmentId: actor.department_id ?? null,
    action: 'PLATFORM_SECRETS_ROTATED',
    resourceType: 'encrypted_secret',
    resourceId: isSuper ? 'platform' : orgId,
    details: {
      rotatedCount,
      skippedCount,
      activeVersion: keyStatus.activeVersion,
      failedIds,
      walCheckpointed,
    },
  });

  return {
    rotatedCount,
    skippedCount,
    activeVersion: keyStatus.activeVersion,
    failedIds,
    walCheckpointed,
  };
}

export function validateTelecomRequestPolicy(input: {
  purpose: string;
  phoneOrImsi: string;
  carrierName: string;
}): { allowed: boolean; reason?: string } {
  const text = `${input.purpose}\n${input.phoneOrImsi}\n${input.carrierName}`;
  for (const pat of DISALLOWED_TELECOM_PATTERNS) {
    if (pat.test(text)) {
      return {
        allowed: false,
        reason:
          'Policy violation (403): SIM cloning, SS7/Diameter exploitation, IMSI catchers, live interception, and covert tracking are strictly prohibited and not implemented.',
      };
    }
  }
  return { allowed: true };
}

export function configureTelecomProvider(params: {
  actor: UserRecord;
  name: string;
  endpointUrl: string;
  authScheme: string;
  apiCredential?: string;
}): ProviderIntegrationRecord {
  if (!hasPermission(params.actor, 'manage_integrations')) {
    throw new Error('Missing manage_integrations permission.');
  }
  const urlCheck = validateUrlSafety(params.endpointUrl.trim());
  if (!urlCheck.valid) {
    throw new Error(urlCheck.error || 'Invalid telecom provider endpoint URL.');
  }

  const db = getDb();
  const orgId = params.actor.organization_id || 'org-default-enterprise';
  const deptId = params.actor.department_id ?? null;
  const id = `prov-${crypto.randomUUID().slice(0, 10)}`;
  const now = new Date().toISOString();
  const hasCreds = Boolean(params.apiCredential && params.apiCredential.trim().length > 0);
  const keyStatus = getTelecomKeyStatus();
  const encrypted = hasCreds ? encryptProviderSecret(params.apiCredential!.trim()) : null;

  db.prepare(`
    INSERT INTO provider_integrations (
      id, organization_id, department_id, provider_domain, name, endpoint_url, auth_scheme,
      encrypted_secret_json, key_version, has_credentials, status, last_checked_at, status_message, created_by, created_at
    ) VALUES (?, ?, ?, 'telecom', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    orgId,
    deptId,
    params.name.trim(),
    params.endpointUrl.trim(),
    params.authScheme.trim(),
    encrypted,
    keyStatus.activeVersion,
    hasCreds ? 1 : 0,
    hasCreds ? 'BLOCKED' : 'NOT CONFIGURED',
    now,
    hasCreds
      ? `Credentials encrypted at rest (AES-256-GCM key v${keyStatus.activeVersion}). External live carrier gateway endpoint not reachable from isolated runtime.`
      : TELECOM_UNCONFIGURED_BANNER,
    params.actor.email,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: orgId,
    departmentId: deptId,
    action: 'TELECOM_PROVIDER_CONFIGURED',
    resourceType: 'provider_integration',
    resourceId: id,
    details: { organizationId: orgId, departmentId: deptId, hasCredentials: hasCreds, keyVersion: keyStatus.activeVersion },
  });

  return db
    .prepare(
      `SELECT id, organization_id, provider_domain, name, endpoint_url, auth_scheme,
              has_credentials, status, last_checked_at, status_message, created_by, created_at
       FROM provider_integrations WHERE id = ?`
    )
    .get(id) as ProviderIntegrationRecord;
}

export function listTelecomWorkspace(actor: UserRecord) {
  const db = getDb();
  const orgId = actor.organization_id || 'org-default-enterprise';
  const rawProviders = db
    .prepare(
      `SELECT id, organization_id, department_id, provider_domain, name, endpoint_url, auth_scheme,
              has_credentials, status, last_checked_at, status_message, created_by, created_at
       FROM provider_integrations WHERE organization_id = ? AND provider_domain = 'telecom'
       ORDER BY created_at DESC`
    )
    .all(orgId) as Array<ProviderIntegrationRecord & { department_id?: string | null }>;
  const providers = filterTenantRows(actor, rawProviders);

  const hasOperationalCarrier = providers.some((p) => p.status === 'OPERATIONAL');
  const keyStatus = getTelecomKeyStatus();
  const allCases = db
    .prepare('SELECT * FROM telecom_cases WHERE organization_id = ? ORDER BY updated_at DESC')
    .all(orgId) as TelecomCaseRecord[];

  const cases = allCases.filter((c) => canAccessTenantResource(actor, c).allowed);

  return {
    providerConfigured: hasOperationalCarrier,
    keyConfigured: keyStatus.configured,
    keyVersion: keyStatus.activeVersion,
    keyStatusMessage: keyStatus.error || null,
    statusBanner: hasOperationalCarrier
      ? 'OPERATIONAL — Authorized Telecom Carrier Connector Active'
      : TELECOM_UNCONFIGURED_BANNER,
    providers,
    cases,
    prohibitedCapabilities: [
      'Direct live carrier SS7 / Diameter / GTP signaling',
      'Live call, SMS, or signaling interception',
      'SIM card cloning or cryptographic key extraction',
      'Silent / covert mobile network triangulation',
    ],
  };
}

export function createTelecomCaseRequest(params: {
  actor: UserRecord;
  caseId?: string | null;
  phoneOrImsi: string;
  carrierName: string;
  requestType: TelecomCaseRecord['request_type'];
  legalAuthReference: string;
  purpose: string;
  supervisorEmail?: string | null;
  importedRecords?: Array<Record<string, unknown>>;
  isSyntheticFixture?: boolean;
}): TelecomCaseRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('Missing create_investigation permission.');
  }

  if (!params.legalAuthReference.trim() || !params.purpose.trim()) {
    throw new Error('Legal Authorization Reference and investigative purpose are mandatory for all telecom workflows.');
  }

  const policy = validateTelecomRequestPolicy({
    purpose: params.purpose,
    phoneOrImsi: params.phoneOrImsi,
    carrierName: params.carrierName,
  });
  if (!policy.allowed) {
    throw new Error(policy.reason);
  }

  const db = getDb();
  const orgId = params.actor.organization_id || 'org-default-enterprise';
  const deptId = params.actor.department_id ?? null;

  if (params.caseId) {
    const caseRow = db
      .prepare('SELECT organization_id, department_id, restricted, shared_departments_json FROM investigation_cases WHERE id = ?')
      .get(params.caseId) as
      | { organization_id: string; department_id: string | null; restricted: number; shared_departments_json: string }
      | undefined;
    if (!caseRow) {
      throw new Error('Linked investigation case not found.');
    }
    const access = canAccessTenantResource(params.actor, caseRow);
    if (!access.allowed) {
      throw new Error(access.reason || 'Access denied to linked investigation case.');
    }
  }

  const operationalProvider = db
    .prepare(
      `SELECT id FROM provider_integrations
       WHERE organization_id = ? AND provider_domain = 'telecom' AND status = 'OPERATIONAL' LIMIT 1`
    )
    .get(orgId) as { id: string } | undefined;

  const imported = params.importedRecords || [];
  const isFixture = Boolean(params.isSyntheticFixture);

  let initialStatus: TelecomCaseRecord['approval_status'] = 'pending_supervisor_approval';
  let banner = TELECOM_UNCONFIGURED_BANNER;

  if (params.requestType === 'official_data_request' && !operationalProvider && !isFixture) {
    initialStatus = 'blocked_no_provider';
  } else if (imported.length > 0 || isFixture) {
    banner = isFixture
      ? 'SYNTHETIC TEST FIXTURE — Authorized carrier metadata schema verification only (not live carrier telemetry).'
      : 'AUTHORIZED CARRIER IMPORT — Pending supervisor approval verification.';
  }

  const id = `tel-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const evidenceSha = crypto
    .createHash('sha256')
    .update(JSON.stringify({ phoneOrImsi: params.phoneOrImsi, legalAuthReference: params.legalAuthReference, imported }))
    .digest('hex');

  const timeline = [
    {
      timestamp: now,
      actor: params.actor.email,
      action: 'TELECOM_REQUEST_LOGGED',
      detail: `${params.requestType} logged under Legal Auth "${params.legalAuthReference}". Status: ${initialStatus}.`,
    },
  ];

  db.prepare(`
    INSERT INTO telecom_cases (
      id, organization_id, department_id, case_id, phone_number_or_imsi, carrier_name,
      request_type, legal_auth_reference, purpose, approval_status, supervisor_email,
      provider_id, is_synthetic_fixture, imported_records_json, timeline_json,
      evidence_sha256, status_banner, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    orgId,
    deptId,
    params.caseId ?? null,
    params.phoneOrImsi.trim(),
    params.carrierName.trim(),
    params.requestType,
    params.legalAuthReference.trim(),
    params.purpose.trim(),
    initialStatus,
    params.supervisorEmail?.trim() || null,
    operationalProvider?.id || null,
    isFixture ? 1 : 0,
    JSON.stringify(imported),
    JSON.stringify(timeline),
    evidenceSha,
    banner,
    params.actor.email,
    now,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: orgId,
    departmentId: deptId,
    action: 'TELECOM_CASE_CREATED',
    resourceType: 'telecom_case',
    resourceId: id,
    details: {
      organizationId: orgId,
      departmentId: deptId,
      requestType: params.requestType,
      approvalStatus: initialStatus,
      isSyntheticFixture: isFixture,
    },
  });

  return db.prepare('SELECT * FROM telecom_cases WHERE id = ?').get(id) as TelecomCaseRecord;
}

export function decideTelecomCaseApproval(params: {
  actor: UserRecord;
  telecomCaseId: string;
  decision: 'approved' | 'rejected';
  note?: string;
}): TelecomCaseRecord {
  if (!hasPermission(params.actor, 'approve_operation')) {
    throw new Error('Supervisor approval requires approve_operation permission.');
  }

  const db = getDb();
  const rec = db.prepare('SELECT * FROM telecom_cases WHERE id = ?').get(params.telecomCaseId) as
    | TelecomCaseRecord
    | undefined;
  if (!rec) throw new Error('Telecom case record not found.');

  const access = canAccessTenantResource(params.actor, rec);
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  const now = new Date().toISOString();
  const timeline = JSON.parse(rec.timeline_json || '[]') as Array<Record<string, unknown>>;
  timeline.push({
    timestamp: now,
    actor: params.actor.email,
    action: `SUPERVISOR_${params.decision.toUpperCase()}`,
    detail: params.note || `Decision recorded by ${params.actor.email}`,
  });

  const nextStatus =
    params.decision === 'approved' && rec.request_type === 'official_data_request' && !rec.provider_id && !rec.is_synthetic_fixture
      ? 'blocked_no_provider'
      : params.decision;

  db.prepare(`
    UPDATE telecom_cases
    SET approval_status = ?, supervisor_email = ?, timeline_json = ?, updated_at = ?
    WHERE id = ?
  `).run(nextStatus, params.actor.email, JSON.stringify(timeline), now, rec.id);

  logEvidenceAccess({
    organizationId: rec.organization_id,
    departmentId: rec.department_id,
    caseId: rec.case_id,
    evidenceId: rec.id,
    evidenceKind: 'telecom_record',
    actorEmail: params.actor.email,
    action: 'VERIFY',
    reason: `Supervisor decision: ${nextStatus}`,
  });

  return db.prepare('SELECT * FROM telecom_cases WHERE id = ?').get(rec.id) as TelecomCaseRecord;
}

export interface ParsedCdrRow {
  timestamp: string;
  caller: string;
  callee: string;
  durationSec: number;
  cellId: string;
  direction: string;
  latitude: number | null;
  longitude: number | null;
}

function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

export function parseTelecomCdrContent(
  rawContent: string,
  format: 'auto' | 'csv' | 'json' = 'auto'
): { detectedFormat: 'csv' | 'json'; records: ParsedCdrRow[] } {
  const trimmed = rawContent.trim();
  if (!trimmed) {
    throw new Error('CDR/cell-site file content is empty.');
  }
  const detected: 'csv' | 'json' =
    format === 'csv' || format === 'json'
      ? format
      : trimmed.startsWith('[') || trimmed.startsWith('{')
        ? 'json'
        : 'csv';

  if (detected === 'json') {
    const parsed = JSON.parse(trimmed) as unknown;
    const arr = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).records)
        ? ((parsed as Record<string, unknown>).records as unknown[])
        : null;
    if (!arr) {
      throw new Error('JSON CDR payload must be an array or an object containing a "records" array.');
    }
    const records: ParsedCdrRow[] = arr.slice(0, 500).map((item, idx) => {
      const r = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
      const latRaw = r.latitude ?? r.lat;
      const lngRaw = r.longitude ?? r.lng ?? r.lon;
      const lat = latRaw !== undefined && latRaw !== null && latRaw !== '' ? Number(latRaw) : null;
      const lng = lngRaw !== undefined && lngRaw !== null && lngRaw !== '' ? Number(lngRaw) : null;
      return {
        timestamp: String(r.timestamp ?? r.start_time ?? r.date ?? new Date(Date.now() + idx * 1000).toISOString()),
        caller: String(r.caller ?? r.a_party ?? r.msisdn ?? r.source ?? 'unknown_caller'),
        callee: String(r.callee ?? r.b_party ?? r.target ?? r.destination ?? 'unknown_callee'),
        durationSec: Math.max(0, Number(r.duration_sec ?? r.duration ?? 0) || 0),
        cellId: String(r.cell_id ?? r.tower ?? r.lac_cid ?? r.site_id ?? 'UNSPECIFIED_CELL'),
        direction: String(r.direction ?? r.call_type ?? 'voice_or_sms'),
        latitude: lat !== null && Number.isFinite(lat) ? lat : null,
        longitude: lng !== null && Number.isFinite(lng) ? lng : null,
      };
    });
    return { detectedFormat: 'json', records };
  }

  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) {
    throw new Error('CSV CDR input requires a header row and at least one record row.');
  }
  const headers = splitCsvLine(lines[0]).map((h) => h.toLowerCase().replace(/[^a-z0-9_]/g, '_'));
  const idxOf = (...names: string[]) => headers.findIndex((h) => names.includes(h));

  const tsIdx = idxOf('timestamp', 'start_time', 'date', 'time', 'event_time');
  const callerIdx = idxOf('caller', 'a_party', 'msisdn', 'source', 'from_number');
  const calleeIdx = idxOf('callee', 'b_party', 'target', 'destination', 'to_number');
  const durIdx = idxOf('duration_sec', 'duration', 'seconds');
  const cellIdx = idxOf('cell_id', 'tower', 'lac_cid', 'site_id', 'cell_tower');
  const dirIdx = idxOf('direction', 'call_type', 'type', 'event_type');
  const latIdx = idxOf('latitude', 'lat');
  const lngIdx = idxOf('longitude', 'lng', 'lon');

  const records: ParsedCdrRow[] = [];
  for (let i = 1; i < Math.min(lines.length, 501); i++) {
    const cols = splitCsvLine(lines[i]);
    if (cols.every((c) => !c)) continue;
    const lat = latIdx >= 0 && cols[latIdx] ? Number(cols[latIdx]) : null;
    const lng = lngIdx >= 0 && cols[lngIdx] ? Number(cols[lngIdx]) : null;
    records.push({
      timestamp: tsIdx >= 0 && cols[tsIdx] ? cols[tsIdx] : new Date().toISOString(),
      caller: callerIdx >= 0 && cols[callerIdx] ? cols[callerIdx] : 'unknown_caller',
      callee: calleeIdx >= 0 && cols[calleeIdx] ? cols[calleeIdx] : 'unknown_callee',
      durationSec: durIdx >= 0 && cols[durIdx] ? Math.max(0, Number(cols[durIdx]) || 0) : 0,
      cellId: cellIdx >= 0 && cols[cellIdx] ? cols[cellIdx] : 'UNSPECIFIED_CELL',
      direction: dirIdx >= 0 && cols[dirIdx] ? cols[dirIdx] : 'cdr_event',
      latitude: lat !== null && Number.isFinite(lat) ? lat : null,
      longitude: lng !== null && Number.isFinite(lng) ? lng : null,
    });
  }
  return { detectedFormat: 'csv', records };
}

export function importAndAnalyzeTelecomCdr(params: {
  actor: UserRecord;
  caseId?: string | null;
  phoneOrImsi: string;
  carrierName: string;
  legalAuthReference: string;
  purpose: string;
  filename: string;
  rawContent: string;
  format?: 'auto' | 'csv' | 'json';
}) {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('Missing create_investigation permission.');
  }
  if (!params.legalAuthReference.trim() || !params.purpose.trim()) {
    throw new Error('Legal Authorization Reference and purpose are mandatory.');
  }
  const policy = validateTelecomRequestPolicy({
    purpose: params.purpose,
    phoneOrImsi: params.phoneOrImsi,
    carrierName: params.carrierName,
  });
  if (!policy.allowed) {
    throw new Error(policy.reason);
  }

  const db = getDb();
  const orgId = params.actor.organization_id || 'org-default-enterprise';
  let deptId = params.actor.department_id ?? null;

  if (params.caseId?.trim()) {
    const caseRow = db
      .prepare('SELECT id, organization_id, department_id, restricted, shared_departments_json, account_category FROM investigation_cases WHERE id = ?')
      .get(params.caseId.trim()) as
      | {
          id: string;
          organization_id: string;
          department_id: string | null;
          restricted: number;
          shared_departments_json: string | null;
          account_category: string;
        }
      | undefined;
    if (!caseRow) throw new Error('Linked investigation case not found.');
    const access = canAccessTenantResource(params.actor, caseRow);
    if (!access.allowed) throw new Error(access.reason || 'Access denied.');
    deptId = deptId ?? caseRow.department_id ?? null;

    const authRows = db
      .prepare('SELECT approval_status, expiry_date FROM investigation_authorizations WHERE case_id = ? ORDER BY created_at DESC')
      .all(caseRow.id) as Array<{ approval_status: string; expiry_date: string }>;
    if (authRows.length > 0) {
      const hasValidAuth = authRows.some(
        (a) => a.approval_status === 'approved' && Date.parse(a.expiry_date) > Date.now()
      );
      if (!hasValidAuth) {
        throw new Error('Case authorization is revoked, rejected, or expired; offline CDR import blocked.');
      }
    }
  }

  const parsed = parseTelecomCdrContent(params.rawContent, params.format || 'auto');
  const sorted = [...parsed.records].sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  const correspondentMap = new Map<
    string,
    { party: string; count: number; totalDurationSec: number; firstSeen: string; lastSeen: string }
  >();
  const cellSiteMap = new Map<
    string,
    { cellId: string; count: number; latitude: number | null; longitude: number | null }
  >();

  let totalDurationSec = 0;
  for (const r of sorted) {
    totalDurationSec += r.durationSec;
    const otherParty = r.caller === params.phoneOrImsi.trim() ? r.callee : r.caller;
    const cur = correspondentMap.get(otherParty) || {
      party: otherParty,
      count: 0,
      totalDurationSec: 0,
      firstSeen: r.timestamp,
      lastSeen: r.timestamp,
    };
    cur.count += 1;
    cur.totalDurationSec += r.durationSec;
    if (r.timestamp < cur.firstSeen) cur.firstSeen = r.timestamp;
    if (r.timestamp > cur.lastSeen) cur.lastSeen = r.timestamp;
    correspondentMap.set(otherParty, cur);

    const cell = cellSiteMap.get(r.cellId) || {
      cellId: r.cellId,
      count: 0,
      latitude: r.latitude,
      longitude: r.longitude,
    };
    cell.count += 1;
    if (cell.latitude === null && r.latitude !== null) cell.latitude = r.latitude;
    if (cell.longitude === null && r.longitude !== null) cell.longitude = r.longitude;
    cellSiteMap.set(r.cellId, cell);
  }

  const correspondents = Array.from(correspondentMap.values()).sort((a, b) => b.count - a.count);
  const cellSites = Array.from(cellSiteMap.values()).sort((a, b) => b.count - a.count);
  const contentSha256 = crypto.createHash('sha256').update(params.rawContent, 'utf8').digest('hex');

  const id = `tel-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const timeline = sorted.slice(0, 120).map((r) => ({
    timestamp: r.timestamp,
    actor: r.caller,
    action: r.direction.toUpperCase(),
    detail: `${r.caller} -> ${r.callee} (${r.durationSec}s) via cell ${r.cellId}`,
  }));

  db.prepare(`
    INSERT INTO telecom_cases (
      id, organization_id, department_id, case_id, phone_number_or_imsi, carrier_name,
      request_type, legal_auth_reference, purpose, approval_status, supervisor_email,
      provider_id, is_synthetic_fixture, imported_records_json, timeline_json,
      evidence_sha256, status_banner, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'cell_site_record_import', ?, ?, 'approved', ?, NULL, 0, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    orgId,
    deptId,
    params.caseId?.trim() || null,
    params.phoneOrImsi.trim(),
    params.carrierName.trim(),
    params.legalAuthReference.trim(),
    params.purpose.trim(),
    params.actor.email,
    JSON.stringify(sorted),
    JSON.stringify(timeline),
    contentSha256,
    `OFFLINE CDR ANALYSIS COMPLETE (${parsed.detectedFormat.toUpperCase()}) — ${sorted.length} records parsed locally. External live carrier gateway remains unconfigured unless explicitly added.`,
    params.actor.email,
    now,
    now
  );

  // Persist into unified investigation_evidence & timeline if linked to a case
  if (params.caseId?.trim()) {
    const evidId = `evid-${crypto.randomUUID().slice(0, 12)}`;
    const fileSize = Buffer.byteLength(params.rawContent, 'utf8');
    db.prepare(`
      INSERT INTO investigation_evidence (
        id, organization_id, department_id, case_id, parent_evidence_id,
        source, collector, collected_at, original_filename, mime_type,
        file_size, sha256_hash, storage_location, content_text, metadata_json,
        verification_status, integrity_last_checked_at, integrity_status, created_at
      ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'sqlite:investigation_evidence', ?, ?, 'unverified', ?, 'valid', ?)
    `).run(
      evidId,
      orgId,
      deptId,
      params.caseId.trim(),
      `telecom_cdr_import:${params.carrierName.trim()}`,
      params.actor.email,
      now,
      params.filename.trim(),
      parsed.detectedFormat === 'json' ? 'application/json' : 'text/csv',
      fileSize,
      contentSha256,
      params.rawContent,
      JSON.stringify({ telecomCaseId: id, recordCount: sorted.length, cellSiteCount: cellSites.length }),
      now,
      now
    );

    logEvidenceAccess({
      organizationId: orgId,
      departmentId: deptId,
      caseId: params.caseId.trim(),
      evidenceId: evidId,
      evidenceKind: 'telecom_record',
      actorEmail: params.actor.email,
      action: 'COLLECT',
      reason: `Imported offline ${parsed.detectedFormat.toUpperCase()} CDR/cell-site file "${params.filename}" (${sorted.length} records, SHA-256 ${contentSha256})`,
    });

    const tlStmt = db.prepare(`
      INSERT INTO investigation_timelines (
        id, organization_id, department_id, case_id, event_timestamp, event_type,
        title, description, source_ref, evidence_id, latitude, longitude,
        confidence_tier, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, 'telecom_event', ?, ?, ?, ?, ?, ?, 'sourced_fact', ?, ?)
    `);
    for (const r of sorted.slice(0, 25)) {
      tlStmt.run(
        `tl-${crypto.randomUUID().slice(0, 12)}`,
        orgId,
        deptId,
        params.caseId.trim(),
        r.timestamp,
        `CDR: ${r.caller} -> ${r.callee}`,
        `Duration ${r.durationSec}s · Cell ${r.cellId} · Type ${r.direction}`,
        id,
        evidId,
        r.latitude,
        r.longitude,
        params.actor.email,
        now
      );
    }
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: orgId,
    departmentId: deptId,
    action: 'TELECOM_CDR_OFFLINE_ANALYZED',
    resourceType: 'telecom_case',
    resourceId: id,
    details: { recordCount: sorted.length, correspondents: correspondents.length, cellSites: cellSites.length },
  });

  const telecomCase = db.prepare('SELECT * FROM telecom_cases WHERE id = ?').get(id) as TelecomCaseRecord;
  return {
    telecomCase,
    analysis: {
      detectedFormat: parsed.detectedFormat,
      totalRecords: sorted.length,
      totalDurationSec,
      correspondents,
      cellSites,
      timeline: sorted,
      sha256: contentSha256,
    },
  };
}

