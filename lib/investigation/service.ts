import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  canAccessTenantResource,
  hasPermission,
  isPlatformSuperAdmin,
  logEvidenceAccess,
} from '@/lib/tenant/rbac';
import type {
  EvidenceAccessLogRecord,
  GeoConsentSessionRecord,
  InvestigationAuthorizationRecord,
  InvestigationCaseRecord,
  InvestigationEvidenceRecord,
  InvestigationFindingRecord,
  InvestigationNoteRecord,
  InvestigationReportRecord,
  InvestigationTimelineRecord,
  Severity,
  SyncEventRecord,
  TelecomCaseRecord,
  UserRecord,
} from '@/lib/types';

function sha256Text(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function assertCaseAccess(
  actor: UserRecord,
  caseId: string
): InvestigationCaseRecord {
  const db = getDb();
  const caseRow = db
    .prepare('SELECT * FROM investigation_cases WHERE id = ?')
    .get(caseId) as InvestigationCaseRecord | undefined;
  if (!caseRow) {
    throw new Error('NOT_FOUND:Investigation case not found.');
  }
  const access = canAccessTenantResource(actor, caseRow);
  if (!access.allowed) {
    throw new Error(`FORBIDDEN:${access.reason || 'Access denied to investigation case.'}`);
  }
  return caseRow;
}

export function refreshAndGetCaseAuthorizations(
  caseId: string
): {
  authorizations: InvestigationAuthorizationRecord[];
  activeAuthorization: InvestigationAuthorizationRecord | null;
} {
  const db = getDb();
  const nowIso = new Date().toISOString();
  const nowMs = Date.now();
  const rows = db
    .prepare(
      'SELECT * FROM investigation_authorizations WHERE case_id = ? ORDER BY created_at DESC'
    )
    .all(caseId) as InvestigationAuthorizationRecord[];

  const normalized: InvestigationAuthorizationRecord[] = [];
  for (const row of rows) {
    if (
      row.approval_status === 'approved' &&
      Number.isFinite(Date.parse(row.expiry_date)) &&
      Date.parse(row.expiry_date) <= nowMs
    ) {
      db.prepare(
        `UPDATE investigation_authorizations
         SET approval_status = 'expired', updated_at = ?
         WHERE id = ? AND approval_status = 'approved'`
      ).run(nowIso, row.id);
      normalized.push({ ...row, approval_status: 'expired', updated_at: nowIso });
    } else {
      normalized.push(row);
    }
  }

  const activeAuthorization =
    normalized.find(
      (a) =>
        a.approval_status === 'approved' &&
        Date.parse(a.start_date) <= nowMs + 60_000 &&
        Date.parse(a.expiry_date) > nowMs
    ) || null;

  return { authorizations: normalized, activeAuthorization };
}

export function assertCaseAuthorizationForSensitiveAction(
  caseRow: InvestigationCaseRecord,
  requiredActivity?: string
): { authorized: boolean; activeAuthorization: InvestigationAuthorizationRecord | null } {
  const { authorizations, activeAuthorization } = refreshAndGetCaseAuthorizations(caseRow.id);

  // If any authorizations exist for this case, enforce active non-revoked/non-expired authorization
  if (authorizations.length > 0 && !activeAuthorization) {
    const latest = authorizations[0];
    throw new Error(
      `FORBIDDEN:Case authorization is "${latest.approval_status}" (${latest.authorization_reference}). Sensitive collection, derived analysis, and sync remain blocked until an active approved authorization is valid.`
    );
  }

  // Government and restricted cases require an approved authorization record once governed
  if (
    (caseRow.account_category === 'government' || caseRow.restricted === 1) &&
    !activeAuthorization
  ) {
    throw new Error(
      'FORBIDDEN:Government and restricted cases require an approved, non-expired Investigation Authorization before registering sensitive evidence or syncing offline operations.'
    );
  }

  if (activeAuthorization && requiredActivity) {
    try {
      const permitted = JSON.parse(activeAuthorization.permitted_activities_json || '[]') as string[];
      if (
        permitted.length > 0 &&
        !permitted.includes('*') &&
        !permitted.includes('all') &&
        !permitted.includes(requiredActivity)
      ) {
        throw new Error(
          `FORBIDDEN:Activity "${requiredActivity}" is outside the permitted scope of authorization ${activeAuthorization.authorization_reference}.`
        );
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('FORBIDDEN:')) throw err;
    }
  }

  return { authorized: true, activeAuthorization };
}

export function getCaseWorkspaceBundle(actor: UserRecord, caseId: string) {
  const db = getDb();
  const caseRow = assertCaseAccess(actor, caseId);
  const { authorizations, activeAuthorization } = refreshAndGetCaseAuthorizations(caseRow.id);

  const evidence = db
    .prepare(
      'SELECT * FROM investigation_evidence WHERE case_id = ? ORDER BY created_at DESC'
    )
    .all(caseRow.id) as InvestigationEvidenceRecord[];

  const timelines = db
    .prepare(
      'SELECT * FROM investigation_timelines WHERE case_id = ? ORDER BY event_timestamp ASC, created_at ASC'
    )
    .all(caseRow.id) as InvestigationTimelineRecord[];

  const notes = db
    .prepare(
      'SELECT * FROM investigation_notes WHERE case_id = ? ORDER BY updated_at DESC'
    )
    .all(caseRow.id) as InvestigationNoteRecord[];

  const findings = db
    .prepare(
      'SELECT * FROM investigation_findings WHERE case_id = ? ORDER BY created_at DESC'
    )
    .all(caseRow.id) as InvestigationFindingRecord[];

  const reports = db
    .prepare(
      'SELECT * FROM investigation_reports WHERE case_id = ? ORDER BY created_at DESC'
    )
    .all(caseRow.id) as InvestigationReportRecord[];

  const entities = db
    .prepare(
      'SELECT * FROM intelligence_entities WHERE case_id = ? ORDER BY created_at DESC'
    )
    .all(caseRow.id) as Array<Record<string, unknown>>;

  const relationships = db
    .prepare(
      'SELECT * FROM intelligence_relationships WHERE case_id = ? ORDER BY created_at DESC'
    )
    .all(caseRow.id) as Array<Record<string, unknown>>;

  const custodyLogs = db
    .prepare(
      'SELECT * FROM evidence_access_logs WHERE case_id = ? ORDER BY created_at DESC LIMIT 120'
    )
    .all(caseRow.id) as EvidenceAccessLogRecord[];

  const syncEvents = db
    .prepare(
      'SELECT * FROM sync_events WHERE case_id = ? ORDER BY server_receipt_timestamp DESC LIMIT 60'
    )
    .all(caseRow.id) as SyncEventRecord[];

  const telecomCases = db
    .prepare(
      'SELECT * FROM telecom_cases WHERE case_id = ? ORDER BY updated_at DESC'
    )
    .all(caseRow.id) as TelecomCaseRecord[];

  const geoSessions = db
    .prepare(
      'SELECT * FROM geo_consent_sessions WHERE case_id = ? ORDER BY created_at DESC'
    )
    .all(caseRow.id) as GeoConsentSessionRecord[];

  return {
    case: caseRow,
    authorizations,
    activeAuthorization,
    evidence,
    timelines,
    notes,
    findings,
    reports,
    entities,
    relationships,
    custodyLogs,
    syncEvents,
    telecomCases,
    geoSessions,
  };
}

export function createAuthorizationRecord(params: {
  actor: UserRecord;
  caseId: string;
  purpose: string;
  legalBasis: string;
  authorizationReference: string;
  authorizedOrganization: string;
  responsibleDepartment?: string;
  assignedInvestigator: string;
  approvingAuthority?: string;
  scope: string;
  authorizedDataSources?: string[];
  permittedActivities?: string[];
  startDate: string;
  expiryDate: string;
  restrictions?: string;
  supportingDocumentRef?: string;
}): InvestigationAuthorizationRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN:Missing create_investigation permission.');
  }
  const caseRow = assertCaseAccess(params.actor, params.caseId);

  const startMs = Date.parse(params.startDate);
  const expiryMs = Date.parse(params.expiryDate);
  if (!Number.isFinite(startMs) || !Number.isFinite(expiryMs) || expiryMs <= startMs) {
    throw new Error('BAD_REQUEST:Authorization expiryDate must be a valid ISO timestamp strictly after startDate.');
  }

  const db = getDb();
  const id = `auth-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO investigation_authorizations (
      id, organization_id, department_id, case_id, purpose, legal_basis,
      authorization_reference, authorized_organization, responsible_department,
      assigned_investigator, approving_authority, scope,
      authorized_data_sources_json, permitted_activities_json,
      start_date, expiry_date, approval_status, restrictions, supporting_document_ref,
      decided_by, decided_at, decision_reason, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL, '', ?, ?, ?)
  `).run(
    id,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    params.purpose.trim(),
    params.legalBasis.trim(),
    params.authorizationReference.trim(),
    params.authorizedOrganization.trim(),
    params.responsibleDepartment?.trim() || caseRow.department_id || '',
    params.assignedInvestigator.trim(),
    params.approvingAuthority?.trim() || caseRow.supervisor_email || '',
    params.scope.trim(),
    JSON.stringify(params.authorizedDataSources || ['case_evidence']),
    JSON.stringify(params.permittedActivities || ['evidence_collection', 'offline_analysis', 'report_export', 'offline_sync']),
    new Date(startMs).toISOString(),
    new Date(expiryMs).toISOString(),
    params.restrictions?.trim() || '',
    params.supportingDocumentRef?.trim() || '',
    params.actor.email,
    now,
    now
  );

  db.prepare(`
    INSERT INTO investigation_timelines (
      id, organization_id, department_id, case_id, event_timestamp, event_type,
      title, description, source_ref, evidence_id, latitude, longitude,
      confidence_tier, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, 'authorization', ?, ?, ?, NULL, NULL, NULL, 'sourced_fact', ?, ?)
  `).run(
    `tl-${crypto.randomUUID().slice(0, 12)}`,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    now,
    `Authorization Requested: ${params.authorizationReference}`,
    `Legal basis: ${params.legalBasis}. Scope: ${params.scope}. Assigned investigator: ${params.assignedInvestigator}. Status: pending.`,
    id,
    params.actor.email,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: caseRow.organization_id,
    departmentId: caseRow.department_id,
    action: 'INVESTIGATION_AUTHORIZATION_CREATED',
    resourceType: 'investigation_authorization',
    resourceId: id,
    details: { caseId: caseRow.id, authorizationReference: params.authorizationReference },
  });

  return db
    .prepare('SELECT * FROM investigation_authorizations WHERE id = ?')
    .get(id) as InvestigationAuthorizationRecord;
}

export function decideAuthorizationRecord(params: {
  actor: UserRecord;
  authorizationId: string;
  decision: 'approved' | 'rejected' | 'revoked' | 'suspended';
  reason: string;
}): InvestigationAuthorizationRecord {
  if (!hasPermission(params.actor, 'approve_operation')) {
    throw new Error('FORBIDDEN:Supervisor approval requires approve_operation permission.');
  }
  const db = getDb();
  const authRow = db
    .prepare('SELECT * FROM investigation_authorizations WHERE id = ?')
    .get(params.authorizationId) as InvestigationAuthorizationRecord | undefined;
  if (!authRow) {
    throw new Error('NOT_FOUND:Authorization record not found.');
  }

  const caseRow = assertCaseAccess(params.actor, authRow.case_id);

  // Enforce separation of duties for non-personal cases
  if (
    params.decision === 'approved' &&
    caseRow.account_category !== 'personal' &&
    authRow.created_by.toLowerCase() === params.actor.email.toLowerCase()
  ) {
    throw new Error(
      'FORBIDDEN:Self-approval denied: separation of duties requires a different authorized supervisor to approve this investigation authorization.'
    );
  }

  const now = new Date().toISOString();
  db.prepare(`
    UPDATE investigation_authorizations
    SET approval_status = ?, decided_by = ?, decided_at = ?, decision_reason = ?, updated_at = ?
    WHERE id = ?
  `).run(params.decision, params.actor.email, now, params.reason.trim(), now, authRow.id);

  db.prepare(`
    INSERT INTO investigation_timelines (
      id, organization_id, department_id, case_id, event_timestamp, event_type,
      title, description, source_ref, evidence_id, latitude, longitude,
      confidence_tier, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, 'authorization', ?, ?, ?, NULL, NULL, NULL, 'sourced_fact', ?, ?)
  `).run(
    `tl-${crypto.randomUUID().slice(0, 12)}`,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    now,
    `Authorization ${params.decision.toUpperCase()}: ${authRow.authorization_reference}`,
    `Decision by ${params.actor.email}: ${params.reason.trim()}`,
    authRow.id,
    params.actor.email,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: caseRow.organization_id,
    departmentId: caseRow.department_id,
    action: `INVESTIGATION_AUTHORIZATION_${params.decision.toUpperCase()}`,
    resourceType: 'investigation_authorization',
    resourceId: authRow.id,
    details: { caseId: caseRow.id, decision: params.decision, reason: params.reason },
  });

  return db
    .prepare('SELECT * FROM investigation_authorizations WHERE id = ?')
    .get(authRow.id) as InvestigationAuthorizationRecord;
}

export function registerCaseEvidence(params: {
  actor: UserRecord;
  caseId: string;
  source: string;
  originalFilename: string;
  mimeType?: string;
  contentText: string;
  metadata?: Record<string, unknown>;
  collectedAt?: string;
  parentEvidenceId?: string | null;
  requireActiveAuthorization?: boolean;
}): {
  evidence: InvestigationEvidenceRecord;
  custodyLog: EvidenceAccessLogRecord;
} {
  if (!hasPermission(params.actor, 'create_investigation') && !hasPermission(params.actor, 'access_evidence')) {
    throw new Error('FORBIDDEN:Missing create_investigation or access_evidence permission.');
  }

  const caseRow = assertCaseAccess(params.actor, params.caseId);
  assertCaseAuthorizationForSensitiveAction(caseRow, 'evidence_collection');
  if (params.requireActiveAuthorization) {
    const { activeAuthorization } = refreshAndGetCaseAuthorizations(caseRow.id);
    if (!activeAuthorization) {
      throw new Error('FORBIDDEN:Explicit active investigation authorization is required for this upload.');
    }
  }

  const db = getDb();
  if (params.parentEvidenceId) {
    const parent = db
      .prepare('SELECT id, sha256_hash, content_text FROM investigation_evidence WHERE id = ? AND case_id = ?')
      .get(params.parentEvidenceId, caseRow.id) as
      | { id: string; sha256_hash: string; content_text: string }
      | undefined;
    if (!parent) {
      throw new Error('NOT_FOUND:Parent evidence artifact not found inside this case.');
    }
    if (sha256Text(parent.content_text) !== parent.sha256_hash) {
      throw new Error('FORBIDDEN:Parent evidence hash mismatch detected — refusing to derive untrusted artifact.');
    }
  }

  const id = `evid-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const collectedAt = params.collectedAt?.trim() || now;
  const sha256Hash = sha256Text(params.contentText);
  const fileSize = Buffer.byteLength(params.contentText, 'utf8');

  db.prepare(`
    INSERT INTO investigation_evidence (
      id, organization_id, department_id, case_id, parent_evidence_id,
      source, collector, collected_at, original_filename, mime_type,
      file_size, sha256_hash, storage_location, content_text, metadata_json,
      verification_status, integrity_last_checked_at, integrity_status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sqlite:investigation_evidence', ?, ?, 'unverified', ?, 'valid', ?)
  `).run(
    id,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    params.parentEvidenceId ?? null,
    params.source.trim(),
    params.actor.email,
    collectedAt,
    params.originalFilename.trim(),
    params.mimeType?.trim() || 'text/plain',
    fileSize,
    sha256Hash,
    params.contentText,
    JSON.stringify(params.metadata || {}),
    now,
    now
  );

  // Append evidence ID to case
  const existingIds = JSON.parse(caseRow.evidence_ids_json || '[]') as string[];
  existingIds.push(id);
  db.prepare('UPDATE investigation_cases SET evidence_ids_json = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(existingIds),
    now,
    caseRow.id
  );

  const custodyLog = logEvidenceAccess({
    organizationId: caseRow.organization_id,
    departmentId: caseRow.department_id,
    caseId: caseRow.id,
    evidenceId: id,
    evidenceKind: 'investigation_evidence',
    actorEmail: params.actor.email,
    action: 'COLLECT',
    reason: params.parentEvidenceId
      ? `Derived artifact "${params.originalFilename}" from parent ${params.parentEvidenceId} (SHA-256 ${sha256Hash})`
      : `Collected "${params.originalFilename}" from ${params.source} (SHA-256 ${sha256Hash})`,
  });

  db.prepare(`
    INSERT INTO investigation_timelines (
      id, organization_id, department_id, case_id, event_timestamp, event_type,
      title, description, source_ref, evidence_id, latitude, longitude,
      confidence_tier, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, 'evidence_collected', ?, ?, ?, ?, NULL, NULL, 'sourced_fact', ?, ?)
  `).run(
    `tl-${crypto.randomUUID().slice(0, 12)}`,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    collectedAt,
    params.parentEvidenceId ? `Derived Artifact: ${params.originalFilename}` : `Evidence Collected: ${params.originalFilename}`,
    `Source: ${params.source} · Size: ${fileSize} bytes · SHA-256: ${sha256Hash}`,
    id,
    id,
    params.actor.email,
    now
  );

  const evidence = db
    .prepare('SELECT * FROM investigation_evidence WHERE id = ?')
    .get(id) as InvestigationEvidenceRecord;

  return { evidence, custodyLog };
}

export function verifyCaseEvidenceIntegrity(params: {
  actor: UserRecord;
  evidenceId: string;
  expectedSha256?: string;
  markVerified?: boolean;
  reason?: string;
}): {
  evidence: InvestigationEvidenceRecord;
  computedSha256: string;
  integrityMatch: boolean;
  custodyLog: EvidenceAccessLogRecord;
} {
  if (!hasPermission(params.actor, 'access_evidence')) {
    throw new Error('FORBIDDEN:Missing access_evidence permission.');
  }
  const db = getDb();
  const row = db
    .prepare('SELECT * FROM investigation_evidence WHERE id = ?')
    .get(params.evidenceId) as InvestigationEvidenceRecord | undefined;
  if (!row) {
    throw new Error('NOT_FOUND:Evidence artifact not found.');
  }
  const caseRow = assertCaseAccess(params.actor, row.case_id);

  const computedSha256 = sha256Text(row.content_text);
  const matchesStored = computedSha256 === row.sha256_hash;
  const matchesExpected = params.expectedSha256
    ? computedSha256.toLowerCase() === params.expectedSha256.trim().toLowerCase()
    : true;
  const integrityMatch = matchesStored && matchesExpected;
  const now = new Date().toISOString();

  const nextIntegrityStatus: 'valid' | 'mismatch' = integrityMatch ? 'valid' : 'mismatch';
  const nextVerificationStatus: InvestigationEvidenceRecord['verification_status'] = !integrityMatch
    ? 'mismatch'
    : params.markVerified
      ? 'verified'
      : row.verification_status === 'mismatch'
        ? 'unverified'
        : row.verification_status;

  db.prepare(`
    UPDATE investigation_evidence
    SET integrity_status = ?, verification_status = ?, integrity_last_checked_at = ?
    WHERE id = ?
  `).run(nextIntegrityStatus, nextVerificationStatus, now, row.id);

  const custodyLog = logEvidenceAccess({
    organizationId: caseRow.organization_id,
    departmentId: caseRow.department_id,
    caseId: caseRow.id,
    evidenceId: row.id,
    evidenceKind: 'investigation_evidence',
    actorEmail: params.actor.email,
    action: integrityMatch ? 'VERIFY' : 'HASH_MISMATCH',
    reason: integrityMatch
      ? params.reason?.trim() || `SHA-256 verified cleanly (${computedSha256})`
      : `INTEGRITY MISMATCH: Stored ${row.sha256_hash} vs Computed ${computedSha256}${
          params.expectedSha256 ? ` vs Expected ${params.expectedSha256}` : ''
        }`,
  });

  if (!integrityMatch) {
    db.prepare(`
      INSERT INTO investigation_timelines (
        id, organization_id, department_id, case_id, event_timestamp, event_type,
        title, description, source_ref, evidence_id, latitude, longitude,
        confidence_tier, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, 'analysis', ?, ?, ?, ?, NULL, NULL, 'sourced_fact', ?, ?)
    `).run(
      `tl-${crypto.randomUUID().slice(0, 12)}`,
      caseRow.organization_id,
      caseRow.department_id,
      caseRow.id,
      now,
      `Evidence Integrity Mismatch: ${row.original_filename}`,
      `Detected hash discrepancy on ${row.id}. Stored ${row.sha256_hash} != Computed ${computedSha256}.`,
      custodyLog.id,
      row.id,
      params.actor.email,
      now
    );
  }

  const evidence = db
    .prepare('SELECT * FROM investigation_evidence WHERE id = ?')
    .get(row.id) as InvestigationEvidenceRecord;

  return { evidence, computedSha256, integrityMatch, custodyLog };
}

export function recordEvidenceCustodyAction(params: {
  actor: UserRecord;
  evidenceId: string;
  action: 'VIEW' | 'DOWNLOAD' | 'TRANSFER' | 'ANALYZE' | 'SHARE';
  reason: string;
  recipientEmail?: string;
}): { evidence: InvestigationEvidenceRecord; custodyLog: EvidenceAccessLogRecord } {
  if (!hasPermission(params.actor, 'access_evidence')) {
    throw new Error('FORBIDDEN:Missing access_evidence permission.');
  }
  const db = getDb();
  const row = db
    .prepare('SELECT * FROM investigation_evidence WHERE id = ?')
    .get(params.evidenceId) as InvestigationEvidenceRecord | undefined;
  if (!row) {
    throw new Error('NOT_FOUND:Evidence artifact not found.');
  }
  const caseRow = assertCaseAccess(params.actor, row.case_id);

  const detailReason =
    params.action === 'TRANSFER' && params.recipientEmail?.trim()
      ? `Custody transfer to ${params.recipientEmail.trim()}: ${params.reason.trim()}`
      : params.reason.trim();

  const custodyLog = logEvidenceAccess({
    organizationId: caseRow.organization_id,
    departmentId: caseRow.department_id,
    caseId: caseRow.id,
    evidenceId: row.id,
    evidenceKind: 'investigation_evidence',
    actorEmail: params.actor.email,
    action: params.action,
    reason: detailReason,
  });

  if (params.action === 'TRANSFER') {
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO investigation_timelines (
        id, organization_id, department_id, case_id, event_timestamp, event_type,
        title, description, source_ref, evidence_id, latitude, longitude,
        confidence_tier, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, 'decision', ?, ?, ?, ?, NULL, NULL, 'sourced_fact', ?, ?)
    `).run(
      `tl-${crypto.randomUUID().slice(0, 12)}`,
      caseRow.organization_id,
      caseRow.department_id,
      caseRow.id,
      now,
      `Evidence Custody Transfer: ${row.original_filename}`,
      detailReason,
      custodyLog.id,
      row.id,
      params.actor.email,
      now
    );
  }

  return { evidence: row, custodyLog };
}

export function addTimelineEvent(params: {
  actor: UserRecord;
  caseId: string;
  eventTimestamp: string;
  eventType: InvestigationTimelineRecord['event_type'];
  title: string;
  description: string;
  sourceRef?: string;
  evidenceId?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  confidenceTier?: InvestigationTimelineRecord['confidence_tier'];
}): InvestigationTimelineRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN:Missing create_investigation permission.');
  }
  const caseRow = assertCaseAccess(params.actor, params.caseId);
  const db = getDb();
  const id = `tl-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO investigation_timelines (
      id, organization_id, department_id, case_id, event_timestamp, event_type,
      title, description, source_ref, evidence_id, latitude, longitude,
      confidence_tier, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    params.eventTimestamp.trim() || now,
    params.eventType,
    params.title.trim(),
    params.description.trim(),
    params.sourceRef?.trim() || '',
    params.evidenceId ?? null,
    params.latitude ?? null,
    params.longitude ?? null,
    params.confidenceTier || 'analyst_assessment',
    params.actor.email,
    now
  );

  return db.prepare('SELECT * FROM investigation_timelines WHERE id = ?').get(id) as InvestigationTimelineRecord;
}

export function addInvestigationNote(params: {
  actor: UserRecord;
  caseId: string;
  noteType: InvestigationNoteRecord['note_type'];
  title: string;
  content: string;
  confidenceTier?: InvestigationNoteRecord['confidence_tier'];
}): InvestigationNoteRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN:Missing create_investigation permission.');
  }
  const caseRow = assertCaseAccess(params.actor, params.caseId);
  const db = getDb();
  const id = `note-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO investigation_notes (
      id, organization_id, department_id, case_id, note_type, title, content,
      confidence_tier, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    params.noteType,
    params.title.trim(),
    params.content.trim(),
    params.confidenceTier || (params.noteType === 'hypothesis' ? 'ai_hypothesis' : 'analyst_assessment'),
    params.actor.email,
    now,
    now
  );

  return db.prepare('SELECT * FROM investigation_notes WHERE id = ?').get(id) as InvestigationNoteRecord;
}

export function addManualEntityAndRelationship(params: {
  actor: UserRecord;
  caseId: string;
  entityType: string;
  entityValue: string;
  confidenceTier: 'sourced_fact' | 'inferred_relationship' | 'unverified_hypothesis';
  attributes?: Record<string, unknown>;
  linkToEntityId?: string;
  relationType?: string;
  evidenceRef?: string;
}) {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN:Missing create_investigation permission.');
  }
  const caseRow = assertCaseAccess(params.actor, params.caseId);
  const db = getDb();
  const id = `ent-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO intelligence_entities (
      id, organization_id, department_id, case_id, run_id, entity_type, entity_value,
      confidence_tier, source_engine, attributes_json, created_at
    ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, 'human_analyst', ?, ?)
  `).run(
    id,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    params.entityType.trim(),
    params.entityValue.trim(),
    params.confidenceTier,
    JSON.stringify(params.attributes || {}),
    now
  );

  let relationship: Record<string, unknown> | null = null;
  if (params.linkToEntityId?.trim() && params.relationType?.trim()) {
    const relId = `rel-${crypto.randomUUID().slice(0, 12)}`;
    db.prepare(`
      INSERT INTO intelligence_relationships (
        id, organization_id, department_id, case_id, source_entity_id, target_entity_id,
        relation_type, confidence_tier, evidence_ref, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      relId,
      caseRow.organization_id,
      caseRow.department_id,
      caseRow.id,
      id,
      params.linkToEntityId.trim(),
      params.relationType.trim(),
      params.confidenceTier,
      params.evidenceRef?.trim() || null,
      now
    );
    relationship = db.prepare('SELECT * FROM intelligence_relationships WHERE id = ?').get(relId) as Record<string, unknown>;
  }

  const entity = db.prepare('SELECT * FROM intelligence_entities WHERE id = ?').get(id) as Record<string, unknown>;
  return { entity, relationship };
}

export function createInvestigationFinding(params: {
  actor: UserRecord;
  caseId: string;
  title: string;
  severity: Severity;
  category: string;
  confidenceTier: InvestigationFindingRecord['confidence_tier'];
  evidenceIds?: string[];
  summary: string;
  remediationOrAction?: string;
}): InvestigationFindingRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN:Missing create_investigation permission.');
  }
  const caseRow = assertCaseAccess(params.actor, params.caseId);
  const db = getDb();
  const id = `ifnd-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO investigation_findings (
      id, organization_id, department_id, case_id, title, severity, category,
      confidence_tier, verification_status, verified_by, verified_at,
      evidence_ids_json, summary, remediation_or_action, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    caseRow.organization_id,
    caseRow.department_id,
    caseRow.id,
    params.title.trim(),
    params.severity,
    params.category.trim() || 'general_investigation',
    params.confidenceTier,
    JSON.stringify(params.evidenceIds || []),
    params.summary.trim(),
    params.remediationOrAction?.trim() || '',
    params.actor.email,
    now,
    now
  );

  return db
    .prepare('SELECT * FROM investigation_findings WHERE id = ?')
    .get(id) as InvestigationFindingRecord;
}

export function verifyInvestigationFinding(params: {
  actor: UserRecord;
  findingId: string;
  decision: 'verified' | 'rejected';
  confidenceTier?: InvestigationFindingRecord['confidence_tier'];
}): InvestigationFindingRecord {
  if (!hasPermission(params.actor, 'approve_operation')) {
    throw new Error('FORBIDDEN:Human finding verification requires approve_operation permission.');
  }
  const db = getDb();
  const row = db
    .prepare('SELECT * FROM investigation_findings WHERE id = ?')
    .get(params.findingId) as InvestigationFindingRecord | undefined;
  if (!row) {
    throw new Error('NOT_FOUND:Investigation finding not found.');
  }
  assertCaseAccess(params.actor, row.case_id);

  const now = new Date().toISOString();
  const nextTier = params.confidenceTier || row.confidence_tier;
  db.prepare(`
    UPDATE investigation_findings
    SET verification_status = ?, confidence_tier = ?, verified_by = ?, verified_at = ?, updated_at = ?
    WHERE id = ?
  `).run(params.decision, nextTier, params.actor.email, now, now, row.id);

  return db
    .prepare('SELECT * FROM investigation_findings WHERE id = ?')
    .get(row.id) as InvestigationFindingRecord;
}

export function updateCaseWorkflow(params: {
  actor: UserRecord;
  caseId: string;
  status?: InvestigationCaseRecord['status'];
  supervisorEmail?: string | null;
  assignedUsers?: string[];
  summary?: string;
}): InvestigationCaseRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN:Missing create_investigation permission.');
  }
  const caseRow = assertCaseAccess(params.actor, params.caseId);
  if (
    (params.status === 'approved' || params.status === 'closed') &&
    !hasPermission(params.actor, 'approve_operation')
  ) {
    throw new Error('FORBIDDEN:Approving or closing an investigation case requires approve_operation permission.');
  }

  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(`
    UPDATE investigation_cases
    SET status = COALESCE(?, status),
        supervisor_email = CASE WHEN ? IS NOT NULL THEN ? ELSE supervisor_email END,
        assigned_users_json = CASE WHEN ? IS NOT NULL THEN ? ELSE assigned_users_json END,
        summary = COALESCE(?, summary),
        updated_at = ?
    WHERE id = ?
  `).run(
    params.status ?? null,
    params.supervisorEmail !== undefined ? params.supervisorEmail || '' : null,
    params.supervisorEmail !== undefined ? params.supervisorEmail : null,
    params.assignedUsers !== undefined ? JSON.stringify(params.assignedUsers) : null,
    params.assignedUsers !== undefined ? JSON.stringify(params.assignedUsers) : null,
    params.summary ?? null,
    now,
    caseRow.id
  );

  return db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(caseRow.id) as InvestigationCaseRecord;
}

export function generateManualInvestigationReport(params: {
  actor: UserRecord;
  caseId: string;
  title?: string;
  mode?: InvestigationReportRecord['mode'];
  methodology: string;
  dataSources: string[];
  limitations: string[];
}): { report: InvestigationReportRecord; custodyLog: EvidenceAccessLogRecord } {
  if (!hasPermission(params.actor, 'export_reports')) {
    throw new Error('FORBIDDEN:Missing export_reports permission.');
  }
  const bundle = getCaseWorkspaceBundle(params.actor, params.caseId);
  const c = bundle.case;
  const db = getDb();
  const reportId = `rep-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  const confirmedFacts = bundle.findings.filter((f) => f.confidence_tier === 'confirmed_fact');
  const analystAssessments = bundle.findings.filter((f) => f.confidence_tier === 'analyst_assessment');
  const unverifiedInfo = bundle.findings.filter((f) => f.confidence_tier === 'unverified_info');
  const aiHypotheses = bundle.findings.filter((f) => f.confidence_tier === 'ai_hypothesis');

  const authRefs = bundle.authorizations.map(
    (a) => `${a.authorization_reference} (${a.approval_status}, expires ${a.expiry_date})`
  );
  const evidenceIds = bundle.evidence.map((e) => e.id);

  const lines = [
    `# AWM FORMAL INVESTIGATION & LEGAL ACCOUNTABILITY REPORT`,
    `- **Report ID**: \`${reportId}\``,
    `- **Case Number**: \`${c.case_number}\` (\`${c.id}\`)`,
    `- **Title**: ${params.title?.trim() || c.title}`,
    `- **Classification**: ${c.classification_label}`,
    `- **Account Category / Org**: ${c.account_category.toUpperCase()} / \`${c.organization_id}\``,
    `- **Department**: \`${c.department_id || 'Organization-Wide'}\``,
    `- **Operation Mode**: ${(params.mode || 'human_manual').toUpperCase()} (AI Optional / Offline-First Capable)`,
    `- **Investigator / Author**: ${params.actor.email}`,
    `- **Lead Investigator**: ${c.lead_investigator}`,
    `- **Supervisor**: ${c.supervisor_email || 'Unassigned'}`,
    `- **Generated At (UTC)**: ${now}`,
    '',
    `## 1. Purpose & Legal Authorization Basis`,
    `- **Purpose**: ${c.purpose}`,
    `- **Case Legal Authorization Reference**: ${c.legal_auth_reference || 'None recorded on case header'}`,
    ...(authRefs.length > 0
      ? authRefs.map((ref) => `- **Formal Authorization Record**: ${ref}`)
      : ['- No separate authorization gate record attached to this case.']),
    '',
    `## 2. Investigation Methodology`,
    params.methodology.trim(),
    '',
    `## 3. Data Sources Inspected`,
    ...(params.dataSources.length > 0
      ? params.dataSources.map((s) => `- ${s}`)
      : ['- Case evidence repository, analyst notes, and chronological timeline records']),
    '',
    `## 4. Confirmed Facts (Evidence-Backed)`,
    ...(confirmedFacts.length > 0
      ? confirmedFacts.map(
          (f, idx) =>
            `${idx + 1}. **[${f.severity.toUpperCase()}] ${f.title}** (Status: \`${f.verification_status}\`${
              f.verified_by ? `, Verified by ${f.verified_by}` : ''
            }) — ${f.summary}`
        )
      : ['- No findings categorized strictly as confirmed facts yet.']),
    '',
    `## 5. Analyst Assessments`,
    ...(analystAssessments.length > 0
      ? analystAssessments.map(
          (f, idx) =>
            `${idx + 1}. **[${f.severity.toUpperCase()}] ${f.title}** (Status: \`${f.verification_status}\`) — ${f.summary}`
        )
      : ['- No analyst assessments recorded.']),
    '',
    `## 6. Unverified Information & AI Hypotheses (Strictly Separated)`,
    ...[...unverifiedInfo, ...aiHypotheses].map(
      (f, idx) =>
        `${idx + 1}. **[_${f.confidence_tier}_ | ${f.severity.toUpperCase()}] ${f.title}** (Status: \`${f.verification_status}\`) — ${f.summary}`
    ),
    ...([...unverifiedInfo, ...aiHypotheses].length === 0
      ? ['- No unverified leads or AI hypotheses recorded.']
      : []),
    '',
    `## 7. Chronological Case Timeline (${bundle.timelines.length} Events)`,
    ...(bundle.timelines.length > 0
      ? bundle.timelines.map(
          (t) =>
            `- \`${t.event_timestamp}\` [**${t.event_type}** | _${t.confidence_tier}_] **${t.title}** — ${t.description}`
        )
      : ['- No timeline entries recorded.']),
    '',
    `## 8. Evidence Inventory & SHA-256 Chain of Custody`,
    ...(bundle.evidence.length > 0
      ? bundle.evidence.map(
          (e) =>
            `- \`${e.id}\` | **${e.original_filename}** | Source: ${e.source} | Integrity: \`${e.integrity_status}\` | Verification: \`${e.verification_status}\` | SHA-256: \`${e.sha256_hash}\`${
              e.parent_evidence_id ? ` | Derived From: \`${e.parent_evidence_id}\`` : ''
            }`
        )
      : ['- No case evidence artifacts uploaded yet.']),
    '',
    `## 9. Immutable Evidence Access & Custody Trail`,
    ...(bundle.custodyLogs.length > 0
      ? bundle.custodyLogs
          .slice(0, 30)
          .map((l) => `- \`${l.created_at}\` **${l.action}** by ${l.actor_email} on \`${l.evidence_id}\` — ${l.reason}`)
      : ['- Custody log entries will appear upon first evidence action.']),
    '',
    `## 10. Scope Limitations & Explicit Unavailabilities`,
    ...(params.limitations.length > 0
      ? params.limitations.map((l) => `- ${l}`)
      : ['- Analysis limited strictly to authorized local evidence and documented sources.']),
    '',
  ];

  const bodyMarkdown = lines.join('\n');
  const integritySha256 = sha256Text(bodyMarkdown);
  const finalMarkdown = `${bodyMarkdown}\n---\n**Report SHA-256 Integrity Digest**: \`${integritySha256}\`\n`;

  db.prepare(`
    INSERT INTO investigation_reports (
      id, organization_id, department_id, case_id, title, mode, methodology,
      data_sources_json, evidence_ids_json, approval_refs_json, limitations_json,
      report_markdown, integrity_sha256, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    reportId,
    c.organization_id,
    c.department_id,
    c.id,
    params.title?.trim() || `${c.case_number} Investigation Report`,
    params.mode || 'human_manual',
    params.methodology.trim(),
    JSON.stringify(params.dataSources),
    JSON.stringify(evidenceIds),
    JSON.stringify(authRefs),
    JSON.stringify(params.limitations),
    finalMarkdown,
    integritySha256,
    params.actor.email,
    now
  );

  const custodyLog = logEvidenceAccess({
    organizationId: c.organization_id,
    departmentId: c.department_id,
    caseId: c.id,
    evidenceId: reportId,
    evidenceKind: 'case_report',
    actorEmail: params.actor.email,
    action: 'EXPORT',
    reason: `Generated formal ${params.mode || 'human_manual'} investigation report ${reportId} (SHA-256 ${integritySha256})`,
  });

  const report = db
    .prepare('SELECT * FROM investigation_reports WHERE id = ?')
    .get(reportId) as InvestigationReportRecord;

  return { report, custodyLog };
}

export function exportOfflineCaseBundle(actor: UserRecord, caseId: string) {
  if (!hasPermission(actor, 'export_reports')) {
    throw new Error('FORBIDDEN:Missing export_reports permission.');
  }
  const bundle = getCaseWorkspaceBundle(actor, caseId);
  const exportedAt = new Date().toISOString();
  const bundleId = `bnd-${crypto.randomUUID().slice(0, 12)}`;
  const payload = {
    bundleId,
    exportedAt,
    exportedBy: actor.email,
    organizationId: bundle.case.organization_id,
    departmentId: bundle.case.department_id,
    case: bundle.case,
    authorizations: bundle.authorizations,
    evidence: bundle.evidence,
    timelines: bundle.timelines,
    notes: bundle.notes,
    findings: bundle.findings,
    reports: bundle.reports,
    entities: bundle.entities,
    relationships: bundle.relationships,
  };
  const bundleSha256 = sha256Text(JSON.stringify(payload));

  logEvidenceAccess({
    organizationId: bundle.case.organization_id,
    departmentId: bundle.case.department_id,
    caseId: bundle.case.id,
    evidenceId: bundleId,
    evidenceKind: 'case_report',
    actorEmail: actor.email,
    action: 'EXPORT',
    reason: `Exported portable offline case bundle ${bundleId} (SHA-256 ${bundleSha256})`,
  });

  return {
    ...payload,
    bundleSha256,
  };
}

export interface OfflineSyncItemInput {
  eventId: string;
  recordType: 'note' | 'timeline' | 'evidence' | 'finding';
  originalTimestamp: string;
  localTimestamp: string;
  provenance: string;
  recordHash: string;
  payload: Record<string, unknown>;
}

export function ingestOfflineSyncBundle(params: {
  actor: UserRecord;
  bundleId: string;
  deviceId: string;
  caseId: string;
  items: OfflineSyncItemInput[];
}): {
  bundleId: string;
  serverReceiptTimestamp: string;
  accepted: number;
  duplicates: number;
  conflicts: number;
  rejectedRevoked: number;
  results: Array<{
    eventId: string;
    status: SyncEventRecord['sync_status'];
    reason: string;
    recordId?: string;
  }>;
} {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('FORBIDDEN:Missing create_investigation permission.');
  }
  const caseRow = assertCaseAccess(params.actor, params.caseId);
  const db = getDb();
  const serverReceipt = new Date().toISOString();

  // Check revocation/expiry prior to accepting offline sync items
  let revokedError: string | null = null;
  try {
    assertCaseAuthorizationForSensitiveAction(caseRow, 'offline_sync');
  } catch (err) {
    revokedError = err instanceof Error ? err.message.replace(/^FORBIDDEN:/, '') : 'Authorization revoked or expired.';
  }

  const results: Array<{
    eventId: string;
    status: SyncEventRecord['sync_status'];
    reason: string;
    recordId?: string;
  }> = [];

  let accepted = 0;
  let duplicates = 0;
  let conflicts = 0;
  let rejectedRevoked = 0;

  for (const item of params.items) {
    const existingSync = db
      .prepare('SELECT id, record_hash, sync_status FROM sync_events WHERE organization_id = ? AND event_id = ?')
      .get(caseRow.organization_id, item.eventId) as
      | { id: string; record_hash: string; sync_status: SyncEventRecord['sync_status'] }
      | undefined;

    if (existingSync) {
      if (existingSync.record_hash === item.recordHash) {
        duplicates++;
        results.push({
          eventId: item.eventId,
          status: 'duplicate',
          reason: 'Idempotent sync skip: identical event_id and record_hash already processed.',
        });
        continue;
      }
      conflicts++;
      results.push({
        eventId: item.eventId,
        status: 'conflict',
        reason: `Conflict: event_id "${item.eventId}" was previously synced with hash ${existingSync.record_hash}, incoming hash ${item.recordHash}. Preserved existing state for human conflict resolution.`,
      });
      continue;
    }

    const syncRowId = `sync-${crypto.randomUUID().slice(0, 12)}`;

    if (revokedError) {
      rejectedRevoked++;
      db.prepare(`
        INSERT INTO sync_events (
          id, organization_id, department_id, bundle_id, case_id, device_id, user_email,
          original_timestamp, local_timestamp, server_receipt_timestamp, event_id,
          record_type, record_hash, provenance, sync_status, conflict_reason, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'rejected_revoked', ?, ?)
      `).run(
        syncRowId,
        caseRow.organization_id,
        caseRow.department_id,
        params.bundleId,
        caseRow.id,
        params.deviceId,
        params.actor.email,
        item.originalTimestamp,
        item.localTimestamp,
        serverReceipt,
        item.eventId,
        item.recordType,
        item.recordHash,
        item.provenance,
        revokedError,
        JSON.stringify(item.payload)
      );
      results.push({
        eventId: item.eventId,
        status: 'rejected_revoked',
        reason: revokedError,
      });
      continue;
    }

    // Check record-level conflict (e.g. targetId already exists on server with newer update)
    const targetId = typeof item.payload.targetId === 'string' ? item.payload.targetId.trim() : '';
    let conflictReason = '';

    if (targetId && item.recordType === 'note') {
      const existingNote = db
        .prepare('SELECT id, content, updated_at FROM investigation_notes WHERE id = ? AND case_id = ?')
        .get(targetId, caseRow.id) as { id: string; content: string; updated_at: string } | undefined;
      if (existingNote && Date.parse(existingNote.updated_at) > Date.parse(item.originalTimestamp)) {
        conflictReason = `Server note ${targetId} was modified at ${existingNote.updated_at} after offline capture (${item.originalTimestamp}).`;
      }
    } else if (targetId && item.recordType === 'finding') {
      const existingFinding = db
        .prepare('SELECT id, updated_at, verification_status FROM investigation_findings WHERE id = ? AND case_id = ?')
        .get(targetId, caseRow.id) as { id: string; updated_at: string; verification_status: string } | undefined;
      if (existingFinding && Date.parse(existingFinding.updated_at) > Date.parse(item.originalTimestamp)) {
        conflictReason = `Server finding ${targetId} (${existingFinding.verification_status}) was updated at ${existingFinding.updated_at} after offline capture (${item.originalTimestamp}).`;
      }
    } else if (item.recordType === 'evidence') {
      const contentText = String(item.payload.contentText || '');
      const computed = sha256Text(contentText);
      if (item.recordHash && computed !== item.recordHash) {
        conflictReason = `Offline evidence SHA-256 mismatch during sync: declared ${item.recordHash}, computed ${computed}.`;
      }
    }

    if (conflictReason) {
      conflicts++;
      db.prepare(`
        INSERT INTO sync_events (
          id, organization_id, department_id, bundle_id, case_id, device_id, user_email,
          original_timestamp, local_timestamp, server_receipt_timestamp, event_id,
          record_type, record_hash, provenance, sync_status, conflict_reason, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'conflict', ?, ?)
      `).run(
        syncRowId,
        caseRow.organization_id,
        caseRow.department_id,
        params.bundleId,
        caseRow.id,
        params.deviceId,
        params.actor.email,
        item.originalTimestamp,
        item.localTimestamp,
        serverReceipt,
        item.eventId,
        item.recordType,
        item.recordHash,
        item.provenance,
        conflictReason,
        JSON.stringify(item.payload)
      );
      results.push({
        eventId: item.eventId,
        status: 'conflict',
        reason: conflictReason,
      });
      continue;
    }

    // Apply accepted offline record cleanly
    let createdRecordId = '';
    if (item.recordType === 'note') {
      const created = addInvestigationNote({
        actor: params.actor,
        caseId: caseRow.id,
        noteType: (item.payload.noteType as InvestigationNoteRecord['note_type']) || 'investigation_note',
        title: String(item.payload.title || 'Synced Offline Note'),
        content: String(item.payload.content || ''),
        confidenceTier: (item.payload.confidenceTier as InvestigationNoteRecord['confidence_tier']) || 'analyst_assessment',
      });
      createdRecordId = created.id;
    } else if (item.recordType === 'timeline') {
      const created = addTimelineEvent({
        actor: params.actor,
        caseId: caseRow.id,
        eventTimestamp: item.originalTimestamp || String(item.payload.eventTimestamp || serverReceipt),
        eventType: (item.payload.eventType as InvestigationTimelineRecord['event_type']) || 'observation',
        title: String(item.payload.title || 'Synced Offline Timeline Event'),
        description: String(item.payload.description || ''),
        sourceRef: `offline_sync:${params.deviceId}`,
        latitude: typeof item.payload.latitude === 'number' ? item.payload.latitude : null,
        longitude: typeof item.payload.longitude === 'number' ? item.payload.longitude : null,
        confidenceTier: (item.payload.confidenceTier as InvestigationTimelineRecord['confidence_tier']) || 'analyst_assessment',
      });
      createdRecordId = created.id;
    } else if (item.recordType === 'evidence') {
      const created = registerCaseEvidence({
        actor: params.actor,
        caseId: caseRow.id,
        source: `offline_sync:${params.deviceId}:${item.provenance}`,
        originalFilename: String(item.payload.originalFilename || 'offline-evidence.txt'),
        mimeType: String(item.payload.mimeType || 'text/plain'),
        contentText: String(item.payload.contentText || ''),
        collectedAt: item.originalTimestamp,
        metadata: {
          syncBundleId: params.bundleId,
          deviceId: params.deviceId,
          localTimestamp: item.localTimestamp,
          serverReceiptTimestamp: serverReceipt,
        },
      });
      createdRecordId = created.evidence.id;
    } else if (item.recordType === 'finding') {
      const created = createInvestigationFinding({
        actor: params.actor,
        caseId: caseRow.id,
        title: String(item.payload.title || 'Synced Offline Finding'),
        severity: (item.payload.severity as Severity) || 'medium',
        category: String(item.payload.category || 'offline_field_investigation'),
        confidenceTier: (item.payload.confidenceTier as InvestigationFindingRecord['confidence_tier']) || 'analyst_assessment',
        summary: String(item.payload.summary || ''),
        remediationOrAction: String(item.payload.remediationOrAction || ''),
      });
      createdRecordId = created.id;
    }

    db.prepare(`
      INSERT INTO sync_events (
        id, organization_id, department_id, bundle_id, case_id, device_id, user_email,
        original_timestamp, local_timestamp, server_receipt_timestamp, event_id,
        record_type, record_hash, provenance, sync_status, conflict_reason, payload_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'accepted', '', ?)
    `).run(
      syncRowId,
      caseRow.organization_id,
      caseRow.department_id,
      params.bundleId,
      caseRow.id,
      params.deviceId,
      params.actor.email,
      item.originalTimestamp,
      item.localTimestamp,
      serverReceipt,
      item.eventId,
      item.recordType,
      item.recordHash,
      item.provenance,
      JSON.stringify(item.payload)
    );

    accepted++;
    results.push({
      eventId: item.eventId,
      status: 'accepted',
      reason: 'Synced cleanly with preserved local/original/server provenance.',
      recordId: createdRecordId,
    });
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: caseRow.organization_id,
    departmentId: caseRow.department_id,
    action: revokedError ? 'OFFLINE_SYNC_REJECTED_REVOKED' : 'OFFLINE_SYNC_PROCESSED',
    resourceType: 'investigation_case',
    resourceId: caseRow.id,
    details: {
      bundleId: params.bundleId,
      deviceId: params.deviceId,
      accepted,
      duplicates,
      conflicts,
      rejectedRevoked,
    },
  });

  if (rejectedRevoked > 0 && accepted === 0 && duplicates === 0 && conflicts === 0) {
    throw new Error(`FORBIDDEN:${revokedError}`);
  }

  return {
    bundleId: params.bundleId,
    serverReceiptTimestamp: serverReceipt,
    accepted,
    duplicates,
    conflicts,
    rejectedRevoked,
    results,
  };
}
