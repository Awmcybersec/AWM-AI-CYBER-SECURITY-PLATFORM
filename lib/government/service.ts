import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { verifyAuditLogChain, writeAuditLog } from '@/lib/platform/jobs';
import { getTelecomKeyStatus } from '@/lib/telecom/service';
import {
  canAccessTenantResource,
  filterTenantRows,
  GOV_DEPARTMENT_TYPES,
  hasPermission,
  isOrganizationAdmin,
  logEvidenceAccess,
} from '@/lib/tenant/rbac';
import type {
  EvidenceAccessLogRecord,
  GovernmentDepartmentRecord,
  InvestigationCaseRecord,
  OrganizationRecord,
  UserRecord,
} from '@/lib/types';

export function listVisibleCases(actor: UserRecord): InvestigationCaseRecord[] {
  const db = getDb();
  const orgId = actor.organization_id || 'org-default-enterprise';
  const rows = db
    .prepare('SELECT * FROM investigation_cases WHERE organization_id = ? ORDER BY updated_at DESC')
    .all(orgId) as InvestigationCaseRecord[];

  return rows.filter((c) => canAccessTenantResource(actor, c).allowed);
}

export function createInvestigationCase(params: {
  actor: UserRecord;
  title: string;
  purpose: string;
  departmentId?: string | null;
  legalAuthReference?: string | null;
  classificationLabel?: string;
  restricted?: boolean;
  supervisorEmail?: string | null;
  summary?: string;
}): InvestigationCaseRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('Missing create_investigation permission.');
  }

  const orgId = params.actor.organization_id || 'org-default-enterprise';
  const cat = params.actor.account_category || 'enterprise';
  const targetDept = params.departmentId ?? params.actor.department_id ?? null;

  if (cat === 'government' || params.restricted) {
    if (!params.legalAuthReference || !params.legalAuthReference.trim()) {
      throw new Error('Government and restricted cases require an explicit Legal Authorization Reference.');
    }
  }

  const db = getDb();
  if (targetDept) {
    const deptRow = db
      .prepare('SELECT id, status FROM government_departments WHERE id = ? AND institution_id = ?')
      .get(targetDept, orgId) as { id: string; status: string } | undefined;
    if (!deptRow) {
      throw new Error('Target department must belong to your verified organization/institution.');
    }
    if (!isOrganizationAdmin(params.actor)) {
      const deptAccess = canAccessTenantResource(params.actor, {
        organization_id: orgId,
        department_id: targetDept,
      });
      if (!deptAccess.allowed) {
        throw new Error(deptAccess.reason || 'Department isolation blocks creating a case in another department.');
      }
    }
  }

  const id = `case-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const caseNumber = `AWM-${cat.slice(0, 3).toUpperCase()}-${new Date().getUTCFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;

  db.prepare(`
    INSERT INTO investigation_cases (
      id, organization_id, department_id, account_category, case_number, title, purpose,
      legal_auth_reference, classification_label, restricted, status, lead_investigator,
      supervisor_email, assigned_users_json, shared_departments_json, evidence_ids_json,
      summary, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, '[]', '[]', ?, ?, ?, ?)
  `).run(
    id,
    orgId,
    targetDept,
    cat,
    caseNumber,
    params.title.trim(),
    params.purpose.trim(),
    params.legalAuthReference?.trim() || null,
    params.classificationLabel?.trim() || (cat === 'government' ? 'RESTRICTED // GOVERNMENT' : 'CONFIDENTIAL'),
    params.restricted ? 1 : 0,
    params.actor.email,
    params.supervisorEmail?.trim() || null,
    JSON.stringify([params.actor.email]),
    params.summary?.trim() || '',
    params.actor.email,
    now,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: orgId,
    departmentId: targetDept,
    action: 'INVESTIGATION_CASE_CREATED',
    resourceType: 'investigation_case',
    resourceId: id,
    details: { organizationId: orgId, departmentId: targetDept, restricted: Boolean(params.restricted) },
  });

  return db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(id) as InvestigationCaseRecord;
}

export function shareCaseWithDepartment(params: {
  actor: UserRecord;
  caseId: string;
  targetDepartmentId: string;
  reason: string;
}): InvestigationCaseRecord {
  if (!hasPermission(params.actor, 'approve_operation') && !hasPermission(params.actor, 'manage_departments')) {
    throw new Error('Cross-department case sharing requires supervisor/department approval permission.');
  }
  const db = getDb();
  const existing = db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(params.caseId) as
    | InvestigationCaseRecord
    | undefined;
  if (!existing) throw new Error('Case not found.');

  const access = canAccessTenantResource(params.actor, existing);
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  const dept = db
    .prepare('SELECT * FROM government_departments WHERE id = ? AND institution_id = ?')
    .get(params.targetDepartmentId, existing.organization_id) as GovernmentDepartmentRecord | undefined;
  if (!dept) {
    throw new Error('Target department must exist inside the same verified institution.');
  }

  const shared = JSON.parse(existing.shared_departments_json || '[]') as string[];
  if (!shared.includes(params.targetDepartmentId)) {
    shared.push(params.targetDepartmentId);
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE investigation_cases SET shared_departments_json = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(shared),
    now,
    existing.id
  );

  logEvidenceAccess({
    organizationId: existing.organization_id,
    departmentId: existing.department_id,
    caseId: existing.id,
    evidenceId: existing.id,
    evidenceKind: 'case_report',
    actorEmail: params.actor.email,
    action: 'SHARE',
    reason: `Cross-department authorized share with ${dept.name}: ${params.reason}`,
  });

  return db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(existing.id) as InvestigationCaseRecord;
}

export function generateGovernmentCaseReport(params: {
  actor: UserRecord;
  caseId: string;
}): { reportMarkdown: string; accessLog: EvidenceAccessLogRecord } {
  const db = getDb();
  const c = db.prepare('SELECT * FROM investigation_cases WHERE id = ?').get(params.caseId) as
    | InvestigationCaseRecord
    | undefined;
  if (!c) throw new Error('Case not found.');

  const access = canAccessTenantResource(params.actor, c);
  if (!access.allowed) throw new Error(access.reason || 'Case access denied.');
  if (!hasPermission(params.actor, 'export_reports')) {
    throw new Error('Missing export_reports permission.');
  }

  const runs = db
    .prepare('SELECT id, classified_target_type, status, completed_at FROM intelligence_runs WHERE case_id = ? ORDER BY created_at DESC LIMIT 10')
    .all(c.id) as Array<{ id: string; classified_target_type: string; status: string; completed_at: string | null }>;

  const logs = db
    .prepare('SELECT action, actor_email, created_at, reason FROM evidence_access_logs WHERE case_id = ? ORDER BY created_at DESC LIMIT 20')
    .all(c.id) as Array<{ action: string; actor_email: string; created_at: string; reason: string }>;

  const accessLog = logEvidenceAccess({
    organizationId: c.organization_id,
    departmentId: c.department_id,
    caseId: c.id,
    evidenceId: c.id,
    evidenceKind: 'case_report',
    actorEmail: params.actor.email,
    action: 'EXPORT',
    reason: `Exported formal Government Investigation Report for ${c.case_number}`,
  });

  const reportMarkdown = [
    `# GOVERNMENT INVESTIGATION & CHAIN-OF-CUSTODY REPORT`,
    `- **Case Number**: ${c.case_number}`,
    `- **Title**: ${c.title}`,
    `- **Classification**: ${c.classification_label}`,
    `- **Restricted Flag**: ${c.restricted ? 'YES (Need-to-Know Enforced)' : 'Department Scoped'}`,
    `- **Legal Authorization Reference**: ${c.legal_auth_reference || 'N/A'}`,
    `- **Lead Investigator**: ${c.lead_investigator}`,
    `- **Supervisor**: ${c.supervisor_email || 'Pending assignment'}`,
    `- **Purpose**: ${c.purpose}`,
    '',
    '## Linked Intelligence Runs',
    ...(runs.length > 0
      ? runs.map((r) => `- Run \`${r.id}\` | Target Type: ${r.classified_target_type} | Status: ${r.status} | Completed: ${r.completed_at || 'In progress'}`)
      : ['- No intelligence runs linked to this case yet.']),
    '',
    '## Immutable Chain-of-Custody & Evidence Access Trail',
    ...logs.map((l) => `- [${l.created_at}] **${l.action}** by ${l.actor_email} — ${l.reason}`),
    '',
    `## Integrity Statement`,
    `- Exported at ${accessLog.created_at} by ${params.actor.email}. Access logged under ID \`${accessLog.id}\`.`,
  ].join('\n');

  return { reportMarkdown, accessLog };
}

export function getGovernmentWorkspaceSummary(actor: UserRecord) {
  const db = getDb();
  const orgId = actor.organization_id || 'org-default-enterprise';

  const institution = db.prepare('SELECT * FROM organizations WHERE id = ?').get(orgId) as
    | OrganizationRecord
    | undefined;
  const departments = db
    .prepare('SELECT * FROM government_departments WHERE institution_id = ? ORDER BY created_at DESC')
    .all(orgId) as GovernmentDepartmentRecord[];
  const cases = listVisibleCases(actor);
  const rawAccessLogs = db
    .prepare('SELECT * FROM evidence_access_logs WHERE organization_id = ? ORDER BY created_at DESC LIMIT 60')
    .all(orgId) as EvidenceAccessLogRecord[];
  const accessLogs = (
    isOrganizationAdmin(actor) || actor.granular_role === 'gov_auditor'
      ? rawAccessLogs
      : filterTenantRows(actor, rawAccessLogs)
  ).slice(0, 30);

  const rawSocAlerts = db
    .prepare('SELECT id, organization_id, department_id, severity FROM soc_alerts WHERE organization_id = ?')
    .all(orgId) as Array<{ id: string; organization_id: string; department_id: string | null; severity: string }>;
  const scopedSocAlerts = filterTenantRows(actor, rawSocAlerts);
  const totalAlerts = scopedSocAlerts.length;
  const criticalAlerts = scopedSocAlerts.filter((a) => a.severity === 'critical').length;

  const rawSocIncidents = db
    .prepare("SELECT id, organization_id, department_id, status FROM soc_incidents WHERE organization_id = ? AND status != 'closed'")
    .all(orgId) as Array<{ id: string; organization_id: string; department_id: string | null; status: string }>;
  const openIncidents = filterTenantRows(actor, rawSocIncidents).length;

  const dbCheckRow = db.prepare('PRAGMA quick_check').get() as Record<string, string> | undefined;
  const dbQuickOk = dbCheckRow ? Object.values(dbCheckRow)[0] === 'ok' : false;
  const auditChain = verifyAuditLogChain();
  const secretStatus = getTelecomKeyStatus();
  const runtimeRows = db
    .prepare("SELECT id, status FROM execution_runtimes WHERE organization_id IN ('platform', ?)")
    .all(orgId) as Array<{ id: string; status: string }>;
  const operationalRuntimeCount = runtimeRows.filter((r) => r.status === 'ready' || r.status === 'active').length;
  const mailWebhookConfigured = Boolean(process.env.AWM_MAIL_WEBHOOK_URL?.trim());

  const readinessChecks = [
    {
      id: 'database_integrity',
      label: 'SQLite WAL Integrity',
      status: dbQuickOk ? 'OPERATIONAL' : 'FAILED',
      detail: dbQuickOk ? 'PRAGMA quick_check passed.' : 'SQLite quick_check reported an anomaly.',
    },
    {
      id: 'audit_chain',
      label: 'SHA-256 Audit Log Chain',
      status: auditChain.valid ? 'OPERATIONAL' : 'FAILED',
      detail: auditChain.valid
        ? `Verified ${auditChain.checked} hash-chained audit entries.`
        : `Hash chain break detected at entry ${auditChain.brokenAtId || 'unknown'}.`,
    },
    {
      id: 'institution_verification',
      label: 'Institution Verification',
      status: institution?.verification_status === 'verified' ? 'OPERATIONAL' : 'BLOCKED',
      detail: institution
        ? `Institution status: ${institution.verification_status}`
        : 'Institution record missing.',
    },
    {
      id: 'secret_key',
      label: 'AWM Secret Encryption Key',
      status: secretStatus.configured ? 'OPERATIONAL' : 'NOT CONFIGURED',
      detail: secretStatus.configured
        ? `AES-256-GCM key version v${secretStatus.activeVersion} active.`
        : secretStatus.error || 'AWM_SECRET_KEY not configured.',
    },
    {
      id: 'execution_runtimes',
      label: 'Execution Runtimes',
      status: operationalRuntimeCount > 0 ? 'OPERATIONAL' : 'PARTIALLY IMPLEMENTED',
      detail: `${operationalRuntimeCount} of ${runtimeRows.length} tenant/platform runtime(s) ready.`,
    },
    {
      id: 'mail_webhook',
      label: 'Outbound Email Verification Webhook',
      status: mailWebhookConfigured ? 'OPERATIONAL' : 'NOT CONFIGURED',
      detail: mailWebhookConfigured
        ? 'AWM_MAIL_WEBHOOK_URL configured.'
        : 'AWM_MAIL_WEBHOOK_URL unset (database verification queue active).',
    },
  ];

  const controlsImplemented = readinessChecks.map(
    (c) => `[${c.status}] ${c.label}: ${c.detail}`
  );

  return {
    institution: institution || null,
    departments,
    departmentPresets: GOV_DEPARTMENT_TYPES,
    cases,
    evidenceAccessLogs: accessLogs,
    nationalSocBridge: {
      totalAlerts,
      criticalAlerts,
      openIncidents,
      readOnlyNotice:
        'Tenant- and department-scoped SOC telemetry counts derived exclusively from records authorized for your verified institution and department scope.',
    },
    deploymentReadiness: {
      currentMode: institution?.deployment_mode || 'on_premises',
      supportedModels: ['on_premises', 'private_cloud', 'hybrid', 'restricted_network'],
      controlsImplemented,
      checks: readinessChecks,
      certificationNotice:
        'AWM implements architectural controls designed for restricted/on-premises government operation. Formal sovereign security accreditation (ISO 27001 / FedRAMP / national clearances) must be completed by the deploying institution.',
    },
  };
}
