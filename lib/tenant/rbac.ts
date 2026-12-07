import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import type {
  AccountCategory,
  CustomRoleRecord,
  EvidenceAccessLogRecord,
  GovernmentDepartmentRecord,
  OrganizationRecord,
  PermissionKey,
  UserRecord,
  UserRole,
} from '@/lib/types';

export const ALL_PERMISSIONS: PermissionKey[] = [
  'view_module',
  'use_module',
  'create_investigation',
  'execute_investigation',
  'approve_operation',
  'access_evidence',
  'access_restricted_case',
  'export_reports',
  'manage_assets',
  'manage_users',
  'manage_departments',
  'manage_integrations',
  'manage_credentials',
  'manage_retention_policies',
  'access_audit_logs',
  'configure_ai_providers',
  'configure_engine_policies',
  'manage_organization_settings',
];

export const GOV_DEPARTMENT_TYPES: Array<{
  type: string;
  label: string;
  description: string;
  defaultModules: string[];
}> = [
  {
    type: 'cyber_crime_unit',
    label: 'Cyber Crime Unit',
    description: 'Authorized digital intrusion investigation, log forensics, and public OSINT correlation.',
    defaultModules: ['intel_center', 'gov_center', 'soc', 'findings', 'kali_desktop', 'evidence'],
  },
  {
    type: 'national_cert',
    label: 'National CERT / National Cyber Defense',
    description: 'National vulnerability coordination, threat telemetry, SIEM correlation, and response orchestration.',
    defaultModules: ['intel_center', 'gov_center', 'soc', 'bug_hunter', 'telemetry', 'threat_intel'],
  },
  {
    type: 'digital_forensics',
    label: 'Digital Forensics Unit',
    description: 'Evidence acquisition, SHA-256 chain of custody, forensic artifact inspection, and timeline reconstruction.',
    defaultModules: ['intel_center', 'gov_center', 'soc', 'evidence', 'kali_desktop'],
  },
  {
    type: 'counter_fraud',
    label: 'Counter-Fraud & Financial Cyber',
    description: 'Phishing infrastructure analysis, public entity OSINT, and incident case management.',
    defaultModules: ['intel_center', 'gov_center', 'web_studio', 'dast', 'evidence'],
  },
  {
    type: 'critical_infrastructure',
    label: 'Critical Infrastructure Security',
    description: 'Network exposure auditing, DNS/TLS posture, container/IaC checks, and SOC monitoring.',
    defaultModules: ['intel_center', 'gov_center', 'network', 'dns_tls', 'cloud_iac', 'soc'],
  },
  {
    type: 'telecom_compliance',
    label: 'Telecom & Legal Compliance Unit',
    description: 'Authorized telecom metadata imports and supervisor-approved lawful data request workflows.',
    defaultModules: ['intel_center', 'gov_center', 'telecom_geo', 'evidence'],
  },
  {
    type: 'geospatial_emergency',
    label: 'Emergency Search & Geospatial Ops',
    description: 'Consent-gated and legally authorized geospatial session telemetry and mapping.',
    defaultModules: ['intel_center', 'gov_center', 'telecom_geo', 'evidence'],
  },
  {
    type: 'threat_intelligence',
    label: 'Threat Intelligence Directorate',
    description: 'IOC tracking, campaign correlation, MITRE ATT&CK mapping, and threat hunting.',
    defaultModules: ['intel_center', 'gov_center', 'soc', 'templates', 'recon'],
  },
  {
    type: 'border_customs_cyber',
    label: 'Border & Customs Cyber Analytics',
    description: 'Logistics infrastructure posture and authorized public entity verification.',
    defaultModules: ['intel_center', 'gov_center', 'recon', 'soc'],
  },
  {
    type: 'public_sector_soc',
    label: 'Public Sector Shared SOC',
    description: 'Multi-agency SIEM ingestion, alert triage, and incident escalation workflows.',
    defaultModules: ['intel_center', 'gov_center', 'soc', 'findings'],
  },
  {
    type: 'internal_audit_ig',
    label: 'Inspector General & Compliance Audit',
    description: 'Read-only oversight of evidence access logs, retention policies, and approval audit trails.',
    defaultModules: ['gov_center', 'evidence', 'settings'],
  },
  {
    type: 'election_infra_sec',
    label: 'Civic & Election Infrastructure Defense',
    description: 'Public portal hardening, DAST/web posture checks, and DNS/TLS verification.',
    defaultModules: ['intel_center', 'gov_center', 'web_studio', 'dast', 'dns_tls', 'soc'],
  },
  {
    type: 'defense_research_lab',
    label: 'Government Security Research Lab',
    description: 'Static source code auditing (SAST), dependency SBOM (SCA), and binary/APK inspection.',
    defaultModules: ['intel_center', 'gov_center', 'sast', 'sca', 'secrets', 'mobile', 'kali_desktop'],
  },
  {
    type: 'maritime_aviation_cyber',
    label: 'Transport & Aviation Cyber Division',
    description: 'API security, telemetry monitoring, and consented/authorized asset location tracking.',
    defaultModules: ['intel_center', 'gov_center', 'api_security', 'soc', 'telecom_geo'],
  },
  {
    type: 'health_sector_cert',
    label: 'Public Health Sector Cyber Response',
    description: 'Hospital and clinical API vulnerability validation and ransomware early detection.',
    defaultModules: ['intel_center', 'gov_center', 'soc', 'dast', 'sca'],
  },
  {
    type: 'energy_grid_cert',
    label: 'Energy & Grid Cyber Defense',
    description: 'Perimeter segmentation checks, firewall log monitoring, and incident containment.',
    defaultModules: ['intel_center', 'gov_center', 'network', 'soc', 'cloud_iac'],
  },
  {
    type: 'justice_evid_office',
    label: 'Justice Digital Evidence Registry',
    description: 'Restricted case storage, cryptographic hash verification, and disclosure report exports.',
    defaultModules: ['gov_center', 'evidence', 'intel_center'],
  },
  {
    type: 'diplomatic_sec',
    label: 'Diplomatic Network Protection',
    description: 'Identity/JWT security checks, secrets scanning, and external footprint monitoring.',
    defaultModules: ['intel_center', 'gov_center', 'jwt', 'secrets', 'dns_tls', 'soc'],
  },
  {
    type: 'custom',
    label: 'Custom Government Department',
    description: 'Institution-configured custom operational unit with tailored module policies.',
    defaultModules: ['intel_center', 'gov_center', 'soc', 'evidence'],
  },
];

export const ROLE_PERMISSION_PRESETS: Record<string, PermissionKey[]> = {
  platform_super_admin: [...ALL_PERMISSIONS],
  enterprise_admin: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'approve_operation',
    'access_evidence',
    'export_reports',
    'manage_assets',
    'manage_users',
    'manage_integrations',
    'manage_credentials',
    'manage_retention_policies',
    'access_audit_logs',
    'configure_ai_providers',
    'configure_engine_policies',
    'manage_organization_settings',
  ],
  enterprise_lead_analyst: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'approve_operation',
    'access_evidence',
    'export_reports',
    'manage_assets',
    'access_audit_logs',
  ],
  enterprise_analyst: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'access_evidence',
    'export_reports',
  ],
  personal_researcher: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'access_evidence',
    'export_reports',
    'manage_assets',
    'manage_integrations',
  ],
  gov_institution_admin: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'approve_operation',
    'access_evidence',
    'access_restricted_case',
    'export_reports',
    'manage_assets',
    'manage_users',
    'manage_departments',
    'manage_integrations',
    'manage_credentials',
    'manage_retention_policies',
    'access_audit_logs',
    'configure_ai_providers',
    'configure_engine_policies',
    'manage_organization_settings',
  ],
  gov_department_admin: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'approve_operation',
    'access_evidence',
    'access_restricted_case',
    'export_reports',
    'manage_assets',
    'manage_users',
    'access_audit_logs',
  ],
  gov_lead_investigator: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'approve_operation',
    'access_evidence',
    'access_restricted_case',
    'export_reports',
    'manage_assets',
  ],
  gov_intel_analyst: [
    'view_module',
    'use_module',
    'create_investigation',
    'execute_investigation',
    'access_evidence',
    'export_reports',
  ],
  gov_auditor: [
    'view_module',
    'access_evidence',
    'export_reports',
    'access_audit_logs',
  ],
  gov_viewer: ['view_module'],
  viewer: ['view_module'],
};

export const DEFAULT_MODULES_BY_CATEGORY: Record<AccountCategory, string[]> = {
  personal: [
    'overview',
    'intel_center',
    'software_security',
    'cyber_protection',
    'web_studio',
    'dast',
    'network',
    'sast',
    'sca',
    'secrets',
    'mobile',
    'iot_ot',
    'findings',
    'kali_desktop',
    'telecom_geo',
    'settings',
  ],
  enterprise: [
    'overview',
    'intel_center',
    'software_security',
    'cyber_protection',
    'bug_hunter',
    'soc',
    'web_studio',
    'dast',
    'network',
    'sast',
    'sca',
    'secrets',
    'container',
    'cloud_iac',
    'mobile',
    'iot_ot',
    'findings',
    'kali_desktop',
    'telecom_geo',
    'settings',
  ],
  government: [
    'overview',
    'intel_center',
    'software_security',
    'cyber_protection',
    'gov_center',
    'soc',
    'bug_hunter',
    'web_studio',
    'dast',
    'network',
    'sast',
    'sca',
    'secrets',
    'mobile',
    'iot_ot',
    'findings',
    'kali_desktop',
    'telecom_geo',
    'settings',
  ],
};

export function seedTenantDefaults(db: DatabaseSync, now: string) {
  try {
    const insertOrg = db.prepare(`
      INSERT OR IGNORE INTO organizations (
        id, name, category, verification_status, verified_by, verified_at,
        deployment_mode, enabled_modules_json, retention_days, classification_default,
        security_policies_json, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'system', ?, ?)
    `);

    insertOrg.run(
      'org-default-enterprise',
      'AWM Enterprise Security Operations',
      'enterprise',
      'verified',
      'system',
      now,
      'private_cloud',
      JSON.stringify(DEFAULT_MODULES_BY_CATEGORY.enterprise),
      90,
      'CONFIDENTIAL',
      JSON.stringify({ requireApprovalForActive: true, privateOsintOnly: true }),
      now,
      now
    );

    insertOrg.run(
      'org-default-personal',
      'Personal Security Research Sandbox',
      'personal',
      'verified',
      'system',
      now,
      'private_cloud',
      JSON.stringify(DEFAULT_MODULES_BY_CATEGORY.personal),
      30,
      'PERSONAL',
      JSON.stringify({ requireScopeRegistration: true, disallowGovModules: true }),
      now,
      now
    );

    insertOrg.run(
      'org-gov-national-cyber',
      'National Cyber & Digital Intelligence Directorate (Template)',
      'government',
      'verified',
      'system',
      now,
      'on_premises',
      JSON.stringify(DEFAULT_MODULES_BY_CATEGORY.government),
      365,
      'RESTRICTED // LAW ENFORCEMENT & CYBER DEFENSE',
      JSON.stringify({
        requireLegalAuthRef: true,
        requireDualApprovalForTelecom: true,
        departmentIsolationStrict: true,
        immutableEvidenceLogs: true,
      }),
      now,
      now
    );

    const insertDept = db.prepare(`
      INSERT OR IGNORE INTO government_departments (
        id, institution_id, name, department_type, description, admin_email,
        status, enabled_modules_json, access_restrictions_json, policy_notes,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, NULL, 'active', ?, ?, ?, 'system', ?, ?)
    `);

    insertDept.run(
      'dept-gov-cyber-crime',
      'org-gov-national-cyber',
      'Cyber Crime Investigation Unit',
      'cyber_crime_unit',
      'Authorized digital intrusion investigation, public OSINT footprint analysis, and case correlation.',
      JSON.stringify(['intel_center', 'gov_center', 'soc', 'findings', 'kali_desktop']),
      JSON.stringify({ isolateEvidenceByDept: true, requireCaseLegalAuth: true }),
      'Cross-department sharing requires documented supervisor authorization.',
      now,
      now
    );

    insertDept.run(
      'dept-gov-cert',
      'org-gov-national-cyber',
      'National CERT Operations',
      'national_cert',
      'National vulnerability telemetry, SIEM detection correlation, and critical infrastructure defense.',
      JSON.stringify(['intel_center', 'gov_center', 'soc', 'bug_hunter', 'cloud_iac']),
      JSON.stringify({ isolateEvidenceByDept: true, shareSocSummaryReadOnly: true }),
      'National SOC summary exposes anonymized incident counts to authorized departments.',
      now,
      now
    );

    insertDept.run(
      'dept-gov-forensics',
      'org-gov-national-cyber',
      'Digital Forensics & Chain-of-Custody Lab',
      'digital_forensics',
      'Evidence integrity verification, SHA-256 chain of custody, and artifact inspection.',
      JSON.stringify(['intel_center', 'gov_center', 'soc', 'kali_desktop', 'mobile']),
      JSON.stringify({ isolateEvidenceByDept: true, immutableCustodyLogs: true }),
      'All evidence accesses are written to evidence_access_logs.',
      now,
      now
    );

    const insertRole = db.prepare(`
      INSERT OR IGNORE INTO custom_roles (
        id, organization_id, category, name, description, base_role, permissions_json, is_system, created_by, created_at
      ) VALUES (?, NULL, ?, ?, ?, ?, ?, 1, 'system', ?)
    `);

    const roleDefs: Array<{
      id: string;
      cat: AccountCategory | 'platform';
      name: string;
      desc: string;
      base: UserRole;
      key: string;
    }> = [
      {
        id: 'platform_super_admin',
        cat: 'platform',
        name: 'Platform Super Admin',
        desc: 'Global institution verification, system retention, and platform governance.',
        base: 'admin',
        key: 'platform_super_admin',
      },
      {
        id: 'enterprise_admin',
        cat: 'enterprise',
        name: 'Enterprise Organization Admin',
        desc: 'Full organization user, asset, integration, and security policy administration.',
        base: 'admin',
        key: 'enterprise_admin',
      },
      {
        id: 'enterprise_lead_analyst',
        cat: 'enterprise',
        name: 'Enterprise Lead Analyst',
        desc: 'Approves active testing, directs intelligence workflows, and manages assets.',
        base: 'lead_analyst',
        key: 'enterprise_lead_analyst',
      },
      {
        id: 'enterprise_analyst',
        cat: 'enterprise',
        name: 'Enterprise Security Analyst',
        desc: 'Runs assessments, investigates alerts, and exports evidence-backed reports.',
        base: 'analyst',
        key: 'enterprise_analyst',
      },
      {
        id: 'personal_researcher',
        cat: 'personal',
        name: 'Personal Researcher',
        desc: 'Authorized individual security research within isolated personal workspace.',
        base: 'analyst',
        key: 'personal_researcher',
      },
      {
        id: 'gov_institution_admin',
        cat: 'government',
        name: 'Government Institution Admin',
        desc: 'Manages verified institution departments, member verification, and governance policies.',
        base: 'admin',
        key: 'gov_institution_admin',
      },
      {
        id: 'gov_department_admin',
        cat: 'government',
        name: 'Government Department Admin',
        desc: 'Manages investigations, restricted cases, and users inside assigned department.',
        base: 'lead_analyst',
        key: 'gov_department_admin',
      },
      {
        id: 'gov_lead_investigator',
        cat: 'government',
        name: 'Government Lead Investigator',
        desc: 'Executes and approves authorized multi-engine investigations and telecom/geo warrants.',
        base: 'lead_analyst',
        key: 'gov_lead_investigator',
      },
      {
        id: 'gov_intel_analyst',
        cat: 'government',
        name: 'Government Intelligence Analyst',
        desc: 'Runs lawful intelligence, OSINT, and SOC investigations within assigned department.',
        base: 'analyst',
        key: 'gov_intel_analyst',
      },
      {
        id: 'gov_auditor',
        cat: 'government',
        name: 'Government Compliance Auditor',
        desc: 'Read-only access to audit trails, evidence access logs, and exported case reports.',
        base: 'viewer',
        key: 'gov_auditor',
      },
    ];

    for (const r of roleDefs) {
      insertRole.run(
        r.id,
        r.cat,
        r.name,
        r.desc,
        r.base,
        JSON.stringify(ROLE_PERMISSION_PRESETS[r.key] || []),
        now
      );
    }
  } catch {
    // ignore before migration v9
  }
}

export function isAccountOperational(status?: string | null): boolean {
  return status === 'active' || status === 'APPROVED';
}

export function isPlatformSuperAdmin(
  user: Pick<UserRecord, 'role' | 'organization_id' | 'account_category' | 'account_status' | 'granular_role'>
): boolean {
  if (!isAccountOperational(user.account_status || 'active')) return false;
  if (user.granular_role === 'platform_super_admin') return true;
  return (
    user.role === 'admin' &&
    (user.organization_id || 'org-default-enterprise') === 'org-default-enterprise' &&
    (user.account_category || 'enterprise') !== 'government' &&
    (user.account_category || 'enterprise') !== 'personal'
  );
}

export function getUserTenantMemberships(userId: string) {
  const db = getDb();
  return db
    .prepare(
      `SELECT tm.*, o.name AS organization_name, o.category AS organization_category,
              o.verification_status AS organization_status
       FROM tenant_memberships tm
       JOIN organizations o ON o.id = tm.organization_id
       WHERE tm.user_id = ?
       ORDER BY tm.is_default DESC, tm.created_at ASC`
    )
    .all(userId) as Array<import('@/lib/types').TenantMembershipRecord>;
}

export function getUserDepartmentMemberships(userId: string, organizationId?: string) {
  const db = getDb();
  if (organizationId) {
    return db
      .prepare(
        `SELECT dm.*, gd.name AS department_name, gd.department_type AS department_type
         FROM department_memberships dm
         JOIN government_departments gd ON gd.id = dm.department_id
         WHERE dm.user_id = ? AND dm.organization_id = ?
         ORDER BY dm.is_default DESC, dm.created_at ASC`
      )
      .all(userId, organizationId) as Array<import('@/lib/types').DepartmentMembershipRecord>;
  }
  return db
    .prepare(
      `SELECT dm.*, gd.name AS department_name, gd.department_type AS department_type
       FROM department_memberships dm
       JOIN government_departments gd ON gd.id = dm.department_id
       WHERE dm.user_id = ?
       ORDER BY dm.is_default DESC, dm.created_at ASC`
    )
    .all(userId) as Array<import('@/lib/types').DepartmentMembershipRecord>;
}

export function resolveUserPermissions(user: Partial<UserRecord>): PermissionKey[] {
  if (user.account_status && !isAccountOperational(user.account_status)) {
    return [];
  }

  const permSet = new Set<PermissionKey>();

  if (user.granular_role && ROLE_PERMISSION_PRESETS[user.granular_role]) {
    for (const p of ROLE_PERMISSION_PRESETS[user.granular_role]) permSet.add(p);
  } else {
    const cat = user.account_category || 'enterprise';
    const role = user.role || 'viewer';
    if (role === 'admin') {
      const key =
        cat === 'government'
          ? 'gov_institution_admin'
          : cat === 'personal'
            ? 'personal_researcher'
            : (user.organization_id || 'org-default-enterprise') === 'org-default-enterprise'
              ? 'platform_super_admin'
              : 'enterprise_admin';
      for (const p of ROLE_PERMISSION_PRESETS[key]) permSet.add(p);
    } else if (role === 'lead_analyst') {
      const key = cat === 'government' ? 'gov_lead_investigator' : 'enterprise_lead_analyst';
      for (const p of ROLE_PERMISSION_PRESETS[key]) permSet.add(p);
    } else if (role === 'analyst') {
      const key =
        cat === 'government'
          ? 'gov_intel_analyst'
          : cat === 'personal'
            ? 'personal_researcher'
            : 'enterprise_analyst';
      for (const p of ROLE_PERMISSION_PRESETS[key]) permSet.add(p);
    } else {
      permSet.add('view_module');
    }
  }

  if (user.custom_permissions_json) {
    try {
      const custom = JSON.parse(user.custom_permissions_json) as unknown[];
      for (const item of custom) {
        if (typeof item === 'string' && ALL_PERMISSIONS.includes(item as PermissionKey)) {
          permSet.add(item as PermissionKey);
        }
      }
    } catch {
      // ignore malformed json
    }
  }

  return Array.from(permSet);
}

export function hasPermission(user: UserRecord, permission: PermissionKey): boolean {
  if (user.account_status && !isAccountOperational(user.account_status)) return false;
  const perms = user.permissions || resolveUserPermissions(user);
  return perms.includes(permission);
}

export function canAccessTenantResource(
  user: UserRecord,
  resource: {
    organization_id: string;
    department_id?: string | null;
    restricted?: number | boolean;
    shared_departments_json?: string | null;
  },
  options?: { allowPlatformBaseline?: boolean }
): { allowed: boolean; reason?: string } {
  if (user.account_status && !isAccountOperational(user.account_status)) {
    return {
      allowed: false,
      reason: `Account status is "${user.account_status}". Operational privileges are locked pending verification.`,
    };
  }

  if (options?.allowPlatformBaseline && resource.organization_id === 'platform') {
    return { allowed: true };
  }

  const userOrg = user.organization_id || 'org-default-enterprise';
  if (resource.organization_id !== userOrg) {
    return {
      allowed: false,
      reason: 'Cross-organization tenant isolation blocks access to another tenant record.',
    };
  }

  const userDepts = new Set<string>();
  if (user.department_id) userDepts.add(user.department_id);
  if (Array.isArray(user.department_ids)) {
    for (const d of user.department_ids) if (d) userDepts.add(d);
  }
  if (Array.isArray(user.department_memberships)) {
    for (const dm of user.department_memberships) {
      if (dm.status === 'active' && dm.organization_id === userOrg && dm.department_id) {
        userDepts.add(dm.department_id);
      }
    }
  }

  const isInstAdmin =
    user.granular_role === 'platform_super_admin' ||
    user.granular_role === 'gov_institution_admin' ||
    user.granular_role === 'enterprise_admin' ||
    (user.role === 'admin' && userDepts.size === 0);

  const isRestricted = Boolean(resource.restricted);
  const sharedDepts: string[] = (() => {
    if (!resource.shared_departments_json) return [];
    try {
      const parsed = JSON.parse(resource.shared_departments_json);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  })();

  const hasDeptMatch = Boolean(
    resource.department_id &&
      (userDepts.has(resource.department_id) || sharedDepts.some((sd) => userDepts.has(sd)))
  );

  if ((user.account_category || 'enterprise') === 'government' || resource.department_id) {
    if (isRestricted) {
      if (!hasPermission(user, 'access_restricted_case')) {
        return {
          allowed: false,
          reason: 'Restricted case access denied: missing access_restricted_case permission.',
        };
      }
      if (resource.department_id && !isInstAdmin && !hasDeptMatch) {
        return {
          allowed: false,
          reason: 'Department isolation blocks access to restricted resource outside your department memberships.',
        };
      }
    } else if (
      resource.department_id &&
      !isInstAdmin &&
      user.granular_role !== 'gov_auditor' &&
      !hasDeptMatch
    ) {
      return {
        allowed: false,
        reason: 'Department isolation policy blocks access unless you hold an active membership or explicit department share.',
      };
    }
  }

  return { allowed: true };
}

export function logEvidenceAccess(params: {
  organizationId: string;
  departmentId?: string | null;
  caseId?: string | null;
  evidenceId: string;
  evidenceKind: EvidenceAccessLogRecord['evidence_kind'];
  actorEmail: string;
  action: EvidenceAccessLogRecord['action'];
  reason: string;
}): EvidenceAccessLogRecord {
  const db = getDb();
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  db.prepare(`
    INSERT INTO evidence_access_logs (
      id, organization_id, department_id, case_id, evidence_id, evidence_kind, actor_email, action, reason, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.organizationId,
    params.departmentId ?? null,
    params.caseId ?? null,
    params.evidenceId,
    params.evidenceKind,
    params.actorEmail,
    params.action,
    params.reason,
    createdAt
  );

  writeAuditLog({
    userEmail: params.actorEmail,
    organizationId: params.organizationId,
    departmentId: params.departmentId ?? null,
    action: `EVIDENCE_${params.action}`,
    resourceType: params.evidenceKind,
    resourceId: params.evidenceId,
    details: {
      organizationId: params.organizationId,
      departmentId: params.departmentId ?? null,
      caseId: params.caseId ?? null,
      reason: params.reason,
    },
  });

  return db.prepare('SELECT * FROM evidence_access_logs WHERE id = ?').get(id) as EvidenceAccessLogRecord;
}

export function createOrganization(params: {
  actor: UserRecord;
  name: string;
  category: AccountCategory;
  deploymentMode?: 'on_premises' | 'private_cloud' | 'hybrid' | 'restricted_network';
}): OrganizationRecord {
  if (!isPlatformSuperAdmin(params.actor)) {
    throw new Error('Only a verified Platform Super Admin may create organizations directly.');
  }
  const db = getDb();
  const id = `org-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  const deploymentMode = params.deploymentMode || 'private_cloud';

  db.prepare(`
    INSERT INTO organizations (
      id, name, category, verification_status, verified_by, verified_at,
      deployment_mode, enabled_modules_json, retention_days, classification_default,
      security_policies_json, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, 'pending', NULL, NULL, ?, '[]', 90, ?, '{}', ?, ?, ?)
  `).run(
    id,
    params.name.trim(),
    params.category,
    deploymentMode,
    params.category === 'government' ? 'CONFIDENTIAL' : 'INTERNAL',
    params.actor.email,
    now,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: id,
    action: 'ORGANIZATION_CREATED',
    resourceType: 'organization',
    resourceId: id,
    details: { name: params.name.trim(), category: params.category, deploymentMode },
  });

  return db.prepare('SELECT * FROM organizations WHERE id = ?').get(id) as OrganizationRecord;
}

export function verifyOrganization(params: {
  actor: UserRecord;
  organizationId: string;
  decision: 'verified' | 'rejected' | 'suspended';
  note?: string;
}): OrganizationRecord {
  if (!isPlatformSuperAdmin(params.actor)) {
    throw new Error('Only a verified Platform Super Admin may verify or suspend institutions.');
  }

  const db = getDb();
  const org = db.prepare('SELECT * FROM organizations WHERE id = ?').get(params.organizationId) as
    | OrganizationRecord
    | undefined;
  if (!org) throw new Error('Organization / Institution not found.');

  const now = new Date().toISOString();
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      UPDATE organizations
      SET verification_status = ?, verified_by = ?, verified_at = ?, updated_at = ?
      WHERE id = ?
    `).run(params.decision, params.actor.email, now, now, org.id);

    db.prepare(`
      UPDATE organization_verifications
      SET status = ?, reviewer_email = ?, review_notes = ?, reviewed_at = ?
      WHERE organization_id = ?
    `).run(params.decision, params.actor.email, params.note || '', now, org.id);

    if (params.decision === 'verified') {
      db.prepare(`
        UPDATE government_departments
        SET status = 'active', updated_at = ?
        WHERE institution_id = ? AND status = 'inactive'
      `).run(now, org.id);

      const pendingUsers = db
        .prepare(
          `SELECT id, role, granular_role, account_category
           FROM users
           WHERE organization_id = ?
             AND account_status IN ('pending_verification', 'PENDING_ADMIN_APPROVAL', 'PENDING_ORGANIZATION_VERIFICATION')
             AND email_verified = 1`
        )
        .all(org.id) as Array<{ id: string; role: UserRole; granular_role: string | null; account_category: AccountCategory }>;

      for (const pu of pendingUsers) {
        const nextRole: UserRole = pu.role === 'viewer' ? 'admin' : pu.role;
        const nextGranular =
          !pu.granular_role || pu.granular_role === 'gov_viewer' || pu.granular_role === 'viewer'
            ? pu.account_category === 'government'
              ? 'gov_institution_admin'
              : 'enterprise_admin'
            : pu.granular_role;

        db.prepare(`
          UPDATE users
          SET account_status = 'APPROVED', role = ?, granular_role = ?, verified_by = ?, verified_at = ?
          WHERE id = ?
        `).run(nextRole, nextGranular, params.actor.email, now, pu.id);

        db.prepare(`
          UPDATE tenant_memberships
          SET status = 'active', role = ?, granular_role = ?, updated_at = ?
          WHERE user_id = ? AND organization_id = ?
        `).run(nextRole, nextGranular, now, pu.id, org.id);

        db.prepare(`
          UPDATE department_memberships
          SET status = 'active', updated_at = ?
          WHERE user_id = ? AND organization_id = ?
        `).run(now, pu.id, org.id);

        db.prepare(`
          UPDATE registration_applications
          SET status = 'APPROVED', reviewer_email = ?, review_notes = ?, reviewed_at = ?, updated_at = ?
          WHERE user_id = ? AND status IN ('PENDING_ADMIN_APPROVAL', 'PENDING_ORGANIZATION_VERIFICATION', 'pending_verification')
        `).run(params.actor.email, params.note || 'Institution approved', now, now, pu.id);
      }
    } else if (params.decision === 'rejected' || params.decision === 'suspended') {
      const targetStatus = params.decision === 'rejected' ? 'REJECTED' : 'SUSPENDED';
      const memStatus = params.decision === 'rejected' ? 'revoked' : 'suspended';

      db.prepare(`
        UPDATE users
        SET account_status = ?
        WHERE organization_id = ?
      `).run(targetStatus, org.id);

      db.prepare(`
        UPDATE tenant_memberships
        SET status = ?, updated_at = ?
        WHERE organization_id = ?
      `).run(memStatus, now, org.id);

      db.prepare(`
        UPDATE registration_applications
        SET status = ?, reviewer_email = ?, review_notes = ?, reviewed_at = ?, updated_at = ?
        WHERE organization_id = ? AND status NOT IN ('APPROVED', 'REJECTED')
      `).run(targetStatus, params.actor.email, params.note || '', now, now, org.id);

      db.prepare(`
        DELETE FROM sessions
        WHERE user_id IN (SELECT id FROM users WHERE organization_id = ?)
           OR active_organization_id = ?
      `).run(org.id, org.id);
    }
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: org.id,
    action: `ORG_VERIFICATION_${params.decision.toUpperCase()}`,
    resourceType: 'organization',
    resourceId: org.id,
    details: { category: org.category, note: params.note || '' },
  });

  return db.prepare('SELECT * FROM organizations WHERE id = ?').get(org.id) as OrganizationRecord;
}

export function verifyUserAccount(params: {
  actor: UserRecord;
  targetUserId: string;
  decision: 'active' | 'APPROVED' | 'rejected' | 'REJECTED' | 'suspended' | 'SUSPENDED' | 'DISABLED';
  assignDepartmentId?: string | null;
  assignGranularRole?: string | null;
  assignDepartmentRole?: 'dept_admin' | 'dept_lead' | 'dept_analyst' | 'dept_auditor' | 'dept_viewer';
  note?: string;
  forceEmailVerified?: boolean;
}): UserRecord {
  const db = getDb();
  const target = db
    .prepare(
      `SELECT id, email, name, role, created_at, last_login_at, account_category, organization_id, department_id,
              account_status, email_verified, email_verified_at, granular_role, custom_permissions_json, verified_by, verified_at
       FROM users WHERE id = ?`
    )
    .get(params.targetUserId) as UserRecord | undefined;
  if (!target) throw new Error('Target user not found.');

  const isSuper = isPlatformSuperAdmin(params.actor);
  const sameVerifiedInstAdmin =
    isAccountOperational(params.actor.account_status || 'active') &&
    params.actor.organization_id === target.organization_id &&
    hasPermission(params.actor, 'manage_users');

  if (!isSuper && !sameVerifiedInstAdmin) {
    throw new Error('Insufficient privileges to verify or update this user account.');
  }

  if (target.id === params.actor.id && ['suspended', 'SUSPENDED', 'rejected', 'REJECTED', 'DISABLED'].includes(params.decision)) {
    throw new Error('Cannot suspend or disable your own active administrator session.');
  }

  const normalizedDecision =
    params.decision === 'active' || params.decision === 'APPROVED'
      ? 'APPROVED'
      : params.decision === 'rejected' || params.decision === 'REJECTED'
        ? 'REJECTED'
        : params.decision === 'DISABLED'
          ? 'DISABLED'
          : 'SUSPENDED';

  const now = new Date().toISOString();
  const targetOrgId = target.organization_id || 'org-default-enterprise';

  if (normalizedDecision === 'APPROVED') {
    const org = db
      .prepare('SELECT verification_status FROM organizations WHERE id = ?')
      .get(targetOrgId) as { verification_status: string } | undefined;
    if (org && org.verification_status !== 'verified') {
      if (isSuper) {
        db.prepare(
          `UPDATE organizations SET verification_status = 'verified', verified_by = ?, verified_at = ?, updated_at = ? WHERE id = ?`
        ).run(params.actor.email, now, now, targetOrgId);
      } else {
        throw new Error('Cannot activate member before their organization/institution is verified by Platform Super Admin.');
      }
    }
    if (target.email_verified === 0 && !params.forceEmailVerified && !isSuper) {
      throw new Error('User must complete email verification before approval.');
    }
  }

  const nextDept = params.assignDepartmentId !== undefined ? params.assignDepartmentId : target.department_id ?? null;
  const nextRole = params.assignGranularRole !== undefined ? params.assignGranularRole : target.granular_role ?? null;
  const baseRole: UserRole =
    nextRole && ROLE_PERMISSION_PRESETS[nextRole]
      ? nextRole.includes('admin')
        ? 'admin'
        : nextRole.includes('lead')
          ? 'lead_analyst'
          : nextRole.includes('viewer') || nextRole.includes('auditor')
            ? 'viewer'
            : 'analyst'
      : target.role;

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare(`
      UPDATE users
      SET account_status = ?,
          department_id = ?,
          granular_role = ?,
          role = ?,
          email_verified = CASE WHEN ? = 1 THEN 1 ELSE email_verified END,
          email_verified_at = CASE WHEN ? = 1 AND email_verified_at IS NULL THEN ? ELSE email_verified_at END,
          verified_by = ?,
          verified_at = ?
      WHERE id = ?
    `).run(
      normalizedDecision,
      nextDept,
      nextRole,
      baseRole,
      params.forceEmailVerified || (normalizedDecision === 'APPROVED' && isSuper) ? 1 : 0,
      params.forceEmailVerified || (normalizedDecision === 'APPROVED' && isSuper) ? 1 : 0,
      now,
      params.actor.email,
      now,
      target.id
    );

    const membershipStatus =
      normalizedDecision === 'APPROVED'
        ? 'active'
        : normalizedDecision === 'REJECTED'
          ? 'revoked'
          : 'suspended';

    db.prepare(`
      INSERT INTO tenant_memberships (
        id, user_id, organization_id, role, granular_role, status, is_default, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
      ON CONFLICT(user_id, organization_id) DO UPDATE SET
        role = excluded.role,
        granular_role = excluded.granular_role,
        status = excluded.status,
        updated_at = excluded.updated_at
    `).run(`tm-${crypto.randomUUID().slice(0, 10)}`, target.id, targetOrgId, baseRole, nextRole, membershipStatus, now, now);

    if (nextDept) {
      const deptExists = db
        .prepare('SELECT id FROM government_departments WHERE id = ? AND institution_id = ?')
        .get(nextDept, targetOrgId) as { id: string } | undefined;
      if (deptExists) {
        const deptRole =
          params.assignDepartmentRole ||
          (baseRole === 'admin'
            ? 'dept_admin'
            : baseRole === 'lead_analyst'
              ? 'dept_lead'
              : nextRole === 'gov_auditor'
                ? 'dept_auditor'
                : baseRole === 'viewer'
                  ? 'dept_viewer'
                  : 'dept_analyst');
        db.prepare(`
          INSERT INTO department_memberships (
            id, user_id, organization_id, department_id, department_role, status, is_default, assigned_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
          ON CONFLICT(user_id, department_id) DO UPDATE SET
            department_role = excluded.department_role,
            status = excluded.status,
            assigned_by = excluded.assigned_by,
            updated_at = excluded.updated_at
        `).run(`dm-${crypto.randomUUID().slice(0, 10)}`, target.id, targetOrgId, nextDept, deptRole, membershipStatus, params.actor.email, now, now);
      }
    }

    db.prepare(`
      UPDATE registration_applications
      SET status = ?,
          department_id = COALESCE(?, department_id),
          reviewer_email = ?,
          review_notes = ?,
          reviewed_at = ?,
          updated_at = ?
      WHERE user_id = ?
    `).run(normalizedDecision, nextDept, params.actor.email, params.note || '', now, now, target.id);

    if (normalizedDecision !== 'APPROVED') {
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: targetOrgId,
    departmentId: nextDept,
    action: `USER_STATUS_${normalizedDecision}`,
    resourceType: 'user',
    resourceId: target.id,
    details: { email: target.email, nextDept, nextRole, note: params.note || '' },
  });

  const updated = db
    .prepare(
      `SELECT id, email, name, role, created_at, last_login_at, account_category, organization_id, department_id,
              account_status, email_verified, email_verified_at, granular_role, custom_permissions_json, verified_by, verified_at
       FROM users WHERE id = ?`
    )
    .get(target.id) as UserRecord;
  updated.department_memberships = getUserDepartmentMemberships(target.id, targetOrgId);
  updated.department_ids = updated.department_memberships.filter((d) => d.status === 'active').map((d) => d.department_id);
  updated.permissions = resolveUserPermissions(updated);
  return updated;
}

export function assignDepartmentMembership(params: {
  actor: UserRecord;
  targetUserId: string;
  departmentId: string;
  departmentRole: 'dept_admin' | 'dept_lead' | 'dept_analyst' | 'dept_auditor' | 'dept_viewer';
  status?: 'active' | 'suspended' | 'revoked';
}) {
  const db = getDb();
  const dept = db.prepare('SELECT * FROM government_departments WHERE id = ?').get(params.departmentId) as
    | GovernmentDepartmentRecord
    | undefined;
  if (!dept) throw new Error('Department not found.');

  const superAdmin = isPlatformSuperAdmin(params.actor);
  if (!superAdmin) {
    if (params.actor.organization_id !== dept.institution_id) {
      throw new Error('Cannot manage department memberships outside your organization.');
    }
    if (!hasPermission(params.actor, 'manage_departments') && !hasPermission(params.actor, 'manage_users')) {
      throw new Error('Missing manage_departments or manage_users permission.');
    }
  }

  const targetMem = db
    .prepare('SELECT id FROM tenant_memberships WHERE user_id = ? AND organization_id = ?')
    .get(params.targetUserId, dept.institution_id) as { id: string } | undefined;
  if (!targetMem) {
    throw new Error('Target user is not a member of the department organization.');
  }

  const now = new Date().toISOString();
  const nextStatus = params.status || 'active';

  db.prepare(`
    INSERT INTO department_memberships (
      id, user_id, organization_id, department_id, department_role, status, is_default, assigned_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
    ON CONFLICT(user_id, department_id) DO UPDATE SET
      department_role = excluded.department_role,
      status = excluded.status,
      assigned_by = excluded.assigned_by,
      updated_at = excluded.updated_at
  `).run(
    `dm-${crypto.randomUUID().slice(0, 10)}`,
    params.targetUserId,
    dept.institution_id,
    dept.id,
    params.departmentRole,
    nextStatus,
    params.actor.email,
    now,
    now
  );

  // Sync primary department_id on users if currently null and active
  if (nextStatus === 'active') {
    db.prepare('UPDATE users SET department_id = COALESCE(department_id, ?) WHERE id = ?').run(
      dept.id,
      params.targetUserId
    );
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: dept.institution_id,
    departmentId: dept.id,
    action: 'DEPARTMENT_MEMBERSHIP_UPDATED',
    resourceType: 'department_membership',
    resourceId: params.targetUserId,
    details: { departmentId: dept.id, departmentRole: params.departmentRole, status: nextStatus },
  });

  return getUserDepartmentMemberships(params.targetUserId, dept.institution_id);
}

export function createGovDepartment(params: {
  actor: UserRecord;
  institutionId: string;
  name: string;
  departmentType: string;
  description: string;
  adminEmail?: string | null;
  enabledModules?: string[];
  policyNotes?: string;
}): GovernmentDepartmentRecord {
  if (!hasPermission(params.actor, 'manage_departments') && !isPlatformSuperAdmin(params.actor)) {
    throw new Error('Missing manage_departments permission.');
  }
  if (!isPlatformSuperAdmin(params.actor) && params.actor.organization_id !== params.institutionId) {
    throw new Error('Cannot create departments inside another institution.');
  }

  const db = getDb();
  const org = db.prepare('SELECT id, category FROM organizations WHERE id = ?').get(params.institutionId) as
    | { id: string; category: string }
    | undefined;
  if (!org || (org.category !== 'government' && org.category !== 'enterprise')) {
    throw new Error('Target institution must be a registered government or enterprise organization.');
  }

  const preset = GOV_DEPARTMENT_TYPES.find((d) => d.type === params.departmentType);
  const modules = params.enabledModules?.length
    ? params.enabledModules
    : preset?.defaultModules || ['intel_center', 'gov_center', 'soc', 'evidence'];

  const id = `dept-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO government_departments (
      id, institution_id, name, department_type, description, admin_email,
      status, enabled_modules_json, access_restrictions_json, policy_notes,
      created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.institutionId,
    params.name.trim(),
    params.departmentType.trim(),
    params.description.trim(),
    params.adminEmail?.trim() || null,
    JSON.stringify(modules),
    JSON.stringify({ isolateEvidenceByDept: true, requireLegalAuthRef: org.category === 'government' }),
    params.policyNotes?.trim() || 'Department-isolated case and evidence access enabled.',
    params.actor.email,
    now,
    now
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: params.institutionId,
    departmentId: id,
    action: 'GOV_DEPARTMENT_CREATED',
    resourceType: 'government_department',
    resourceId: id,
    details: { institutionId: params.institutionId, departmentType: params.departmentType },
  });

  return db.prepare('SELECT * FROM government_departments WHERE id = ?').get(id) as GovernmentDepartmentRecord;
}

export function createCustomRole(params: {
  actor: UserRecord;
  organizationId: string;
  category: AccountCategory;
  name: string;
  description: string;
  baseRole: UserRole;
  permissions: PermissionKey[];
}): CustomRoleRecord {
  if (!hasPermission(params.actor, 'manage_users') && !isPlatformSuperAdmin(params.actor)) {
    throw new Error('Missing manage_users permission to define custom roles.');
  }
  if (!isPlatformSuperAdmin(params.actor) && params.organizationId !== params.actor.organization_id) {
    throw new Error('Cannot create custom roles for another organization.');
  }

  const db = getDb();
  const id = `role-${crypto.randomUUID().slice(0, 10)}`;
  const now = new Date().toISOString();
  const validPerms = params.permissions.filter((p) => ALL_PERMISSIONS.includes(p));

  db.prepare(`
    INSERT INTO custom_roles (
      id, organization_id, category, name, description, base_role, permissions_json, is_system, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
  `).run(
    id,
    params.organizationId,
    params.category,
    params.name.trim(),
    params.description.trim(),
    params.baseRole,
    JSON.stringify(validPerms),
    params.actor.email,
    now
  );

  return db.prepare('SELECT * FROM custom_roles WHERE id = ?').get(id) as CustomRoleRecord;
}

export function listTenantGovernanceData(actor: UserRecord) {
  const db = getDb();
  const superAdmin = isPlatformSuperAdmin(actor);
  const orgId = actor.organization_id || 'org-default-enterprise';

  const organizations = superAdmin
    ? (db.prepare("SELECT * FROM organizations WHERE id != 'org-legacy-unassigned' ORDER BY created_at DESC").all() as OrganizationRecord[])
    : (db.prepare('SELECT * FROM organizations WHERE id = ?').all(orgId) as OrganizationRecord[]);

  const departments = superAdmin
    ? (db.prepare('SELECT * FROM government_departments ORDER BY created_at DESC').all() as GovernmentDepartmentRecord[])
    : (db
        .prepare('SELECT * FROM government_departments WHERE institution_id = ? ORDER BY created_at DESC')
        .all(orgId) as GovernmentDepartmentRecord[]);

  const users = superAdmin
    ? (db
        .prepare(
          `SELECT id, email, name, role, created_at, last_login_at, account_category, organization_id, department_id,
                  account_status, email_verified, email_verified_at, granular_role, custom_permissions_json, verified_by, verified_at
           FROM users ORDER BY created_at DESC`
        )
        .all() as UserRecord[])
    : hasPermission(actor, 'manage_users')
      ? (db
          .prepare(
            `SELECT u.id, u.email, u.name, u.role, u.created_at, u.last_login_at, u.account_category,
                    u.organization_id, u.department_id, u.account_status, u.email_verified, u.email_verified_at,
                    u.granular_role, u.custom_permissions_json, u.verified_by, u.verified_at
             FROM users u
             WHERE u.organization_id = ?
                OR EXISTS (SELECT 1 FROM tenant_memberships tm WHERE tm.user_id = u.id AND tm.organization_id = ?)
             ORDER BY u.created_at DESC`
          )
          .all(orgId, orgId) as UserRecord[])
      : [];

  const roles = db
    .prepare('SELECT * FROM custom_roles WHERE organization_id IS NULL OR organization_id = ? ORDER BY is_system DESC, created_at DESC')
    .all(orgId) as CustomRoleRecord[];

  const applications = superAdmin
    ? (db.prepare('SELECT * FROM registration_applications ORDER BY created_at DESC LIMIT 200').all() as Array<
        import('@/lib/types').RegistrationApplicationRecord
      >)
    : hasPermission(actor, 'manage_users')
      ? (db
          .prepare('SELECT * FROM registration_applications WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
          .all(orgId) as Array<import('@/lib/types').RegistrationApplicationRecord>)
      : [];

  const organizationVerifications = superAdmin
    ? (db.prepare('SELECT * FROM organization_verifications ORDER BY created_at DESC LIMIT 100').all() as Array<
        import('@/lib/types').OrganizationVerificationRecord
      >)
    : (db
        .prepare('SELECT * FROM organization_verifications WHERE organization_id = ? ORDER BY created_at DESC')
        .all(orgId) as Array<import('@/lib/types').OrganizationVerificationRecord>);

  const invitations =
    superAdmin || hasPermission(actor, 'manage_users')
      ? (db
          .prepare(
            `SELECT id, organization_id, department_id, email, invited_role, granular_role, department_role,
                    invited_by, status, expires_at, accepted_by, accepted_at, created_at
             FROM invitations
             WHERE ${superAdmin ? '1=1' : 'organization_id = ?'}
             ORDER BY created_at DESC LIMIT 100`
          )
          .all(...(superAdmin ? [] : [orgId])) as Array<import('@/lib/types').InvitationRecord>)
      : [];

  const departmentMemberships =
    superAdmin || hasPermission(actor, 'manage_users') || hasPermission(actor, 'manage_departments')
      ? (db
          .prepare(
            `SELECT dm.*, gd.name AS department_name, gd.department_type AS department_type
             FROM department_memberships dm
             JOIN government_departments gd ON gd.id = dm.department_id
             WHERE ${superAdmin ? '1=1' : 'dm.organization_id = ?'}
             ORDER BY dm.created_at DESC`
          )
          .all(...(superAdmin ? [] : [orgId])) as Array<import('@/lib/types').DepartmentMembershipRecord>)
      : getUserDepartmentMemberships(actor.id, orgId);

  return {
    isPlatformSuperAdmin: superAdmin,
    organizations,
    departments,
    users: users.map((u) => {
      const deptMems = getUserDepartmentMemberships(u.id, u.organization_id);
      return {
        ...u,
        department_memberships: deptMems,
        department_ids: deptMems.filter((d) => d.status === 'active').map((d) => d.department_id),
        permissions: resolveUserPermissions(u),
      };
    }),
    roles,
    applications,
    organizationVerifications,
    invitations,
    departmentMemberships,
    departmentTypes: GOV_DEPARTMENT_TYPES,
    allPermissions: ALL_PERMISSIONS,
  };
}

export function getUserActiveDepartmentIds(user: UserRecord): string[] {
  const userOrg = user.organization_id || 'org-default-enterprise';
  const set = new Set<string>();
  if (user.department_id) set.add(user.department_id);
  if (Array.isArray(user.department_ids)) {
    for (const d of user.department_ids) if (d) set.add(d);
  }
  if (Array.isArray(user.department_memberships)) {
    for (const dm of user.department_memberships) {
      if (dm.status === 'active' && dm.organization_id === userOrg && dm.department_id) {
        set.add(dm.department_id);
      }
    }
  }
  return Array.from(set);
}

export function isOrganizationAdmin(user: UserRecord): boolean {
  const depts = getUserActiveDepartmentIds(user);
  return (
    isPlatformSuperAdmin(user) ||
    user.granular_role === 'gov_institution_admin' ||
    user.granular_role === 'enterprise_admin' ||
    (user.role === 'admin' && depts.length === 0)
  );
}

export function getTenantScope(user: UserRecord): {
  organizationId: string;
  departmentId: string | null;
  departmentIds: string[];
  isOrgAdmin: boolean;
  isSuperAdmin: boolean;
} {
  return {
    organizationId: user.organization_id || 'org-default-enterprise',
    departmentId: user.department_id ?? null,
    departmentIds: getUserActiveDepartmentIds(user),
    isOrgAdmin: isOrganizationAdmin(user),
    isSuperAdmin: isPlatformSuperAdmin(user),
  };
}

export function filterTenantRows<
  T extends {
    organization_id?: string | null;
    department_id?: string | null;
    restricted?: number | boolean;
    shared_departments_json?: string | null;
  },
>(user: UserRecord, rows: T[], options?: { allowPlatformBaseline?: boolean }): T[] {
  return rows.filter(
    (row) =>
      canAccessTenantResource(
        user,
        {
          organization_id: row.organization_id || 'org-legacy-unassigned',
          department_id: row.department_id ?? null,
          restricted: row.restricted,
          shared_departments_json: row.shared_departments_json ?? null,
        },
        options
      ).allowed
  );
}

export function checkEngineResourceAccess(
  user: UserRecord,
  params: { assetId?: string | null; engagementId?: string | null; runtimeId?: string | null }
): { allowed: boolean; reason?: string } {
  const db = getDb();
  if (params.assetId) {
    const asset = db
      .prepare('SELECT organization_id, department_id FROM assets WHERE id = ?')
      .get(params.assetId) as { organization_id: string; department_id: string | null } | undefined;
    if (!asset) return { allowed: false, reason: 'Asset was not found in the AWM Asset Registry.' };
    const access = canAccessTenantResource(user, asset);
    if (!access.allowed) return access;
  }
  if (params.engagementId) {
    const eng = db
      .prepare('SELECT organization_id, department_id FROM engagements WHERE id = ?')
      .get(params.engagementId) as { organization_id: string; department_id: string | null } | undefined;
    if (!eng) return { allowed: false, reason: 'Engagement was not found in the AWM engagement registry.' };
    const access = canAccessTenantResource(user, eng);
    if (!access.allowed) return access;
  }
  if (params.runtimeId && params.runtimeId !== 'auto' && params.runtimeId !== 'native_awm') {
    const runtime = db
      .prepare('SELECT organization_id FROM execution_runtimes WHERE id = ?')
      .get(params.runtimeId) as { organization_id: string } | undefined;
    if (!runtime) return { allowed: false, reason: 'Execution runtime was not found.' };
    const access = canAccessTenantResource(
      user,
      { organization_id: runtime.organization_id || 'org-legacy-unassigned' },
      { allowPlatformBaseline: true }
    );
    if (!access.allowed) return access;
  }
  return { allowed: true };
}

export function getEngineErrorStatus(err: unknown): number {
  const msg = err instanceof Error ? err.message : '';
  return msg.includes('Cross-organization') ||
    msg.includes('Department isolation') ||
    msg.includes('Tenant access') ||
    msg.includes('Restricted case') ||
    msg.includes('Access denied')
    ? 403
    : 400;
}


