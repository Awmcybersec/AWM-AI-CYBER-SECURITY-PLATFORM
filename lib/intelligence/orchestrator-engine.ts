import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { tryOptionalAiReasoning } from '@/lib/ai/intelligence';
import { runCloudIacAnalysis } from '@/lib/engines/cloud-iac';
import { runContainerSecurityAnalysis } from '@/lib/engines/container';
import { analyzeJwtToken } from '@/lib/engines/jwt';
import { runMobileApkAnalysis } from '@/lib/engines/mobile';
import { runPasswordAudit } from '@/lib/engines/password-audit';
import { runSastAnalysis } from '@/lib/engines/sast';
import { runScaAnalysis } from '@/lib/engines/sca';
import { runSecretsScan } from '@/lib/engines/secrets';
import { getTelecomKeyStatus, TELECOM_UNCONFIGURED_BANNER } from '@/lib/telecom/service';
import { runPublicOsintInvestigation } from '@/lib/intelligence/osint-engine';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  isLocalFixtureUrl,
  validateExecutionScope,
  validateResolvedAddressSafety,
  validateUrlSafety,
} from '@/lib/security/scope';
import { runDetectionAndCorrelationEngine } from '@/lib/soc/detection-and-correlation';
import { lookupIocInTelemetry } from '@/lib/soc/intel-hunting-forensics';
import { ingestSocEvents } from '@/lib/soc/normalization';
import {
  canAccessTenantResource,
  filterTenantRows,
  getUserActiveDepartmentIds,
} from '@/lib/tenant/rbac';
import type {
  AccountCategory,
  EngineId,
  IntelligenceRunRecord,
  InvestigationCaseRecord,
  UserRecord,
} from '@/lib/types';

export type ClassifiedTargetType =
  | 'web_application'
  | 'api_endpoint'
  | 'domain'
  | 'ip_address'
  | 'network_range'
  | 'source_code_snippet'
  | 'dependency_manifest'
  | 'dockerfile_container'
  | 'iac_manifest'
  | 'mobile_apk_manifest'
  | 'jwt_token'
  | 'password_hash'
  | 'security_log_telemetry'
  | 'ioc_indicator'
  | 'person_public_osint'
  | 'organization_business'
  | 'telecom_metadata_request'
  | 'geospatial_session'
  | 'multi_domain_case';

export interface IntelligenceAttachment {
  filename: string;
  content: string;
}

export interface OrchestratorEngineResult {
  engine: string;
  status: 'EXECUTED' | 'BLOCKED' | 'PARTIAL' | 'NOT CONFIGURED';
  summary: string;
  findings: Array<{
    title: string;
    severity: string;
    detail: string;
    remediation: string;
    confidenceTier: 'sourced_fact' | 'inferred_relationship' | 'unverified_hypothesis';
  }>;
}

export interface EngineCapabilityDescriptor {
  id: string;
  engineId: string;
  name: string;
  domain: string;
  supportedInputTypes: string[];
  executionAdapter: string;
  runtimeRequirements: string;
  authorizationRequirements: string;
  aiDependencyStatus: 'none_native_deterministic' | 'optional_ai_enrichment';
  internetDependencyStatus: 'offline_capable' | 'authorized_target_network' | 'external_provider_optional';
  evidenceOutputSupport: boolean;
  requiresApprovalForActive: boolean;
  defaultStatus: 'OPERATIONAL' | 'BLOCKED' | 'NOT CONFIGURED';
}

export const ENGINE_CAPABILITY_REGISTRY: EngineCapabilityDescriptor[] = [
  { id: 'web_dast', engineId: 'dast', name: 'AWM Web & DAST Studio', domain: 'web_security', supportedInputTypes: ['url', 'http_request'], executionAdapter: 'native_http_crawler_fuzzer', runtimeRequirements: 'Node.js runtime', authorizationRequirements: 'Asset Registry + Active Approval', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'authorized_target_network', evidenceOutputSupport: true, requiresApprovalForActive: true, defaultStatus: 'OPERATIONAL' },
  { id: 'api_security', engineId: 'api_security', name: 'AWM API Security Engine', domain: 'api_security', supportedInputTypes: ['openapi_spec', 'url', 'graphql'], executionAdapter: 'native_api_prober', runtimeRequirements: 'Node.js runtime', authorizationRequirements: 'Asset Registry + Active Approval', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'authorized_target_network', evidenceOutputSupport: true, requiresApprovalForActive: true, defaultStatus: 'OPERATIONAL' },
  { id: 'network', engineId: 'network', name: 'AWM Network & Port Exposure Engine', domain: 'network_security', supportedInputTypes: ['ip_address', 'cidr', 'hostname'], executionAdapter: 'native_tcp_tls_probe', runtimeRequirements: 'Node.js net/tls', authorizationRequirements: 'Asset Registry + Active Approval', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'authorized_target_network', evidenceOutputSupport: true, requiresApprovalForActive: true, defaultStatus: 'OPERATIONAL' },
  { id: 'dns_tls', engineId: 'dns_tls', name: 'AWM DNS & TLS Posture Engine', domain: 'infrastructure', supportedInputTypes: ['domain', 'hostname'], executionAdapter: 'native_dns_tls_inspector', runtimeRequirements: 'Node.js dns/tls', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'authorized_target_network', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'sast', engineId: 'sast', name: 'AWM SAST Studio', domain: 'code_security', supportedInputTypes: ['source_code', 'ts', 'js', 'py', 'java', 'php'], executionAdapter: 'native_ast_pattern_analyzer', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'sca', engineId: 'sca', name: 'AWM SCA Dependency Engine', domain: 'supply_chain', supportedInputTypes: ['package.json', 'requirements.txt', 'pom.xml'], executionAdapter: 'native_sbom_cve_matcher', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'secrets', engineId: 'secrets', name: 'AWM Secrets Scanner', domain: 'credential_hygiene', supportedInputTypes: ['source_code', 'env_file', 'config_text'], executionAdapter: 'native_regex_entropy_scanner', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'container', engineId: 'container', name: 'AWM Container Security Studio', domain: 'container_security', supportedInputTypes: ['dockerfile', 'compose_yaml'], executionAdapter: 'native_container_policy_analyzer', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'cloud_iac', engineId: 'cloud_iac', name: 'AWM Cloud & IaC Auditor', domain: 'cloud_security', supportedInputTypes: ['terraform_tf', 'k8s_yaml', 'cloudformation'], executionAdapter: 'native_iac_policy_evaluator', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'mobile', engineId: 'mobile', name: 'AWM Mobile APK/Manifest Studio', domain: 'mobile_security', supportedInputTypes: ['apk', 'android_manifest_xml'], executionAdapter: 'native_zip_manifest_inspector', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'jwt', engineId: 'jwt', name: 'AWM JWT Security Analyzer', domain: 'identity_security', supportedInputTypes: ['jwt_token'], executionAdapter: 'native_jwt_decoder_auditor', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'password_audit', engineId: 'password_audit', name: 'AWM Password & Hash Policy Studio', domain: 'identity_security', supportedInputTypes: ['hash_digest', 'policy_sample'], executionAdapter: 'native_hash_algorithm_classifier', runtimeRequirements: 'Local offline engine', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'siem_normalization', engineId: 'siem_normalization', name: 'AWM SIEM Event Normalization Engine', domain: 'soc_operations', supportedInputTypes: ['syslog', 'windows_event', 'json_log'], executionAdapter: 'native_siem_parser', runtimeRequirements: 'Local SQLite WAL', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'soc_correlation', engineId: 'soc_correlation', name: 'AWM SOC Detection & Correlation Engine', domain: 'soc_operations', supportedInputTypes: ['normalized_soc_events'], executionAdapter: 'native_sigma_threshold_correlator', runtimeRequirements: 'Local SQLite WAL', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'ioc_intel', engineId: 'ioc_intel', name: 'AWM IOC & Threat Intel Correlator', domain: 'threat_intel', supportedInputTypes: ['ip', 'domain', 'url', 'sha256', 'md5'], executionAdapter: 'native_ioc_matcher', runtimeRequirements: 'Local SQLite WAL', authorizationRequirements: 'Workspace permission', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'digital_forensics', engineId: 'digital_forensics', name: 'AWM Digital Forensics & Custody Engine', domain: 'forensics', supportedInputTypes: ['case_evidence', 'logs', 'bundles', 'documents'], executionAdapter: 'native_sha256_custody_ledger', runtimeRequirements: 'Local SQLite WAL', authorizationRequirements: 'Case Access + Legal Auth (Gov/Restricted)', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'public_osint', engineId: 'public_osint', name: 'AWM Lawful Public OSINT Engine', domain: 'osint', supportedInputTypes: ['domain', 'organization_name', 'public_entity'], executionAdapter: 'native_dns_rdap_public_fetcher', runtimeRequirements: 'Node.js runtime', authorizationRequirements: 'Lawful Purpose + Case/Auth Ref', aiDependencyStatus: 'optional_ai_enrichment', internetDependencyStatus: 'external_provider_optional', evidenceOutputSupport: true, requiresApprovalForActive: false, defaultStatus: 'OPERATIONAL' },
  { id: 'telecom_governance', engineId: 'telecom_governance', name: 'AWM Telecom Policy & Governance Engine', domain: 'telecom', supportedInputTypes: ['cdr_csv', 'cdr_json', 'cell_site_json', 'official_request'], executionAdapter: 'native_cdr_parser_and_connector_gate', runtimeRequirements: 'AWM_SECRET_KEY for connector; offline for CDR import', authorizationRequirements: 'Legal Authorization Ref + Supervisor Approval', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: true, defaultStatus: 'BLOCKED' },
  { id: 'geospatial_consent', engineId: 'geospatial_consent', name: 'AWM Consent-Gated Geospatial Engine', domain: 'geospatial', supportedInputTypes: ['geojson', 'kml', 'kmz', 'gpx_csv', 'wgs84_point'], executionAdapter: 'native_spatial_parser_haversine_map', runtimeRequirements: 'Local JSZip + WGS84 math', authorizationRequirements: 'Active Consent Session or Government Legal Auth', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: true, defaultStatus: 'OPERATIONAL' },
  { id: 'kali_managed_runtime', engineId: 'kali_managed_runtime', name: 'AWM Isolated Kali Runtime Engine', domain: 'runtime', supportedInputTypes: ['allowlisted_cli_tool'], executionAdapter: 'sandboxed_spawn_or_proot', runtimeRequirements: 'Linux host + optional Kali rootfs', authorizationRequirements: 'Scoped Engagement + Active Approval', aiDependencyStatus: 'none_native_deterministic', internetDependencyStatus: 'offline_capable', evidenceOutputSupport: true, requiresApprovalForActive: true, defaultStatus: 'OPERATIONAL' },
];

export function getTelecomGovernanceBannerForOrg(organizationId: string): {
  operational: boolean;
  banner: string;
} {
  const db = getDb();
  const keyStatus = getTelecomKeyStatus();
  const operational = db
    .prepare(
      `SELECT id, name FROM provider_integrations
       WHERE organization_id = ? AND provider_domain = 'telecom' AND status = 'OPERATIONAL' LIMIT 1`
    )
    .get(organizationId) as { id: string; name: string } | undefined;
  if (operational) {
    return {
      operational: true,
      banner: `OPERATIONAL — Authorized Carrier Connector "${operational.name}" active (encryption ${keyStatus.configured ? `v${keyStatus.activeVersion}` : 'unconfigured'}).`,
    };
  }
  return {
    operational: false,
    banner: TELECOM_UNCONFIGURED_BANNER,
  };
}

export function getIntelligenceCapabilityRegistry(organizationId: string) {
  const db = getDb();
  const telecomStatus = getTelecomGovernanceBannerForOrg(organizationId);
  const keyStatus = getTelecomKeyStatus();
  const runtimeReady = db
    .prepare(
      `SELECT COUNT(*) as c FROM execution_runtimes
       WHERE organization_id IN ('platform', ?) AND status IN ('ready', 'active')`
    )
    .get(organizationId) as { c: number };

  return ENGINE_CAPABILITY_REGISTRY.map((cap) => {
    if (cap.id === 'telecom_governance') {
      return {
        ...cap,
        status: telecomStatus.operational ? 'OPERATIONAL' : 'PARTIALLY IMPLEMENTED',
        detail: `${telecomStatus.banner} Offline CDR CSV/JSON import & communication timeline analysis remain operational locally.`,
      };
    }
    if (cap.id === 'kali_managed_runtime') {
      return {
        ...cap,
        status: runtimeReady.c > 0 ? 'OPERATIONAL' : 'NOT CONFIGURED',
        detail: `${runtimeReady.c} scoped/platform execution runtime(s) ready.`,
      };
    }
    return {
      ...cap,
      status: cap.defaultStatus,
      detail: cap.requiresApprovalForActive
        ? 'Operational (active target probing requires Asset Registry + Human Approval).'
        : 'Operational locally (offline deterministic execution supported without AI).',
    };
  });
}

declare global {
  var __awmIntelAbortSet: Set<string> | undefined;
}

function getIntelAbortSet(): Set<string> {
  if (!globalThis.__awmIntelAbortSet) {
    globalThis.__awmIntelAbortSet = new Set<string>();
  }
  return globalThis.__awmIntelAbortSet;
}

export function emergencyStopIntelligenceRun(runId: string, actorEmail: string): IntelligenceRunRecord | null {
  getIntelAbortSet().add(runId);
  const db = getDb();
  const row = db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(runId) as
    | IntelligenceRunRecord
    | undefined;
  if (!row) return null;

  const now = new Date().toISOString();
  db.prepare(`
    UPDATE intelligence_runs
    SET status = 'stopped',
        completed_at = COALESCE(completed_at, ?)
    WHERE id = ? AND status IN ('planned', 'running')
  `).run(now, runId);

  writeAuditLog({
    userEmail: actorEmail,
    organizationId: row.organization_id,
    departmentId: row.department_id,
    action: 'INTELLIGENCE_RUN_EMERGENCY_STOPPED',
    resourceType: 'intelligence_run',
    resourceId: runId,
  });

  return db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(runId) as IntelligenceRunRecord;
}

export function classifyInvestigationInput(params: {
  prompt: string;
  targetInput?: string;
  attachments?: IntelligenceAttachment[];
}): {
  targetType: ClassifiedTargetType;
  detectedIndicators: string[];
  rationale: string;
} {
  const combined = `${params.prompt}\n${params.targetInput || ''}\n${(params.attachments || [])
    .map((a) => `${a.filename}\n${a.content.slice(0, 1200)}`)
    .join('\n')}`;

  const attachmentNames = (params.attachments || []).map((a) => a.filename.toLowerCase());
  const indicators: string[] = [];

  if (/\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/.test(combined)) {
    indicators.push('JWT Bearer Token structure');
    return { targetType: 'jwt_token', detectedIndicators: indicators, rationale: 'Detected 3-segment JWT header.payload.signature token.' };
  }
  if (
    attachmentNames.some((n) => n.includes('androidmanifest') || n.endsWith('.apk')) ||
    /<manifest[^>]+package=/i.test(combined) ||
    /uses-permission/i.test(combined)
  ) {
    indicators.push('AndroidManifest.xml / APK artifact');
    return { targetType: 'mobile_apk_manifest', detectedIndicators: indicators, rationale: 'Detected Android mobile manifest or APK structure.' };
  }
  if (
    attachmentNames.some((n) => n.includes('dockerfile')) ||
    (/^\s*FROM\s+[a-z0-9._/-]+/im.test(combined) && /\b(RUN|EXPOSE|USER|CMD|ENTRYPOINT)\b/.test(combined))
  ) {
    indicators.push('Dockerfile container build spec');
    return { targetType: 'dockerfile_container', detectedIndicators: indicators, rationale: 'Detected Dockerfile instructions.' };
  }
  if (
    attachmentNames.some((n) => n.endsWith('.tf') || n.endsWith('.yaml') || n.endsWith('.yml')) ||
    /\bresource\s+"aws_|apiVersion:\s*apps\/v1|kind:\s*Deployment|services:\s*\n/i.test(combined)
  ) {
    indicators.push('Terraform/Kubernetes/Compose IaC');
    return { targetType: 'iac_manifest', detectedIndicators: indicators, rationale: 'Detected cloud IaC or Kubernetes/Compose manifest.' };
  }
  if (
    attachmentNames.some((n) => n.endsWith('package.json') || n.endsWith('requirements.txt') || n.endsWith('pom.xml')) ||
    (/"dependencies"\s*:/.test(combined) && /"\w+"\s*:\s*"[\^~>=<0-9]/.test(combined))
  ) {
    indicators.push('Software dependency manifest');
    return { targetType: 'dependency_manifest', detectedIndicators: indicators, rationale: 'Detected npm/PyPI/Maven dependency manifest.' };
  }
  if (
    attachmentNames.some((n) => /\.(ts|tsx|js|jsx|py|java|php|go|c|cpp)$/.test(n)) ||
    /\b(eval\(|exec\(|child_process|SELECT\s+\*\s+FROM|innerHTML\s*=|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{25,})\b/i.test(combined)
  ) {
    indicators.push('Source code / embedded secret pattern');
    return { targetType: 'source_code_snippet', detectedIndicators: indicators, rationale: 'Detected application source code or hardcoded secret syntax.' };
  }
  if (/\b(\$2[aby]\$\d{2}\$|\$argon2|\$6\$|[a-f0-9]{32}|[a-f0-9]{40})\b/i.test(combined) && /hash|password|digest|audit/i.test(combined)) {
    indicators.push('Cryptographic password hash');
    return { targetType: 'password_hash', detectedIndicators: indicators, rationale: 'Detected cryptographic hash digest for policy/algorithm classification.' };
  }
  if (/\b(syslog|Failed password|EventID|4625|4688|mimikatz|certutil|src_ip|sshd\[|kernel:)\b/i.test(combined)) {
    indicators.push('SIEM/Syslog security event telemetry');
    return { targetType: 'security_log_telemetry', detectedIndicators: indicators, rationale: 'Detected host, auth, or syslog security telemetry for SIEM analysis.' };
  }
  if (/\b(imsi|imei|msisdn|sim|carrier|telecom|cdr|cell\s+tower)\b/i.test(combined)) {
    indicators.push('Telecom / Subscriber metadata request');
    return { targetType: 'telecom_metadata_request', detectedIndicators: indicators, rationale: 'Detected telecom/SIM investigation context (requires legal auth and configured carrier connector).' };
  }
  if (/\b(gps|latitude|longitude|geospatial|geofence|location\s+session|consent\s+token)\b/i.test(combined)) {
    indicators.push('Geospatial / Consent telemetry');
    return { targetType: 'geospatial_session', detectedIndicators: indicators, rationale: 'Detected consent-gated geospatial investigation context.' };
  }
  if (/\b(sha256|ioc|indicator|threat\s+actor|c2|ransomware)\b/i.test(combined)) {
    indicators.push('Threat IOC Indicator');
    return { targetType: 'ioc_indicator', detectedIndicators: indicators, rationale: 'Detected IOC/threat intelligence lookup intent.' };
  }
  if (/\b(osint|person|company|organization|business|public\s+profile|background)\b/i.test(combined)) {
    indicators.push('Public OSINT Subject');
    return { targetType: 'person_public_osint', detectedIndicators: indicators, rationale: 'Detected lawful public OSINT investigation request.' };
  }
  if (/https?:\/\/[^\s]+\/api|\/v[0-9]+\/|graphql|openapi|swagger/i.test(combined)) {
    indicators.push('API Endpoint');
    return { targetType: 'api_endpoint', detectedIndicators: indicators, rationale: 'Detected REST/GraphQL API endpoint signature.' };
  }
  if (/https?:\/\/[^\s]+/i.test(combined)) {
    indicators.push('Web Application URL');
    return { targetType: 'web_application', detectedIndicators: indicators, rationale: 'Detected HTTP/HTTPS web application target.' };
  }
  if (/\b(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}\b/.test(combined)) {
    indicators.push('CIDR Network Range');
    return { targetType: 'network_range', detectedIndicators: indicators, rationale: 'Detected IPv4 CIDR network range.' };
  }
  if (/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(combined)) {
    indicators.push('IPv4 Address');
    return { targetType: 'ip_address', detectedIndicators: indicators, rationale: 'Detected IPv4 host target.' };
  }
  if (/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/i.test(combined)) {
    indicators.push('DNS Domain');
    return { targetType: 'domain', detectedIndicators: indicators, rationale: 'Detected domain name target.' };
  }
  if (/\b(case|incident|multi|full\s+investigation)\b/i.test(combined)) {
    indicators.push('Multi-Domain Case');
    return { targetType: 'multi_domain_case', detectedIndicators: indicators, rationale: 'Detected multi-domain incident correlation case.' };
  }

  return {
    targetType: 'organization_business',
    detectedIndicators: ['General Security Inquiry / Entity'],
    rationale: 'Classified as organization/entity intelligence investigation.',
  };
}

export function selectCompatibleEngines(targetType: ClassifiedTargetType): {
  selectedEngines: string[];
  approvalRequiredEngines: string[];
  unavailableIntegrations: string[];
} {
  switch (targetType) {
    case 'source_code_snippet':
      return {
        selectedEngines: ['AWM SAST Studio', 'AWM Secrets Scanner'],
        approvalRequiredEngines: [],
        unavailableIntegrations: [],
      };
    case 'dependency_manifest':
      return {
        selectedEngines: ['AWM SCA Studio', 'AWM Secrets Scanner'],
        approvalRequiredEngines: [],
        unavailableIntegrations: [],
      };
    case 'dockerfile_container':
      return {
        selectedEngines: ['AWM Container Security Studio', 'AWM Secrets Scanner'],
        approvalRequiredEngines: [],
        unavailableIntegrations: ['Local Docker daemon socket inspection (sandboxed static analysis only)'],
      };
    case 'iac_manifest':
      return {
        selectedEngines: ['AWM Cloud & Infrastructure Security', 'AWM Secrets Scanner'],
        approvalRequiredEngines: [],
        unavailableIntegrations: ['Live Cloud Provider IAM/S3 API Connectors (unconfigured)'],
      };
    case 'mobile_apk_manifest':
      return {
        selectedEngines: ['AWM Mobile Security Studio', 'AWM Secrets Scanner'],
        approvalRequiredEngines: [],
        unavailableIntegrations: ['Live Android ADB/Emulator dynamic runtime (not attached)'],
      };
    case 'jwt_token':
      return {
        selectedEngines: ['AWM JWT Security Analyzer'],
        approvalRequiredEngines: [],
        unavailableIntegrations: [],
      };
    case 'password_hash':
      return {
        selectedEngines: ['AWM Password & Hash Auditing Studio'],
        approvalRequiredEngines: [],
        unavailableIntegrations: [],
      };
    case 'security_log_telemetry':
      return {
        selectedEngines: ['AWM Log Normalization Engine', 'AWM Detection & Correlation Engine', 'AWM IOC Analysis Engine'],
        approvalRequiredEngines: [],
        unavailableIntegrations: [],
      };
    case 'ioc_indicator':
      return {
        selectedEngines: ['AWM IOC Analysis Engine', 'AWM Threat Intelligence Correlator'],
        approvalRequiredEngines: [],
        unavailableIntegrations: [],
      };
    case 'telecom_metadata_request':
      return {
        selectedEngines: ['AWM Telecom Policy & Governance Engine'],
        approvalRequiredEngines: ['Supervisor Legal Authorization Gate'],
        unavailableIntegrations: [TELECOM_UNCONFIGURED_BANNER],
      };
    case 'geospatial_session':
      return {
        selectedEngines: ['AWM Consent-Gated Geospatial Engine'],
        approvalRequiredEngines: ['Explicit Device Consent or Legal Authorization'],
        unavailableIntegrations: ['Carrier Assisted-GPS Live Connector (not configured)'],
      };
    case 'person_public_osint':
    case 'organization_business':
    case 'domain':
      return {
        selectedEngines: ['AWM People & Public OSINT Engine', 'AWM Registry & IOC Correlator'],
        approvalRequiredEngines: [],
        unavailableIntegrations: ['Commercial WHOIS/Breach Intelligence Feed (not configured)'],
      };
    case 'web_application':
    case 'api_endpoint':
      return {
        selectedEngines: ['AWM Web/API Passive & Header Posture Probe', 'AWM Registry & Scope Gate'],
        approvalRequiredEngines: ['Active DAST/API Fuzzing Requires Asset Registry + Human Approval'],
        unavailableIntegrations: [],
      };
    case 'ip_address':
    case 'network_range':
      return {
        selectedEngines: ['AWM Network Exposure & Telemetry Correlator', 'AWM Scope & Asset Authorization Check'],
        approvalRequiredEngines: ['Active Port/Service Scanning Requires Asset Registry + Human Approval'],
        unavailableIntegrations: [],
      };
    case 'multi_domain_case':
      return {
        selectedEngines: ['AWM Multi-Domain Case Correlator', 'AWM SOC & Findings Synthesizer'],
        approvalRequiredEngines: [],
        unavailableIntegrations: [],
      };
    default:
      return {
        selectedEngines: ['AWM Intelligence Correlator', 'AWM Scope & Asset Authorization Check'],
        approvalRequiredEngines: ['Active Web/Network/Exploitation Probes Require Human Approval & Registered Scope'],
        unavailableIntegrations: [],
      };
  }
}

export function buildFull22SectionReport(params: {
  run: IntelligenceRunRecord;
  actor: UserRecord;
  caseTitle?: string;
  legalAuthRef?: string | null;
  classificationLabel?: string;
  departmentName?: string | null;
  telecomStatusLine?: string;
  engineResults: OrchestratorEngineResult[];
  aiSummaryText: string | null;
}): string {
  const findings = params.engineResults.flatMap((r) => r.findings);
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const lowCount = findings.filter((f) => f.severity === 'low' || f.severity === 'info').length;
  const unavailable = JSON.parse(params.run.unavailable_integrations_json || '[]') as string[];
  const limitations = JSON.parse(params.run.limitations_json || '[]') as string[];

  const headerLines: string[] = [];
  if (params.run.account_category === 'government') {
    headerLines.push(
      `> **GOVERNMENT CLASSIFICATION HEADER**`,
      `> - **Classification**: ${params.classificationLabel || 'RESTRICTED // GOVERNMENT'}`,
      `> - **Organization ID**: ${params.run.organization_id}`,
      `> - **Department**: ${params.departmentName || params.run.department_id || 'Unassigned Institution Unit'}`,
      `> - **Legal Authorization Reference**: ${params.legalAuthRef || 'RECORDED IN CASE FILE'}`,
      `> - **Lead Operator**: ${params.actor.email}`,
      `> - **Audit Timestamp (UTC)**: ${params.run.completed_at || params.run.created_at}`,
      ''
    );
  }

  return [
    ...headerLines,
    `# AWM AI INTELLIGENCE REPORT — ${params.caseTitle || params.run.target_input}`,
    '',
    '## 1. Executive & Case Summary',
    params.aiSummaryText || `Automated AWM orchestration classified the request as **${params.run.classified_target_type}** and executed ${params.engineResults.length} compatible native engine pipeline(s). Total findings collected: **${findings.length}** (Critical: ${criticalCount}, High: ${highCount}, Medium: ${mediumCount}, Low/Info: ${lowCount}).`,
    '',
    '## 2. Classification & Authorization Metadata',
    `- Account Category: ${params.run.account_category.toUpperCase()}`,
    `- Organization ID: ${params.run.organization_id}`,
    `- Case ID: ${params.run.case_id || 'Standalone Intelligence Run'}`,
    `- Target Type Classified: ${params.run.classified_target_type}`,
    `- AI Engine Mode: ${params.run.ai_provider_used ? `AI Assisted (${params.run.ai_provider_used})` : 'Deterministic Offline AWM Reasoning'}`,
    '',
    '## 3. Target & Scope Definition',
    `- Operator Prompt: ${params.run.prompt}`,
    `- Primary Target Input: ${params.run.target_input}`,
    '',
    '## 4. Compatible Native Engines Selected',
    ...params.engineResults.map((r) => `- **${r.engine}** — Status: \`${r.status}\` — ${r.summary}`),
    '',
    '## 5. Evidence-Backed Findings & Vulnerabilities',
    ...(findings.length > 0
      ? findings.map((f, idx) => `${idx + 1}. **[${f.severity.toUpperCase()}] ${f.title}** (_${f.confidenceTier}_) — ${f.detail}`)
      : ['No positive vulnerabilities or risk matches returned from the inspected inputs.']),
    '',
    '## 6. Risk Assessment Summary',
    `- Critical: ${criticalCount} | High: ${highCount} | Medium: ${mediumCount} | Low/Info: ${lowCount}`,
    '',
    '## 7. Intelligence Entity & Relationship Attribution',
    `- Sourced facts and inferred relationships persisted in \`intelligence_entities\` and \`intelligence_relationships\` for run \`${params.run.id}\`.`,
    '',
    '## 8. Attack Path & Exposure Analysis',
    findings.length > 0
      ? `- Primary risk vector involves ${findings[0].title} (${findings[0].severity}). Prioritize remediation before active exposure.`
      : '- No exploitable attack path derived from current input scope.',
    '',
    '## 9. SIEM / SOC & Threat Telemetry Correlation',
    '- Cross-checked against AWM SIEM events, IOC registry, and active asset scope where compatible.',
    '',
    '## 10. People & Public OSINT Boundary Notice',
    '- AWM strictly separates sourced public facts from inferred relationships and blocks non-consensual private intrusion.',
    '',
    '## 11. Telecom & SIM Governance Status',
    `- ${params.telecomStatusLine || TELECOM_UNCONFIGURED_BANNER}`,
    '',
    '## 12. Geospatial & Consent Verification Status',
    '- Any geospatial telemetry requires verified consent session or government legal authorization.',
    '',
    '## 13. Human-in-the-Loop Approval Decisions',
    '- Active network/exploitation actions remain gated on explicit human authorization records.',
    '',
    '## 14. Remediation & Mitigation Plan',
    ...(findings.length > 0
      ? findings.slice(0, 8).map((f, idx) => `${idx + 1}. For **${f.title}**: ${f.remediation}`)
      : ['Maintain baseline security monitoring and dependency hygiene.']),
    '',
    '## 15. Retesting & Validation Recommendations',
    '- Re-run compatible AWM static/dynamic analyzers after applying code or configuration patches.',
    '',
    '## 16. False-Positive & Confidence Classification',
    '- Findings clearly separate `sourced_fact`, `inferred_relationship`, and `unverified_hypothesis`.',
    '',
    '## 17. Evidence Integrity & Chain of Custody',
    `- Every report generation and evidence inspection event is logged with SHA-256 audit chaining.`,
    '',
    '## 18. Platform Limitations & Sandbox Constraints',
    ...(limitations.length > 0 ? limitations.map((l) => `- ${l}`) : ['- None beyond standard sandbox scope controls.']),
    '',
    '## 19. Unavailable External Integrations',
    ...(unavailable.length > 0 ? unavailable.map((u) => `- ${u}`) : ['- All selected native capabilities executed locally without missing external dependencies.']),
    '',
    '## 20. Data Retention & Privacy Controls',
    '- Tenant retention policies govern automatic expiry across historical telemetry and investigation artifacts.',
    '',
    '## 21. Governance & Multi-Department Audit Summary',
    '- Strict multi-tenant isolation enforced by organization_id and government department_id.',
    '',
    '## 22. Sign-Off & Operator Attribution',
    `- Generated by AWM AI Intelligence Engine | Operator: ${params.actor.email} | Timestamp: ${params.run.completed_at || new Date().toISOString()}`,
  ].join('\n');
}

export async function executeIntelligenceOrchestration(params: {
  actor: UserRecord;
  prompt: string;
  targetInput?: string;
  caseId?: string | null;
  attachments?: IntelligenceAttachment[];
  executeNow?: boolean;
}): Promise<IntelligenceRunRecord> {
  const db = getDb();
  const orgId = params.actor.organization_id || 'org-default-enterprise';
  const deptId = params.actor.department_id ?? null;
  const accountCategory: AccountCategory = params.actor.account_category || 'enterprise';
  const runId = `intel-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  const attachments = (params.attachments || []).slice(0, 10);
  const targetInput = (params.targetInput || params.prompt).trim().slice(0, 500);
  const classification = classifyInvestigationInput({
    prompt: params.prompt,
    targetInput,
    attachments,
  });
  const plan = selectCompatibleEngines(classification.targetType);

  const caseRow = params.caseId
    ? (db.prepare('SELECT * FROM investigation_cases WHERE id = ? AND organization_id = ?').get(params.caseId, orgId) as
        | InvestigationCaseRecord
        | undefined)
    : undefined;
  const effectiveDeptId = caseRow?.department_id ?? deptId;
  const deptRow = effectiveDeptId
    ? (db.prepare('SELECT name FROM government_departments WHERE id = ?').get(effectiveDeptId) as { name: string } | undefined)
    : undefined;
  const activeDeptIds = getUserActiveDepartmentIds(params.actor);

  const stages = [
    { stage: '1_classification', status: 'completed', timestamp: now },
    { stage: '2_tenant_scope_check', status: 'completed', timestamp: now },
    { stage: '3_capability_selection', status: 'completed', timestamp: now },
    { stage: '4_approval_and_policy_gates', status: params.executeNow === false ? 'pending' : 'running', timestamp: now },
    { stage: '5_native_engine_execution', status: params.executeNow === false ? 'pending' : 'running', timestamp: now },
    { stage: '6_cross_domain_correlation', status: 'pending', timestamp: now },
    { stage: '7_ai_reasoning_or_deterministic_synthesis', status: 'pending', timestamp: now },
    { stage: '8_22_section_report_assembly', status: 'pending', timestamp: now },
    { stage: '9_entity_graph_and_audit_persistence', status: 'pending', timestamp: now },
  ];

  db.prepare(`
    INSERT INTO intelligence_runs (
      id, organization_id, department_id, account_category, case_id, prompt, target_input,
      classified_target_type, selected_engines_json, plan_json, executed_engines_json,
      findings_summary_json, limitations_json, unavailable_integrations_json, report_markdown,
      status, ai_provider_used, is_deterministic_fallback, created_by, created_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', '[]', ?, '', ?, NULL, 1, ?, ?, NULL)
  `).run(
    runId,
    orgId,
    effectiveDeptId,
    accountCategory,
    params.caseId ?? null,
    params.prompt.trim(),
    targetInput,
    classification.targetType,
    JSON.stringify(plan.selectedEngines),
    JSON.stringify({
      rationale: classification.rationale,
      detectedIndicators: classification.detectedIndicators,
      approvalRequiredEngines: plan.approvalRequiredEngines,
      stages,
    }),
    JSON.stringify(plan.unavailableIntegrations),
    params.executeNow === false ? 'planned' : 'running',
    params.actor.email,
    now
  );

  if (params.executeNow === false) {
    return db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(runId) as IntelligenceRunRecord;
  }

  const results: OrchestratorEngineResult[] = [];
  const limitations: string[] = [];
  const telecomGovernance = getTelecomGovernanceBannerForOrg(orgId);

  try {
    const abortSet = getIntelAbortSet();
    if (abortSet.has(runId)) {
      throw new Error('Emergency Stop triggered prior to engine execution.');
    }

    const joinedAttachments = attachments.map((a) => `// ${a.filename}\n${a.content}`).join('\n\n');
    const analysisText = joinedAttachments || params.targetInput || params.prompt;

    if (classification.targetType === 'source_code_snippet') {
      const files =
        attachments.length > 0
          ? attachments.map((a) => ({ filename: a.filename, content: a.content }))
          : [{ filename: 'submitted-snippet.ts', content: analysisText }];
      const sast = runSastAnalysis({
        files,
        startedBy: params.actor.email,
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      const sec = runSecretsScan({
        files,
        startedBy: params.actor.email,
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      results.push({
        engine: 'AWM SAST Studio',
        status: 'EXECUTED',
        summary: `Analyzed ${files.length} source file(s), found ${sast.issues.length} static code issue(s).`,
        findings: sast.issues.map((issue) => ({
          title: issue.title,
          severity: issue.severity,
          detail: `${issue.detectionMethod} at ${issue.filename}:${issue.startLine}`,
          remediation: issue.remediation,
          confidenceTier: 'sourced_fact',
        })),
      });
      results.push({
        engine: 'AWM Secrets Scanner',
        status: 'EXECUTED',
        summary: `Scanned for credentials/keys across ${files.length} file(s), found ${sec.matches.length} secret(s).`,
        findings: sec.matches.map((m) => ({
          title: `Exposed Secret: ${m.ruleName}`,
          severity: m.severity,
          detail: `Masked preview ${m.maskedValue} detected at line ${m.line}`,
          remediation: 'Revoke exposed secret immediately and move credential to server-side secret manager.',
          confidenceTier: 'sourced_fact',
        })),
      });
    } else if (classification.targetType === 'dependency_manifest') {
      const manifestContent = attachments[0]?.content || analysisText;
      const manifestName = attachments[0]?.filename?.toLowerCase() || '';
      const ecosystem = manifestName.includes('requirements')
        ? 'pypi'
        : manifestName.includes('pom')
          ? 'maven'
          : 'npm';
      const sca = await runScaAnalysis({
        manifestType: ecosystem,
        manifestContent,
        projectName: attachments[0]?.filename || 'Intelligence Orchestrator Manifest',
        startedBy: params.actor.email,
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      results.push({
        engine: 'AWM SCA Studio',
        status: 'EXECUTED',
        summary: `Parsed ${sca.dependencies.length} dependencies; ${sca.vulnerabilities.length} vulnerable package match(es).`,
        findings: sca.vulnerabilities.map((v) => ({
          title: `${v.packageName}@${v.version} (${v.cve})`,
          severity: v.severity,
          detail: v.title,
          remediation: `Upgrade ${v.packageName} to ${v.fixedVersion || 'latest patched release'}.`,
          confidenceTier: 'sourced_fact',
        })),
      });
    } else if (classification.targetType === 'dockerfile_container') {
      const container = runContainerSecurityAnalysis({
        dockerfileContent: analysisText,
        imageName: attachments[0]?.filename || 'Dockerfile',
        startedBy: params.actor.email,
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      results.push({
        engine: 'AWM Container Security Studio',
        status: 'EXECUTED',
        summary: `Inspected container specification; ${container.issues.length} security issue(s).`,
        findings: container.issues.map((issue) => ({
          title: issue.title,
          severity: issue.severity,
          detail: issue.detail,
          remediation: issue.remediation,
          confidenceTier: 'sourced_fact',
        })),
      });
    } else if (classification.targetType === 'iac_manifest') {
      const iac = runCloudIacAnalysis({
        iacFormat: 'auto',
        content: analysisText,
        filename: attachments[0]?.filename || 'IaC Specification',
        startedBy: params.actor.email,
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      results.push({
        engine: 'AWM Cloud & Infrastructure Security',
        status: 'EXECUTED',
        summary: `Audited IaC manifest; detected ${iac.issues.length} misconfiguration(s).`,
        findings: iac.issues.map((issue) => ({
          title: issue.title,
          severity: issue.severity,
          detail: issue.detail,
          remediation: issue.remediation,
          confidenceTier: 'sourced_fact',
        })),
      });
    } else if (classification.targetType === 'mobile_apk_manifest') {
      const mobile = await runMobileApkAnalysis({
        manifestXmlText: analysisText,
        appLabel: attachments[0]?.filename || 'Submitted AndroidManifest.xml',
        startedBy: params.actor.email,
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      results.push({
        engine: 'AWM Mobile Security Studio',
        status: 'EXECUTED',
        summary: `Inspected Android manifest for ${mobile.packageName}; ${mobile.issues.length} issue(s).`,
        findings: mobile.issues.map((issue) => ({
          title: issue.title,
          severity: issue.severity,
          detail: issue.detail,
          remediation: issue.remediation,
          confidenceTier: 'sourced_fact',
        })),
      });
    } else if (classification.targetType === 'jwt_token') {
      const match = analysisText.match(/eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/);
      if (match) {
        const jwtRes = analyzeJwtToken({
          token: match[0],
          startedBy: params.actor.email,
          organizationId: orgId,
          departmentId: effectiveDeptId,
        });
        results.push({
          engine: 'AWM JWT Security Analyzer',
          status: 'EXECUTED',
          summary: `Decoded JWT header/claims; expiry: ${jwtRes.expiryStatus}; ${jwtRes.issues.length} issue(s).`,
          findings: jwtRes.issues.map((issue) => ({
            title: issue.title,
            severity: issue.severity,
            detail: issue.detail,
            remediation: issue.remediation,
            confidenceTier: 'sourced_fact',
          })),
        });
      }
    } else if (classification.targetType === 'password_hash') {
      const tokens = analysisText
        .split(/\s+/)
        .filter((t) => /^\$2[aby]\$|^\$argon2|^\$6\$|^[a-f0-9]{32,64}$/i.test(t))
        .slice(0, 10);
      const pwRes = await runPasswordAudit({
        action: 'identify_and_policy',
        hashes: tokens.length > 0 ? tokens : [targetInput],
        startedBy: params.actor.email,
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      const classifications = 'classifications' in pwRes ? pwRes.classifications : [];
      results.push({
        engine: 'AWM Password & Hash Auditing Studio',
        status: 'EXECUTED',
        summary: `Classified ${classifications.length} hash digest(s) without unauthorized brute-force.`,
        findings: classifications.map((c) => ({
          title: `Hash Algorithm: ${c.detectedType}`,
          severity: c.salted ? 'info' : 'high',
          detail: `Hashcat Mode: ${c.hashcatMode ?? 'N/A'} | Salted: ${c.salted ? 'Yes' : 'No'} | ${c.notes}`,
          remediation: c.salted ? 'Maintain Argon2id/bcrypt policy.' : 'Migrate unsalted fast digests to Argon2id.',
          confidenceTier: 'sourced_fact',
        })),
      });
    } else if (classification.targetType === 'security_log_telemetry') {
      const lines = analysisText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 30);
      const ingested = ingestSocEvents({
        events: lines.map((rawLog) => ({ rawLog, sourceType: 'linux_syslog' as const })),
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      const correlated = runDetectionAndCorrelationEngine(ingested.ingestedEvents, {
        organizationId: orgId,
        departmentId: effectiveDeptId,
      });
      results.push({
        engine: 'AWM SIEM & Detection Correlation Engine',
        status: 'EXECUTED',
        summary: `Ingested ${ingested.ingestedEvents.length} telemetry line(s); triggered ${correlated.alertsTriggered.length} alert(s).`,
        findings: correlated.alertsTriggered.map((a) => ({
          title: a.title,
          severity: a.severity,
          detail: a.description,
          remediation: 'Escalate alert inside AWM SOC Workspace and validate correlated host/user telemetry.',
          confidenceTier: 'sourced_fact',
        })),
      });
    } else if (classification.targetType === 'ioc_indicator') {
      const iocMatch = analysisText.match(/\b([a-f0-9]{64}|(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9.-]+\.[a-z]{2,})\b/i);
      const val = iocMatch ? iocMatch[1] : targetInput;
      const lookup = lookupIocInTelemetry(val, orgId, activeDeptIds.length > 0 ? activeDeptIds : null);
      results.push({
        engine: 'AWM IOC Analysis Engine',
        status: 'EXECUTED',
        summary: `IOC lookup for "${lookup.indicator}": ${lookup.iocRecord ? 'Known Threat IOC Matched' : 'No local IOC feed match'}, ${lookup.matchingEvents.length} telemetry hit(s).`,
        findings: lookup.iocRecord
          ? [
              {
                title: `IOC Match: ${lookup.iocRecord.threat_family}`,
                severity: lookup.iocRecord.severity,
                detail: `Indicator ${lookup.iocRecord.value} (${lookup.iocRecord.indicator_type}) matched telemetry events: ${lookup.matchingEvents.length}.`,
                remediation: 'Quarantine affected endpoints and block indicator in firewall/DNS.',
                confidenceTier: 'sourced_fact',
              },
            ]
          : [],
      });
    } else if (classification.targetType === 'telecom_metadata_request') {
      results.push({
        engine: 'AWM Telecom & SIM Governance Engine',
        status: telecomGovernance.operational ? 'PARTIAL' : 'BLOCKED',
        summary: telecomGovernance.operational
          ? `${telecomGovernance.banner} Submit case-linked requests with Legal Auth Reference inside the Telecom Governance Workspace.`
          : TELECOM_UNCONFIGURED_BANNER,
        findings: [],
      });
      if (!telecomGovernance.operational) {
        limitations.push(TELECOM_UNCONFIGURED_BANNER);
      }
    } else if (classification.targetType === 'geospatial_session') {
      results.push({
        engine: 'AWM Consent-Gated Geospatial Engine',
        status: 'PARTIAL',
        summary: 'Direct tracking blocked in prompt orchestrator; create a consent-verified session inside Telecom & Geospatial Workspace.',
        findings: [],
      });
      limitations.push('Geospatial tracking requires an active consent token or government legal authorization record.');
    } else if (
      classification.targetType === 'person_public_osint' ||
      classification.targetType === 'organization_business' ||
      classification.targetType === 'domain'
    ) {
      const osint = await runPublicOsintInvestigation({
        organizationId: orgId,
        departmentId: effectiveDeptId,
        caseId: params.caseId,
        subjectType: classification.targetType === 'domain' ? 'domain_footprint' : 'organization',
        subjectQuery: targetInput,
        purpose: params.prompt,
        authorizationRef: params.caseId || `INTEL-${runId}`,
        createdBy: params.actor.email,
      });
      if (osint.policyBlocked) {
        results.push({
          engine: 'AWM People & Public OSINT Engine',
          status: 'BLOCKED',
          summary: osint.policyReason || 'Blocked by lawful OSINT policy.',
          findings: [],
        });
        limitations.push(osint.policyReason || 'Blocked by lawful OSINT policy.');
      } else {
        const facts = JSON.parse(osint.record.sourced_facts_json || '[]') as Array<{
          fact: string;
          category: string;
          source: string;
        }>;
        results.push({
          engine: 'AWM People & Public OSINT Engine',
          status: 'EXECUTED',
          summary: `Collected ${facts.length} sourced public fact(s) without violating privacy policy.`,
          findings: facts.map((f) => ({
            title: `Public OSINT Fact (${f.category})`,
            severity: 'info',
            detail: `${f.fact} [Source: ${f.source}]`,
            remediation: 'Verify public exposure aligns with organization asset registry.',
            confidenceTier: 'sourced_fact',
          })),
        });
      }
    } else if (
      classification.targetType === 'web_application' ||
      classification.targetType === 'api_endpoint'
    ) {
      const urlMatch = `${targetInput} ${params.prompt}`.match(/https?:\/\/[^\s"'<>]+/i);
      const candidateUrl = urlMatch ? urlMatch[0] : targetInput;
      const engineId: EngineId = classification.targetType === 'api_endpoint' ? 'api_security' : 'dast';
      const urlSafety = validateUrlSafety(candidateUrl);
      const scopeCheck = validateExecutionScope({
        target: candidateUrl,
        engineId,
        requiresActiveApproval: true,
        organizationId: orgId,
      });

      if (!urlSafety.valid || !scopeCheck.allowed) {
        const blockReason = !urlSafety.valid
          ? urlSafety.error || 'Target URL blocked by safety policy.'
          : scopeCheck.reason || 'Active web/API scanning blocked until target is registered & approved.';
        limitations.push(blockReason);
        results.push({
          engine: classification.targetType === 'api_endpoint' ? 'AWM API Security Engine' : 'AWM Web & DAST Studio',
          status: 'BLOCKED',
          summary: blockReason,
          findings: [],
        });
      } else {
        const isFixture = isLocalFixtureUrl(candidateUrl) || scopeCheck.isLocalFixture === true;
        const addrSafety = await validateResolvedAddressSafety(candidateUrl, { allowLocalFixture: isFixture });
        if (!addrSafety.safe) {
          const reason = addrSafety.error || 'SSRF protection blocked private IP target.';
          limitations.push(reason);
          results.push({
            engine: 'AWM SSRF & Scope Guard',
            status: 'BLOCKED',
            summary: reason,
            findings: [],
          });
        } else {
          try {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 3000);
            const res = await fetch(candidateUrl, {
              method: 'GET',
              redirect: 'manual',
              signal: controller.signal,
            });
            clearTimeout(timer);
            const findings: OrchestratorEngineResult['findings'] = [];
            if (!res.headers.get('content-security-policy')) {
              findings.push({
                title: 'Missing Content-Security-Policy Header',
                severity: 'medium',
                detail: `HTTP ${res.status} response from ${candidateUrl} omitted Content-Security-Policy.`,
                remediation: 'Configure a restrictive Content-Security-Policy header.',
                confidenceTier: 'sourced_fact',
              });
            }
            if (!res.headers.get('x-content-type-options')) {
              findings.push({
                title: 'Missing X-Content-Type-Options Header',
                severity: 'low',
                detail: `HTTP ${res.status} response omitted X-Content-Type-Options: nosniff.`,
                remediation: 'Set X-Content-Type-Options: nosniff on HTTP responses.',
                confidenceTier: 'sourced_fact',
              });
            }
            if (candidateUrl.startsWith('https://') && !res.headers.get('strict-transport-security')) {
              findings.push({
                title: 'Missing Strict-Transport-Security Header',
                severity: 'medium',
                detail: `HTTPS endpoint ${candidateUrl} did not return HSTS header.`,
                remediation: 'Enable Strict-Transport-Security with appropriate max-age.',
                confidenceTier: 'sourced_fact',
              });
            }
            results.push({
              engine: classification.targetType === 'api_endpoint' ? 'AWM API Security Engine' : 'AWM Web & DAST Studio',
              status: 'EXECUTED',
              summary: `Authorized passive HTTP inspection on ${candidateUrl} returned HTTP ${res.status}; ${findings.length} header posture issue(s).`,
              findings,
            });
          } catch (probeErr) {
            const detail = probeErr instanceof Error ? probeErr.message : 'Probe unreachable';
            limitations.push(`Authorized HTTP posture probe could not reach target: ${detail}`);
            results.push({
              engine: classification.targetType === 'api_endpoint' ? 'AWM API Security Engine' : 'AWM Web & DAST Studio',
              status: 'PARTIAL',
              summary: `Authorized scope verified for ${candidateUrl}, but network probe could not connect (${detail}).`,
              findings: [],
            });
          }
        }
      }
    } else if (
      classification.targetType === 'ip_address' ||
      classification.targetType === 'network_range'
    ) {
      const ipMatch = `${targetInput} ${params.prompt}`.match(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/);
      const netTarget = ipMatch ? ipMatch[0] : targetInput;
      const scopeCheck = validateExecutionScope({
        target: netTarget,
        engineId: 'network',
        requiresActiveApproval: true,
        organizationId: orgId,
      });

      const baseHost = netTarget.split('/')[0];
      const iocLookup = lookupIocInTelemetry(baseHost, orgId, activeDeptIds.length > 0 ? activeDeptIds : null);

      results.push({
        engine: 'AWM Network Scope & Approval Gate',
        status: scopeCheck.allowed ? 'EXECUTED' : 'BLOCKED',
        summary: scopeCheck.allowed
          ? `Authorized scope verified on asset "${scopeCheck.asset?.name || netTarget}".`
          : scopeCheck.reason || 'Active network port scan blocked without Asset Registry registration & Human Approval.',
        findings: [],
      });
      if (!scopeCheck.allowed && scopeCheck.reason) {
        limitations.push(scopeCheck.reason);
      }

      results.push({
        engine: 'AWM Registry & IOC Telemetry Correlator',
        status: 'EXECUTED',
        summary: `Correlated ${netTarget} against scoped telemetry: ${iocLookup.matchingEvents.length} SOC event match(es).`,
        findings: iocLookup.iocRecord
          ? [
              {
                title: `Network IOC Match: ${iocLookup.iocRecord.threat_family}`,
                severity: iocLookup.iocRecord.severity,
                detail: `${iocLookup.iocRecord.value} matched ${iocLookup.matchingEvents.length} scoped event(s).`,
                remediation: 'Isolate affected host and apply perimeter block rule.',
                confidenceTier: 'sourced_fact',
              },
            ]
          : [],
      });
    } else if (classification.targetType === 'multi_domain_case') {
      const rawCases = db
        .prepare('SELECT * FROM investigation_cases WHERE organization_id = ? ORDER BY updated_at DESC LIMIT 20')
        .all(orgId) as InvestigationCaseRecord[];
      const visibleCases = rawCases.filter((c) => canAccessTenantResource(params.actor, c).allowed);
      const rawFindings = db
        .prepare('SELECT id, title, severity, affected_component, organization_id, department_id FROM findings WHERE organization_id = ? ORDER BY created_at DESC LIMIT 30')
        .all(orgId) as Array<{
        id: string;
        title: string;
        severity: string;
        affected_component: string;
        organization_id: string;
        department_id: string | null;
      }>;
      const scopedFindings = filterTenantRows(params.actor, rawFindings);
      const rawAlerts = db
        .prepare('SELECT id, title, severity, description, organization_id, department_id FROM soc_alerts WHERE organization_id = ? ORDER BY created_at DESC LIMIT 20')
        .all(orgId) as Array<{
        id: string;
        title: string;
        severity: string;
        description: string;
        organization_id: string;
        department_id: string | null;
      }>;
      const scopedAlerts = filterTenantRows(params.actor, rawAlerts);

      const correlatedFindings: OrchestratorEngineResult['findings'] = [
        ...scopedFindings.slice(0, 5).map((f) => ({
          title: f.title,
          severity: f.severity,
          detail: `Scoped vulnerability finding on ${f.affected_component}`,
          remediation: 'Track remediation inside AWM Findings Management.',
          confidenceTier: 'sourced_fact' as const,
        })),
        ...scopedAlerts.slice(0, 5).map((a) => ({
          title: `SOC Alert: ${a.title}`,
          severity: a.severity,
          detail: a.description,
          remediation: 'Investigate correlated alert inside AWM SOC Workspace.',
          confidenceTier: 'sourced_fact' as const,
        })),
      ];

      results.push({
        engine: 'AWM Multi-Domain Case & SOC Correlator',
        status: 'EXECUTED',
        summary: `Correlated ${visibleCases.length} accessible case(s), ${scopedFindings.length} finding(s), and ${scopedAlerts.length} SOC alert(s) within tenant scope.`,
        findings: correlatedFindings,
      });
    } else {
      limitations.push(
        'Active web/network exploitation against live external hosts requires registered Asset Registry authorization + explicit Human Approval inside the target Studio or Bug Hunter module.'
      );
      results.push({
        engine: 'AWM Scope & Asset Authorization Correlator',
        status: 'PARTIAL',
        summary: `Target "${targetInput}" classified as ${classification.targetType}. Prepared scoped assessment plan requiring explicit target registration for active probes.`,
        findings: [],
      });
    }

    if (abortSet.has(runId)) {
      abortSet.delete(runId);
      throw new Error('Emergency Stop triggered during orchestration execution.');
    }

    const aiRes = await tryOptionalAiReasoning({
      systemInstruction:
        'You are the AWM Intelligence Analyst. Summarize ONLY the verified engine outputs cleanly in 3-4 sentences without fabricating findings.',
      userPrompt: `Target Type: ${classification.targetType}\nPrompt: ${params.prompt}\nEngine Results: ${JSON.stringify(results).slice(0, 6000)}`,
    });

    const completedAt = new Date().toISOString();
    const updatedStages = stages.map((s) => ({
      ...s,
      status: 'completed',
      timestamp: completedAt,
    }));

    const draftRun = db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(runId) as IntelligenceRunRecord;
    draftRun.ai_provider_used = aiRes.usedProvider;
    draftRun.is_deterministic_fallback = aiRes.usedProvider ? 0 : 1;
    draftRun.completed_at = completedAt;
    draftRun.limitations_json = JSON.stringify(limitations);

    const reportMarkdown = buildFull22SectionReport({
      run: draftRun,
      actor: params.actor,
      caseTitle: caseRow?.title,
      legalAuthRef: caseRow?.legal_auth_reference,
      classificationLabel: caseRow?.classification_label,
      departmentName: deptRow?.name ?? null,
      telecomStatusLine: telecomGovernance.banner,
      engineResults: results,
      aiSummaryText: aiRes.text,
    });

    const findingsSummary = results.flatMap((r) => r.findings);

    db.prepare(`
      UPDATE intelligence_runs
      SET plan_json = ?,
          executed_engines_json = ?,
          findings_summary_json = ?,
          limitations_json = ?,
          report_markdown = ?,
          status = 'completed',
          ai_provider_used = ?,
          is_deterministic_fallback = ?,
          completed_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify({
        rationale: classification.rationale,
        detectedIndicators: classification.detectedIndicators,
        approvalRequiredEngines: plan.approvalRequiredEngines,
        stages: updatedStages,
      }),
      JSON.stringify(results.map((r) => ({ engine: r.engine, status: r.status, summary: r.summary }))),
      JSON.stringify(findingsSummary),
      JSON.stringify(limitations),
      reportMarkdown,
      aiRes.usedProvider,
      aiRes.usedProvider ? 0 : 1,
      completedAt,
      runId
    );

    // Persist summary entities into graph (fix: include runId binding parameter)
    const targetEntId = `ent-${crypto.randomUUID().slice(0, 10)}`;
    db.prepare(`
      INSERT INTO intelligence_entities (
        id, organization_id, department_id, case_id, run_id, entity_type, entity_value,
        confidence_tier, source_engine, attributes_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'sourced_fact', 'awm_orchestrator', ?, ?)
    `).run(
      targetEntId,
      orgId,
      effectiveDeptId,
      params.caseId ?? null,
      runId,
      classification.targetType,
      targetInput,
      JSON.stringify({ indicatorCount: classification.detectedIndicators.length }),
      completedAt
    );

    for (const f of findingsSummary.slice(0, 12)) {
      const fEntId = `ent-${crypto.randomUUID().slice(0, 10)}`;
      db.prepare(`
        INSERT INTO intelligence_entities (
          id, organization_id, department_id, case_id, run_id, entity_type, entity_value,
          confidence_tier, source_engine, attributes_json, created_at
        ) VALUES (?, ?, ?, ?, ?, 'finding_evidence', ?, ?, 'awm_orchestrator', ?, ?)
      `).run(
        fEntId,
        orgId,
        effectiveDeptId,
        params.caseId ?? null,
        runId,
        f.title,
        f.confidenceTier,
        JSON.stringify({ severity: f.severity }),
        completedAt
      );
      db.prepare(`
        INSERT INTO intelligence_relationships (
          id, organization_id, department_id, case_id, source_entity_id, target_entity_id,
          relation_type, confidence_tier, evidence_ref, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'exhibits_issue', ?, ?, ?)
      `).run(
        `rel-${crypto.randomUUID().slice(0, 10)}`,
        orgId,
        effectiveDeptId,
        params.caseId ?? null,
        targetEntId,
        fEntId,
        f.confidenceTier,
        runId,
        completedAt
      );
    }

    writeAuditLog({
      userId: params.actor.id,
      userEmail: params.actor.email,
      organizationId: orgId,
      departmentId: effectiveDeptId,
      action: 'INTELLIGENCE_RUN_COMPLETED',
      resourceType: 'intelligence_run',
      resourceId: runId,
      details: { targetType: classification.targetType, findingsCount: findingsSummary.length },
    });

    return db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(runId) as IntelligenceRunRecord;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Orchestration execution error';
    const nextStatus = msg.includes('Emergency Stop') ? 'stopped' : 'failed';
    db.prepare(`
      UPDATE intelligence_runs
      SET status = ?,
          limitations_json = ?,
          completed_at = ?
      WHERE id = ?
    `).run(nextStatus, JSON.stringify([...limitations, msg]), new Date().toISOString(), runId);
    return db.prepare('SELECT * FROM intelligence_runs WHERE id = ?').get(runId) as IntelligenceRunRecord;
  }
}
