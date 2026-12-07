export type UserRole = 'admin' | 'lead_analyst' | 'analyst' | 'viewer';

export type AssetType =
  | 'web'
  | 'api'
  | 'network'
  | 'repo'
  | 'container'
  | 'iac'
  | 'mobile'
  | 'websocket';

export type AuthorizationStatus = 'pending' | 'authorized' | 'revoked';

export type EngineId =
  | 'web_studio'
  | 'dast'
  | 'network'
  | 'fuzzing'
  | 'sqli'
  | 'templates'
  | 'recon'
  | 'dns_tls'
  | 'api_security'
  | 'auth_access'
  | 'jwt'
  | 'sast'
  | 'sca'
  | 'secrets'
  | 'container'
  | 'cloud_iac'
  | 'mobile'
  | 'iot_ot'
  | 'websocket'
  | 'oast'
  | 'exploitation'
  | 'password_audit';

export type EngineOperationalStatus =
  | 'OPERATIONAL'
  | 'DEGRADED'
  | 'NOT CONFIGURED'
  | 'BLOCKED'
  | 'FAILED'
  | 'NOT IMPLEMENTED';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'confirmed' | 'firm' | 'tentative';
export type FindingStatus = 'open' | 'in_review' | 'verified' | 'false_positive' | 'remediated';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'cancelled' | 'failed';
export type ScanMode = 'passive' | 'active' | 'static';
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'expired';

export type RuntimeType = 'local_server' | 'managed_kali' | 'local_agent' | 'cloud_kali';
export type RuntimeStatus = 'OPERATIONAL' | 'DEGRADED' | 'STOPPED' | 'NOT CONFIGURED' | 'NOT DEPLOYED' | 'OFFLINE';

export interface ToolCapabilityInfo {
  tool: string;
  binary: string;
  category: string;
  installed: boolean;
  path: string | null;
  version: string | null;
  note?: string;
}

export type KaliPackageStatus =
  | 'INSTALLED'
  | 'AVAILABLE TO INSTALL'
  | 'INSTALLING'
  | 'UPDATE AVAILABLE'
  | 'FAILED'
  | 'BLOCKED BY HOST CAPABILITY'
  | 'LICENSE REQUIRED'
  | 'NOT SUPPORTED';

export type KaliInstallPolicy = 'on_demand' | 'auto_core';

export interface KaliPackageCatalogItem {
  packageName: string;
  name: string;
  binary: string;
  category: string;
  description: string;
  isMetapackage: boolean;
  estimatedSizeMb: number;
  status: KaliPackageStatus;
  installedVersion: string | null;
  candidateVersion: string | null;
  path: string | null;
  allowInstall: boolean;
  allowRemove: boolean;
  capabilityNote?: string;
  lastError?: string | null;
}

export interface ExecutionRuntimeRecord {
  id: string;
  name: string;
  runtime_type: RuntimeType;
  status: RuntimeStatus;
  endpoint_url: string | null;
  os_info: string | null;
  cpu_cores: number;
  memory_mb: number;
  workspace_root: string | null;
  installed_tools_json: string;
  last_heartbeat_at: string | null;
  last_error: string | null;
  organization_id?: string | null;
  created_by: string;
  created_at: string;
}

export interface EngagementRecord {
  id: string;
  name: string;
  description: string;
  status: 'active' | 'paused' | 'completed';
  target_scope: string;
  exclusions: string;
  rules_of_engagement: string;
  assigned_users_json: string;
  default_runtime_id: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface DiscoveredAssetRecord {
  id: string;
  engagement_id: string;
  organization_id?: string | null;
  department_id?: string | null;
  scan_id: string | null;
  asset_type: 'host' | 'domain' | 'subdomain' | 'ip' | 'port' | 'service' | 'url' | 'api' | 'technology' | 'os';
  value: string;
  parent_value: string | null;
  metadata_json: string;
  source_engine: string;
  created_at: string;
}

export interface AttackPathNode {
  id: string;
  kind: 'asset' | 'port_service' | 'finding' | 'identity_misconfig' | 'impact';
  label: string;
  detail: string;
  severity?: Severity;
}

export interface AttackPathEdge {
  from: string;
  to: string;
  relation: string;
}

export interface AttackPathRecord {
  id: string;
  engagement_id: string;
  organization_id?: string | null;
  department_id?: string | null;
  title: string;
  confidence_tier: 'CONFIRMED' | 'POTENTIAL' | 'UNVERIFIED_HYPOTHESIS';
  nodes_json: string;
  edges_json: string;
  evidence_ids_json: string;
  impact: string;
  validation_steps: string;
  created_by: string;
  created_at: string;
}

export interface TerminalSessionRecord {
  id: string;
  engagement_id: string;
  organization_id?: string | null;
  department_id?: string | null;
  runtime_id: string;
  title: string;
  cwd: string;
  status: 'active' | 'closed';
  created_by: string;
  created_at: string;
}

export interface TerminalExecutionRecord {
  id: string;
  session_id: string;
  engagement_id: string;
  organization_id?: string | null;
  department_id?: string | null;
  runtime_id: string;
  user_email: string;
  pid: number | null;
  cwd: string;
  command: string;
  args_json: string;
  status: 'queued' | 'running' | 'completed' | 'cancelled' | 'failed';
  exit_code: number | null;
  stdout_log: string;
  stderr_log: string;
  duration_ms: number | null;
  started_at: string;
  completed_at: string | null;
}

export type AccountCategory = 'personal' | 'enterprise' | 'government';

export type AccountLifecycleStatus =
  | 'active'
  | 'APPROVED'
  | 'pending_verification'
  | 'PENDING_EMAIL_VERIFICATION'
  | 'PENDING_ADMIN_APPROVAL'
  | 'PENDING_ORGANIZATION_VERIFICATION'
  | 'rejected'
  | 'REJECTED'
  | 'suspended'
  | 'SUSPENDED'
  | 'DISABLED';

export interface TenantMembershipRecord {
  id: string;
  user_id: string;
  organization_id: string;
  organization_name?: string;
  organization_category?: AccountCategory;
  organization_status?: string;
  role: UserRole;
  granular_role: string | null;
  status: 'active' | 'pending' | 'suspended' | 'revoked';
  is_default: number;
  created_at: string;
  updated_at: string;
}

export interface DepartmentMembershipRecord {
  id: string;
  user_id: string;
  organization_id: string;
  department_id: string;
  department_name?: string;
  department_type?: string;
  department_role: 'dept_admin' | 'dept_lead' | 'dept_analyst' | 'dept_auditor' | 'dept_viewer';
  status: 'active' | 'pending' | 'suspended' | 'revoked';
  is_default: number;
  assigned_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface InvitationRecord {
  id: string;
  organization_id: string;
  organization_name?: string;
  department_id: string | null;
  email: string;
  invited_role: UserRole;
  granular_role: string | null;
  department_role: DepartmentMembershipRecord['department_role'] | null;
  invited_by: string;
  status: 'pending' | 'accepted' | 'revoked' | 'expired';
  expires_at: string;
  accepted_by: string | null;
  accepted_at: string | null;
  created_at: string;
}

export interface RegistrationApplicationRecord {
  id: string;
  application_ref: string;
  user_id: string;
  email: string;
  name: string;
  account_category: AccountCategory;
  registration_mode: 'create_personal' | 'create_enterprise' | 'create_government' | 'accept_invitation';
  organization_id: string | null;
  requested_org_name: string | null;
  requested_org_domain: string | null;
  requested_department_name: string | null;
  requested_department_type: string | null;
  department_id: string | null;
  invitation_id: string | null;
  email_verified: number;
  email_verified_at: string | null;
  status: AccountLifecycleStatus;
  reviewer_email: string | null;
  review_notes: string;
  reviewed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface OrganizationVerificationRecord {
  id: string;
  organization_id: string;
  submitted_by: string;
  org_domain: string | null;
  justification: string;
  status: 'pending' | 'verified' | 'rejected' | 'suspended';
  reviewer_email: string | null;
  review_notes: string;
  reviewed_at: string | null;
  created_at: string;
}

export interface ContactInquiryRecord {
  id: string;
  name: string;
  email: string;
  organization: string;
  account_category: AccountCategory | 'general';
  subject: string;
  message: string;
  status: 'received' | 'reviewed' | 'closed';
  created_at: string;
}

export interface UserRecord {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  created_at: string;
  last_login_at: string | null;
  account_category?: AccountCategory;
  organization_id?: string;
  department_id?: string | null;
  department_ids?: string[];
  account_status?: AccountLifecycleStatus;
  email_verified?: number;
  email_verified_at?: string | null;
  granular_role?: string | null;
  custom_permissions_json?: string;
  verified_by?: string | null;
  verified_at?: string | null;
  permissions?: PermissionKey[];
  memberships?: TenantMembershipRecord[];
  department_memberships?: DepartmentMembershipRecord[];
}

export interface AssetRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  name: string;
  type: AssetType;
  target_value: string;
  environment: 'local_fixture' | 'staging' | 'production';
  authorized_scope_patterns: string;
  authorization_status: AuthorizationStatus;
  owner: string;
  created_at: string;
  updated_at: string;
}

export interface ApprovalRecord {
  id: string;
  asset_id: string;
  engine_id: EngineId;
  requested_by: string;
  approved_by: string | null;
  status: ApprovalStatus;
  scope_summary: string;
  justification: string;
  expires_at: string | null;
  created_at: string;
  decided_at: string | null;
}

export interface ScanJobRecord {
  id: string;
  asset_id: string | null;
  engagement_id?: string | null;
  engine_id: EngineId;
  engine_name: string;
  mode: ScanMode;
  status: ScanStatus;
  progress: number;
  target_summary: string;
  config_json: string;
  started_by: string;
  approval_id: string | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface FindingRecord {
  id: string;
  scan_id: string;
  asset_id: string | null;
  engagement_id?: string | null;
  engine_id: EngineId;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  affected_component: string;
  detection_method: string;
  evidence_id: string | null;
  verification_instructions: string;
  remediation_guidance: string;
  status: FindingStatus;
  validation_tier?: ValidationClassification;
  cwe_id?: string | null;
  owasp_category?: string | null;
  assigned_to: string | null;
  fingerprint: string;
  created_at: string;
  updated_at: string;
}

export interface EvidenceRecord {
  id: string;
  scan_id: string;
  asset_id: string | null;
  engagement_id?: string | null;
  engine_id: EngineId;
  evidence_type: string;
  title: string;
  content_json: string;
  raw_excerpt: string;
  created_at: string;
}

export interface EngineHealthRecord {
  engine_id: EngineId;
  name: string;
  category: string;
  version: string;
  status: EngineOperationalStatus;
  capabilities_json: string;
  required_permissions: string;
  last_execution_at: string | null;
  last_test_status: string | null;
  runtime_limitations: string;
  error_details: string | null;
  updated_at: string;
}

export interface AiProviderRecord {
  id: string;
  name: string;
  provider_type: 'gemini' | 'openai_compatible' | 'groq' | 'anthropic_compatible';
  model_id: string;
  endpoint_url: string | null;
  enabled: number;
  is_default: number;
  role?: 'primary' | 'secondary' | 'local';
  rate_limit_rpm?: number;
  request_count?: number;
  tokens_used?: number;
  status: 'OPERATIONAL' | 'NOT CONFIGURED' | 'FAILED' | 'DISABLED';
  last_tested_at: string | null;
  last_error: string | null;
  created_at: string;
}

export interface AiAnalysisRecord {
  id: string;
  provider_id: string;
  model_id: string;
  analysis_type:
    | 'finding_explanation'
    | 'correlation'
    | 'prioritization'
    | 'remediation'
    | 'executive_summary'
    | 'analyst_chat';
  target_ids_json: string;
  prompt_summary: string;
  response_markdown: string;
  is_hypothesis: number;
  tokens_used: number;
  created_by: string;
  created_at: string;
}

export interface DesktopSessionRecord {
  id: string;
  engagement_id: string;
  organization_id?: string | null;
  department_id?: string | null;
  runtime_id: string;
  display: string;
  vnc_port: number;
  pid: number | null;
  status: 'running' | 'stopped' | 'failed';
  resolution: string;
  dpi: number;
  created_by: string;
  started_at: string;
  last_active_at: string;
  stopped_at: string | null;
  recovery_note: string | null;
}

export interface RuntimeResourcePolicyRecord {
  runtime_id: string;
  max_ram_mb: number | null;
  max_cpu_percent: number | null;
  max_disk_mb: number | null;
  desktop_resolution: string;
  auto_recover: number;
  updated_by: string;
  updated_at: string;
}

export interface HostResourceTelemetry {
  cpuCores: number;
  loadAvg: [number, number, number];
  hostTotalMemMb: number;
  hostFreeMemMb: number;
  cgroupMemLimitMb: number | null;
  cgroupMemCurrentMb: number | null;
  effectiveMemLimitMb: number;
  effectiveMemFreeMb: number;
  cgroupCpuQuotaPercent: number | null;
  pidsCurrent: number | null;
  pidsMax: number | null;
  diskTotalGb: number;
  diskFreeGb: number;
  diskUsedPercent: number;
  kaliProcessCount: number;
  memoryPressure: 'normal' | 'elevated' | 'critical';
  warnings: string[];
}

export interface DesktopAppInfo {
  id: string;
  name: string;
  binary: string;
  packageName: string | null;
  category: string;
  description: string;
  status: 'Installed' | 'Available' | 'Missing' | 'Installation required' | 'License required' | 'Runtime unavailable';
  path: string | null;
  installable: boolean;
  launchCommand: string;
  terminalOnly?: boolean;
}

export type ExecutionMode = 'autonomous_ai' | 'human_supervised_ai' | 'human_manual';

export type AssessmentStage =
  | 'target_registration'
  | 'reconnaissance'
  | 'asset_discovery'
  | 'attack_surface_analysis'
  | 'security_testing'
  | 'vulnerability_investigation'
  | 'ai_validation'
  | 'remediation'
  | 'retesting'
  | 'final_reporting'
  | 'completed';

export type ValidationClassification =
  | 'confirmed'
  | 'probable'
  | 'potential'
  | 'informational'
  | 'false_positive'
  | 'not_verified';

export type RetestOutcome =
  | 'pending'
  | 'resolved'
  | 'remains'
  | 'regression'
  | 'blocked'
  | 'additional_testing_required';

export type CapabilityStatus =
  | 'IMPLEMENTED'
  | 'PARTIALLY IMPLEMENTED'
  | 'BLOCKED'
  | 'FAILED'
  | 'NOT IMPLEMENTED'
  | 'NOT VERIFIED';

export interface AiAgentDefinition {
  id: string;
  order: number;
  name: string;
  role: string;
  stage: AssessmentStage;
  nativeEngines: EngineId[];
  requiredPermissions: string;
  evidenceRequirements: string;
  resourceLimits: string;
  requiresApprovalForActive: boolean;
  supportsOfflineDeterministic: boolean;
}

export interface AiAssessmentRecord {
  id: string;
  engagement_id: string;
  asset_id: string;
  target_url: string;
  execution_mode: ExecutionMode;
  status: 'running' | 'paused' | 'awaiting_approval' | 'completed' | 'stopped' | 'failed';
  current_stage: AssessmentStage;
  automation_ratio_pct: number;
  selected_engines_json: string;
  plan_json: string;
  attack_surface_json: string;
  limitations_json: string;
  started_by: string;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface AiAgentTaskRecord {
  id: string;
  assessment_id: string;
  agent_id: string;
  agent_name: string;
  stage: AssessmentStage;
  task_title: string;
  status: 'queued' | 'running' | 'awaiting_approval' | 'completed' | 'rejected' | 'skipped' | 'failed' | 'paused';
  assigned_operator: string | null;
  engine_id: string | null;
  scan_id: string | null;
  approval_id: string | null;
  input_json: string;
  output_json: string;
  evidence_ids_json: string;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface RemediationProposalRecord {
  id: string;
  assessment_id: string | null;
  finding_id: string;
  title: string;
  rationale: string;
  patch_before: string;
  patch_after: string;
  config_fix: string;
  status: 'pending_approval' | 'approved' | 'rejected';
  proposed_by: string;
  approved_by: string | null;
  approved_at: string | null;
  retest_status: RetestOutcome;
  retest_scan_id: string | null;
  retest_notes: string | null;
  retested_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface CapabilityMatrixEntry {
  group: string;
  capability: string;
  engines: string[];
  status: CapabilityStatus;
  details: string;
  limitations: string;
}

export type SocVerificationTier = 'confirmed' | 'suspicious_indicator' | 'unverified_hypothesis';

export type SocSourceType =
  | 'windows_event'
  | 'sysmon'
  | 'linux_auth'
  | 'linux_syslog'
  | 'firewall'
  | 'dns'
  | 'web_access'
  | 'database'
  | 'cloud_audit'
  | 'kubernetes'
  | 'edr'
  | 'application'
  | 'json_stream';

export interface SocCollectorRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  name: string;
  source_type: SocSourceType;
  transport: 'api_push' | 'syslog_ingest' | 'file_import' | 'local_agent' | 'edr_webhook';
  endpoint_or_path: string;
  status: 'OPERATIONAL' | 'DEGRADED' | 'OFFLINE' | 'NOT CONFIGURED' | 'ERROR';
  eps: number;
  ingested_count: number;
  error_count: number;
  last_event_at: string | null;
  last_error: string | null;
  config_json: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface SocEventRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  collector_id: string | null;
  engagement_id: string | null;
  asset_id: string | null;
  source_type: SocSourceType;
  event_format: string;
  raw_log: string;
  raw_hash_sha256: string;
  timestamp: string;
  severity: Severity;
  host: string | null;
  user_name: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  domain: string | null;
  url: string | null;
  process_name: string | null;
  command_line: string | null;
  parent_process: string | null;
  action: string | null;
  outcome: string | null;
  category: string;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  ioc_matches_json: string;
  normalized_json: string;
  is_test_data: number;
  retention_expires_at: string;
  ingested_at: string;
}

export interface SocDetectionRuleRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  name: string;
  description: string;
  category: string;
  severity: Severity;
  logic_type: 'pattern' | 'threshold' | 'correlation' | 'uba' | 'ioc';
  pattern_json: string;
  correlation_window_sec: number;
  threshold_count: number;
  mitre_tactic: string;
  mitre_technique: string;
  enabled: number;
  hit_count: number;
  last_triggered_at: string | null;
  created_at: string;
}

export interface SocAlertRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  rule_id: string | null;
  collector_id: string | null;
  asset_id: string | null;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  verification_tier: SocVerificationTier;
  status: 'new' | 'triaged' | 'investigating' | 'escalated' | 'resolved' | 'false_positive';
  mitre_tactic: string | null;
  mitre_technique: string | null;
  host: string | null;
  user_name: string | null;
  src_ip: string | null;
  event_ids_json: string;
  linked_finding_ids_json: string;
  ioc_ids_json: string;
  incident_id: string | null;
  assigned_to: string | null;
  ai_triage_json: string;
  created_at: string;
  updated_at: string;
}

export interface SocIocRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  indicator_type: 'ip' | 'domain' | 'url' | 'sha256' | 'md5' | 'sha1' | 'malware_family';
  value: string;
  threat_family: string;
  severity: Severity;
  confidence_score: number;
  status: 'active' | 'expired' | 'false_positive';
  source: string;
  tags_json: string;
  first_seen: string;
  last_seen: string;
  hit_count: number;
  notes: string;
}

export interface SocTimelineEntry {
  timestamp: string;
  source: 'event' | 'alert' | 'forensics' | 'response' | 'pentest_correlation' | 'analyst';
  reference_id: string;
  title: string;
  detail: string;
  mitre_technique?: string | null;
}

export interface SocIncidentRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  title: string;
  summary: string;
  severity: Severity;
  status: 'new' | 'investigating' | 'contained' | 'eradicated' | 'recovered' | 'closed';
  priority: 'p1' | 'p2' | 'p3' | 'p4';
  assigned_to: string | null;
  affected_hosts_json: string;
  affected_users_json: string;
  mitre_techniques_json: string;
  alert_ids_json: string;
  linked_finding_ids_json: string;
  timeline_json: string;
  evidence_hashes_json: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

export type SocResponseActionType =
  | 'endpoint_isolation'
  | 'account_disabling'
  | 'ip_blocking'
  | 'firewall_rule_change'
  | 'process_termination'
  | 'network_containment';

export interface SocResponseActionRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  incident_id: string | null;
  alert_id: string | null;
  action_type: SocResponseActionType;
  target_entity: string;
  parameters_json: string;
  execution_mode: 'dry_run' | 'controlled_local' | 'external_connector';
  dry_run: number;
  status:
    | 'pending_approval'
    | 'approved'
    | 'rejected'
    | 'executed'
    | 'simulated'
    | 'blocked_no_connector'
    | 'rolled_back'
    | 'failed';
  approval_id: string | null;
  requested_by: string;
  approved_by: string | null;
  rollback_plan: string;
  rollback_status: 'not_needed' | 'available' | 'rolled_back';
  result_notes: string | null;
  executed_at: string | null;
  rolled_back_at: string | null;
  created_at: string;
}

export interface SocHuntingQueryRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  name: string;
  description: string;
  filter_json: string;
  created_by: string;
  last_run_at: string | null;
  last_hit_count: number;
  created_at: string;
}

export interface SocForensicArtifactRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  incident_id: string | null;
  artifact_type:
    | 'windows_event_log'
    | 'linux_log'
    | 'process_tree'
    | 'auth_record'
    | 'network_flow'
    | 'file_hash'
    | 'timeline_package';
  title: string;
  source_host: string;
  content_excerpt: string;
  metadata_json: string;
  sha256_hash: string;
  custody_log_json: string;
  collected_by: string;
  collected_at: string;
}

export interface SocAiAgentDefinition {
  id: string;
  order: number;
  name: string;
  role: string;
  specialty: string;
  requiredPermissions: string;
  evidenceRequirements: string;
  supportsOfflineDeterministic: boolean;
}

export interface SocAiInvestigationRecord {
  id: string;
  organization_id?: string | null;
  department_id?: string | null;
  agent_id: string;
  agent_name: string;
  target_type: 'alert' | 'incident' | 'hunt' | 'event_batch' | 'forensics';
  target_id: string;
  status: 'completed' | 'failed';
  summary: string;
  conclusions_json: string;
  cited_event_ids_json: string;
  cited_evidence_ids_json: string;
  mitre_mappings_json: string;
  recommended_actions_json: string;
  provider_used: string | null;
  is_deterministic_fallback: number;
  created_by: string;
  created_at: string;
}

export type PermissionKey =
  | 'view_module'
  | 'use_module'
  | 'create_investigation'
  | 'execute_investigation'
  | 'approve_operation'
  | 'access_evidence'
  | 'access_restricted_case'
  | 'export_reports'
  | 'manage_assets'
  | 'manage_users'
  | 'manage_departments'
  | 'manage_integrations'
  | 'manage_credentials'
  | 'manage_retention_policies'
  | 'access_audit_logs'
  | 'configure_ai_providers'
  | 'configure_engine_policies'
  | 'manage_organization_settings';

export interface OrganizationRecord {
  id: string;
  name: string;
  category: AccountCategory;
  verification_status: 'pending' | 'verified' | 'rejected' | 'suspended';
  verified_by: string | null;
  verified_at: string | null;
  deployment_mode: 'on_premises' | 'private_cloud' | 'hybrid' | 'restricted_network';
  enabled_modules_json: string;
  retention_days: number;
  classification_default: string;
  security_policies_json: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface GovernmentDepartmentRecord {
  id: string;
  institution_id: string;
  name: string;
  department_type: string;
  description: string;
  admin_email: string | null;
  status: 'active' | 'inactive';
  enabled_modules_json: string;
  access_restrictions_json: string;
  policy_notes: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CustomRoleRecord {
  id: string;
  organization_id: string | null;
  category: AccountCategory | 'platform';
  name: string;
  description: string;
  base_role: UserRole;
  permissions_json: string;
  is_system: number;
  created_by: string;
  created_at: string;
}

export interface InvestigationCaseRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  account_category: AccountCategory;
  case_number: string;
  title: string;
  purpose: string;
  legal_auth_reference: string | null;
  classification_label: string;
  restricted: number;
  status: 'open' | 'active' | 'under_review' | 'approved' | 'closed' | 'archived';
  lead_investigator: string;
  supervisor_email: string | null;
  assigned_users_json: string;
  shared_departments_json: string;
  evidence_ids_json: string;
  summary: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface IntelligenceRunRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  account_category: AccountCategory;
  case_id: string | null;
  prompt: string;
  target_input: string;
  classified_target_type: string;
  selected_engines_json: string;
  plan_json: string;
  executed_engines_json: string;
  findings_summary_json: string;
  limitations_json: string;
  unavailable_integrations_json: string;
  report_markdown: string;
  status: 'planned' | 'running' | 'completed' | 'stopped' | 'failed';
  ai_provider_used: string | null;
  is_deterministic_fallback: number;
  created_by: string;
  created_at: string;
  completed_at: string | null;
}

export interface OsintInvestigationRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string | null;
  subject_type: 'person_public' | 'organization' | 'business' | 'domain_footprint';
  subject_query: string;
  purpose: string;
  authorization_ref: string;
  sourced_facts_json: string;
  inferred_relationships_json: string;
  sources_json: string;
  status: 'completed' | 'blocked_policy' | 'failed';
  notes: string;
  created_by: string;
  created_at: string;
}

export interface ProviderIntegrationRecord {
  id: string;
  organization_id: string;
  provider_domain: 'telecom' | 'geospatial' | 'osint' | 'edr_soar' | 'threat_intel';
  name: string;
  endpoint_url: string | null;
  auth_scheme: string;
  has_credentials: number;
  status: 'OPERATIONAL' | 'BLOCKED' | 'NOT CONFIGURED' | 'DISABLED';
  last_checked_at: string | null;
  status_message: string;
  created_by: string;
  created_at: string;
}

export interface TelecomCaseRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string | null;
  phone_number_or_imsi: string;
  carrier_name: string;
  request_type: 'subscriber_metadata_import' | 'official_data_request' | 'cell_site_record_import';
  legal_auth_reference: string;
  purpose: string;
  approval_status: 'pending_supervisor_approval' | 'approved' | 'rejected' | 'blocked_no_provider';
  supervisor_email: string | null;
  provider_id: string | null;
  is_synthetic_fixture: number;
  imported_records_json: string;
  timeline_json: string;
  evidence_sha256: string | null;
  status_banner: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface GeoConsentSessionRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string | null;
  subject_label: string;
  consent_token: string;
  consent_basis: 'explicit_device_consent' | 'government_legal_authorization';
  legal_auth_reference: string | null;
  device_permission_verified: number;
  status: 'active' | 'revoked' | 'expired';
  expires_at: string;
  revoked_at: string | null;
  revoked_by: string | null;
  created_by: string;
  created_at: string;
}

export interface GeoLocationRecord {
  id: string;
  session_id: string;
  organization_id: string;
  latitude: number;
  longitude: number;
  accuracy_meters: number;
  altitude_meters: number | null;
  source_provenance: string;
  is_synthetic_fixture: number;
  recorded_at: string;
  ingested_at: string;
}

export interface EvidenceAccessLogRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string | null;
  evidence_id: string;
  evidence_kind:
    | 'pentest_evidence'
    | 'soc_forensic_artifact'
    | 'telecom_record'
    | 'geo_record'
    | 'case_report'
    | 'investigation_evidence';
  actor_email: string;
  action:
    | 'COLLECT'
    | 'VIEW'
    | 'DOWNLOAD'
    | 'TRANSFER'
    | 'ANALYZE'
    | 'VERIFY'
    | 'EXPORT'
    | 'SHARE'
    | 'HASH_MISMATCH';
  reason: string;
  created_at: string;
}

export interface InvestigationAuthorizationRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string;
  purpose: string;
  legal_basis: string;
  authorization_reference: string;
  authorized_organization: string;
  responsible_department: string;
  assigned_investigator: string;
  approving_authority: string;
  scope: string;
  authorized_data_sources_json: string;
  permitted_activities_json: string;
  start_date: string;
  expiry_date: string;
  approval_status: 'pending' | 'approved' | 'rejected' | 'expired' | 'revoked' | 'suspended';
  restrictions: string;
  supporting_document_ref: string;
  decided_by: string | null;
  decided_at: string | null;
  decision_reason: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface InvestigationEvidenceRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string;
  parent_evidence_id: string | null;
  source: string;
  collector: string;
  collected_at: string;
  original_filename: string;
  mime_type: string;
  file_size: number;
  sha256_hash: string;
  storage_location: string;
  content_text: string;
  metadata_json: string;
  verification_status: 'unverified' | 'verified' | 'mismatch' | 'rejected';
  integrity_last_checked_at: string | null;
  integrity_status: 'valid' | 'mismatch';
  created_at: string;
}

export interface InvestigationTimelineRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string;
  event_timestamp: string;
  event_type:
    | 'observation'
    | 'evidence_collected'
    | 'telecom_event'
    | 'geo_point'
    | 'analysis'
    | 'decision'
    | 'authorization';
  title: string;
  description: string;
  source_ref: string;
  evidence_id: string | null;
  latitude: number | null;
  longitude: number | null;
  confidence_tier: 'sourced_fact' | 'inferred_relationship' | 'analyst_assessment' | 'ai_hypothesis';
  created_by: string;
  created_at: string;
}

export interface InvestigationNoteRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string;
  note_type: 'investigation_note' | 'analyst_assessment' | 'supervisor_review' | 'hypothesis';
  title: string;
  content: string;
  confidence_tier: 'sourced_fact' | 'inferred_relationship' | 'analyst_assessment' | 'ai_hypothesis';
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface InvestigationFindingRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string;
  title: string;
  severity: Severity;
  category: string;
  confidence_tier: 'confirmed_fact' | 'unverified_info' | 'analyst_assessment' | 'ai_hypothesis';
  verification_status: 'pending' | 'verified' | 'rejected';
  verified_by: string | null;
  verified_at: string | null;
  evidence_ids_json: string;
  summary: string;
  remediation_or_action: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface InvestigationReportRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  case_id: string;
  title: string;
  mode: 'human_manual' | 'ai_assisted' | 'combined';
  methodology: string;
  data_sources_json: string;
  evidence_ids_json: string;
  approval_refs_json: string;
  limitations_json: string;
  report_markdown: string;
  integrity_sha256: string;
  created_by: string;
  created_at: string;
}

export interface SyncEventRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  bundle_id: string;
  case_id: string | null;
  device_id: string;
  user_email: string;
  original_timestamp: string;
  local_timestamp: string;
  server_receipt_timestamp: string;
  event_id: string;
  record_type: string;
  record_hash: string;
  provenance: string;
  sync_status: 'accepted' | 'conflict' | 'rejected_revoked' | 'duplicate';
  conflict_reason: string;
  payload_json: string;
}

export type SseSourceType = 'zip' | 'files' | 'git' | 'directory';

export type SseOperatingMode =
  | 'autonomous_ai'
  | 'hybrid_ai_native'
  | 'human_supervised_ai'
  | 'human_manual';

export type SseVersionKind =
  | 'immutable_original'
  | 'working_copy'
  | 'patch_applied'
  | 'verified_snapshot'
  | 'rollback_snapshot';

export type SseFindingDomain =
  | 'frontend'
  | 'backend'
  | 'api'
  | 'database'
  | 'auth'
  | 'supply_chain'
  | 'infrastructure'
  | 'mobile'
  | 'bug'
  | 'performance'
  | 'quality'
  | 'architecture';

export type SseSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export type SseConfidence =
  | 'confirmed'
  | 'strongly_suspected'
  | 'potential_weakness'
  | 'informational'
  | 'unverified_hypothesis';

export type SseFindingLifecycle =
  | 'DETECTED'
  | 'TRIAGED'
  | 'REMEDIATION_PROPOSED'
  | 'APPROVED'
  | 'PATCH_APPLIED'
  | 'TESTING'
  | 'VERIFIED'
  | 'FAILED'
  | 'PARTIAL'
  | 'UNVERIFIED'
  | 'FALSE_POSITIVE';

export type SseTestOutcome =
  | 'PASS'
  | 'FAIL'
  | 'PARTIAL'
  | 'BLOCKED'
  | 'NOT_TESTED'
  | 'NOT_APPLICABLE';

export interface SseSourceFileEntry {
  path: string;
  content: string;
  size: number;
  sha256: string;
  language: string;
}

export interface SseProjectRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  name: string;
  description: string;
  source_type: SseSourceType;
  repo_url: string | null;
  default_branch: string | null;
  owner_confirmed_auth: number;
  scope_config_json: string;
  operating_mode: SseOperatingMode;
  active_version_id: string | null;
  original_version_id: string | null;
  status: 'active' | 'archived';
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface SseProjectVersionRecord {
  id: string;
  organization_id: string;
  project_id: string;
  parent_version_id: string | null;
  version_number: number;
  label: string;
  version_kind: SseVersionKind;
  sha256_tree_hash: string;
  files_json: string;
  file_count: number;
  total_bytes: number;
  change_author: string;
  change_reason: string;
  finding_id: string | null;
  approval_status: 'none' | 'pending' | 'approved' | 'rejected';
  verification_status: SseTestOutcome;
  created_at: string;
}

export interface SseProjectTechnologyRecord {
  id: string;
  organization_id: string;
  project_id: string;
  version_id: string;
  name: string;
  category: string;
  confidence: 'confirmed' | 'strongly_suspected' | 'potential_weakness' | 'informational';
  evidence_files_json: string;
  detected_at: string;
}

export interface SseAssessmentJobRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  project_id: string;
  version_id: string;
  operating_mode: SseOperatingMode;
  status: 'queued' | 'running' | 'completed' | 'partially_completed' | 'failed' | 'cancelled' | 'blocked';
  requested_analyzers_json: string;
  coverage_json: string;
  limitations_json: string;
  ai_status: 'available' | 'unavailable' | 'disabled' | 'blocked';
  ai_provider_used: string | null;
  started_by: string;
  started_at: string;
  completed_at: string | null;
  cancel_requested: number;
}

export interface SseAgentDefinition {
  id: string;
  order: number;
  name: string;
  responsibility: string;
  domains: SseFindingDomain[];
  inputs: string;
  outputs: string;
  permissionBoundary: string;
  evidenceRequirements: string;
  requiresApprovalForPatch: boolean;
}

export interface SseAgentExecutionRecord {
  id: string;
  organization_id: string;
  job_id: string;
  project_id: string;
  agent_id: string;
  agent_name: string;
  responsibility: string;
  status: 'completed' | 'failed' | 'unavailable' | 'blocked' | 'skipped';
  input_summary_json: string;
  output_json: string;
  findings_count: number;
  error_message: string | null;
  started_at: string;
  completed_at: string;
}

export interface SseFindingRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  project_id: string;
  version_id: string;
  job_id: string;
  source_type: 'native_engine' | 'ai_agent' | 'correlated';
  source_id: string;
  title: string;
  category: string;
  domain: SseFindingDomain;
  severity: SseSeverity;
  confidence: SseConfidence;
  file_path: string;
  line_number: number;
  evidence: string;
  root_cause: string;
  technical_explanation: string;
  potential_impact: string;
  recommended_remediation: string;
  cwe_id: string | null;
  owasp_category: string | null;
  cvss_score: number | null;
  correlated_ids_json: string;
  lifecycle_status: SseFindingLifecycle;
  owner_email: string | null;
  verification_evidence: string;
  history_json: string;
  fingerprint: string;
  created_at: string;
  updated_at: string;
}

export interface SseRemediationRecord {
  id: string;
  organization_id: string;
  project_id: string;
  version_id: string;
  finding_id: string;
  proposal_type: 'ai_assisted' | 'rule_based' | 'manual';
  target_file: string;
  explanation: string;
  root_cause: string;
  original_snippet: string;
  proposed_snippet: string;
  unified_diff: string;
  regression_risk: string;
  requires_human_approval: number;
  approval_status: 'pending' | 'approved' | 'rejected' | 'applied' | 'rolled_back';
  approved_by: string | null;
  approved_at: string | null;
  applied_version_id: string | null;
  created_by: string;
  created_at: string;
}

export interface SseTestCheckResult {
  name: string;
  category: string;
  status: SseTestOutcome;
  details: string;
  filePath?: string;
}

export interface SseTestRunRecord {
  id: string;
  organization_id: string;
  project_id: string;
  version_id: string;
  remediation_id: string | null;
  test_types_json: string;
  overall_status: SseTestOutcome;
  checks_json: string;
  output_log: string;
  isolated_workdir_note: string;
  executed_by: string;
  created_at: string;
  completed_at: string;
}

export interface SseReportRecord {
  id: string;
  organization_id: string;
  project_id: string;
  version_id: string;
  report_type: 'technical' | 'executive';
  title: string;
  markdown_content: string;
  json_payload: string;
  coverage_pct: number;
  integrity_sha256: string;
  generated_by: string;
  created_at: string;
}

export type CpDomainScope = 'personal' | 'enterprise' | 'infrastructure';

export type CpAssetCategory =
  | 'personal_identity'
  | 'personal_email'
  | 'personal_device'
  | 'personal_browser_dns'
  | 'home_network'
  | 'website'
  | 'api'
  | 'org_email'
  | 'endpoint_workstation'
  | 'network_perimeter'
  | 'database'
  | 'data_dlp'
  | 'org_identity'
  | 'physical_server'
  | 'virtual_machine'
  | 'cloud_infra'
  | 'container_k8s'
  | 'backup_recovery'
  | 'operating_system';

export type CpOsFamily =
  | 'windows_server'
  | 'windows_desktop'
  | 'linux'
  | 'macos'
  | 'android'
  | 'ios'
  | 'container_os'
  | 'appliance'
  | 'none';

export type CpProtectionStatus =
  | 'PROTECTED'
  | 'MONITORED'
  | 'PARTIALLY PROTECTED'
  | 'AT RISK'
  | 'NOT TESTED'
  | 'NOT CONFIGURED'
  | 'CONNECTED'
  | 'OFFLINE'
  | 'FAILED';

export type CpOperatingMode =
  | 'autonomous_policy'
  | 'ai_assisted'
  | 'human_supervised'
  | 'human_manual';

export type CpDeploymentMode = 'local' | 'cloud' | 'hybrid';

export type CpEvidenceClassification =
  | 'confirmed_malicious'
  | 'suspicious'
  | 'anomaly'
  | 'misconfiguration'
  | 'unverified_hypothesis';

export type CpIncidentLifecycleStage =
  | 'DETECTED'
  | 'TELEMETRY_VERIFIED'
  | 'TRIAGED'
  | 'AI_EXPLAINED'
  | 'HUMAN_APPROVED'
  | 'CONTAINED'
  | 'ERADICATED'
  | 'RECOVERING'
  | 'VERIFIED_RESTORED'
  | 'POST_INCIDENT_REVIEW'
  | 'CLOSED'
  | 'FAILED'
  | 'FALSE_POSITIVE';

export type CpConnectorType =
  | 'firewall'
  | 'ids_ips'
  | 'waf'
  | 'edr_agent'
  | 'email_gateway'
  | 'identity_provider'
  | 'cloud_aws'
  | 'cloud_azure'
  | 'cloud_gcp'
  | 'kubernetes'
  | 'database_audit'
  | 'dlp'
  | 'backup_vault'
  | 'mobile_mdm'
  | 'ddos_mitigation';

export type CpResponseActionType =
  | 'block_ip'
  | 'rate_limit_endpoint'
  | 'quarantine_process_notice'
  | 'isolate_host'
  | 'revoke_user_session'
  | 'quarantine_email_rule'
  | 'dns_sinkhole_blocklist'
  | 'waf_virtual_patch'
  | 'backup_snapshot_lock'
  | 'notify_owner';

export interface CpProtectedAssetRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  domain_scope: CpDomainScope;
  asset_category: CpAssetCategory;
  os_family: CpOsFamily;
  name: string;
  target_value: string;
  environment: string;
  deployment_mode: CpDeploymentMode;
  operating_mode: CpOperatingMode;
  owner_confirmed_auth: number;
  protection_status: CpProtectionStatus;
  agent_id: string | null;
  monitor_interval_sec: number;
  baseline_sha256: string | null;
  baseline_json: string;
  dependencies_json: string;
  limitations_json: string;
  last_checked_at: string | null;
  last_heartbeat_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CpProtectionAgentRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  asset_id: string;
  hostname: string;
  os_family: CpOsFamily;
  os_version: string;
  agent_version: string;
  capabilities_json: string;
  telemetry_summary_json: string;
  heartbeat_interval_sec: number;
  status: 'PENDING_ENROLLMENT' | 'CONNECTED' | 'OFFLINE' | 'REVOKED';
  last_heartbeat_at: string | null;
  last_ip: string | null;
  enrolled_by: string;
  created_at: string;
  updated_at: string;
}

export interface CpConnectorRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  connector_type: CpConnectorType;
  name: string;
  endpoint_url: string | null;
  auth_scheme: string;
  has_credentials: number;
  status: 'NOT CONFIGURED' | 'CONNECTED' | 'OFFLINE' | 'ERROR';
  capabilities_json: string;
  last_checked_at: string | null;
  last_error: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CpProtectionPolicyRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  name: string;
  domain_scope: CpDomainScope | 'universal';
  operating_mode: CpOperatingMode;
  auto_respond_low_risk: number;
  require_human_approval_high_risk: number;
  allowed_actions_json: string;
  monitoring_interval_sec: number;
  heartbeat_timeout_sec: number;
  enabled: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CpEngineHealthRecord {
  engine_id: string;
  name: string;
  domain_scope: CpDomainScope | 'universal';
  category: string;
  version: string;
  health_status: 'OPERATIONAL' | 'DEGRADED' | 'NOT CONFIGURED' | 'OFFLINE';
  execution_status: 'IDLE' | 'RUNNING' | 'COMPLETED' | 'FAILED';
  capabilities_json: string;
  limitations: string;
  executions_count: number;
  last_executed_at: string | null;
  last_error: string | null;
  updated_at: string;
}

export interface CpMonitoringJobRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  asset_id: string;
  job_type:
    | 'continuous_web_check'
    | 'continuous_api_check'
    | 'continuous_dns_email'
    | 'agent_heartbeat_watch'
    | 'backup_integrity_check';
  schedule_interval_sec: number;
  status: 'scheduled' | 'running' | 'completed' | 'failed' | 'paused' | 'cancelled';
  last_run_at: string | null;
  next_run_at: string;
  run_count: number;
  last_summary: string;
  last_error: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CpTelemetryEventRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  asset_id: string | null;
  agent_id: string | null;
  engine_id: string | null;
  source_type: string;
  event_category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  summary: string;
  raw_payload_json: string;
  normalized_json: string;
  evidence_sha256: string;
  soc_event_id: string | null;
  is_synthetic_fixture: number;
  observed_at: string;
  ingested_at: string;
}

export interface CpAlertRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  asset_id: string | null;
  engine_id: string;
  event_id: string | null;
  soc_alert_id: string | null;
  title: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  classification: CpEvidenceClassification;
  status: 'open' | 'triaged' | 'investigating' | 'contained' | 'resolved' | 'false_positive';
  mitre_tactic: string | null;
  mitre_technique: string | null;
  evidence_json: string;
  recommended_action: string;
  incident_id: string | null;
  assigned_to: string | null;
  created_at: string;
  updated_at: string;
}

export interface CpIncidentRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  asset_id: string | null;
  soc_incident_id: string | null;
  title: string;
  summary: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  lifecycle_stage: CpIncidentLifecycleStage;
  alert_ids_json: string;
  timeline_json: string;
  containment_summary: string;
  root_cause_summary: string;
  assigned_to: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

export interface CpResponseActionRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  asset_id: string | null;
  incident_id: string | null;
  alert_id: string | null;
  soc_response_id: string | null;
  action_type: CpResponseActionType;
  risk_level: 'low' | 'medium' | 'high' | 'critical';
  execution_mode: 'dry_run' | 'controlled_local' | 'external_connector';
  target_entity: string;
  reason: string;
  requires_human_approval: number;
  approval_status: 'pending_approval' | 'approved' | 'auto_approved' | 'rejected';
  execution_status: 'pending' | 'executed' | 'simulated' | 'blocked_no_connector' | 'rolled_back' | 'failed';
  connector_id: string | null;
  rollback_plan: string;
  result_notes: string;
  requested_by: string;
  approved_by: string | null;
  approved_at: string | null;
  executed_at: string | null;
  rolled_back_at: string | null;
  created_at: string;
}

export interface CpRecoveryPlanRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  asset_id: string;
  incident_id: string | null;
  plan_name: string;
  backup_source: string;
  backup_sha256: string;
  rpo_minutes: number;
  rto_minutes: number;
  verification_steps_json: string;
  verification_evidence_json: string;
  verification_status: 'NOT TESTED' | 'IN_PROGRESS' | 'VERIFIED_RESTORED' | 'FAILED';
  last_verified_at: string | null;
  verified_by: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface CpAiAgentDefinition {
  id: string;
  order: number;
  name: string;
  domainScope: CpDomainScope | 'universal';
  responsibility: string;
  inputs: string;
  outputs: string;
  permissionBoundary: string;
  evidenceRequirements: string;
}

export interface CpAiInvestigationRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  agent_id: string;
  agent_name: string;
  target_type: 'asset' | 'alert' | 'incident' | 'telemetry_batch' | 'phishing' | 'recovery';
  target_id: string;
  operating_mode: CpOperatingMode;
  ai_status: 'completed' | 'unavailable' | 'disabled' | 'failed';
  provider_used: string | null;
  evidence_classification: CpEvidenceClassification;
  summary: string;
  findings_json: string;
  recommended_actions_json: string;
  limitations_json: string;
  cited_record_ids_json: string;
  created_by: string;
  created_at: string;
}

export interface CpReportRecord {
  id: string;
  organization_id: string;
  department_id: string | null;
  customer_mode: AccountCategory;
  report_type: 'protection_posture' | 'incident_response' | 'recovery_audit' | 'executive_summary';
  title: string;
  markdown_content: string;
  json_payload: string;
  integrity_sha256: string;
  generated_by: string;
  created_at: string;
}

