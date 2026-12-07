import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { AI_SECURITY_AGENTS } from '@/lib/ai/agents';
import { tryOptionalAiReasoning } from '@/lib/ai/intelligence';
import { runReconAssessment } from '@/lib/engines/recon';
import { runDnsTlsAnalysis } from '@/lib/engines/dns-tls';
import { runDastAssessment } from '@/lib/engines/dast';
import { runWebVulnerabilityScan } from '@/lib/engines/web-studio';
import { runApiSecurityAssessment } from '@/lib/engines/api-security';
import { runNetworkDiscovery } from '@/lib/engines/network';
import { runFuzzingScan } from '@/lib/engines/fuzzing';
import { runSafeSqliAssessment } from '@/lib/engines/sqli';
import { runAuthAccessAssessment } from '@/lib/engines/auth-access';
import { runTemplateScanner } from '@/lib/engines/templates';
import { runSastAnalysis } from '@/lib/engines/sast';
import { runSecretsScan } from '@/lib/engines/secrets';
import { runScaAnalysis } from '@/lib/engines/sca';
import { runCloudIacAnalysis } from '@/lib/engines/cloud-iac';
import { runContainerSecurityAnalysis } from '@/lib/engines/container';
import { runMobileApkAnalysis } from '@/lib/engines/mobile';
import { runOastSelfTest } from '@/lib/engines/oast';
import {
  buildAndPersistAttackPaths,
  recordDiscoveredAsset,
  validateEngagementTarget,
} from '@/lib/intelligence/assets-and-paths';
import {
  addNotification,
  cancelScanJob,
  writeAuditLog,
} from '@/lib/platform/jobs';
import { isLocalFixtureUrl, validateExecutionScope } from '@/lib/security/scope';
import { canAccessTenantResource, filterTenantRows, getTenantScope } from '@/lib/tenant/rbac';
import type {
  AiAgentTaskRecord,
  AiAssessmentRecord,
  AssetRecord,
  DiscoveredAssetRecord,
  EngineId,
  EvidenceRecord,
  ExecutionMode,
  FindingRecord,
  RemediationProposalRecord,
  RetestOutcome,
  UserRecord,
  UserRole,
  ValidationClassification,
} from '@/lib/types';

export interface CreateAssessmentInput {
  assetId: string;
  engagementId?: string;
  targetUrl?: string;
  executionMode: ExecutionMode;
  sourceFiles?: Array<{ filename?: string; path?: string; content: string }>;
  manifestType?: 'npm' | 'pypi' | 'maven' | 'nuget';
  manifestContent?: string;
  dockerfileContent?: string;
  iacContent?: string;
  manifestXmlText?: string;
  openapiSpecText?: string;
  startedBy: string;
  userRole: UserRole;
  userId: string;
  organizationId: string;
  departmentId?: string | null;
}

const ACTIVE_APPROVAL_ENGINES = new Set<EngineId>([
  'web_studio',
  'api_security',
  'network',
  'fuzzing',
  'sqli',
  'auth_access',
  'templates',
  'websocket',
  'exploitation',
]);

function extractOrigin(targetUrl: string): string {
  try {
    const u = new URL(targetUrl);
    return u.origin;
  } catch {
    return targetUrl;
  }
}

function extractHost(targetUrl: string): string {
  try {
    const u = new URL(targetUrl);
    return u.hostname;
  } catch {
    return targetUrl.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].trim();
  }
}

function extractPort(targetUrl: string): number {
  try {
    const u = new URL(targetUrl);
    if (u.port) return Number(u.port);
    return u.protocol === 'https:' ? 443 : 80;
  } catch {
    return 443;
  }
}

function ensureApprovalRecord(params: {
  assetId: string;
  organizationId: string;
  departmentId?: string | null;
  engineId: EngineId;
  actorEmail: string;
  canAutoApprove: boolean;
  scopeSummary: string;
  justification: string;
}): { approvalId: string; status: 'approved' | 'pending' } {
  const db = getDb();
  const existingApproved = db
    .prepare(
      `SELECT id FROM approvals
       WHERE asset_id = ? AND engine_id = ? AND organization_id = ? AND status = 'approved'
         AND (expires_at IS NULL OR expires_at > ?)
       ORDER BY decided_at DESC LIMIT 1`
    )
    .get(params.assetId, params.engineId, params.organizationId, new Date().toISOString()) as { id: string } | undefined;

  if (existingApproved && params.canAutoApprove) {
    return { approvalId: existingApproved.id, status: 'approved' };
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const status: 'approved' | 'pending' = params.canAutoApprove ? 'approved' : 'pending';

  db.prepare(`
    INSERT INTO approvals (
      id, asset_id, organization_id, department_id, engine_id, requested_by, approved_by, status,
      scope_summary, justification, expires_at, created_at, decided_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.assetId,
    params.organizationId,
    params.departmentId ?? null,
    params.engineId,
    params.actorEmail,
    status === 'approved' ? params.actorEmail : null,
    status,
    params.scopeSummary,
    params.justification,
    expiresAt,
    now,
    status === 'approved' ? now : null
  );

  return { approvalId: id, status };
}

function insertTask(params: {
  assessmentId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  agentId: string;
  stage: AiAgentTaskRecord['stage'];
  taskTitle: string;
  status: AiAgentTaskRecord['status'];
  engineId?: string | null;
  scanId?: string | null;
  approvalId?: string | null;
  input?: unknown;
  output?: unknown;
  evidenceIds?: string[];
  errorMessage?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
}): AiAgentTaskRecord {
  const db = getDb();
  const agent = AI_SECURITY_AGENTS.find((a) => a.id === params.agentId);
  let orgId = params.organizationId || null;
  let deptId = params.departmentId ?? null;
  if (!orgId) {
    const a = db.prepare('SELECT organization_id, department_id FROM ai_assessments WHERE id = ?').get(params.assessmentId) as
      | { organization_id?: string | null; department_id?: string | null }
      | undefined;
    orgId = a?.organization_id || 'org-default-enterprise';
    deptId = deptId ?? a?.department_id ?? null;
  }

  const record: AiAgentTaskRecord = {
    id: crypto.randomUUID(),
    assessment_id: params.assessmentId,
    agent_id: params.agentId,
    agent_name: agent?.name || params.agentId,
    stage: params.stage,
    task_title: params.taskTitle,
    status: params.status,
    assigned_operator: null,
    engine_id: params.engineId ?? null,
    scan_id: params.scanId ?? null,
    approval_id: params.approvalId ?? null,
    input_json: JSON.stringify(params.input ?? {}),
    output_json: JSON.stringify(params.output ?? {}),
    evidence_ids_json: JSON.stringify(params.evidenceIds ?? []),
    error_message: params.errorMessage ?? null,
    started_at: params.startedAt ?? null,
    completed_at: params.completedAt ?? null,
    created_at: new Date().toISOString(),
  };

  db.prepare(`
    INSERT INTO ai_agent_tasks (
      id, assessment_id, organization_id, department_id, agent_id, agent_name, stage, task_title, status,
      assigned_operator, engine_id, scan_id, approval_id, input_json, output_json,
      evidence_ids_json, error_message, started_at, completed_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    record.id,
    record.assessment_id,
    orgId,
    deptId,
    record.agent_id,
    record.agent_name,
    record.stage,
    record.task_title,
    record.status,
    record.assigned_operator,
    record.engine_id,
    record.scan_id,
    record.approval_id,
    record.input_json,
    record.output_json,
    record.evidence_ids_json,
    record.error_message,
    record.started_at,
    record.completed_at,
    record.created_at
  );

  return record;
}

function getEvidenceIdsForScan(scanId: string): string[] {
  const db = getDb();
  const rows = db.prepare('SELECT id FROM evidence WHERE scan_id = ?').all(scanId) as Array<{ id: string }>;
  return rows.map((r) => r.id);
}

export async function createAutonomousAssessment(input: CreateAssessmentInput): Promise<{
  assessment: AiAssessmentRecord;
  tasks: AiAgentTaskRecord[];
}> {
  const db = getDb();
  const orgId = input.organizationId || 'org-default-enterprise';
  let engagementId = input.engagementId;
  if (!engagementId) {
    const orgEng = db
      .prepare("SELECT id FROM engagements WHERE organization_id = ? AND status = 'active' ORDER BY updated_at DESC LIMIT 1")
      .get(orgId) as { id: string } | undefined;
    engagementId = orgEng?.id || (orgId === 'org-default-enterprise' ? 'engagement-local-lab' : undefined);
  }
  const asset = db.prepare('SELECT * FROM assets WHERE id = ?').get(input.assetId) as
    | (AssetRecord & { organization_id?: string | null; department_id?: string | null })
    | undefined;
  if (!asset) {
    throw new Error('Selected target asset was not found in the Asset Registry.');
  }
  if ((asset.organization_id || 'org-legacy-unassigned') !== orgId) {
    throw new Error('Cross-organization tenant isolation blocks running assessments against another organization asset.');
  }

  const deptId = input.departmentId !== undefined ? input.departmentId : asset.department_id ?? null;
  const targetUrl = (input.targetUrl || asset.target_value).trim();

  if (!engagementId) {
    const newEngId = `eng-${crypto.randomBytes(5).toString('hex')}`;
    const engNow = new Date().toISOString();
    db.prepare(`
      INSERT INTO engagements (
        id, organization_id, department_id, name, description, status, target_scope, exclusions,
        rules_of_engagement, assigned_users_json, default_runtime_id, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, 'runtime-local-server', ?, ?, ?)
    `).run(
      newEngId,
      orgId,
      deptId,
      `${asset.name} Assessment Engagement`,
      'Auto-provisioned tenant engagement for autonomous security assessment.',
      asset.authorized_scope_patterns,
      '169.254.169.254,metadata.google.internal',
      'Authorized testing only within approved target_scope.',
      JSON.stringify([input.startedBy]),
      input.startedBy,
      engNow,
      engNow
    );
    engagementId = newEngId;
  }

  // Stage 1: Enforce Asset Authorization, Scope & Engagement Exclusions
  const engCheck = validateEngagementTarget(engagementId, targetUrl, orgId);
  if (!engCheck.allowed) {
    throw new Error(engCheck.reason || 'Target blocked by engagement policy or exclusions.');
  }

  const scopeCheck = validateExecutionScope({
    target: targetUrl,
    engineId: 'dast',
    requiresActiveApproval: false,
    assetId: asset.id,
    organizationId: orgId,
  });
  if (!scopeCheck.allowed) {
    throw new Error(scopeCheck.reason || 'Target failed Asset Registry authorization and scope verification.');
  }

  const assessmentId = crypto.randomUUID();
  const now = new Date().toISOString();
  const limitations: string[] = [];

  db.prepare(`
    INSERT INTO ai_assessments (
      id, engagement_id, organization_id, department_id, asset_id, target_url, execution_mode, status, current_stage,
      automation_ratio_pct, selected_engines_json, plan_json, attack_surface_json,
      limitations_json, started_by, created_at, updated_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'running', 'reconnaissance', 70, '[]', '{}', '{}', '[]', ?, ?, ?, NULL)
  `).run(
    assessmentId,
    engagementId,
    orgId,
    deptId,
    asset.id,
    targetUrl,
    input.executionMode,
    input.startedBy,
    now,
    now
  );

  // Stage 2: Autonomous Reconnaissance + Asset Discovery
  const reconEvidenceIds: string[] = [];
  const discoveredEndpoints: string[] = [];
  const discoveredForms: Array<{ action: string; method: string; inputs: string[] }> = [];
  const targetHost = extractHost(targetUrl);
  const targetPort = extractPort(targetUrl);
  const isHttpTarget = targetUrl.startsWith('http://') || targetUrl.startsWith('https://');
  const isLoopback = targetHost === '127.0.0.1' || targetHost === 'localhost' || isLocalFixtureUrl(targetUrl);

  // 2a. AI Reconnaissance Agent
  const reconStarted = new Date().toISOString();
  try {
    const reconRes = await runReconAssessment({
      domain: targetHost,
      includeSubdomains: !isLoopback,
      includeCtLogs: !isLoopback,
      assetId: asset.id,
      organizationId: orgId,
      departmentId: deptId,
      startedBy: input.startedBy,
    });
    const evIds = getEvidenceIdsForScan(reconRes.scanId);
    reconEvidenceIds.push(...evIds);
    recordDiscoveredAsset({
      engagementId,
      organizationId: orgId,
      departmentId: deptId,
      scanId: reconRes.scanId,
      assetType: 'host',
      value: targetHost,
      metadata: { wildcardDetected: reconRes.wildcardDetected, records: reconRes.records },
      sourceEngine: 'recon',
    });

    insertTask({
      assessmentId,
      agentId: 'ai-reconnaissance',
      stage: 'reconnaissance',
      taskTitle: `Passive DNS & Recon on ${targetHost}`,
      status: 'completed',
      engineId: 'recon',
      scanId: reconRes.scanId,
      input: { domain: targetHost, skipExternalCtOnLoopback: isLoopback },
      output: {
        wildcardDetected: reconRes.wildcardDetected,
        discoveredSubdomainsCount: reconRes.discoveredSubdomains.length,
        ctLogStatus: reconRes.ctLogStatus,
      },
      evidenceIds: evIds,
      startedAt: reconStarted,
      completedAt: new Date().toISOString(),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Recon execution failed';
    limitations.push(`Reconnaissance note: ${msg}`);
    insertTask({
      assessmentId,
      agentId: 'ai-reconnaissance',
      stage: 'reconnaissance',
      taskTitle: `Passive DNS & Recon on ${targetHost}`,
      status: 'failed',
      engineId: 'recon',
      errorMessage: msg,
      startedAt: reconStarted,
      completedAt: new Date().toISOString(),
    });
  }

  // 2b. DNS & TLS passive check for HTTPS or non-HTTP hosts
  if (targetUrl.startsWith('https://') || !isHttpTarget) {
    const tlsStarted = new Date().toISOString();
    try {
      const tlsRes = await runDnsTlsAnalysis({
        targetHost,
        port: targetPort,
        assetId: asset.id,
        organizationId: orgId,
        departmentId: deptId,
        startedBy: input.startedBy,
      });
      insertTask({
        assessmentId,
        agentId: 'ai-reconnaissance',
        stage: 'reconnaissance',
        taskTitle: `DNS Security & TLS Handshake Audit (${targetHost}:${targetPort})`,
        status: 'completed',
        engineId: 'dns_tls',
        scanId: tlsRes.scanId,
        output: {
          tlsConnected: tlsRes.tls.connected,
          protocol: tlsRes.tls.protocol,
          spfPresent: tlsRes.dnsSecurity.spfPresent,
          dmarcPresent: tlsRes.dnsSecurity.dmarcPresent,
        },
        evidenceIds: getEvidenceIdsForScan(tlsRes.scanId),
        startedAt: tlsStarted,
        completedAt: new Date().toISOString(),
      });
    } catch (err) {
      limitations.push(`TLS/DNS check skipped/failed: ${err instanceof Error ? err.message : 'unavailable'}`);
    }
  } else {
    limitations.push(`Target uses plain HTTP on port ${targetPort}; TLS cipher/cert audit marked N/A for cleartext endpoint.`);
  }

  // 2c. AI Asset Discovery Agent (Passive Web Spider if HTTP target)
  if (isHttpTarget) {
    const discStarted = new Date().toISOString();
    try {
      const dastPassive = await runDastAssessment({
        targetUrl,
        mode: 'passive',
        maxDepth: 2,
        maxPages: 16,
        assetId: asset.id,
        organizationId: orgId,
        departmentId: deptId,
        startedBy: input.startedBy,
      });
      discoveredEndpoints.push(...dastPassive.discoveredEndpoints);
      discoveredForms.push(...dastPassive.discoveredForms);
      for (const ep of dastPassive.discoveredEndpoints.slice(0, 30)) {
        recordDiscoveredAsset({
          engagementId,
          organizationId: orgId,
          departmentId: deptId,
          scanId: dastPassive.scanId,
          assetType: ep.includes('/api/') || ep.endsWith('.json') ? 'api' : 'url',
          value: ep,
          parentValue: targetHost,
          sourceEngine: 'dast',
        });
      }
      insertTask({
        assessmentId,
        agentId: 'ai-asset-discovery',
        stage: 'asset_discovery',
        taskTitle: `Passive Spider & Endpoint Extraction (${dastPassive.discoveredEndpoints.length} URLs)`,
        status: 'completed',
        engineId: 'dast',
        scanId: dastPassive.scanId,
        input: { targetUrl, mode: 'passive' },
        output: {
          discoveredEndpoints: dastPassive.discoveredEndpoints.slice(0, 20),
          discoveredFormsCount: dastPassive.discoveredForms.length,
          alertsCreated: dastPassive.alertsCreated,
        },
        evidenceIds: getEvidenceIdsForScan(dastPassive.scanId),
        startedAt: discStarted,
        completedAt: new Date().toISOString(),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Passive asset discovery error';
      limitations.push(`Passive asset spider failed: ${msg}`);
      insertTask({
        assessmentId,
        agentId: 'ai-asset-discovery',
        stage: 'asset_discovery',
        taskTitle: `Passive Spider on ${targetUrl}`,
        status: 'failed',
        engineId: 'dast',
        errorMessage: msg,
        startedAt: discStarted,
        completedAt: new Date().toISOString(),
      });
    }
  }

  // Stage 3: Attack Surface Analysis & Target-Aware Engine Selection (~70% automated eligible work)
  const selectedTasks: Array<{
    agentId: string;
    engineId: EngineId;
    title: string;
    requiresApproval: boolean;
    inputPayload: Record<string, unknown>;
  }> = [];

  const hasApiSurface =
    asset.type === 'api' ||
    targetUrl.includes('/api/') ||
    discoveredEndpoints.some((e) => e.includes('/api/') || e.includes('openapi') || e.includes('graphql'));

  const hasSearchOrQuerySurface =
    discoveredEndpoints.some((e) => e.includes('?') || e.includes('search')) ||
    discoveredForms.some((f) => f.inputs.includes('id') || f.inputs.includes('q'));

  const searchEndpoint =
    discoveredEndpoints.find((e) => e.includes('search')) ||
    (isLocalFixtureUrl(targetUrl) ? `${extractOrigin(targetUrl)}/api/fixtures/site/search?q=audit&id=1` : targetUrl);

  const openApiUrl =
    discoveredEndpoints.find((e) => e.includes('openapi.json')) ||
    (isLocalFixtureUrl(targetUrl) ? `${extractOrigin(targetUrl)}/api/fixtures/api/openapi.json` : '');

  const apiBaseUrl = openApiUrl
    ? openApiUrl.replace(/\/openapi\.json$/i, '')
    : targetUrl.includes('/api/fixtures')
      ? `${extractOrigin(targetUrl)}/api/fixtures/api`
      : extractOrigin(targetUrl);

  if (isHttpTarget) {
    selectedTasks.push({
      agentId: 'ai-web-pentesting',
      engineId: 'web_studio',
      title: `Active Web Security Audit & Header/CORS/Traversal Checks (${targetUrl})`,
      requiresApproval: true,
      inputPayload: { targetUrl },
    });
    selectedTasks.push({
      agentId: 'ai-web-pentesting',
      engineId: 'dast',
      title: `Controlled Active DAST Scan (${targetUrl})`,
      requiresApproval: true,
      inputPayload: { targetUrl, mode: 'active' },
    });
    selectedTasks.push({
      agentId: 'ai-fuzzing',
      engineId: 'fuzzing',
      title: `Rate-Limited Endpoint Discovery Fuzzing`,
      requiresApproval: true,
      inputPayload: {
        urlTemplate: `${targetUrl.replace(/\/+$/, '')}/FUZZ`,
        wordlist: ['admin', 'backup', 'robots.txt', 'health', 'status'],
      },
    });
    selectedTasks.push({
      agentId: 'ai-vulnerability-investigation',
      engineId: 'templates',
      title: `Multi-Signal Vulnerability Template Scanner`,
      requiresApproval: true,
      inputPayload: { baseUrl: extractOrigin(targetUrl) },
    });
  }

  if (hasApiSurface) {
    selectedTasks.push({
      agentId: 'ai-api-security',
      engineId: 'api_security',
      title: `API Schema, GraphQL & BOLA Security Audit (${apiBaseUrl})`,
      requiresApproval: true,
      inputPayload: {
        baseUrl: apiBaseUrl,
        graphqlEndpoint: `${apiBaseUrl.replace(/\/+$/, '')}/graphql`,
        openApiUrl,
      },
    });
  }

  if (hasSearchOrQuerySurface) {
    selectedTasks.push({
      agentId: 'ai-fuzzing',
      engineId: 'sqli',
      title: `Safe Differential SQL Injection Probe on Search Parameter`,
      requiresApproval: true,
      inputPayload: { targetUrl: searchEndpoint, parameter: 'id' },
    });
  }

  if (isLocalFixtureUrl(targetUrl)) {
    selectedTasks.push({
      agentId: 'ai-authorization-testing',
      engineId: 'auth_access',
      title: `RBAC Privilege Boundary & Broken Auth Verification`,
      requiresApproval: true,
      inputPayload: {
        protectedAdminUrl: `${extractOrigin(targetUrl)}/api/fixtures/api/admin/config`,
        lowPrivilegeToken: 'user-lab-token',
        highPrivilegeToken: 'admin-lab-token',
        sessionCheckUrl: targetUrl,
      },
    });
  }

  if (asset.type === 'network' || isHttpTarget) {
    selectedTasks.push({
      agentId: 'ai-network-security',
      engineId: 'network',
      title: `Userspace TCP Connect & Banner Discovery (${targetHost})`,
      requiresApproval: true,
      inputPayload: {
        targetHost,
        profile: isLoopback ? 'custom' : 'web',
        customPorts: isLoopback ? [targetPort, 22, 80, 443] : undefined,
      },
    });
  }

  if (input.sourceFiles && input.sourceFiles.length > 0) {
    selectedTasks.push({
      agentId: 'ai-source-code-analysis',
      engineId: 'sast',
      title: `Acorn AST & Multi-Language SAST (${input.sourceFiles.length} file(s))`,
      requiresApproval: false,
      inputPayload: { files: input.sourceFiles, projectName: asset.name },
    });
    selectedTasks.push({
      agentId: 'ai-source-code-analysis',
      engineId: 'secrets',
      title: `Entropy & Credential Secrets Scan (${input.sourceFiles.length} file(s))`,
      requiresApproval: false,
      inputPayload: { files: input.sourceFiles },
    });
  }

  if (input.manifestContent?.trim()) {
    selectedTasks.push({
      agentId: 'ai-dependency-analysis',
      engineId: 'sca',
      title: `Dependency Advisory & CycloneDX SBOM Audit (${input.manifestType || 'npm'})`,
      requiresApproval: false,
      inputPayload: {
        manifestType: input.manifestType || 'npm',
        manifestContent: input.manifestContent,
        projectName: asset.name,
      },
    });
  }

  if (input.dockerfileContent?.trim()) {
    selectedTasks.push({
      agentId: 'ai-container-security',
      engineId: 'container',
      title: `Dockerfile Security & Misconfiguration Audit`,
      requiresApproval: false,
      inputPayload: { dockerfileContent: input.dockerfileContent, imageName: asset.name },
    });
  }

  if (input.iacContent?.trim()) {
    selectedTasks.push({
      agentId: 'ai-cloud-security',
      engineId: 'cloud_iac',
      title: `Cloud & IaC Manifest Security Audit`,
      requiresApproval: false,
      inputPayload: { iacFormat: 'auto', content: input.iacContent, filename: `${asset.name}.tf` },
    });
  }

  if (input.manifestXmlText?.trim()) {
    selectedTasks.push({
      agentId: 'ai-mobile-security',
      engineId: 'mobile',
      title: `Mobile AndroidManifest Security Audit`,
      requiresApproval: false,
      inputPayload: { manifestXmlText: input.manifestXmlText, appLabel: asset.name },
    });
  }

  // Always add OAST self-test check when testing HTTP/API
  if (isHttpTarget && isLoopback) {
    selectedTasks.push({
      agentId: 'ai-vulnerability-investigation',
      engineId: 'oast',
      title: `OAST Out-of-Band Callback Correlation Check`,
      requiresApproval: false,
      inputPayload: { baseOrigin: extractOrigin(targetUrl) },
    });
  }

  const selectedEngineIds = Array.from(new Set(selectedTasks.map((t) => t.engineId)));
  const totalAgents = AI_SECURITY_AGENTS.length;
  const automatedTasksPlanned = selectedTasks.length + 4; // + recon + discovery + investigation + reporting
  const humanGovernedControls = 6; // scope approval, active approval gate, remediation approval, manual exception review, final sign-off, production override
  const automationRatioPct = Math.round(
    (automatedTasksPlanned / (automatedTasksPlanned + humanGovernedControls)) * 100
  );

  // Optional LLM strategic summary (gracefully degrades to deterministic rationale if offline/disabled)
  const attackSurfaceSummary = {
    targetUrl,
    assetType: asset.type,
    targetHost,
    targetPort,
    discoveredEndpointCount: discoveredEndpoints.length,
    discoveredFormCount: discoveredForms.length,
    hasApiSurface,
    hasSearchOrQuerySurface,
    selectedEngines: selectedEngineIds,
    totalRegisteredAgents: totalAgents,
  };

  const aiPlanHint = await tryOptionalAiReasoning({
    systemInstruction:
      'You are the AWM AI Security Orchestrator. Summarize in 3 concise bullet points why the selected native AWM engines match this attack surface. Never invent tools or vulnerabilities.',
    userPrompt: JSON.stringify(attackSurfaceSummary),
    organizationId: orgId,
  });

  const planObj = {
    rationale:
      aiPlanHint.text ||
      `Deterministic Attack Surface Selection: Target "${asset.name}" (${asset.type}) at ${targetUrl} matched ${selectedEngineIds.length} applicable native engine(s): ${selectedEngineIds.join(', ')}. Unrelated engines (e.g. mobile APK or static IaC when no artifacts were supplied) were excluded to avoid wasted scans.`,
    aiProviderUsed: aiPlanHint.usedProvider || 'Deterministic Offline Planner (System A Ready)',
    fallbackNote: aiPlanHint.fallbackReason || null,
    humanGovernedSteps: [
      'Target Scope & Exclusion Verification',
      'Active Probe / High-Impact Engine Approval',
      'Remediation Diff Review & Authorization',
      'Final Assessment Sign-Off',
    ],
  };

  insertTask({
    assessmentId,
    agentId: 'ai-orchestrator',
    stage: 'attack_surface_analysis',
    taskTitle: `Attack Surface Analysis & Engine Selection (${selectedEngineIds.length} engines selected)`,
    status: 'completed',
    engineId: 'dast',
    input: attackSurfaceSummary,
    output: planObj,
    startedAt: now,
    completedAt: new Date().toISOString(),
  });

  // Queue selected testing tasks honoring execution mode & RBAC
  const canLeadApprove = input.userRole === 'admin' || input.userRole === 'lead_analyst';
  let hasPendingApprovals = false;

  for (const t of selectedTasks) {
    const needsGate =
      input.executionMode === 'human_manual' ||
      (t.requiresApproval && (input.executionMode === 'human_supervised_ai' || !canLeadApprove));

    let taskStatus: AiAgentTaskRecord['status'] = 'queued';
    let approvalId: string | null = null;

    if (t.requiresApproval && ACTIVE_APPROVAL_ENGINES.has(t.engineId)) {
      if (input.executionMode === 'autonomous_ai' && canLeadApprove) {
        const ap = ensureApprovalRecord({
          assetId: asset.id,
          organizationId: orgId,
          departmentId: deptId,
          engineId: t.engineId,
          actorEmail: input.startedBy,
          canAutoApprove: true,
          scopeSummary: `Autonomous AI Bug Hunter scoped test on ${targetUrl}`,
          justification: `Authorized ${input.executionMode} assessment ${assessmentId}`,
        });
        approvalId = ap.approvalId;
        taskStatus = 'queued';
      } else if (needsGate) {
        const ap = ensureApprovalRecord({
          assetId: asset.id,
          organizationId: orgId,
          departmentId: deptId,
          engineId: t.engineId,
          actorEmail: input.startedBy,
          canAutoApprove: false,
          scopeSummary: `Supervised AI Bug Hunter test on ${targetUrl}`,
          justification: `Human approval requested by ${input.startedBy} for ${t.engineId}`,
        });
        approvalId = ap.approvalId;
        taskStatus = input.executionMode === 'human_manual' ? 'queued' : 'awaiting_approval';
        if (taskStatus === 'awaiting_approval') hasPendingApprovals = true;
      }
    }

    insertTask({
      assessmentId,
      agentId: t.agentId,
      stage: 'security_testing',
      taskTitle: t.title,
      status: taskStatus,
      engineId: t.engineId,
      approvalId,
      input: t.inputPayload,
    });
  }

  const nextStatus =
    input.executionMode === 'human_manual'
      ? 'paused'
      : hasPendingApprovals
        ? 'awaiting_approval'
        : 'running';

  db.prepare(`
    UPDATE ai_assessments
    SET status = ?,
        current_stage = 'security_testing',
        automation_ratio_pct = ?,
        selected_engines_json = ?,
        plan_json = ?,
        attack_surface_json = ?,
        limitations_json = ?,
        updated_at = ?
    WHERE id = ?
  `).run(
    nextStatus,
    automationRatioPct,
    JSON.stringify(selectedEngineIds),
    JSON.stringify(planObj),
    JSON.stringify(attackSurfaceSummary),
    JSON.stringify(limitations),
    new Date().toISOString(),
    assessmentId
  );

  writeAuditLog({
    userId: input.userId,
    userEmail: input.startedBy,
    organizationId: orgId,
    departmentId: deptId,
    action: 'AI_ASSESSMENT_CREATED',
    resourceType: 'ai_assessment',
    resourceId: assessmentId,
    details: { targetUrl, executionMode: input.executionMode, selectedEngines: selectedEngineIds },
  });

  const assessment = db.prepare('SELECT * FROM ai_assessments WHERE id = ?').get(assessmentId) as AiAssessmentRecord;
  const tasks = db
    .prepare('SELECT * FROM ai_agent_tasks WHERE assessment_id = ? ORDER BY created_at ASC')
    .all(assessmentId) as AiAgentTaskRecord[];

  return { assessment, tasks };
}

async function runSingleAgentTask(
  assessment: AiAssessmentRecord & { organization_id?: string | null; department_id?: string | null },
  task: AiAgentTaskRecord,
  actorEmail: string
) {
  const db = getDb();
  const payload = JSON.parse(task.input_json || '{}') as Record<string, unknown>;
  const effOrgId = assessment.organization_id || 'org-default-enterprise';
  const effDeptId = assessment.department_id ?? null;
  const startedAt = new Date().toISOString();
  db.prepare("UPDATE ai_agent_tasks SET status = 'running', started_at = ? WHERE id = ?").run(startedAt, task.id);

  try {
    let scanId: string | null = null;
    let output: Record<string, unknown> = {};

    switch (task.engine_id) {
      case 'web_studio': {
        const res = await runWebVulnerabilityScan({
          targetUrl: String(payload.targetUrl || assessment.target_url),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { findingsCreated: res.findingsCreated };
        break;
      }
      case 'dast': {
        const res = await runDastAssessment({
          targetUrl: String(payload.targetUrl || assessment.target_url),
          mode: 'active',
          maxDepth: 2,
          maxPages: 16,
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = {
          discoveredEndpoints: res.discoveredEndpoints.length,
          alertsCreated: res.alertsCreated,
        };
        break;
      }
      case 'fuzzing': {
        const res = await runFuzzingScan({
          urlTemplate: String(payload.urlTemplate || `${assessment.target_url}/FUZZ`),
          mode: 'directory',
          wordlist: Array.isArray(payload.wordlist)
            ? (payload.wordlist as string[])
            : ['admin', 'backup', 'robots.txt', 'health'],
          concurrency: 2,
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { totalTested: res.totalTested, hitsCount: res.hits.length, hits: res.hits.slice(0, 10) };
        break;
      }
      case 'templates': {
        const res = await runTemplateScanner({
          baseUrl: String(payload.baseUrl || extractOrigin(assessment.target_url)),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { templatesExecuted: res.templatesExecuted, matchesCount: res.matches.length };
        break;
      }
      case 'api_security': {
        let openApiText: string | undefined;
        const openApiUrl = String(payload.openApiUrl || '');
        if (openApiUrl) {
          try {
            const specRes = await fetch(openApiUrl, { signal: AbortSignal.timeout(3000) });
            if (specRes.ok) openApiText = await specRes.text();
          } catch {
            // optional OpenAPI fetch
          }
        }
        const res = await runApiSecurityAssessment({
          baseUrl: String(payload.baseUrl || assessment.target_url),
          openApiSpecText: openApiText,
          graphqlEndpoint: payload.graphqlEndpoint ? String(payload.graphqlEndpoint) : undefined,
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = {
          parsedEndpoints: res.parsedEndpoints.length,
          graphqlIntrospectionEnabled: res.graphqlIntrospectionEnabled,
          findingsCreated: res.findingsCreated,
        };
        break;
      }
      case 'sqli': {
        const res = await runSafeSqliAssessment({
          targetUrl: String(payload.targetUrl || assessment.target_url),
          parameter: String(payload.parameter || 'id'),
          method: 'GET',
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { observations: res.observations.length, findingsCreated: res.findingsCreated };
        break;
      }
      case 'auth_access': {
        const res = await runAuthAccessAssessment({
          protectedAdminUrl: String(payload.protectedAdminUrl || assessment.target_url),
          lowPrivilegeToken: String(payload.lowPrivilegeToken || 'user-token'),
          highPrivilegeToken: String(payload.highPrivilegeToken || 'admin-token'),
          sessionCheckUrl: String(payload.sessionCheckUrl || assessment.target_url),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = {
          lowPrivStatus: res.lowPrivStatus,
          unauthStatus: res.unauthStatus,
          privilegeBypassDetected: res.privilegeBypassDetected,
        };
        break;
      }
      case 'network': {
        const customPorts = Array.isArray(payload.customPorts)
          ? (payload.customPorts as number[])
          : undefined;
        const res = await runNetworkDiscovery({
          targetHost: String(payload.targetHost || extractHost(assessment.target_url)),
          profile: (payload.profile as 'quick' | 'web' | 'database' | 'custom') || 'web',
          customPorts,
          timeoutMs: 700,
          assetId: assessment.asset_id,
          engagementId: assessment.engagement_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          approvalId: task.approval_id,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = {
          resolvedIps: res.resolvedIps,
          openPorts: res.results.filter((r) => r.state === 'open'),
          capabilityNote: res.capabilityNote,
        };
        break;
      }
      case 'sast': {
        const rawFiles = (payload.files as Array<{ filename?: string; path?: string; content: string }>) || [];
        const normFiles = rawFiles.map((f, idx) => ({
          filename: f.filename || f.path || `file-${idx + 1}.js`,
          content: f.content,
        }));
        const res = runSastAnalysis({
          files: normFiles,
          projectName: String(payload.projectName || 'Autonomous SAST'),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { filesScanned: res.filesScanned, issuesCount: res.issues.length };
        break;
      }
      case 'secrets': {
        const rawFiles = (payload.files as Array<{ filename?: string; path?: string; content: string }>) || [];
        const normFiles = rawFiles.map((f, idx) => ({
          filename: f.filename || f.path || `file-${idx + 1}.txt`,
          content: f.content,
        }));
        const res = runSecretsScan({
          files: normFiles,
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { filesScanned: normFiles.length, secretsDetected: res.matches.length };
        break;
      }
      case 'sca': {
        const res = await runScaAnalysis({
          manifestType: (payload.manifestType as 'npm' | 'pypi' | 'maven' | 'nuget') || 'npm',
          manifestContent: String(payload.manifestContent || '{}'),
          projectName: String(payload.projectName || 'Autonomous SCA'),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = {
          dependenciesCount: res.dependencies.length,
          vulnerabilitiesCount: res.vulnerabilities.length,
          licenseRisksCount: res.licenseRisks.length,
        };
        break;
      }
      case 'container': {
        const res = runContainerSecurityAnalysis({
          dockerfileContent: String(payload.dockerfileContent || ''),
          imageName: String(payload.imageName || 'target-image'),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { exposedPorts: res.exposedPorts, issuesCount: res.issues.length };
        break;
      }
      case 'cloud_iac': {
        const res = runCloudIacAnalysis({
          iacFormat: 'auto',
          content: String(payload.content || ''),
          filename: String(payload.filename || 'main.tf'),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { issuesCount: res.issues.length };
        break;
      }
      case 'mobile': {
        const res = await runMobileApkAnalysis({
          manifestXmlText: String(payload.manifestXmlText || ''),
          appLabel: String(payload.appLabel || 'AndroidApp'),
          assetId: assessment.asset_id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          startedBy: actorEmail,
        });
        scanId = res.scanId;
        output = { packageName: res.packageName, issuesCount: res.issues.length };
        break;
      }
      case 'oast': {
        const res = await runOastSelfTest({
          baseOrigin: String(payload.baseOrigin || extractOrigin(assessment.target_url)),
          organizationId: effOrgId,
          departmentId: effDeptId,
          startedBy: actorEmail,
        });
        output = { verified: res.verified, token: res.token, callbackCount: res.interactions.length };
        break;
      }
      default:
        throw new Error(`Unsupported autonomous task engine "${task.engine_id}"`);
    }

    const evIds = scanId ? getEvidenceIdsForScan(scanId) : [];
    db.prepare(`
      UPDATE ai_agent_tasks
      SET status = 'completed', scan_id = ?, output_json = ?, evidence_ids_json = ?, completed_at = ?, error_message = NULL
      WHERE id = ?
    `).run(scanId, JSON.stringify(output), JSON.stringify(evIds), new Date().toISOString(), task.id);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Agent execution error';
    db.prepare(`
      UPDATE ai_agent_tasks
      SET status = 'failed', error_message = ?, completed_at = ?
      WHERE id = ?
    `).run(errMsg, new Date().toISOString(), task.id);
  }
}

export async function investigateAndValidateAssessment(assessmentId: string, actorEmail: string) {
  const db = getDb();
  const assessment = db.prepare('SELECT * FROM ai_assessments WHERE id = ?').get(assessmentId) as
    | AiAssessmentRecord
    | undefined;
  if (!assessment) throw new Error('Assessment not found');

  const tasks = db
    .prepare('SELECT * FROM ai_agent_tasks WHERE assessment_id = ?')
    .all(assessmentId) as AiAgentTaskRecord[];
  const scanIds = tasks.map((t) => t.scan_id).filter((x): x is string => Boolean(x));

  const findings: Array<FindingRecord & { raw_excerpt?: string }> = scanIds.length > 0
    ? (db
        .prepare(
          `SELECT f.*, e.raw_excerpt
           FROM findings f
           LEFT JOIN evidence e ON e.id = f.evidence_id
           WHERE f.scan_id IN (${scanIds.map(() => '?').join(',')})`
        )
        .all(...scanIds) as Array<FindingRecord & { raw_excerpt?: string }>)
    : [];

  const counts: Record<ValidationClassification, number> = {
    confirmed: 0,
    probable: 0,
    potential: 0,
    informational: 0,
    false_positive: 0,
    not_verified: 0,
  };

  for (const f of findings) {
    const hasEvidence = Boolean(f.evidence_id && f.raw_excerpt && f.raw_excerpt.trim().length > 10);
    let tier: ValidationClassification = 'not_verified';
    let nextFindingStatus = f.status;

    if (!hasEvidence) {
      tier = 'not_verified';
    } else if (f.severity === 'info') {
      tier = 'informational';
    } else if (f.engine_id === 'fuzzing' && f.raw_excerpt?.includes('statusCode": 404')) {
      tier = 'false_positive';
      nextFindingStatus = 'false_positive';
    } else if (f.confidence === 'confirmed') {
      tier = 'confirmed';
      if (f.status === 'open') nextFindingStatus = 'verified';
    } else if (f.confidence === 'firm') {
      tier = 'probable';
    } else {
      tier = 'potential';
    }

    counts[tier]++;
    db.prepare('UPDATE findings SET validation_tier = ?, status = ?, updated_at = ? WHERE id = ?').run(
      tier,
      nextFindingStatus,
      new Date().toISOString(),
      f.id
    );
  }

  const assessmentMeta = assessment as AiAssessmentRecord & { organization_id?: string | null; department_id?: string | null };
  const attackPaths = buildAndPersistAttackPaths(
    assessment.engagement_id,
    actorEmail,
    assessmentMeta.organization_id || 'org-default-enterprise',
    assessmentMeta.department_id ?? null
  );

  insertTask({
    assessmentId,
    agentId: 'ai-vulnerability-investigation',
    stage: 'vulnerability_investigation',
    taskTitle: `Investigated ${findings.length} Finding(s) Across ${scanIds.length} Scan(s)`,
    status: 'completed',
    output: { findingsReviewed: findings.length, scanCount: scanIds.length },
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
  });

  insertTask({
    assessmentId,
    agentId: 'ai-attack-path-analysis',
    stage: 'vulnerability_investigation',
    taskTitle: `Synthesized ${attackPaths.length} Attack Path Graph(s)`,
    status: 'completed',
    output: { attackPathsCount: attackPaths.length },
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
  });

  insertTask({
    assessmentId,
    agentId: 'ai-evidence-validation',
    stage: 'ai_validation',
    taskTitle: `Strict 6-Tier Evidence Validation (${counts.confirmed} Confirmed, ${counts.probable} Probable, ${counts.not_verified} Not Verified)`,
    status: 'completed',
    output: counts,
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
  });

  insertTask({
    assessmentId,
    agentId: 'ai-false-positive-analysis',
    stage: 'ai_validation',
    taskTitle: `False Positive Noise Filtering (${counts.false_positive} Filtered)`,
    status: 'completed',
    output: { falsePositiveCount: counts.false_positive },
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
  });

  db.prepare(`
    UPDATE ai_assessments
    SET current_stage = 'remediation', updated_at = ?
    WHERE id = ?
  `).run(new Date().toISOString(), assessmentId);

  return { counts, attackPathsCount: attackPaths.length, findingsReviewed: findings.length };
}

export async function controlAutonomousAssessment(params: {
  assessmentId: string;
  action: 'run' | 'pause' | 'resume' | 'stop' | 'approve_task' | 'reject_task' | 'assign_task' | 'investigate_validate' | 'complete';
  taskId?: string;
  assignee?: string;
  actorEmail: string;
  actorRole: UserRole;
  actorId: string;
  actorUser?: UserRecord;
}): Promise<{
  assessment: AiAssessmentRecord;
  tasks: AiAgentTaskRecord[];
  note: string;
}> {
  const db = getDb();
  const assessment = db.prepare('SELECT * FROM ai_assessments WHERE id = ?').get(params.assessmentId) as
    | (AiAssessmentRecord & { organization_id?: string | null; department_id?: string | null })
    | undefined;
  if (!assessment) throw new Error('Assessment not found');

  if (params.actorUser) {
    const access = canAccessTenantResource(params.actorUser, {
      organization_id: assessment.organization_id || 'org-legacy-unassigned',
      department_id: assessment.department_id ?? null,
    });
    if (!access.allowed) {
      throw new Error(access.reason || 'Tenant access denied');
    }
  }

  const now = new Date().toISOString();
  let note = '';

  if (params.action === 'pause') {
    db.prepare("UPDATE ai_assessments SET status = 'paused', updated_at = ? WHERE id = ?").run(now, assessment.id);
    db.prepare("UPDATE ai_agent_tasks SET status = 'paused' WHERE assessment_id = ? AND status = 'queued'").run(
      assessment.id
    );
    note = 'Assessment paused cleanly by human operator.';
  } else if (params.action === 'resume') {
    db.prepare("UPDATE ai_assessments SET status = 'running', updated_at = ? WHERE id = ?").run(now, assessment.id);
    db.prepare("UPDATE ai_agent_tasks SET status = 'queued' WHERE assessment_id = ? AND status = 'paused'").run(
      assessment.id
    );
    note = 'Assessment resumed; paused tasks re-queued.';
  } else if (params.action === 'stop') {
    const runningTasks = db
      .prepare("SELECT id, scan_id FROM ai_agent_tasks WHERE assessment_id = ? AND status IN ('running', 'queued', 'paused', 'awaiting_approval')")
      .all(assessment.id) as Array<{ id: string; scan_id: string | null }>;
    for (const rt of runningTasks) {
      if (rt.scan_id) cancelScanJob(rt.scan_id, params.actorEmail);
      db.prepare("UPDATE ai_agent_tasks SET status = 'skipped', completed_at = ? WHERE id = ?").run(now, rt.id);
    }
    db.prepare("UPDATE ai_assessments SET status = 'stopped', updated_at = ?, completed_at = ? WHERE id = ?").run(
      now,
      now,
      assessment.id
    );
    note = 'Assessment stopped and active scan jobs cancelled.';
  } else if (params.action === 'assign_task' && params.taskId && params.assignee) {
    db.prepare('UPDATE ai_agent_tasks SET assigned_operator = ? WHERE id = ? AND assessment_id = ?').run(
      params.assignee,
      params.taskId,
      assessment.id
    );
    note = `Assigned task to ${params.assignee}.`;
  } else if (params.action === 'approve_task' && params.taskId) {
    if (params.actorRole !== 'admin' && params.actorRole !== 'lead_analyst') {
      throw new Error('Only Admin or Lead Analyst roles may approve active testing tasks.');
    }
    const task = db
      .prepare('SELECT * FROM ai_agent_tasks WHERE id = ? AND assessment_id = ?')
      .get(params.taskId, assessment.id) as AiAgentTaskRecord | undefined;
    if (!task) throw new Error('Agent task not found');

    let approvalId = task.approval_id;
    if (approvalId) {
      db.prepare("UPDATE approvals SET status = 'approved', approved_by = ?, decided_at = ? WHERE id = ?").run(
        params.actorEmail,
        now,
        approvalId
      );
    } else if (task.engine_id) {
      const ap = ensureApprovalRecord({
        assetId: assessment.asset_id,
        organizationId: assessment.organization_id || 'org-default-enterprise',
        departmentId: assessment.department_id ?? null,
        engineId: task.engine_id as EngineId,
        actorEmail: params.actorEmail,
        canAutoApprove: true,
        scopeSummary: `Approved AI task ${task.task_title}`,
        justification: `Lead approval for task ${task.id}`,
      });
      approvalId = ap.approvalId;
    }

    db.prepare("UPDATE ai_agent_tasks SET status = 'queued', approval_id = ? WHERE id = ?").run(approvalId, task.id);
    db.prepare("UPDATE ai_assessments SET status = 'running', updated_at = ? WHERE id = ?").run(now, assessment.id);
    note = `Approved task "${task.task_title}" for execution.`;
  } else if (params.action === 'reject_task' && params.taskId) {
    if (params.actorRole !== 'admin' && params.actorRole !== 'lead_analyst') {
      throw new Error('Only Admin or Lead Analyst roles may reject active testing tasks.');
    }
    const task = db
      .prepare('SELECT * FROM ai_agent_tasks WHERE id = ? AND assessment_id = ?')
      .get(params.taskId, assessment.id) as AiAgentTaskRecord | undefined;
    if (!task) throw new Error('Agent task not found');
    if (task.approval_id) {
      db.prepare("UPDATE approvals SET status = 'rejected', approved_by = ?, decided_at = ? WHERE id = ?").run(
        params.actorEmail,
        now,
        task.approval_id
      );
    }
    db.prepare("UPDATE ai_agent_tasks SET status = 'rejected', completed_at = ? WHERE id = ?").run(now, task.id);
    note = `Rejected task "${task.task_title}".`;
  } else if (params.action === 'investigate_validate') {
    const valRes = await investigateAndValidateAssessment(assessment.id, params.actorEmail);
    note = `Investigated ${valRes.findingsReviewed} findings and generated ${valRes.attackPathsCount} attack path(s).`;
  } else if (params.action === 'complete') {
    insertTask({
      assessmentId: assessment.id,
      agentId: 'ai-reporting',
      stage: 'final_reporting',
      taskTitle: 'Compiled Enterprise Assessment Report Readiness Package',
      status: 'completed',
      output: { formats: ['json', 'markdown', 'html', 'print_pdf'] },
      startedAt: now,
      completedAt: now,
    });
    db.prepare(
      "UPDATE ai_assessments SET status = 'completed', current_stage = 'completed', updated_at = ?, completed_at = ? WHERE id = ?"
    ).run(now, now, assessment.id);
    note = 'Assessment finalized for reporting.';
  } else if (params.action === 'run') {
    if (assessment.status === 'stopped') {
      throw new Error('Cannot run a stopped assessment.');
    }
    db.prepare("UPDATE ai_assessments SET status = 'running', updated_at = ? WHERE id = ?").run(now, assessment.id);

    const queued = db
      .prepare("SELECT * FROM ai_agent_tasks WHERE assessment_id = ? AND status = 'queued' ORDER BY created_at ASC")
      .all(assessment.id) as AiAgentTaskRecord[];

    for (const task of queued) {
      const live = db.prepare('SELECT status FROM ai_assessments WHERE id = ?').get(assessment.id) as
        | { status: AiAssessmentRecord['status'] }
        | undefined;
      if (!live || live.status === 'paused' || live.status === 'stopped') {
        break;
      }
      await runSingleAgentTask(assessment, task, params.actorEmail);
    }

    const remainingAwaiting = (
      db
        .prepare("SELECT COUNT(*) as c FROM ai_agent_tasks WHERE assessment_id = ? AND status = 'awaiting_approval'")
        .get(assessment.id) as { c: number }
    ).c;

    const remainingQueued = (
      db
        .prepare("SELECT COUNT(*) as c FROM ai_agent_tasks WHERE assessment_id = ? AND status = 'queued'")
        .get(assessment.id) as { c: number }
    ).c;

    const refreshed = db.prepare('SELECT status FROM ai_assessments WHERE id = ?').get(assessment.id) as {
      status: AiAssessmentRecord['status'];
    };

    if (refreshed.status !== 'paused' && refreshed.status !== 'stopped') {
      if (remainingAwaiting > 0 && remainingQueued === 0) {
        db.prepare(
          "UPDATE ai_assessments SET status = 'awaiting_approval', current_stage = 'security_testing', updated_at = ? WHERE id = ?"
        ).run(new Date().toISOString(), assessment.id);
        note = `${remainingAwaiting} active testing task(s) awaiting human approval.`;
      } else if (remainingQueued === 0) {
        await investigateAndValidateAssessment(assessment.id, params.actorEmail);
        insertTask({
          assessmentId: assessment.id,
          agentId: 'ai-reporting',
          stage: 'final_reporting',
          taskTitle: 'Prepared Technical & Executive Report Export (JSON / Markdown / HTML / PDF)',
          status: 'completed',
          output: { formats: ['json', 'markdown', 'html'] },
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        });
        db.prepare(
          "UPDATE ai_assessments SET status = 'completed', current_stage = 'completed', updated_at = ?, completed_at = ? WHERE id = ?"
        ).run(new Date().toISOString(), new Date().toISOString(), assessment.id);
        note = 'Executed all eligible agents, validated evidence, built attack paths, and finalized assessment.';
      }
    }
  }

  writeAuditLog({
    userId: params.actorId,
    userEmail: params.actorEmail,
    organizationId: assessment.organization_id || params.actorUser?.organization_id,
    departmentId: assessment.department_id ?? params.actorUser?.department_id,
    action: `AI_ASSESSMENT_${params.action.toUpperCase()}`,
    resourceType: 'ai_assessment',
    resourceId: assessment.id,
    details: { taskId: params.taskId ?? null, note },
  });

  const updated = db.prepare('SELECT * FROM ai_assessments WHERE id = ?').get(assessment.id) as AiAssessmentRecord;
  const tasks = db
    .prepare('SELECT * FROM ai_agent_tasks WHERE assessment_id = ? ORDER BY created_at ASC')
    .all(assessment.id) as AiAgentTaskRecord[];

  return { assessment: updated, tasks, note };
}

function deterministicRemediationTemplate(finding: FindingRecord): {
  title: string;
  rationale: string;
  patchBefore: string;
  patchAfter: string;
  configFix: string;
} {
  const cat = `${finding.category} ${finding.title}`.toLowerCase();

  if (cat.includes('sql')) {
    return {
      title: `Parameterized Query Remediation for ${finding.affected_component}`,
      rationale: 'Eliminate string-concatenated SQL interpolation by enforcing bound parameters and strict input type validation.',
      patchBefore: `const rows = db.query("SELECT * FROM catalog WHERE id = '" + req.query.id + "'");`,
      patchAfter: `const safeId = Number.parseInt(String(req.query.id || ''), 10);\nif (!Number.isFinite(safeId)) return res.status(400).json({ error: 'Invalid ID' });\nconst rows = db.prepare('SELECT * FROM catalog WHERE id = ?').all(safeId);`,
      configFix: 'Enable strict schema validation on query parameters and suppress raw DBMS error messages in production responses.',
    };
  }
  if (cat.includes('xss') || cat.includes('reflection')) {
    return {
      title: `Context-Aware Output Encoding & CSP for ${finding.affected_component}`,
      rationale: 'Neutralize reflected HTML/script execution by escaping untrusted query inputs and enforcing a restrictive Content-Security-Policy.',
      patchBefore: `res.send(\`<p>Query: \${req.query.q}</p>\`);`,
      patchAfter: `import { escapeHtml } from '@/lib/security/escape';\nres.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'");\nres.send(\`<p>Query: \${escapeHtml(String(req.query.q || ''))}</p>\`);`,
      configFix: "Content-Security-Policy: default-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    };
  }
  if (cat.includes('cors') || cat.includes('header')) {
    return {
      title: `Strict Origin Allowlist & Security Headers for ${finding.affected_component}`,
      rationale: 'Prevent cross-origin credential leakage and clickjacking by replacing wildcard CORS and adding defensive HTTP headers.',
      patchBefore: `Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true`,
      patchAfter: `const origin = allowlist.includes(req.headers.origin) ? req.headers.origin : null;\nif (origin) res.setHeader('Access-Control-Allow-Origin', origin);\nres.setHeader('X-Content-Type-Options', 'nosniff');\nres.setHeader('X-Frame-Options', 'DENY');`,
      configFix: 'Configure reverse proxy/framework to emit Strict-Transport-Security, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, and explicit CORS origin allowlist.',
    };
  }
  if (cat.includes('auth') || cat.includes('access') || cat.includes('bola') || cat.includes('idor') || cat.includes('cookie')) {
    return {
      title: `Enforce Server-Side Authorization & Hardened Session Flags`,
      rationale: 'Verify role/object ownership on every endpoint handler and lock down cookies with HttpOnly, Secure, and SameSite.',
      patchBefore: `if (user) return adminConfig(); // Missing role check / missing HttpOnly cookie`,
      patchAfter: `if (!session || session.user.role !== 'admin') return NextResponse.json({ error: 'Forbidden' }, { status: 403 });\n// Cookie: Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax; Path=/`,
      configFix: 'Enforce RBAC middleware before controller execution and enable HttpOnly + SameSite=Lax + Secure flags on all session cookies.',
    };
  }

  return {
    title: `Security Remediation Plan: ${finding.title}`,
    rationale: finding.remediation_guidance,
    patchBefore: `// Vulnerable or unhardened configuration observed at:\n// ${finding.affected_component}\n// Detection: ${finding.detection_method}`,
    patchAfter: `// Hardened implementation:\n// ${finding.remediation_guidance}\n// Verified against AWM evidence rules before closing.`,
    configFix: finding.remediation_guidance,
  };
}

export async function generateRemediationProposal(params: {
  findingId: string;
  assessmentId?: string | null;
  proposedBy: string;
  actorUser?: UserRecord;
}): Promise<RemediationProposalRecord> {
  const db = getDb();
  const finding = db
    .prepare(
      `SELECT f.*, e.raw_excerpt
       FROM findings f
       LEFT JOIN evidence e ON e.id = f.evidence_id
       WHERE f.id = ?`
    )
    .get(params.findingId) as
    | (FindingRecord & { raw_excerpt?: string; organization_id?: string | null; department_id?: string | null })
    | undefined;

  if (!finding) throw new Error('Finding not found');
  if (params.actorUser) {
    const access = canAccessTenantResource(params.actorUser, {
      organization_id: finding.organization_id || 'org-legacy-unassigned',
      department_id: finding.department_id ?? null,
    });
    if (!access.allowed) throw new Error(access.reason || 'Tenant access denied');
  }

  const orgId = finding.organization_id || params.actorUser?.organization_id || 'org-default-enterprise';
  const deptId = finding.department_id ?? params.actorUser?.department_id ?? null;

  const fallback = deterministicRemediationTemplate(finding);

  const aiHint = await tryOptionalAiReasoning({
    systemInstruction:
      'You are the AWM AI Remediation Agent. Given a real finding and evidence, return concise actionable rationale and config hardening guidance. Never claim remediation was already applied.',
    userPrompt: JSON.stringify({
      title: finding.title,
      category: finding.category,
      severity: finding.severity,
      component: finding.affected_component,
      guidance: finding.remediation_guidance,
      evidence: (finding.raw_excerpt || '').slice(0, 500),
    }),
    organizationId: orgId,
  });

  const now = new Date().toISOString();
  const proposal: RemediationProposalRecord = {
    id: crypto.randomUUID(),
    assessment_id: params.assessmentId ?? null,
    finding_id: finding.id,
    title: fallback.title,
    rationale: aiHint.text ? `${fallback.rationale}\n\n[AI Note (${aiHint.usedProvider})]: ${aiHint.text}` : fallback.rationale,
    patch_before: fallback.patchBefore,
    patch_after: fallback.patchAfter,
    config_fix: fallback.configFix,
    status: 'pending_approval',
    proposed_by: params.proposedBy,
    approved_by: null,
    approved_at: null,
    retest_status: 'pending',
    retest_scan_id: null,
    retest_notes: null,
    retested_at: null,
    created_at: now,
    updated_at: now,
  };

  db.prepare(`
    INSERT INTO remediation_proposals (
      id, organization_id, department_id, assessment_id, finding_id, title, rationale, patch_before, patch_after,
      config_fix, status, proposed_by, approved_by, approved_at, retest_status,
      retest_scan_id, retest_notes, retested_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'pending', NULL, NULL, NULL, ?, ?)
  `).run(
    proposal.id,
    orgId,
    deptId,
    proposal.assessment_id,
    proposal.finding_id,
    proposal.title,
    proposal.rationale,
    proposal.patch_before,
    proposal.patch_after,
    proposal.config_fix,
    proposal.status,
    proposal.proposed_by,
    proposal.created_at,
    proposal.updated_at
  );

  if (params.assessmentId) {
    insertTask({
      assessmentId: params.assessmentId,
      agentId: 'ai-remediation',
      stage: 'remediation',
      taskTitle: `Proposed Remediation Patch for "${finding.title}" (Awaiting Human Approval)`,
      status: 'awaiting_approval',
      engineId: finding.engine_id,
      input: { findingId: finding.id, proposalId: proposal.id },
      output: { title: proposal.title, aiEnhanced: Boolean(aiHint.text) },
    });
  }

  return proposal;
}

export function decideRemediationProposal(params: {
  proposalId: string;
  decision: 'approved' | 'rejected';
  actorEmail: string;
  actorRole: UserRole;
  actorId: string;
  actorUser?: UserRecord;
}): RemediationProposalRecord {
  if (params.actorRole !== 'admin' && params.actorRole !== 'lead_analyst') {
    throw new Error('Only Admin or Lead Analyst roles may approve or reject remediation proposals.');
  }
  const db = getDb();
  const proposal = db.prepare('SELECT * FROM remediation_proposals WHERE id = ?').get(params.proposalId) as
    | (RemediationProposalRecord & { organization_id?: string | null; department_id?: string | null })
    | undefined;
  if (!proposal) throw new Error('Remediation proposal not found');

  if (params.actorUser) {
    const access = canAccessTenantResource(params.actorUser, {
      organization_id: proposal.organization_id || 'org-legacy-unassigned',
      department_id: proposal.department_id ?? null,
    });
    if (!access.allowed) throw new Error(access.reason || 'Tenant access denied');
  }

  const now = new Date().toISOString();
  db.prepare(`
    UPDATE remediation_proposals
    SET status = ?, approved_by = ?, approved_at = ?, updated_at = ?
    WHERE id = ?
  `).run(params.decision, params.actorEmail, now, now, proposal.id);

  writeAuditLog({
    userId: params.actorId,
    userEmail: params.actorEmail,
    organizationId: proposal.organization_id || params.actorUser?.organization_id,
    departmentId: proposal.department_id ?? params.actorUser?.department_id,
    action: `REMEDIATION_${params.decision.toUpperCase()}`,
    resourceType: 'remediation_proposal',
    resourceId: proposal.id,
    details: { findingId: proposal.finding_id },
  });

  return db.prepare('SELECT * FROM remediation_proposals WHERE id = ?').get(proposal.id) as RemediationProposalRecord;
}

export async function retestRemediationProposal(params: {
  proposalId: string;
  updatedSourceContent?: string;
  actorEmail: string;
  actorId: string;
  actorUser?: UserRecord;
}): Promise<RemediationProposalRecord> {
  const db = getDb();
  const proposal = db.prepare('SELECT * FROM remediation_proposals WHERE id = ?').get(params.proposalId) as
    | (RemediationProposalRecord & { organization_id?: string | null; department_id?: string | null })
    | undefined;
  if (!proposal) throw new Error('Remediation proposal not found');

  if (params.actorUser) {
    const access = canAccessTenantResource(params.actorUser, {
      organization_id: proposal.organization_id || 'org-legacy-unassigned',
      department_id: proposal.department_id ?? null,
    });
    if (!access.allowed) throw new Error(access.reason || 'Tenant access denied');
  }

  if (proposal.status !== 'approved') {
    throw new Error('Human approval is required before executing post-remediation verification retesting.');
  }

  const finding = db.prepare('SELECT * FROM findings WHERE id = ?').get(proposal.finding_id) as
    | (FindingRecord & { organization_id?: string | null; department_id?: string | null })
    | undefined;
  if (!finding) throw new Error('Referenced finding not found');

  const orgId = proposal.organization_id || finding.organization_id || params.actorUser?.organization_id || 'org-default-enterprise';
  const deptId = proposal.department_id ?? finding.department_id ?? params.actorUser?.department_id ?? null;

  const now = new Date().toISOString();
  let retestScanId: string | null = null;
  let retestStatus: RetestOutcome = 'additional_testing_required';
  let retestNotes = '';

  try {
    if (finding.engine_id === 'sast' && params.updatedSourceContent) {
      const res = runSastAnalysis({
        files: [{ filename: finding.affected_component.split(':')[0] || 'patched.ts', content: params.updatedSourceContent }],
        projectName: 'AWM Retest Verification',
        assetId: finding.asset_id,
        organizationId: orgId,
        departmentId: deptId,
        startedBy: params.actorEmail,
      });
      retestScanId = res.scanId;
      const stillMatches = res.issues.some((i) => i.title === finding.title);
      retestStatus = stillMatches ? 'remains' : 'resolved';
      retestNotes = stillMatches
        ? `Retest SAST scan (${res.scanId}) still detected "${finding.title}".`
        : `Retest SAST scan (${res.scanId}) confirmed "${finding.title}" no longer reproduces in updated source.`;
    } else if (finding.engine_id === 'dast' || finding.engine_id === 'web_studio') {
      const targetUrl = finding.affected_component.startsWith('http')
        ? finding.affected_component
        : (db.prepare('SELECT target_value FROM assets WHERE id = ?').get(finding.asset_id || '') as { target_value?: string } | undefined)
            ?.target_value || 'http://127.0.0.1:3000/api/fixtures/site';

      if (finding.engine_id === 'web_studio') {
        const ap = ensureApprovalRecord({
          assetId: finding.asset_id || 'asset-local-fixture',
          organizationId: orgId,
          departmentId: deptId,
          engineId: 'web_studio',
          actorEmail: params.actorEmail,
          canAutoApprove: true,
          scopeSummary: `Retest verification for finding ${finding.id}`,
          justification: `Approved remediation retest (${proposal.id})`,
        });
        const res = await runWebVulnerabilityScan({
          targetUrl,
          assetId: finding.asset_id,
          organizationId: orgId,
          departmentId: deptId,
          approvalId: ap.approvalId,
          startedBy: params.actorEmail,
        });
        retestScanId = res.scanId;
      } else {
        const res = await runDastAssessment({
          targetUrl,
          mode: 'passive',
          maxDepth: 1,
          maxPages: 6,
          assetId: finding.asset_id,
          organizationId: orgId,
          departmentId: deptId,
          startedBy: params.actorEmail,
        });
        retestScanId = res.scanId;
      }

      const postFindings = db
        .prepare('SELECT title, fingerprint FROM findings WHERE scan_id = ?')
        .all(retestScanId) as Array<{ title: string; fingerprint: string }>;

      const stillPresent = postFindings.some(
        (pf) => pf.fingerprint === finding.fingerprint || pf.title === finding.title
      );
      retestStatus = stillPresent ? 'remains' : 'resolved';
      retestNotes = stillPresent
        ? `Retest scan (${retestScanId}) re-observed "${finding.title}" on live target — vulnerability remains active until target patch is deployed.`
        : `Retest scan (${retestScanId}) confirmed "${finding.title}" no longer detected on target.`;
    } else if (finding.engine_id === 'sqli') {
      const targetUrl = finding.affected_component.startsWith('http')
        ? finding.affected_component
        : 'http://127.0.0.1:3000/api/fixtures/site/search?q=audit&id=1';
      const ap = ensureApprovalRecord({
        assetId: finding.asset_id || 'asset-local-fixture',
        organizationId: orgId,
        departmentId: deptId,
        engineId: 'sqli',
        actorEmail: params.actorEmail,
        canAutoApprove: true,
        scopeSummary: `SQLi retest for finding ${finding.id}`,
        justification: `Approved remediation retest (${proposal.id})`,
      });
      const res = await runSafeSqliAssessment({
        targetUrl,
        parameter: 'id',
        assetId: finding.asset_id,
        organizationId: orgId,
        departmentId: deptId,
        approvalId: ap.approvalId,
        startedBy: params.actorEmail,
      });
      retestScanId = res.scanId;
      retestStatus = res.findingsCreated > 0 ? 'remains' : 'resolved';
      retestNotes =
        res.findingsCreated > 0
          ? `SQLi retest scan (${res.scanId}) still detected indicator(s) on live endpoint.`
          : `SQLi retest scan (${res.scanId}) observed zero SQLi indicators.`;
    } else {
      retestStatus = 'additional_testing_required';
      retestNotes = `Target engine "${finding.engine_id}" requires updated artifact or live environment patch deployment before automated re-verification can pass.`;
    }
  } catch (err) {
    retestStatus = 'blocked';
    retestNotes = `Retest blocked: ${err instanceof Error ? err.message : 'execution error'}`;
  }

  db.prepare(`
    UPDATE remediation_proposals
    SET retest_status = ?, retest_scan_id = ?, retest_notes = ?, retested_at = ?, updated_at = ?
    WHERE id = ?
  `).run(retestStatus, retestScanId, retestNotes, now, now, proposal.id);

  if (retestStatus === 'resolved') {
    db.prepare("UPDATE findings SET status = 'remediated', updated_at = ? WHERE id = ?").run(now, finding.id);
  }

  if (proposal.assessment_id) {
    insertTask({
      assessmentId: proposal.assessment_id,
      organizationId: orgId,
      departmentId: deptId,
      agentId: 'ai-remediation',
      stage: 'retesting',
      taskTitle: `Retested "${finding.title}": ${retestStatus.toUpperCase()}`,
      status: retestStatus === 'blocked' ? 'failed' : 'completed',
      engineId: finding.engine_id,
      scanId: retestScanId,
      output: { retestStatus, retestNotes },
      startedAt: now,
      completedAt: new Date().toISOString(),
    });
  }

  addNotification({
    title: `Remediation Retest: ${retestStatus.toUpperCase()}`,
    message: retestNotes,
    severity: retestStatus === 'resolved' ? 'info' : 'medium',
    linkView: 'ai_bug_hunter',
    organizationId: orgId,
    departmentId: deptId,
  });

  writeAuditLog({
    userId: params.actorId,
    userEmail: params.actorEmail,
    organizationId: orgId,
    departmentId: deptId,
    action: 'REMEDIATION_RETESTED',
    resourceType: 'remediation_proposal',
    resourceId: proposal.id,
    details: { retestStatus, retestScanId },
  });

  return db.prepare('SELECT * FROM remediation_proposals WHERE id = ?').get(proposal.id) as RemediationProposalRecord;
}

export function getAssessmentBundle(user: UserRecord, assessmentId?: string) {
  const db = getDb();
  const { organizationId } = getTenantScope(user);
  const assessments = filterTenantRows(
    user,
    db
      .prepare('SELECT * FROM ai_assessments WHERE organization_id = ? ORDER BY created_at DESC LIMIT 40')
      .all(organizationId) as Array<AiAssessmentRecord & { organization_id?: string | null; department_id?: string | null }>
  ).slice(0, 25);

  const requestedFound = assessmentId ? assessments.find((a) => a.id === assessmentId) : assessments[0];
  const activeId = requestedFound?.id || null;

  const tasks = activeId
    ? (db
        .prepare('SELECT * FROM ai_agent_tasks WHERE assessment_id = ? AND organization_id = ? ORDER BY created_at ASC')
        .all(activeId, organizationId) as AiAgentTaskRecord[])
    : [];

  const scanIds = tasks.map((t) => t.scan_id).filter((x): x is string => Boolean(x));
  const findings = scanIds.length > 0
    ? filterTenantRows(
        user,
        db
          .prepare(
            `SELECT f.*, e.raw_excerpt as evidence_excerpt
             FROM findings f
             LEFT JOIN evidence e ON e.id = f.evidence_id
             WHERE f.organization_id = ? AND f.scan_id IN (${scanIds.map(() => '?').join(',')})
             ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, f.created_at DESC`
          )
          .all(organizationId, ...scanIds) as Array<
          FindingRecord & { evidence_excerpt?: string; organization_id?: string | null; department_id?: string | null }
        >
      )
    : filterTenantRows(
        user,
        db
          .prepare(
            `SELECT f.*, e.raw_excerpt as evidence_excerpt
             FROM findings f
             LEFT JOIN evidence e ON e.id = f.evidence_id
             WHERE f.organization_id = ?
             ORDER BY f.created_at DESC LIMIT 40`
          )
          .all(organizationId) as Array<
          FindingRecord & { evidence_excerpt?: string; organization_id?: string | null; department_id?: string | null }
        >
      ).slice(0, 30);

  const proposals = filterTenantRows(
    user,
    db
      .prepare(
        `SELECT rp.*, f.title as finding_title, f.severity as finding_severity, f.engine_id as finding_engine
         FROM remediation_proposals rp
         LEFT JOIN findings f ON f.id = rp.finding_id
         WHERE rp.organization_id = ?
         ORDER BY rp.created_at DESC LIMIT 60`
      )
      .all(organizationId) as Array<
      RemediationProposalRecord & {
        finding_title?: string;
        finding_severity?: string;
        finding_engine?: string;
        organization_id?: string | null;
        department_id?: string | null;
      }
    >
  ).slice(0, 40);

  const discoveredAssets = activeId
    ? filterTenantRows(
        user,
        db
          .prepare(
            `SELECT da.* FROM discovered_assets da
             JOIN ai_assessments aa ON aa.engagement_id = da.engagement_id
             WHERE aa.id = ? AND da.organization_id = ?
             ORDER BY da.created_at DESC LIMIT 80`
          )
          .all(activeId, organizationId) as Array<
          DiscoveredAssetRecord & { organization_id?: string | null; department_id?: string | null }
        >
      )
    : [];

  return {
    assessments,
    selectedAssessmentId: activeId,
    tasks,
    findings,
    proposals,
    discoveredAssets,
  };
}
