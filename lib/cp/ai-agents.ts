import crypto from 'node:crypto';
import { GoogleGenAI, Type } from '@google/genai';
import { getDb } from '@/lib/db';
import type {
  CpAiAgentDefinition,
  CpAiInvestigationRecord,
  CpEvidenceClassification,
  CpOperatingMode,
} from '@/lib/types';

export const CP_AI_AGENTS: CpAiAgentDefinition[] = [
  {
    id: 'ai_cp_threat_triage',
    order: 1,
    name: 'Cyber Protection Alert Triage Agent',
    domainScope: 'universal',
    responsibility: 'Correlates alerts and telemetry into prioritized severity and verified evidence chains.',
    inputs: 'Tenant alerts, native engine detections, telemetry SHA-256 records',
    outputs: 'Prioritized triage summary & classification tier',
    permissionBoundary: 'Read-only analytical guidance; never alters containment state directly',
    evidenceRequirements: 'Must cite alert IDs or telemetry IDs present in caller tenant scope',
  },
  {
    id: 'ai_cp_phishing_guardian',
    order: 2,
    name: 'Phishing, BEC & Domain Spoof Analyst',
    domainScope: 'personal',
    responsibility: 'Explains SPF/DMARC alignment gaps, Reply-To impersonation, and lure psychology.',
    inputs: 'Email inspection records, DNS TXT baselines, attachment risk alerts',
    outputs: 'User-safe phishing explanation and quarantine recommendation',
    permissionBoundary: 'Never clicks untrusted links or fetches external payloads',
    evidenceRequirements: 'Must ground claims in observed headers, DNS records, and attachment filenames',
  },
  {
    id: 'ai_cp_identity_defender',
    order: 3,
    name: 'Identity & Account Takeover Sentinel',
    domainScope: 'universal',
    responsibility: 'Detects credential stuffing, impossible travel, and admin privilege anomalies.',
    inputs: 'Auth telemetry, session records, failed login bursts',
    outputs: 'Session revocation recommendation and MFA hardening checklist',
    permissionBoundary: 'Session revocation requires human approval under supervised/manual modes',
    evidenceRequirements: 'Must cite user identifier, source IP, or alert evidence',
  },
  {
    id: 'ai_cp_web_waf_advisor',
    order: 4,
    name: 'Web Application & WAF Defense Advisor',
    domainScope: 'enterprise',
    responsibility: 'Assesses availability drops, security header gaps, defacement drift, and API rate-limit exposure.',
    inputs: 'Website/API probe baselines, SHA-256 DOM hashes, TLS telemetry',
    outputs: 'Virtual-patch rule proposal and header hardening snippet',
    permissionBoundary: 'External WAF changes gated behind human approval and connected WAF',
    evidenceRequirements: 'Must reference observed HTTP status, headers, or SHA-256 drift values',
  },
  {
    id: 'ai_cp_ransomware_early_warning',
    order: 5,
    name: 'Ransomware Early-Warning & Containment Agent',
    domainScope: 'enterprise',
    responsibility: 'Identifies pre-encryption indicators (vssadmin, shadow-copy deletion, mass file drift) rapidly.',
    inputs: 'Host process telemetry, FIM alerts, agent heartbeats',
    outputs: 'Urgent containment plan & backup verification trigger',
    permissionBoundary: 'Host isolation strictly requires approve_operation human gate',
    evidenceRequirements: 'Must cite process command lines or FIM alerts',
  },
  {
    id: 'ai_cp_edr_process_investigator',
    order: 6,
    name: 'Endpoint EDR Process Lineage Agent',
    domainScope: 'enterprise',
    responsibility: 'Reconstructs suspicious execution chains across Windows, Linux, and macOS endpoints.',
    inputs: 'Agent process snapshots, LOLBin triggers, host posture records',
    outputs: 'Process lineage breakdown & MITRE ATT&CK mapping',
    permissionBoundary: 'Analytical only; no autonomous OS kill actions without approved connector',
    evidenceRequirements: 'Must cite reported process names and command lines',
  },
  {
    id: 'ai_cp_network_intrusion_analyst',
    order: 7,
    name: 'Network Perimeter & Firewall Defense Agent',
    domainScope: 'enterprise',
    responsibility: 'Evaluates lateral movement, C2 beaconing, and firewall rule gaps.',
    inputs: 'IOC hits, port scan telemetry, firewall connector posture',
    outputs: 'IP/domain blocklist proposal with explicit rollback plan',
    permissionBoundary: 'External firewall enforcement blocked unless Firewall connector is CONNECTED',
    evidenceRequirements: 'Must reference observed source/destination IPs and IOCs',
  },
  {
    id: 'ai_cp_database_guardian',
    order: 8,
    name: 'Database Exfiltration & Privilege Auditor',
    domainScope: 'enterprise',
    responsibility: 'Assesses database auth spikes, schema tampering, and excessive query dump indicators.',
    inputs: 'Database audit events, failed auth metrics, alert history',
    outputs: 'Least-privilege containment & query audit hardening plan',
    permissionBoundary: 'Never runs direct SQL against customer databases',
    evidenceRequirements: 'Must cite recorded DB telemetry events',
  },
  {
    id: 'ai_cp_dlp_privacy_protector',
    order: 9,
    name: 'Data Loss & Secret Exposure Protector',
    domainScope: 'enterprise',
    responsibility: 'Evaluates credential, private key, and regulated PII exposure alerts.',
    inputs: 'DLP findings, secret pattern matches, asset scope',
    outputs: 'Credential rotation urgency & egress containment guidance',
    permissionBoundary: 'Never echoes raw unredacted payment cards or secret tokens',
    evidenceRequirements: 'Must cite DLP engine findings',
  },
  {
    id: 'ai_cp_mobile_iot_advisor',
    order: 10,
    name: 'Personal Device, Android & iOS Safety Advisor',
    domainScope: 'personal',
    responsibility: 'Interprets mobile patch posture, risky permissions, and home network router hygiene.',
    inputs: 'Personal device assets, router posture alerts, browser DNS flags',
    outputs: 'Clear non-technical remediation steps for citizens and personal users',
    permissionBoundary: 'States MDM limitations honestly when mobile MDM is unconfigured',
    evidenceRequirements: 'Must ground recommendations in recorded device asset posture',
  },
  {
    id: 'ai_cp_os_hardening_specialist',
    order: 11,
    name: 'Multi-OS & Server Hardening Specialist',
    domainScope: 'infrastructure',
    responsibility: 'Recommends CIS-aligned Linux, Windows Server, and macOS hardening controls.',
    inputs: 'Agent OS telemetry (firewall, SSH, audit daemon, CPU/RAM/disk)',
    outputs: 'Prioritized OS hardening checklist',
    permissionBoundary: 'Advisory configuration steps; never executes remote SSH pushes',
    evidenceRequirements: 'Must cite actual OS metrics from enrolled protection agent',
  },
  {
    id: 'ai_cp_cloud_k8s_defender',
    order: 12,
    name: 'Cloud & Kubernetes Drift Defense Agent',
    domainScope: 'infrastructure',
    responsibility: 'Explains public bucket risks, permissive security groups, and privileged Kubernetes pods.',
    inputs: 'Cloud/container posture findings & connector inventory',
    outputs: 'IAM/NetworkPolicy tightening recommendations',
    permissionBoundary: 'External cloud mutations gated on connected AWS/Azure/GCP/K8s connector',
    evidenceRequirements: 'Must reference recorded cloud/container telemetry',
  },
  {
    id: 'ai_cp_recovery_validator',
    order: 13,
    name: 'Backup & Clean Recovery Assurance Agent',
    domainScope: 'infrastructure',
    responsibility: 'Audits backup SHA-256 verification status, RPO/RTO alignment, and residual alert clearance.',
    inputs: 'Recovery plans, verification evidence, open CRITICAL alerts on asset',
    outputs: 'Restoration readiness determination & residual risk notes',
    permissionBoundary: 'Never marks recovery VERIFIED_RESTORED; native SHA-256 verifier enforces gate',
    evidenceRequirements: 'Must cite recovery plan SHA-256 match/mismatch and open alerts',
  },
  {
    id: 'ai_cp_incident_commander',
    order: 14,
    name: 'Autonomous Incident Coordinator',
    domainScope: 'universal',
    responsibility: 'Synthesizes 13-stage incident timelines, containment progress, and SOC handoffs.',
    inputs: 'Incident timeline, response actions, linked alerts',
    outputs: 'Next lifecycle stage recommendation & root-cause draft',
    permissionBoundary: 'HUMAN_APPROVED stage requires approve_operation authority',
    evidenceRequirements: 'Must cite incident timeline entries and response action statuses',
  },
  {
    id: 'ai_cp_executive_communicator',
    order: 15,
    name: 'Posture & Executive Reporting Brief Agent',
    domainScope: 'universal',
    responsibility: 'Produces tailored summaries for Personal, Enterprise CISO, and Government oversight audiences.',
    inputs: 'Tenant protection posture, monitoring gaps, connector readiness',
    outputs: 'Clear executive narrative highlighting verified status & explicit blind spots',
    permissionBoundary: 'Must preserve honest NOT TESTED / OFFLINE / NOT CONFIGURED counts',
    evidenceRequirements: 'Must strictly match verified tenant DB metrics',
  },
];

function getGeminiClient(): { client: GoogleGenAI; modelId: string } | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY' || !apiKey.trim()) {
    return null;
  }
  const client = new GoogleGenAI({
    apiKey: apiKey.trim(),
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
  return {
    client,
    modelId: process.env.AWM_CP_GEMINI_MODEL || 'gemini-4-hydrogen',
  };
}

export async function runCpAiProtectionAnalysis(params: {
  organizationId: string;
  departmentId: string | null;
  agentId: string;
  targetType: CpAiInvestigationRecord['target_type'];
  targetId: string;
  operatingMode: CpOperatingMode;
  extraContext?: Record<string, unknown>;
  actorEmail: string;
}): Promise<CpAiInvestigationRecord> {
  const db = getDb();
  const agent = CP_AI_AGENTS.find((a) => a.id === params.agentId) || CP_AI_AGENTS[0];
  const id = `cpai-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  // Strictly gather ONLY tenant-authorized context records
  const assets = db
    .prepare('SELECT id, name, domain_scope, asset_category, os_family, target_value, protection_status, last_checked_at, limitations_json FROM cp_protected_assets WHERE organization_id = ? LIMIT 15')
    .all(params.organizationId) as Array<Record<string, unknown>>;
  const alerts = db
    .prepare('SELECT id, asset_id, title, severity, classification, status, engine_id, recommended_action, created_at FROM cp_alerts WHERE organization_id = ? ORDER BY created_at DESC LIMIT 20')
    .all(params.organizationId) as Array<Record<string, unknown>>;
  const events = db
    .prepare('SELECT id, asset_id, source_type, event_category, severity, summary, evidence_sha256, observed_at FROM cp_telemetry_events WHERE organization_id = ? ORDER BY observed_at DESC LIMIT 15')
    .all(params.organizationId) as Array<Record<string, unknown>>;
  const plans = db
    .prepare('SELECT id, asset_id, plan_name, verification_status, backup_sha256, last_verified_at FROM cp_recovery_plans WHERE organization_id = ? LIMIT 10')
    .all(params.organizationId) as Array<Record<string, unknown>>;

  const citedIds = [
    ...assets.map((a) => String(a.id)),
    ...alerts.map((a) => String(a.id)),
    ...events.map((e) => String(e.id)),
  ].slice(0, 20);

  if (params.operatingMode === 'human_manual') {
    const msg = 'Operating mode is human_manual; AI Protection Agents are disabled by policy.';
    db.prepare(`
      INSERT INTO cp_ai_investigations (
        id, organization_id, department_id, agent_id, agent_name, target_type, target_id,
        operating_mode, ai_status, provider_used, evidence_classification, summary,
        findings_json, recommended_actions_json, limitations_json, cited_record_ids_json,
        created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'disabled', NULL, 'unverified_hypothesis', ?, '[]', '[]', ?, ?, ?, ?)
    `).run(
      id,
      params.organizationId,
      params.departmentId,
      agent.id,
      agent.name,
      params.targetType,
      params.targetId,
      params.operatingMode,
      msg,
      JSON.stringify([msg]),
      JSON.stringify(citedIds),
      params.actorEmail,
      now
    );
    return db.prepare('SELECT * FROM cp_ai_investigations WHERE id = ?').get(id) as CpAiInvestigationRecord;
  }

  const gemini = getGeminiClient();
  if (!gemini) {
    const msg =
      'AI Protection provider UNAVAILABLE (GEMINI_API_KEY not configured on server). Native Cyber Protection engines executed without fabricated AI output.';
    db.prepare(`
      INSERT INTO cp_ai_investigations (
        id, organization_id, department_id, agent_id, agent_name, target_type, target_id,
        operating_mode, ai_status, provider_used, evidence_classification, summary,
        findings_json, recommended_actions_json, limitations_json, cited_record_ids_json,
        created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'unavailable', NULL, 'unverified_hypothesis', ?, '[]', '[]', ?, ?, ?, ?)
    `).run(
      id,
      params.organizationId,
      params.departmentId,
      agent.id,
      agent.name,
      params.targetType,
      params.targetId,
      params.operatingMode,
      msg,
      JSON.stringify([msg]),
      JSON.stringify(citedIds),
      params.actorEmail,
      now
    );
    return db.prepare('SELECT * FROM cp_ai_investigations WHERE id = ?').get(id) as CpAiInvestigationRecord;
  }

  const prompt = `You are "${agent.name}" inside AWM Cyber Protection Infrastructure.
Responsibility: ${agent.responsibility}
Permission Boundary: ${agent.permissionBoundary}
Evidence Requirement: ${agent.evidenceRequirements}

STRICT GROUNDING RULES:
1. Only analyze the verified tenant telemetry, assets, alerts, and recovery plans below.
2. Never invent IP addresses, hosts, files, hashes, or connector actions not present in context.
3. Explicitly classify your overall assessment into one of: confirmed_malicious, suspicious, anomaly, misconfiguration, unverified_hypothesis.
4. Preserve all limitations honestly (never claim unconfigured connectors succeeded).

TARGET: ${params.targetType} (${params.targetId})
ASSETS (${assets.length}): ${JSON.stringify(assets)}
ALERTS (${alerts.length}): ${JSON.stringify(alerts)}
TELEMETRY EVENTS (${events.length}): ${JSON.stringify(events)}
RECOVERY PLANS (${plans.length}): ${JSON.stringify(plans)}
EXTRA CONTEXT: ${JSON.stringify(params.extraContext || {})}`;

  try {
    const response = await gemini.client.models.generateContent({
      model: gemini.modelId,
      contents: prompt,
      config: {
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            evidenceClassification: { type: Type.STRING },
            summary: { type: Type.STRING },
            findings: { type: Type.ARRAY, items: { type: Type.STRING } },
            recommendedActions: { type: Type.ARRAY, items: { type: Type.STRING } },
            limitations: { type: Type.ARRAY, items: { type: Type.STRING } },
          },
          required: ['evidenceClassification', 'summary', 'findings', 'recommendedActions', 'limitations'],
        },
      },
    });

    const parsed = JSON.parse(response.text || '{}') as {
      evidenceClassification?: string;
      summary?: string;
      findings?: string[];
      recommendedActions?: string[];
      limitations?: string[];
    };

    const allowedClassifications: CpEvidenceClassification[] = [
      'confirmed_malicious',
      'suspicious',
      'anomaly',
      'misconfiguration',
      'unverified_hypothesis',
    ];
    const classification: CpEvidenceClassification = allowedClassifications.includes(
      parsed.evidenceClassification as CpEvidenceClassification
    )
      ? (parsed.evidenceClassification as CpEvidenceClassification)
      : 'unverified_hypothesis';

    db.prepare(`
      INSERT INTO cp_ai_investigations (
        id, organization_id, department_id, agent_id, agent_name, target_type, target_id,
        operating_mode, ai_status, provider_used, evidence_classification, summary,
        findings_json, recommended_actions_json, limitations_json, cited_record_ids_json,
        created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      params.organizationId,
      params.departmentId,
      agent.id,
      agent.name,
      params.targetType,
      params.targetId,
      params.operatingMode,
      gemini.modelId,
      classification,
      parsed.summary || 'AI protection analysis completed.',
      JSON.stringify(parsed.findings || []),
      JSON.stringify(parsed.recommendedActions || []),
      JSON.stringify(parsed.limitations || []),
      JSON.stringify(citedIds),
      params.actorEmail,
      now
    );
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Gemini request failed';
    db.prepare(`
      INSERT INTO cp_ai_investigations (
        id, organization_id, department_id, agent_id, agent_name, target_type, target_id,
        operating_mode, ai_status, provider_used, evidence_classification, summary,
        findings_json, recommended_actions_json, limitations_json, cited_record_ids_json,
        created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'failed', ?, 'unverified_hypothesis', ?, '[]', '[]', ?, ?, ?, ?)
    `).run(
      id,
      params.organizationId,
      params.departmentId,
      agent.id,
      agent.name,
      params.targetType,
      params.targetId,
      params.operatingMode,
      gemini.modelId,
      `AI Protection Agent failed: ${errMsg}`,
      JSON.stringify([errMsg]),
      JSON.stringify(citedIds),
      params.actorEmail,
      now
    );
  }

  return db.prepare('SELECT * FROM cp_ai_investigations WHERE id = ?').get(id) as CpAiInvestigationRecord;
}
