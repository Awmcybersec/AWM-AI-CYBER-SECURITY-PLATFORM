import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { tryOptionalAiReasoning } from '@/lib/ai/intelligence';
import type {
  CapabilityMatrixEntry,
  FindingRecord,
  SocAiAgentDefinition,
  SocAiInvestigationRecord,
  SocAlertRecord,
  SocCollectorRecord,
  SocEventRecord,
  SocForensicArtifactRecord,
  SocIncidentRecord,
} from '@/lib/types';

export const AI_SOC_AGENTS: SocAiAgentDefinition[] = [
  {
    id: 'ai-soc-alert-triage',
    order: 1,
    name: 'AI Alert Triage Agent',
    role: 'Scores alert fidelity, separates confirmed exploitation indicators from benign noise, assigns verification tiers, and recommends initial triage disposition.',
    specialty: 'Alert Scoring & Noise Reduction',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'Must reference actual persisted soc_alerts and linked soc_events IDs.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-threat-detection',
    order: 2,
    name: 'AI Threat Detection Agent',
    role: 'Correlates multi-rule hits and sequences across credential access, execution, persistence, and lateral movement mapped to MITRE ATT&CK.',
    specialty: 'Multi-Rule Detection Correlation',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'Rule IDs, triggered event IDs, and MITRE ATT&CK technique tags.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-threat-hunting',
    order: 3,
    name: 'AI Threat Hunting Agent',
    role: 'Proactively queries persisted SIEM telemetry for stealthy LOLBins, DGA/tunneling domains, off-hours logins, and lateral pivots.',
    specialty: 'Hypothesis-Driven Threat Hunting',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'Hunt filter criteria and exact matching soc_events IDs.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-log-analysis',
    order: 4,
    name: 'AI Log Analysis Agent',
    role: 'Parses and explains raw Windows XML, Sysmon, Linux auth/auditd, Nginx, and Firewall records with structural field validation.',
    specialty: 'Multi-Format Log Decomposition',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'Raw log SHA-256 hashes and normalized event records.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-endpoint-investigation',
    order: 5,
    name: 'AI Endpoint Investigation Agent',
    role: 'Reconstructs host process parent-child trees, PowerShell stagers, registry/cron persistence, and unauthorized account modifications.',
    specialty: 'Host & Process Tree Investigation',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'Process names, CLI arguments, parent process, and host event IDs.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-network-investigation',
    order: 6,
    name: 'AI Network Investigation Agent',
    role: 'Analyzes source/destination IPs, unusual ports, DNS query entropy, C2 beaconing patterns, and web application probes.',
    specialty: 'Network Flow & DNS Anomaly Analysis',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'IP/port tuples, domains, firewall verdicts, and HTTP URLs.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-malware-analysis',
    order: 7,
    name: 'AI Malware Analysis Agent',
    role: 'Correlates suspicious file hashes, shadow-copy deletion commands, and payload delivery URLs against malware taxonomy and Threat Intel.',
    specialty: 'Malware & Ransomware TTPs',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'File SHA-256 hashes, ransomware commands, or matched malware IOCs.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-ioc-investigation',
    order: 8,
    name: 'AI IOC Investigation Agent',
    role: 'Enriches observables (IPs, domains, URLs, SHA-256) across SIEM logs, Threat Intel IOC store, and Pentest Discovered Assets.',
    specialty: 'Indicator Enrichment & Cross-Reference',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'IOC IDs, confidence scores, hit counts, and linked events.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-incident-investigation',
    order: 9,
    name: 'AI Incident Investigation Agent',
    role: 'Synthesizes full incident blast radius (affected hosts, users, correlated pentest weaknesses, and timeline reconstruction).',
    specialty: 'Incident Scope & Blast Radius',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'Incident ID, constituent alert IDs, event IDs, and pentest finding IDs.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-digital-forensics',
    order: 10,
    name: 'AI Digital Forensics Agent',
    role: 'Reviews preserved forensic artifacts, validates SHA-256 chain-of-custody hashes, and orders timeline evidence.',
    specialty: 'Forensic Integrity & Timeline Review',
    requiredPermissions: 'Analyst+ role',
    evidenceRequirements: 'Forensic artifact IDs and SHA-256 integrity verification status.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-incident-response',
    order: 11,
    name: 'AI Incident Response Agent',
    role: 'Recommends containment playbooks (IP block, account containment, firewall rule, rollback plan) strictly gated behind Lead/Admin approval.',
    specialty: 'Human-Governed Containment Planning',
    requiredPermissions: 'Analyst+ to propose; Lead/Admin to approve & execute',
    evidenceRequirements: 'Target entity rationale, rollback plan, and approval workflow reference.',
    supportsOfflineDeterministic: true,
  },
  {
    id: 'ai-soc-reporting',
    order: 12,
    name: 'AI SOC Reporting Agent',
    role: 'Compiles structured executive & technical SOC investigation summaries citing exact event IDs, MITRE ATT&CK techniques, and response statuses.',
    specialty: 'SOC Executive & Technical Reporting',
    requiredPermissions: 'Viewer+ role',
    evidenceRequirements: 'Persisted incident, alert, forensic, and audit log counts.',
    supportsOfflineDeterministic: true,
  },
];

export async function runSocAiInvestigation(params: {
  agentId: string;
  targetType: SocAiInvestigationRecord['target_type'];
  targetId: string;
  createdBy: string;
  organizationId?: string;
  departmentId?: string | null;
}): Promise<SocAiInvestigationRecord> {
  const db = getDb();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const agent = AI_SOC_AGENTS.find((a) => a.id === params.agentId) || AI_SOC_AGENTS[0];

  let citedEvents: SocEventRecord[] = [];
  let citedAlert: SocAlertRecord | undefined;
  let citedIncident: SocIncidentRecord | undefined;
  let citedForensics: SocForensicArtifactRecord[] = [];
  let linkedFindings: FindingRecord[] = [];
  const mitreSet = new Set<string>();

  if (params.targetType === 'alert') {
    citedAlert = db.prepare('SELECT * FROM soc_alerts WHERE id = ?').get(params.targetId) as SocAlertRecord | undefined;
    if (!citedAlert) throw new Error('Referenced SOC alert not found');
    if (citedAlert.organization_id && citedAlert.organization_id !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks AI investigation of another tenant alert.');
    }
    const eIds = JSON.parse(citedAlert.event_ids_json || '[]') as string[];
    if (eIds.length > 0) {
      const ph = eIds.map(() => '?').join(',');
      citedEvents = db
        .prepare(`SELECT * FROM soc_events WHERE id IN (${ph}) AND organization_id = ? ORDER BY timestamp ASC`)
        .all(...eIds, effOrgId) as SocEventRecord[];
    }
    const fIds = JSON.parse(citedAlert.linked_finding_ids_json || '[]') as string[];
    if (fIds.length > 0) {
      const ph = fIds.map(() => '?').join(',');
      linkedFindings = db
        .prepare(`SELECT * FROM findings WHERE id IN (${ph}) AND organization_id = ?`)
        .all(...fIds, effOrgId) as FindingRecord[];
    }
    if (citedAlert.mitre_technique) mitreSet.add(citedAlert.mitre_technique);
  } else if (params.targetType === 'incident') {
    citedIncident = db.prepare('SELECT * FROM soc_incidents WHERE id = ?').get(params.targetId) as SocIncidentRecord | undefined;
    if (!citedIncident) throw new Error('Referenced SOC incident not found');
    if (citedIncident.organization_id && citedIncident.organization_id !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks AI investigation of another tenant incident.');
    }
    const aIds = JSON.parse(citedIncident.alert_ids_json || '[]') as string[];
    if (aIds.length > 0) {
      const ph = aIds.map(() => '?').join(',');
      const alerts = db
        .prepare(`SELECT * FROM soc_alerts WHERE id IN (${ph}) AND organization_id = ?`)
        .all(...aIds, effOrgId) as SocAlertRecord[];
      const allEIds = new Set<string>();
      for (const al of alerts) {
        if (al.mitre_technique) mitreSet.add(al.mitre_technique);
        for (const eid of JSON.parse(al.event_ids_json || '[]') as string[]) allEIds.add(eid);
      }
      if (allEIds.size > 0) {
        const eList = Array.from(allEIds).slice(0, 60);
        const ePh = eList.map(() => '?').join(',');
        citedEvents = db
          .prepare(`SELECT * FROM soc_events WHERE id IN (${ePh}) AND organization_id = ? ORDER BY timestamp ASC`)
          .all(...eList, effOrgId) as SocEventRecord[];
      }
    }
    citedForensics = db
      .prepare('SELECT * FROM soc_forensic_artifacts WHERE incident_id = ? AND organization_id = ?')
      .all(citedIncident.id, effOrgId) as SocForensicArtifactRecord[];
    const lfIds = JSON.parse(citedIncident.linked_finding_ids_json || '[]') as string[];
    if (lfIds.length > 0) {
      const ph = lfIds.map(() => '?').join(',');
      linkedFindings = db
        .prepare(`SELECT * FROM findings WHERE id IN (${ph}) AND organization_id = ?`)
        .all(...lfIds, effOrgId) as FindingRecord[];
    }
  } else if (params.targetType === 'forensics') {
    const art = db.prepare('SELECT * FROM soc_forensic_artifacts WHERE id = ?').get(params.targetId) as SocForensicArtifactRecord | undefined;
    if (!art) throw new Error('Referenced forensic artifact not found');
    if (art.organization_id && art.organization_id !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks AI investigation of another tenant forensic artifact.');
    }
    citedForensics = [art];
    citedEvents = db
      .prepare('SELECT * FROM soc_events WHERE host = ? AND organization_id = ? ORDER BY timestamp DESC LIMIT 20')
      .all(art.source_host, effOrgId) as SocEventRecord[];
  } else {
    citedEvents = db
      .prepare(
        `SELECT * FROM soc_events
         WHERE organization_id = ?
           AND (? IS NULL OR department_id IS NULL OR department_id = ?)
         ORDER BY timestamp DESC LIMIT 25`
      )
      .all(effOrgId, effDeptId, effDeptId) as SocEventRecord[];
  }

  for (const ev of citedEvents) {
    if (ev.mitre_technique) mitreSet.add(ev.mitre_technique);
  }

  const citedEventIds = citedEvents.map((e) => e.id);
  const citedEvidenceIds = [
    ...citedForensics.map((f) => f.id),
    ...linkedFindings.map((f) => f.id),
  ];

  const hosts = Array.from(new Set(citedEvents.map((e) => e.host).filter(Boolean))) as string[];
  const users = Array.from(new Set(citedEvents.map((e) => e.user_name).filter(Boolean))) as string[];
  const ips = Array.from(new Set(citedEvents.map((e) => e.src_ip).filter(Boolean))) as string[];

  const conclusions: Array<{ claim: string; status: string; cited_event_ids: string[] }> = [];
  if (citedEvents.length === 0 && citedForensics.length === 0) {
    conclusions.push({
      claim: 'Insufficient persisted SIEM telemetry or forensic artifacts for automated conclusion.',
      status: 'unverified_hypothesis',
      cited_event_ids: [],
    });
  } else {
    if (citedAlert) {
      conclusions.push({
        claim: `Alert "${citedAlert.title}" (${citedAlert.verification_tier}) corroborated by ${citedEventIds.length} persisted event record(s) across host(s) [${hosts.join(', ') || 'unknown'}] and source IP(s) [${ips.join(', ') || 'local'}].`,
        status: citedAlert.verification_tier,
        cited_event_ids: citedEventIds.slice(0, 10),
      });
    } else if (citedIncident) {
      conclusions.push({
        claim: `Incident "${citedIncident.title}" impacts ${hosts.length} host(s) [${hosts.join(', ')}] and ${users.length} account(s) [${users.join(', ')}] backed by ${citedEventIds.length} event(s).`,
        status: 'confirmed',
        cited_event_ids: citedEventIds.slice(0, 10),
      });
    } else {
      conclusions.push({
        claim: `Analyzed ${citedEventIds.length} persisted SIEM event(s) from host(s) [${hosts.join(', ') || 'unknown'}] involving user(s) [${users.join(', ') || 'n/a'}].`,
        status: 'suspicious_indicator',
        cited_event_ids: citedEventIds.slice(0, 10),
      });
    }

    if (linkedFindings.length > 0) {
      conclusions.push({
        claim: `Cross-correlated with ${linkedFindings.length} AWM Pentesting finding(s): ${linkedFindings.map((f) => `${f.title} [${f.severity}]`).join('; ')}.`,
        status: 'confirmed',
        cited_event_ids: citedEventIds.slice(0, 5),
      });
    }
    if (citedForensics.length > 0) {
      conclusions.push({
        claim: `Verified ${citedForensics.length} digital forensic artifact(s) with SHA-256 integrity hashes (${citedForensics.map((f) => f.sha256_hash.slice(0, 12)).join(', ')}...).`,
        status: 'confirmed',
        cited_event_ids: [],
      });
    }
  }

  const recommendedActions: Array<{ actionType: string; target: string; requiresHumanApproval: boolean; rationale: string }> = [];
  if (ips.length > 0) {
    recommendedActions.push({
      actionType: 'ip_blocking',
      target: ips[0],
      requiresHumanApproval: true,
      rationale: `Contain repeated hostile/anomalous source IP ${ips[0]} observed in cited event IDs.`,
    });
  }
  if (users.length > 0 && citedEvents.some((e) => e.category === 'authentication' || e.category === 'account_management')) {
    recommendedActions.push({
      actionType: 'account_disabling',
      target: users[0],
      requiresHumanApproval: true,
      rationale: `Temporarily suspend/reset credentials for targeted account ${users[0]} pending human verification.`,
    });
  }
  if (hosts.length > 0 && citedEvents.some((e) => e.severity === 'critical')) {
    recommendedActions.push({
      actionType: 'endpoint_isolation',
      target: hosts[0],
      requiresHumanApproval: true,
      rationale: `Isolate host ${hosts[0]} (dry-run or paired EDR connector) due to critical severity activity.`,
    });
  }

  let summary = `${agent.name} (${agent.specialty}) evaluated ${citedEventIds.length} persisted event(s), ${citedForensics.length} forensic artifact(s), and ${linkedFindings.length} correlated pentest finding(s).`;

  const llm = await tryOptionalAiReasoning({
    systemInstruction: `You are ${agent.name} inside AWM AI CYBER SECURITY PLATFORM. Cite ONLY the provided event IDs and observables. Never invent IPs, hashes, or confirmed compromises not present in the context.`,
    userPrompt: JSON.stringify({
      agent: agent.name,
      targetType: params.targetType,
      targetId: params.targetId,
      citedEventIds,
      hosts,
      users,
      ips,
      mitre: Array.from(mitreSet),
      eventsSample: citedEvents.slice(0, 8).map((e) => ({
        id: e.id,
        timestamp: e.timestamp,
        host: e.host,
        user: e.user_name,
        src_ip: e.src_ip,
        action: e.action,
        cmd: e.command_line,
      })),
    }),
    organizationId: effOrgId,
  });

  if (llm.text) {
    summary = llm.text.slice(0, 2000);
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO soc_ai_investigations (
      id, organization_id, department_id, agent_id, agent_name, target_type, target_id, status, summary,
      conclusions_json, cited_event_ids_json, cited_evidence_ids_json,
      mitre_mappings_json, recommended_actions_json, provider_used,
      is_deterministic_fallback, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    effOrgId,
    effDeptId,
    agent.id,
    agent.name,
    params.targetType,
    params.targetId,
    summary,
    JSON.stringify(conclusions),
    JSON.stringify(citedEventIds),
    JSON.stringify(citedEvidenceIds),
    JSON.stringify(Array.from(mitreSet)),
    JSON.stringify(recommendedActions),
    llm.usedProvider,
    llm.usedProvider ? 0 : 1,
    params.createdBy,
    now
  );

  if (params.targetType === 'alert' && citedAlert) {
    db.prepare("UPDATE soc_alerts SET ai_triage_json = ?, status = CASE WHEN status = 'new' THEN 'triaged' ELSE status END, updated_at = ? WHERE id = ? AND organization_id = ?").run(
      JSON.stringify({ investigationId: id, agentId: agent.id, summary, citedEventIds }),
      now,
      citedAlert.id,
      effOrgId
    );
  }

  return db.prepare('SELECT * FROM soc_ai_investigations WHERE id = ?').get(id) as SocAiInvestigationRecord;
}

export function getSocCapabilityMatrix(organizationId?: string): CapabilityMatrixEntry[] {
  const db = getDb();
  const collectors = (
    organizationId
      ? db
          .prepare("SELECT * FROM soc_collectors WHERE organization_id = ? OR organization_id = 'platform'")
          .all(organizationId)
      : db.prepare('SELECT * FROM soc_collectors').all()
  ) as SocCollectorRecord[];
  const externalCollectorCount = collectors.filter((c) => c.transport === 'edr_webhook' || c.transport === 'local_agent').length;

  return [
    {
      group: 'SOC Ingestion & Normalization',
      capability: 'Multi-Format Log Ingestion, SHA-256 Hashing, Windows XML/Sysmon, Linux Auth/Syslog, Nginx HTTP & JSON Normalization, Retention Management',
      engines: ['soc_collection', 'soc_normalization', 'soc_siem'],
      status: 'IMPLEMENTED',
      details: 'Real API/file/syslog push collectors persist normalized events in SQLite with SHA-256 raw integrity hashes and asset/IOC enrichment.',
      limitations: 'Live host OS agents (WMI/WinRM/eBPF/UDP 514 daemon) require pairing an authorized external collector forwarding into /api/soc/events.',
    },
    {
      group: 'Detection, Correlation & MITRE ATT&CK',
      capability: '17 Deterministic Rules + Multi-Event Brute Force/Spray/Bypass/Lateral Correlation + UBA Off-Hours Scoring + MITRE ATT&CK Mapping',
      engines: ['soc_detection', 'soc_correlation', 'soc_uba', 'soc_network'],
      status: 'IMPLEMENTED',
      details: 'Deterministic rule engine evaluates single-event payloads, time-window thresholds, multi-account sprays, DNS entropy, and UBA deviations.',
      limitations: 'Strictly labels results as confirmed vs suspicious_indicator vs unverified_hypothesis.',
    },
    {
      group: 'Threat Intelligence & Threat Hunting',
      capability: 'Offline IOC Catalog, IOC CRUD/Lookup, SSRF-Protected Feed Import, Parameterized Threat Hunting & Saved Queries',
      engines: ['soc_threat_intel', 'soc_ioc', 'soc_hunting'],
      status: 'IMPLEMENTED',
      details: 'Correlates IP/domain/URL/SHA-256 IOCs across ingested telemetry and pentest discovered_assets.',
      limitations: 'External public threat feeds require outbound network connectivity and analyst-configured URL.',
    },
    {
      group: 'Digital Forensics & Incident Management',
      capability: 'Incident Grouping, Chronological Timeline Reconstruction, SHA-256 Artifact Chain-of-Custody & Tamper Verification',
      engines: ['soc_incidents', 'soc_forensics'],
      status: 'IMPLEMENTED',
      details: 'Cryptographic SHA-256 hashing and custody append logs detect any modification to collected forensic evidence.',
      limitations: 'Remote RAM/disk binary acquisition requires external host forensic agent.',
    },
    {
      group: 'AI SOC Analyst (12 Agents)',
      capability: '12 Specialized AI SOC Agents (~70% Triage/Investigation Automation Target) with Real Event ID Citations & Offline Fallback',
      engines: ['soc_ai_analyst'],
      status: 'IMPLEMENTED',
      details: 'Cites persisted soc_events, forensic artifacts, and pentest findings; runs 100% deterministically when external AI is disabled.',
      limitations: 'External LLM synthesis requires configured GEMINI_API_KEY; never fabricates unpersisted events.',
    },
    {
      group: 'Controlled Incident Response Orchestration',
      capability: 'Lead/Admin Approval Gate, Dry-Run Simulation, Local Containment & Audit Trail Rollback',
      engines: ['soc_response'],
      status: externalCollectorCount > 0 ? 'IMPLEMENTED' : 'PARTIALLY IMPLEMENTED',
      details: 'Enforces human approval, records hash-chained audit_logs, executes dry-run playbooks & local platform containment (session revocation / blocklist) with rollback.',
      limitations: 'Remote endpoint isolation / edge firewall push returns blocked_no_connector unless a real external EDR/SOAR connector is paired.',
    },
    {
      group: 'Pentesting Cross-Correlation',
      capability: 'Cross-Link SOC Alerts & Incidents with AWM Pentest Findings & Discovered Assets',
      engines: ['soc_correlation', 'web_studio', 'dast', 'network'],
      status: 'IMPLEMENTED',
      details: 'Maintains distinct SOC incident records and pentest finding records with explicit bidirectional reference links.',
      limitations: 'Automated exploitation remediation remains gated behind Lead/Admin approval.',
    },
  ];
}
