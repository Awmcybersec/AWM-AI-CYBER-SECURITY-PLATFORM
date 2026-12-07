'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  Database,
  Download,
  FileSearch,
  FileText,
  Lock,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  XCircle,
} from 'lucide-react';
import { apiFetch, severityLabelClass, statusColorClass } from '../awm-api';
import type {
  CapabilityMatrixEntry,
  DiscoveredAssetRecord,
  SocAiAgentDefinition,
  SocAiInvestigationRecord,
  SocAlertRecord,
  SocCollectorRecord,
  SocDetectionRuleRecord,
  SocEventRecord,
  SocForensicArtifactRecord,
  SocHuntingQueryRecord,
  SocIncidentRecord,
  SocIocRecord,
  SocResponseActionRecord,
  SocResponseActionType,
  SocSourceType,
  SocTimelineEntry,
} from '@/lib/types';

type SocTab =
  | 'overview'
  | 'collectors'
  | 'siem_hunt'
  | 'alerts_ai'
  | 'incidents_response'
  | 'intel_forensics';

interface SocOverviewPayload {
  metrics: {
    totalEvents: number;
    activeAlerts: number;
    criticalIncidents: number;
    activeIocs: number;
    pendingResponses: number;
    collectorCount: number;
    operationalCollectors: number;
    enabledRules: number;
    totalRules: number;
  };
  collectors: SocCollectorRecord[];
  detectionRules: SocDetectionRuleRecord[];
  recentEvents: SocEventRecord[];
  alerts: SocAlertRecord[];
  incidents: SocIncidentRecord[];
  iocs: SocIocRecord[];
  responseActions: SocResponseActionRecord[];
  mitreCoverage: Array<{ mitre_technique: string; mitre_tactic: string; hits: number; rule_count: number }>;
  pentestCrossCorrelations: Array<{
    id: string;
    title: string;
    severity: string;
    status: string;
    linked_finding_ids_json: string;
    created_at: string;
  }>;
  aiAgents: SocAiAgentDefinition[];
  capabilityMatrix: CapabilityMatrixEntry[];
}

const SOURCE_TYPE_OPTIONS: Array<{ value: SocSourceType; label: string }> = [
  { value: 'windows_event', label: 'Windows Event Log (XML/EVTX)' },
  { value: 'sysmon', label: 'Sysmon Process & Network' },
  { value: 'linux_auth', label: 'Linux Auth / SSHD / Sudo' },
  { value: 'linux_syslog', label: 'Linux Syslog / Auditd' },
  { value: 'web_access', label: 'Nginx / Apache HTTP Access' },
  { value: 'firewall', label: 'Firewall / NetFlow' },
  { value: 'dns', label: 'DNS Query Log' },
  { value: 'kubernetes', label: 'Kubernetes Audit JSON' },
  { value: 'cloud_audit', label: 'Cloud IAM / Audit JSON' },
  { value: 'database', label: 'Database Audit Log' },
  { value: 'edr', label: 'EDR Telemetry Webhook' },
  { value: 'json_stream', label: 'Normalized JSON Stream' },
];

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export default function SocWorkspace() {
  const [activeTab, setActiveTab] = useState<SocTab>('overview');
  const [overview, setOverview] = useState<SocOverviewPayload | null>(null);
  const [huntQueries, setHuntQueries] = useState<SocHuntingQueryRecord[]>([]);
  const [forensicArtifacts, setForensicArtifacts] = useState<SocForensicArtifactRecord[]>([]);
  const [aiInvestigations, setAiInvestigations] = useState<SocAiInvestigationRecord[]>([]);
  const [blockedIps, setBlockedIps] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Collector & ingestion state
  const [newCollectorName, setNewCollectorName] = useState('');
  const [newCollectorType, setNewCollectorType] = useState<SocSourceType>('linux_auth');
  const [newCollectorTransport, setNewCollectorTransport] = useState<SocCollectorRecord['transport']>('syslog_ingest');
  const [newCollectorEndpoint, setNewCollectorEndpoint] = useState('udp://0.0.0.0:514/ingest');
  const [ingestSourceType, setIngestSourceType] = useState<SocSourceType>('linux_auth');
  const [ingestCollectorId, setIngestCollectorId] = useState('collector-api-default');
  const [ingestRawText, setIngestRawText] = useState('');
  const [ingestIsTest, setIngestIsTest] = useState(true);

  // SIEM / Hunt state
  const [huntText, setHuntText] = useState('');
  const [huntHost, setHuntHost] = useState('');
  const [huntSrcIp, setHuntSrcIp] = useState('');
  const [huntMitre, setHuntMitre] = useState('');
  const [huntSeverity, setHuntSeverity] = useState('');
  const [huntSaveName, setHuntSaveName] = useState('');
  const [huntResults, setHuntResults] = useState<SocEventRecord[]>([]);
  const [huntTotalMatched, setHuntTotalMatched] = useState<number>(0);

  // AI SOC Analyst state
  const [selectedAgentId, setSelectedAgentId] = useState('ai-soc-alert-triage');
  const [aiTargetType, setAiTargetType] = useState<SocAiInvestigationRecord['target_type']>('alert');
  const [aiTargetId, setAiTargetId] = useState('');

  // Incident & Response state
  const [newIncidentTitle, setNewIncidentTitle] = useState('');
  const [newIncidentSeverity, setNewIncidentSeverity] = useState<'critical' | 'high' | 'medium' | 'low'>('high');
  const [selectedAlertIds, setSelectedAlertIds] = useState<string[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [incidentMarkdownPreview, setIncidentMarkdownPreview] = useState<string | null>(null);
  const [respActionType, setRespActionType] = useState<SocResponseActionType>('ip_blocking');
  const [respTargetEntity, setRespTargetEntity] = useState('');
  const [respMode, setRespMode] = useState<'dry_run' | 'controlled_local' | 'external_connector'>('controlled_local');
  const [respRollbackPlan, setRespRollbackPlan] = useState('Remove IP from AWM containment blocklist');

  // Intel & Forensics state
  const [iocType, setIocType] = useState<'ip' | 'domain' | 'url' | 'sha256'>('ip');
  const [iocValue, setIocValue] = useState('');
  const [iocFamily, setIocFamily] = useState('C2-Suspected');
  const [iocLookupQuery, setIocLookupQuery] = useState('');
  const [iocLookupResult, setIocLookupResult] = useState<{
    indicator: string;
    iocRecord: SocIocRecord | null;
    matchingEvents: SocEventRecord[];
    matchingDiscoveredAssets: DiscoveredAssetRecord[];
  } | null>(null);
  const [feedUrl, setFeedUrl] = useState('');
  const [forensicTitle, setForensicTitle] = useState('');
  const [forensicHost, setForensicHost] = useState('');
  const [forensicType, setForensicType] = useState<SocForensicArtifactRecord['artifact_type']>('linux_log');
  const [forensicExcerpt, setForensicExcerpt] = useState('');

  const refreshAll = useCallback(async () => {
    try {
      const [ov, hq, fa, ai, resp] = await Promise.all([
        apiFetch<SocOverviewPayload>('/api/soc/overview'),
        apiFetch<{ queries: SocHuntingQueryRecord[] }>('/api/soc/hunting'),
        apiFetch<{ artifacts: SocForensicArtifactRecord[] }>('/api/soc/forensics'),
        apiFetch<{ investigations: SocAiInvestigationRecord[] }>('/api/soc/ai-analyst'),
        apiFetch<{ blockedIps: string[] }>('/api/soc/response'),
      ]);
      setOverview(ov);
      setHuntQueries(hq.queries || []);
      setForensicArtifacts(fa.artifacts || []);
      setAiInvestigations(ai.investigations || []);
      setBlockedIps(resp.blockedIps || []);
      setHuntResults(ov.recentEvents || []);
      setHuntTotalMatched(ov.metrics.totalEvents);

      if (ov.alerts.length > 0) {
        setAiTargetId((prev) => prev || ov.alerts[0].id);
      }
      if (ov.incidents.length > 0) {
        setSelectedIncidentId((prev) => prev || ov.incidents[0].id);
      }
      if (ov.collectors.length > 0) {
        setIngestCollectorId((prev) => prev || ov.collectors[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load SOC telemetry');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<SocOverviewPayload>('/api/soc/overview'),
      apiFetch<{ queries: SocHuntingQueryRecord[] }>('/api/soc/hunting'),
      apiFetch<{ artifacts: SocForensicArtifactRecord[] }>('/api/soc/forensics'),
      apiFetch<{ investigations: SocAiInvestigationRecord[] }>('/api/soc/ai-analyst'),
      apiFetch<{ blockedIps: string[] }>('/api/soc/response'),
    ])
      .then(([ov, hq, fa, ai, resp]) => {
        if (!active) return;
        setOverview(ov);
        setHuntQueries(hq.queries || []);
        setForensicArtifacts(fa.artifacts || []);
        setAiInvestigations(ai.investigations || []);
        setBlockedIps(resp.blockedIps || []);
        setHuntResults(ov.recentEvents || []);
        setHuntTotalMatched(ov.metrics.totalEvents);
        if (ov.alerts.length > 0) setAiTargetId(ov.alerts[0].id);
        if (ov.incidents.length > 0) setSelectedIncidentId(ov.incidents[0].id);
        if (ov.collectors.length > 0) setIngestCollectorId(ov.collectors[0].id);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load SOC telemetry');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleRegisterCollector = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCollectorName.trim()) return;
    setBusyAction('register_collector');
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/soc/collectors', {
        method: 'POST',
        body: JSON.stringify({
          action: 'register',
          name: newCollectorName.trim(),
          sourceType: newCollectorType,
          transport: newCollectorTransport,
          endpointOrPath: newCollectorEndpoint.trim() || '/api/soc/events',
        }),
      });
      setNewCollectorName('');
      setNotice('Authorized SOC collector registered.');
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register collector');
    } finally {
      setBusyAction(null);
    }
  };

  const handleIngestLogs = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ingestRawText.trim()) return;
    setBusyAction('ingest');
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        ingestedCount: number;
        iocHitCount: number;
        detection: { newAlertsCount: number };
      }>('/api/soc/events', {
        method: 'POST',
        body: JSON.stringify({
          collectorId: ingestCollectorId,
          sourceType: ingestSourceType,
          rawLinesText: ingestRawText,
          isTestData: ingestIsTest,
          runDetection: true,
        }),
      });
      setNotice(
        `Ingested ${res.ingestedCount} normalized event(s). IOC hits: ${res.iocHitCount}. New alerts triggered: ${res.detection.newAlertsCount}.`
      );
      setIngestRawText('');
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Log ingestion failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleLoadLabeledSyntheticScenario = async () => {
    setBusyAction('synthetic_scenario');
    setError(null);
    setNotice(null);
    try {
      const nowIso = new Date().toISOString();
      const res = await apiFetch<{
        ingestedCount: number;
        iocHitCount: number;
        detection: { newAlertsCount: number; mitreTechniquesMatched: string[] };
      }>('/api/soc/events', {
        method: 'POST',
        body: JSON.stringify({
          collectorId: ingestCollectorId || 'collector-api-default',
          isTestData: true,
          runDetection: true,
          events: [
            {
              sourceType: 'linux_auth',
              rawLog: `Dec 03 03:12:01 web-prod-01 sshd[4410]: Failed password for invalid user admin from 198.51.100.42 port 55210 ssh2`,
              timestamp: nowIso,
            },
            {
              sourceType: 'linux_auth',
              rawLog: `Dec 03 03:12:04 web-prod-01 sshd[4412]: Failed password for root from 198.51.100.42 port 55211 ssh2`,
              timestamp: nowIso,
            },
            {
              sourceType: 'linux_auth',
              rawLog: `Dec 03 03:12:07 web-prod-01 sshd[4414]: Failed password for deploy from 198.51.100.42 port 55212 ssh2`,
              timestamp: nowIso,
            },
            {
              sourceType: 'linux_auth',
              rawLog: `Dec 03 03:12:09 web-prod-01 sshd[4416]: Failed password for ubuntu from 198.51.100.42 port 55213 ssh2`,
              timestamp: nowIso,
            },
            {
              sourceType: 'linux_auth',
              rawLog: `Dec 03 03:12:12 web-prod-01 sshd[4418]: Failed password for postgres from 198.51.100.42 port 55214 ssh2`,
              timestamp: nowIso,
            },
            {
              sourceType: 'linux_auth',
              rawLog: `Dec 03 03:12:18 web-prod-01 sshd[4421]: Accepted password for deploy from 198.51.100.42 port 55219 ssh2`,
              timestamp: nowIso,
            },
            {
              sourceType: 'windows_event',
              rawLog: `<Event><System><EventID>4688</EventID><TimeCreated SystemTime="${nowIso}"/><Computer>DC-WIN-01</Computer></System><EventData><Data Name="SubjectUserName">svc_deploy</Data><Data Name="NewProcessName">powershell.exe</Data><Data Name="CommandLine">powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA</Data><Data Name="ParentProcessName">wmiprvse.exe</Data></EventData></Event>`,
            },
            {
              sourceType: 'dns',
              rawLog: `host=web-prod-01 src=10.10.2.15 qname=a9f8c7b6e5d412349876fedcba112233.c2-drop.awm-lab.invalid qtype=TXT`,
              timestamp: nowIso,
            },
            {
              sourceType: 'web_access',
              rawLog: `198.51.100.42 - - [03/Dec/2026:03:13:01 +0000] "GET /api/fixtures/site?id=1'%20UNION%20SELECT%201,2-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"`,
              timestamp: nowIso,
            },
          ],
        }),
      });
      setNotice(
        `Labeled synthetic incident scenario ingested (is_test_data=true): ${res.ingestedCount} events, ${res.detection.newAlertsCount} alerts triggered (${res.detection.mitreTechniquesMatched.join(', ')}).`
      );
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Synthetic scenario failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunHunt = async (saveQuery: boolean) => {
    setBusyAction('hunt');
    setError(null);
    try {
      const filter = {
        text: huntText || undefined,
        host: huntHost || undefined,
        src_ip: huntSrcIp || undefined,
        mitre_technique: huntMitre || undefined,
        severity: huntSeverity || undefined,
        limit: 150,
      };
      if (saveQuery && huntSaveName.trim()) {
        const res = await apiFetch<{ result: { events: SocEventRecord[]; totalMatched: number } }>(
          '/api/soc/hunting',
          {
            method: 'POST',
            body: JSON.stringify({
              action: 'save_and_run',
              name: huntSaveName.trim(),
              description: 'Analyst threat hunt query',
              filter,
            }),
          }
        );
        setHuntResults(res.result.events);
        setHuntTotalMatched(res.result.totalMatched);
        setHuntSaveName('');
        setNotice(`Saved & ran hunt query (${res.result.totalMatched} matches).`);
        await refreshAll();
      } else {
        const res = await apiFetch<{ result: { events: SocEventRecord[]; totalMatched: number } }>(
          '/api/soc/hunting',
          {
            method: 'POST',
            body: JSON.stringify({ action: 'run', filter }),
          }
        );
        setHuntResults(res.result.events);
        setHuntTotalMatched(res.result.totalMatched);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Threat hunt failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunSavedHunt = async (queryId: string) => {
    setBusyAction('hunt');
    setError(null);
    try {
      const res = await apiFetch<{ result: { events: SocEventRecord[]; totalMatched: number } }>(
        `/api/soc/hunting?queryId=${encodeURIComponent(queryId)}`
      );
      setHuntResults(res.result.events);
      setHuntTotalMatched(res.result.totalMatched);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Saved hunt execution failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportHuntJson = () => {
    const blob = new Blob([JSON.stringify({ totalMatched: huntTotalMatched, events: huntResults }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `awm-soc-hunt-export-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleTriageAlert = async (id: string, status: SocAlertRecord['status']) => {
    setBusyAction(`alert_${id}`);
    setError(null);
    try {
      await apiFetch('/api/soc/alerts', {
        method: 'PATCH',
        body: JSON.stringify({ id, status }),
      });
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update alert');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunAiSocAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    const effectiveTargetId =
      aiTargetType === 'event_batch' ? 'latest' : aiTargetId || overview?.alerts[0]?.id || 'latest';
    setBusyAction('ai_soc');
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ investigation: SocAiInvestigationRecord }>('/api/soc/ai-analyst', {
        method: 'POST',
        body: JSON.stringify({
          agentId: selectedAgentId,
          targetType: aiTargetType,
          targetId: effectiveTargetId,
        }),
      });
      setNotice(`${res.investigation.agent_name} completed evidence-cited investigation.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI SOC investigation failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIncidentTitle.trim()) return;
    setBusyAction('create_incident');
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ incident: SocIncidentRecord }>('/api/soc/incidents', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create',
          title: newIncidentTitle.trim(),
          severity: newIncidentSeverity,
          alertIds: selectedAlertIds,
        }),
      });
      setNewIncidentTitle('');
      setSelectedAlertIds([]);
      setSelectedIncidentId(res.incident.id);
      setNotice(`Incident created (${res.incident.priority.toUpperCase()}).`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create incident');
    } finally {
      setBusyAction(null);
    }
  };

  const handleUpdateIncidentStatus = async (id: string, status: SocIncidentRecord['status']) => {
    setBusyAction(`inc_${id}`);
    setError(null);
    try {
      await apiFetch('/api/soc/incidents', {
        method: 'PATCH',
        body: JSON.stringify({ id, status }),
      });
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update incident');
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportIncidentMarkdown = async (id: string) => {
    setBusyAction(`inc_md_${id}`);
    try {
      const md = await apiFetch<string>(`/api/soc/incidents?id=${encodeURIComponent(id)}&format=markdown`);
      setIncidentMarkdownPreview(md);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export incident report');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRequestResponse = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!respTargetEntity.trim()) return;
    setBusyAction('req_resp');
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/soc/response', {
        method: 'POST',
        body: JSON.stringify({
          action: 'request',
          incidentId: selectedIncidentId || null,
          actionType: respActionType,
          targetEntity: respTargetEntity.trim(),
          executionMode: respMode,
          rollbackPlan: respRollbackPlan.trim() || 'Revert containment action',
        }),
      });
      setRespTargetEntity('');
      setNotice('Response action queued for Lead Analyst / Admin approval.');
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Response request failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleResponseControl = async (
    action: 'decide' | 'execute' | 'rollback',
    actionId: string,
    decision?: 'approved' | 'rejected'
  ) => {
    setBusyAction(`resp_${actionId}`);
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/soc/response', {
        method: 'POST',
        body: JSON.stringify({ action, actionId, decision }),
      });
      setNotice(`Response action ${decision || action} completed.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Response action operation failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!iocValue.trim()) return;
    setBusyAction('add_ioc');
    setError(null);
    try {
      await apiFetch('/api/soc/intel', {
        method: 'POST',
        body: JSON.stringify({
          action: 'upsert_ioc',
          indicatorType: iocType,
          value: iocValue.trim(),
          threatFamily: iocFamily.trim() || 'Custom-IOC',
          severity: 'high',
        }),
      });
      setIocValue('');
      setNotice('Threat Intel IOC persisted.');
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save IOC');
    } finally {
      setBusyAction(null);
    }
  };

  const handleLookupIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!iocLookupQuery.trim()) return;
    setBusyAction('lookup_ioc');
    setError(null);
    try {
      const res = await apiFetch<NonNullable<typeof iocLookupResult>>(
        `/api/soc/intel?lookup=${encodeURIComponent(iocLookupQuery.trim())}`
      );
      setIocLookupResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'IOC lookup failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!feedUrl.trim()) return;
    setBusyAction('import_feed');
    setError(null);
    try {
      const res = await apiFetch<{ importedCount: number }>('/api/soc/intel', {
        method: 'POST',
        body: JSON.stringify({ action: 'import_feed', feedUrl: feedUrl.trim(), threatFamily: 'External-Feed' }),
      });
      setNotice(`Imported ${res.importedCount} IOCs from external feed.`);
      setFeedUrl('');
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Feed import failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleCollectForensic = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!forensicTitle.trim() || !forensicHost.trim() || !forensicExcerpt.trim()) return;
    setBusyAction('collect_forensics');
    setError(null);
    try {
      await apiFetch('/api/soc/forensics', {
        method: 'POST',
        body: JSON.stringify({
          action: 'collect',
          incidentId: selectedIncidentId || null,
          artifactType: forensicType,
          title: forensicTitle.trim(),
          sourceHost: forensicHost.trim(),
          contentExcerpt: forensicExcerpt,
        }),
      });
      setForensicTitle('');
      setForensicExcerpt('');
      setNotice('Forensic artifact preserved with SHA-256 hash and custody record.');
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Forensic preservation failed');
    } finally {
      setBusyAction(null);
    }
  };

  const handleVerifyForensic = async (artifactId: string) => {
    setBusyAction(`verify_${artifactId}`);
    setError(null);
    try {
      const res = await apiFetch<{ integrityValid: boolean; recomputedHash: string }>('/api/soc/forensics', {
        method: 'POST',
        body: JSON.stringify({ action: 'verify', artifactId }),
      });
      setNotice(
        res.integrityValid
          ? `SHA-256 integrity verified (${res.recomputedHash.slice(0, 16)}...)`
          : 'WARNING: SHA-256 integrity mismatch detected!'
      );
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setBusyAction(null);
    }
  };

  if (loading && !overview) {
    return (
      <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-6 text-xs text-slate-400">
        Loading AWM AI SOC &amp; SIEM Operations Center...
      </div>
    );
  }

  const m = overview?.metrics;
  const activeIncident = overview?.incidents.find((i) => i.id === selectedIncidentId) || overview?.incidents[0] || null;
  const activeTimeline = activeIncident
    ? safeJsonParse<SocTimelineEntry[]>(activeIncident.timeline_json, [])
    : [];

  return (
    <div className="space-y-5">
      {/* Header Banner */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-sky-400" />
            <h1 className="text-lg font-semibold text-white">AWM AI SOC &amp; THREAT DETECTION ENGINE</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Native SIEM, Multi-Format Log Normalization, MITRE ATT&amp;CK Detection/Correlation, 12-Agent AI SOC Analyst, Threat Hunting, Forensics &amp; Human-Governed Incident Response.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            onClick={() => apiFetch('/api/soc/alerts', { method: 'POST' }).then(() => refreshAll())}
            className="px-3 py-1.5 text-xs bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-lg flex items-center gap-1.5"
          >
            <Activity className="w-3.5 h-3.5 text-sky-400" />
            <span>Run Detection Sweep</span>
          </button>
          <button
            onClick={() => refreshAll()}
            className="px-3 py-1.5 text-xs bg-sky-600 hover:bg-sky-500 text-white rounded-lg flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh SOC</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-rose-950/40 border border-rose-500/40 rounded-lg text-xs text-rose-300 flex items-center justify-between">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-rose-200 underline text-[11px]">
            Dismiss
          </button>
        </div>
      )}
      {notice && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-500/40 rounded-lg text-xs text-emerald-300 flex items-center justify-between">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="text-emerald-200 underline text-[11px]">
            Dismiss
          </button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-800/80 pb-3">
        {(
          [
            { id: 'overview', label: 'SOC Overview & MITRE', icon: Activity },
            { id: 'collectors', label: 'Collectors & Log Ingestion', icon: Server },
            { id: 'siem_hunt', label: 'SIEM Search & Threat Hunting', icon: Search },
            { id: 'alerts_ai', label: 'Alerts & 12-Agent AI Analyst', icon: Bot },
            { id: 'incidents_response', label: 'Incidents & Controlled Response', icon: ShieldAlert },
            { id: 'intel_forensics', label: 'Threat Intel & Forensics', icon: FileSearch },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3 py-2 text-xs rounded-lg flex items-center gap-1.5 border transition-colors ${
                isActive
                  ? 'bg-sky-600/20 border-sky-500/40 text-sky-300 font-medium'
                  : 'bg-[#0c1322] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: OVERVIEW & MITRE */}
      {activeTab === 'overview' && m && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
            <SocKpi label="Ingested Events" value={m.totalEvents} sub="Real persisted telemetry" />
            <SocKpi label="Active Alerts" value={m.activeAlerts} sub={`${m.enabledRules}/${m.totalRules} rules active`} accent="text-amber-300" />
            <SocKpi label="Open High/Crit Incidents" value={m.criticalIncidents} sub="Active triage" accent="text-rose-400" />
            <SocKpi label="Active Threat IOCs" value={m.activeIocs} sub="IP, Domain, Hash, URL" accent="text-sky-400" />
            <SocKpi label="Operational Collectors" value={m.operationalCollectors} sub={`${m.collectorCount} registered`} accent="text-emerald-400" />
            <SocKpi label="Pending Response Approvals" value={m.pendingResponses} sub="Requires Lead/Admin" accent="text-orange-400" />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5">
              <h2 className="text-sm font-semibold text-white mb-3">MITRE ATT&amp;CK Detection Rule Coverage</h2>
              <div className="overflow-x-auto max-h-80 overflow-y-auto">
                <table className="w-full text-xs text-left">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">Technique</th>
                      <th className="py-2 pr-3">Tactic</th>
                      <th className="py-2 pr-3">Rules</th>
                      <th className="py-2 text-right">Matched Hits</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {overview?.mitreCoverage.map((row) => (
                      <tr key={`${row.mitre_technique}-${row.mitre_tactic}`}>
                        <td className="py-2 pr-3 font-mono text-sky-300">{row.mitre_technique}</td>
                        <td className="py-2 pr-3 text-slate-300">{row.mitre_tactic}</td>
                        <td className="py-2 pr-3 font-mono text-slate-400">{row.rule_count}</td>
                        <td className="py-2 text-right font-mono text-white">{row.hits}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-white">Pentesting &amp; SOC Cross-Correlations</h2>
              <p className="text-xs text-slate-400">
                SOC alerts linked automatically to active AWM Bug Hunter / Pentest findings on overlapping assets without mixing telemetry schemas.
              </p>
              {overview?.pentestCrossCorrelations.length === 0 ? (
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-500">
                  No active SOC-to-Pentest cross-correlations yet. Ingest telemetry referencing a scanned asset or run a Web/DAST scan + SOC event batch.
                </div>
              ) : (
                <div className="space-y-2 max-h-64 overflow-y-auto">
                  {overview?.pentestCrossCorrelations.map((c) => {
                    const fids = safeJsonParse<string[]>(c.linked_finding_ids_json, []);
                    return (
                      <div key={c.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-slate-200 truncate">{c.title}</span>
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(c.severity)}`}>
                            {c.severity}
                          </span>
                        </div>
                        <div className="text-[11px] text-sky-400 font-mono mt-1">
                          Linked Pentest Finding IDs: {fids.join(', ')}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Truthful SOC Capability Matrix */}
          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5">
            <h2 className="text-sm font-semibold text-white mb-3">AWM Native SOC Capability Verification Matrix</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {overview?.capabilityMatrix.map((cap) => (
                <div key={cap.group} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-200">{cap.group}</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                        cap.status === 'IMPLEMENTED'
                          ? 'text-emerald-300 border-emerald-500/40 bg-emerald-950/30'
                          : 'text-amber-300 border-amber-500/40 bg-amber-950/30'
                      }`}
                    >
                      {cap.status}
                    </span>
                  </div>
                  <p className="text-slate-400">{cap.details}</p>
                  <p className="text-[11px] text-slate-500">Boundary: {cap.limitations}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: COLLECTORS & LOG INGESTION */}
      {activeTab === 'collectors' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <h2 className="text-sm font-semibold text-white">Register Security Telemetry Collector</h2>
              <form onSubmit={handleRegisterCollector} className="space-y-3 text-xs">
                <div>
                  <label className="block text-slate-400 mb-1">Collector Name</label>
                  <input
                    type="text"
                    required
                    value={newCollectorName}
                    onChange={(e) => setNewCollectorName(e.target.value)}
                    placeholder="e.g., Prod Linux Auth Syslog Forwarder"
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-400 mb-1">Primary Source Format</label>
                    <select
                      value={newCollectorType}
                      onChange={(e) => setNewCollectorType(e.target.value as SocSourceType)}
                      className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                    >
                      {SOURCE_TYPE_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Transport</label>
                    <select
                      value={newCollectorTransport}
                      onChange={(e) => setNewCollectorTransport(e.target.value as SocCollectorRecord['transport'])}
                      className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                    >
                      <option value="api_push">HTTPS API Push</option>
                      <option value="syslog_ingest">Syslog Ingest Stream</option>
                      <option value="file_import">File Log Import</option>
                      <option value="local_agent">Local Host Agent</option>
                      <option value="edr_webhook">EDR Webhook</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Endpoint / File Path</label>
                  <input
                    type="text"
                    value={newCollectorEndpoint}
                    onChange={(e) => setNewCollectorEndpoint(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busyAction === 'register_collector'}
                  className="w-full py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium flex items-center justify-center gap-1.5"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Register Authorized Collector</span>
                </button>
              </form>

              <div className="pt-3 border-t border-slate-800 flex items-center justify-between">
                <span className="text-[11px] text-slate-500">Retention Maintenance</span>
                <button
                  onClick={() =>
                    apiFetch<{ deletedCount: number }>('/api/soc/collectors', {
                      method: 'POST',
                      body: JSON.stringify({ action: 'prune_retention' }),
                    }).then((r) => {
                      setNotice(`Retention check complete: ${r.deletedCount} expired events removed.`);
                      return refreshAll();
                    })
                  }
                  className="px-2.5 py-1 text-[11px] bg-[#070b14] border border-slate-700 text-slate-300 rounded flex items-center gap-1"
                >
                  <Trash2 className="w-3 h-3" /> Prune Expired Logs
                </button>
              </div>
            </div>

            <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-white">Real-Time Security Event Ingestion &amp; Normalization</h2>
                  <p className="text-[11px] text-slate-400">
                    Paste raw logs (Windows XML, Linux auth/sshd, Nginx access, DNS, Firewall, JSON). Every event is SHA-256 hashed and evaluated.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busyAction === 'synthetic_scenario'}
                  onClick={handleLoadLabeledSyntheticScenario}
                  className="px-3 py-1.5 text-[11px] bg-amber-600/20 hover:bg-amber-600/30 border border-amber-500/40 text-amber-200 rounded-lg font-medium"
                >
                  Load Labeled Synthetic Attack Scenario (Test Only)
                </button>
              </div>

              <form onSubmit={handleIngestLogs} className="space-y-3 text-xs">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-400 mb-1">Target Collector</label>
                    <select
                      value={ingestCollectorId}
                      onChange={(e) => setIngestCollectorId(e.target.value)}
                      className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                    >
                      {overview?.collectors.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.source_type})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Log Format Hint</label>
                    <select
                      value={ingestSourceType}
                      onChange={(e) => setIngestSourceType(e.target.value as SocSourceType)}
                      className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                    >
                      {SOURCE_TYPE_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div>
                  <textarea
                    rows={6}
                    value={ingestRawText}
                    onChange={(e) => setIngestRawText(e.target.value)}
                    placeholder="Paste 1 log record per line (e.g., sshd syslog lines, <Event>...</Event> XML, Nginx access log, or JSON)..."
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono text-[11px]"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={ingestIsTest}
                      onChange={(e) => setIngestIsTest(e.target.checked)}
                    />
                    <span>Tag ingested logs as synthetic test telemetry (is_test_data=true)</span>
                  </label>
                  <button
                    type="submit"
                    disabled={busyAction === 'ingest' || !ingestRawText.trim()}
                    className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg font-medium flex items-center gap-1.5"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>Ingest, Normalize &amp; Detect</span>
                  </button>
                </div>
              </form>
            </div>
          </div>

          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5">
            <h2 className="text-sm font-semibold text-white mb-3">Collector Health &amp; Ingestion Telemetry</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 pr-3">Name</th>
                    <th className="py-2 pr-3">Source Type</th>
                    <th className="py-2 pr-3">Transport</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Events Ingested</th>
                    <th className="py-2 pr-3">Errors</th>
                    <th className="py-2">Last Event Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {overview?.collectors.map((c) => (
                    <tr key={c.id}>
                      <td className="py-2.5 pr-3 text-slate-200 font-medium">{c.name}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400">{c.source_type}</td>
                      <td className="py-2.5 pr-3 text-slate-300">{c.transport}</td>
                      <td className={`py-2.5 pr-3 font-medium ${statusColorClass(c.status)}`}>{c.status}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-200">{c.ingested_count}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400">{c.error_count}</td>
                      <td className="py-2.5 font-mono text-slate-400">{c.last_event_at || 'No events received'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: SIEM SEARCH & THREAT HUNTING */}
      {activeTab === 'siem_hunt' && (
        <div className="space-y-5">
          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">SIEM Log Explorer &amp; Parameterized Threat Hunting</h2>
              <button
                onClick={handleExportHuntJson}
                className="px-3 py-1.5 text-xs bg-[#070b14] hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-lg flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Results JSON</span>
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
              <input
                type="text"
                value={huntText}
                onChange={(e) => setHuntText(e.target.value)}
                placeholder="Text / CLI / URL"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
              <input
                type="text"
                value={huntHost}
                onChange={(e) => setHuntHost(e.target.value)}
                placeholder="Host filter"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
              <input
                type="text"
                value={huntSrcIp}
                onChange={(e) => setHuntSrcIp(e.target.value)}
                placeholder="Source / Dest IP"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
              />
              <input
                type="text"
                value={huntMitre}
                onChange={(e) => setHuntMitre(e.target.value)}
                placeholder="MITRE (e.g. T1110)"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
              />
              <select
                value={huntSeverity}
                onChange={(e) => setHuntSeverity(e.target.value)}
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <button
                onClick={() => handleRunHunt(false)}
                disabled={busyAction === 'hunt'}
                className="px-3 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium flex items-center justify-center gap-1.5"
              >
                <Search className="w-3.5 h-3.5" />
                <span>Execute Hunt</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs pt-2 border-t border-slate-800/80">
              <input
                type="text"
                value={huntSaveName}
                onChange={(e) => setHuntSaveName(e.target.value)}
                placeholder="Save hunt query name..."
                className="px-3 py-1.5 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 w-64"
              />
              <button
                onClick={() => handleRunHunt(true)}
                disabled={!huntSaveName.trim() || busyAction === 'hunt'}
                className="px-3 py-1.5 bg-emerald-600/80 hover:bg-emerald-600 disabled:opacity-40 text-white rounded-lg"
              >
                Save &amp; Run Query
              </button>
              <div className="flex flex-wrap gap-1.5 ml-auto">
                {huntQueries.slice(0, 5).map((q) => (
                  <button
                    key={q.id}
                    onClick={() => handleRunSavedHunt(q.id)}
                    className="px-2.5 py-1 bg-[#070b14] border border-slate-800 hover:border-sky-500/40 rounded text-[11px] text-slate-300"
                  >
                    {q.name} ({q.last_hit_count})
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5">
            <div className="text-xs text-slate-400 mb-3">
              Showing {huntResults.length} of {huntTotalMatched} persisted SIEM events
            </div>
            {huntResults.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No SIEM events matched. Ingest real logs or run a labeled synthetic test scenario in Collectors &amp; Log Ingestion.
              </div>
            ) : (
              <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
                <table className="w-full text-xs text-left">
                  <thead className="text-slate-400 border-b border-slate-800 sticky top-0 bg-[#0c1322]">
                    <tr>
                      <th className="py-2 pr-3">Timestamp</th>
                      <th className="py-2 pr-3">Sev</th>
                      <th className="py-2 pr-3">Source / Host</th>
                      <th className="py-2 pr-3">Actor / IP</th>
                      <th className="py-2 pr-3">MITRE</th>
                      <th className="py-2 pr-3">Summary / Command / URL</th>
                      <th className="py-2">Raw SHA-256</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {huntResults.map((ev) => (
                      <tr key={ev.id}>
                        <td className="py-2 pr-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                          {ev.timestamp.slice(0, 19)}
                        </td>
                        <td className="py-2 pr-3">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(ev.severity)}`}>
                            {ev.severity}
                          </span>
                        </td>
                        <td className="py-2 pr-3">
                          <div className="text-slate-200 font-mono">{ev.host || 'unknown'}</div>
                          <div className="text-[11px] text-slate-500">
                            {ev.source_type}
                            {ev.is_test_data ? ' · TEST_DATA' : ''}
                          </div>
                        </td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">
                          <div>{ev.user_name || '—'}</div>
                          <div className="text-slate-500">{ev.src_ip || ev.domain || 'local'}</div>
                        </td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-sky-300">{ev.mitre_technique || '—'}</td>
                        <td className="py-2 pr-3 max-w-md truncate font-mono text-[11px] text-slate-300">
                          {ev.command_line || ev.url || ev.action || ev.raw_log}
                        </td>
                        <td className="py-2 font-mono text-[10px] text-slate-500">{ev.raw_hash_sha256.slice(0, 12)}...</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: ALERTS & 12-AGENT AI SOC ANALYST */}
      {activeTab === 'alerts_ai' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Detection &amp; Correlation Alerts Queue</h2>
            {overview?.alerts.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No SOC alerts triggered yet. Alerts are generated solely from real persisted telemetry matching detection or correlation rules.
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[620px] overflow-y-auto">
                {overview?.alerts.map((al) => {
                  const evIds = safeJsonParse<string[]>(al.event_ids_json, []);
                  const findingIds = safeJsonParse<string[]>(al.linked_finding_ids_json, []);
                  return (
                    <div key={al.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(al.severity)}`}>
                            {al.severity}
                          </span>
                          <span className="font-semibold text-white">{al.title}</span>
                        </div>
                        <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-[10px] font-mono text-sky-300">
                          {al.verification_tier}
                        </span>
                      </div>
                      <p className="text-slate-400">{al.description}</p>
                      <div className="flex flex-wrap gap-3 text-[11px] font-mono text-slate-500">
                        <span>MITRE: {al.mitre_technique || 'n/a'}</span>
                        <span>Host: {al.host || 'n/a'}</span>
                        <span>IP: {al.src_ip || 'n/a'}</span>
                        <span>Events: {evIds.length}</span>
                        <span>Status: {al.status}</span>
                        {findingIds.length > 0 && (
                          <span className="text-sky-400">Pentest Link: {findingIds.length} finding(s)</span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <button
                          onClick={() => handleTriageAlert(al.id, 'investigating')}
                          className="px-2 py-1 bg-[#0c1322] border border-slate-700 hover:border-sky-500/40 rounded text-[11px] text-slate-200"
                        >
                          Investigate
                        </button>
                        <button
                          onClick={() => handleTriageAlert(al.id, 'escalated')}
                          className="px-2 py-1 bg-[#0c1322] border border-amber-500/40 rounded text-[11px] text-amber-300"
                        >
                          Escalate
                        </button>
                        <button
                          onClick={() => handleTriageAlert(al.id, 'resolved')}
                          className="px-2 py-1 bg-[#0c1322] border border-emerald-500/40 rounded text-[11px] text-emerald-300"
                        >
                          Resolve
                        </button>
                        <button
                          onClick={() => handleTriageAlert(al.id, 'false_positive')}
                          className="px-2 py-1 bg-[#0c1322] border border-slate-700 rounded text-[11px] text-slate-400"
                        >
                          False Positive
                        </button>
                        <button
                          onClick={() => {
                            setAiTargetType('alert');
                            setAiTargetId(al.id);
                          }}
                          className="ml-auto px-2 py-1 bg-sky-600/20 border border-sky-500/40 rounded text-[11px] text-sky-300"
                        >
                          Select for AI Analyst
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Bot className="w-4 h-4 text-sky-400" />
              <h2 className="text-sm font-semibold text-white">12-Agent AI SOC Analyst (~70% Triage Automation)</h2>
            </div>
            <form onSubmit={handleRunAiSocAgent} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Specialized AI SOC Agent (12 Agents)</label>
                <select
                  value={selectedAgentId}
                  onChange={(e) => setSelectedAgentId(e.target.value)}
                  className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                >
                  {overview?.aiAgents.map((ag) => (
                    <option key={ag.id} value={ag.id}>
                      {ag.order}. {ag.name} — {ag.specialty}
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Target Scope</label>
                  <select
                    value={aiTargetType}
                    onChange={(e) => setAiTargetType(e.target.value as SocAiInvestigationRecord['target_type'])}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="alert">SOC Alert</option>
                    <option value="incident">SOC Incident</option>
                    <option value="event_batch">Recent Event Batch</option>
                    <option value="forensics">Forensic Artifact</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Target ID</label>
                  <input
                    type="text"
                    value={aiTargetType === 'event_batch' ? 'latest' : aiTargetId}
                    onChange={(e) => setAiTargetId(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                  />
                </div>
              </div>
              <button
                type="submit"
                disabled={busyAction === 'ai_soc'}
                className="w-full py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium flex items-center justify-center gap-1.5"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Execute Evidence-Cited AI SOC Investigation</span>
              </button>
            </form>

            <div className="space-y-2.5 max-h-[380px] overflow-y-auto pt-2 border-t border-slate-800">
              {aiInvestigations.length === 0 ? (
                <p className="text-xs text-slate-500">No AI SOC investigations recorded yet.</p>
              ) : (
                aiInvestigations.map((inv) => {
                  const citedIds = safeJsonParse<string[]>(inv.cited_event_ids_json, []);
                  const recs = safeJsonParse<Array<{ actionType: string; target: string; rationale: string }>>(
                    inv.recommended_actions_json,
                    []
                  );
                  return (
                    <div key={inv.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-sky-300">{inv.agent_name}</span>
                        <span className="text-[10px] font-mono text-slate-400">
                          {inv.is_deterministic_fallback ? 'Deterministic Offline Engine' : inv.provider_used}
                        </span>
                      </div>
                      <p className="text-slate-300">{inv.summary}</p>
                      <div className="text-[11px] font-mono text-slate-500">
                        Cited Persisted Events: {citedIds.length} ({citedIds.slice(0, 3).join(', ')})
                      </div>
                      {recs.length > 0 && (
                        <div className="pt-1 flex flex-wrap gap-1.5">
                          {recs.map((r, idx) => (
                            <button
                              key={`${inv.id}-${idx}`}
                              onClick={() => {
                                setRespActionType(r.actionType as SocResponseActionType);
                                setRespTargetEntity(r.target);
                                setActiveTab('incidents_response');
                              }}
                              className="px-2 py-1 bg-amber-950/40 border border-amber-500/40 text-amber-200 rounded text-[10px]"
                            >
                              Propose {r.actionType}: {r.target}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: INCIDENTS & HUMAN-APPROVED RESPONSE */}
      {activeTab === 'incidents_response' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <h2 className="text-sm font-semibold text-white">Create Security Incident from Alerts</h2>
              <form onSubmit={handleCreateIncident} className="space-y-3 text-xs">
                <input
                  type="text"
                  required
                  value={newIncidentTitle}
                  onChange={(e) => setNewIncidentTitle(e.target.value)}
                  placeholder="Incident Title (e.g. SSH Brute Force & Post-Auth PowerShell)"
                  className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                />
                <select
                  value={newIncidentSeverity}
                  onChange={(e) => setNewIncidentSeverity(e.target.value as 'critical' | 'high' | 'medium' | 'low')}
                  className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                >
                  <option value="critical">Critical (P1)</option>
                  <option value="high">High (P2)</option>
                  <option value="medium">Medium (P3)</option>
                  <option value="low">Low (P4)</option>
                </select>
                <div className="max-h-36 overflow-y-auto border border-slate-800 rounded-lg p-2 bg-[#070b14] space-y-1">
                  <div className="text-[11px] text-slate-400 mb-1">Attach Correlated Alerts:</div>
                  {overview?.alerts.slice(0, 12).map((al) => (
                    <label key={al.id} className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedAlertIds.includes(al.id)}
                        onChange={(e) =>
                          setSelectedAlertIds((prev) =>
                            e.target.checked ? [...prev, al.id] : prev.filter((x) => x !== al.id)
                          )
                        }
                      />
                      <span className="truncate">
                        [{al.severity}] {al.title}
                      </span>
                    </label>
                  ))}
                </div>
                <button
                  type="submit"
                  disabled={busyAction === 'create_incident'}
                  className="w-full py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium"
                >
                  Open Incident &amp; Reconstruct Timeline
                </button>
              </form>

              <div className="pt-3 border-t border-slate-800 space-y-2">
                <h3 className="text-xs font-semibold text-slate-300">Active &amp; Historical Incidents</h3>
                {overview?.incidents.map((inc) => (
                  <button
                    key={inc.id}
                    onClick={() => setSelectedIncidentId(inc.id)}
                    className={`w-full text-left p-2.5 rounded-lg border text-xs ${
                      activeIncident?.id === inc.id
                        ? 'bg-sky-600/15 border-sky-500/40 text-white'
                        : 'bg-[#070b14] border-slate-800 text-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium truncate">{inc.title}</span>
                      <span className="text-[10px] font-mono uppercase">{inc.status}</span>
                    </div>
                  </button>
                ))}
              </div>
            </div>

            <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
              {activeIncident ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h2 className="text-sm font-semibold text-white">{activeIncident.title}</h2>
                      <div className="text-[11px] font-mono text-slate-400">
                        Priority: {activeIncident.priority.toUpperCase()} · Status: {activeIncident.status} · Alerts:{' '}
                        {safeJsonParse<string[]>(activeIncident.alert_ids_json, []).length}
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-1.5 text-[11px]">
                      {(['investigating', 'contained', 'eradicated', 'closed'] as const).map((st) => (
                        <button
                          key={st}
                          onClick={() => handleUpdateIncidentStatus(activeIncident.id, st)}
                          className="px-2 py-1 bg-[#070b14] border border-slate-700 hover:border-sky-500/40 rounded text-slate-200"
                        >
                          {st}
                        </button>
                      ))}
                      <button
                        onClick={() => handleExportIncidentMarkdown(activeIncident.id)}
                        className="px-2.5 py-1 bg-sky-600 text-white rounded flex items-center gap-1"
                      >
                        <FileText className="w-3 h-3" /> Markdown Report
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2 max-h-64 overflow-y-auto border border-slate-800 rounded-lg p-3 bg-[#070b14]">
                    <div className="text-[11px] font-semibold text-slate-300">
                      Chronological Attack &amp; Investigation Timeline ({activeTimeline.length} entries)
                    </div>
                    {activeTimeline.map((entry, idx) => (
                      <div key={`${entry.reference_id}-${idx}`} className="text-xs border-l-2 border-sky-500/50 pl-3 py-1">
                        <div className="font-mono text-[10px] text-slate-400">
                          {entry.timestamp} · [{entry.source}] {entry.mitre_technique || ''}
                        </div>
                        <div className="font-medium text-slate-200">{entry.title}</div>
                        <div className="text-[11px] text-slate-400">{entry.detail}</div>
                      </div>
                    ))}
                  </div>

                  {incidentMarkdownPreview && (
                    <pre className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-[11px] text-slate-300 overflow-x-auto max-h-48 whitespace-pre-wrap">
                      {incidentMarkdownPreview}
                    </pre>
                  )}
                </>
              ) : (
                <div className="text-xs text-slate-500 py-8 text-center">
                  Select or create a SOC incident to inspect its chronological attack timeline.
                </div>
              )}

              {/* Controlled Incident Response Orchestrator */}
              <div className="pt-4 border-t border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Lock className="w-4 h-4 text-amber-400" />
                    <h3 className="text-xs font-semibold text-white">
                      Incident Response Playbooks (Lead/Admin Approval Strictly Enforced)
                    </h3>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">
                    Local Blocklist: {blockedIps.length} IP(s)
                  </span>
                </div>

                <form onSubmit={handleRequestResponse} className="grid grid-cols-1 md:grid-cols-12 gap-2 text-xs">
                  <select
                    value={respActionType}
                    onChange={(e) => setRespActionType(e.target.value as SocResponseActionType)}
                    className="md:col-span-3 px-2.5 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="ip_blocking">IP Containment Block</option>
                    <option value="account_disabling">Account Session Containment</option>
                    <option value="firewall_rule_change">Firewall Rule Change</option>
                    <option value="endpoint_isolation">Endpoint Isolation</option>
                    <option value="process_termination">Process Termination</option>
                  </select>
                  <input
                    type="text"
                    required
                    value={respTargetEntity}
                    onChange={(e) => setRespTargetEntity(e.target.value)}
                    placeholder="Target IP / User / Host"
                    className="md:col-span-3 px-2.5 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                  />
                  <select
                    value={respMode}
                    onChange={(e) =>
                      setRespMode(e.target.value as 'dry_run' | 'controlled_local' | 'external_connector')
                    }
                    className="md:col-span-3 px-2.5 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="controlled_local">Controlled Local Execution</option>
                    <option value="dry_run">Dry-Run Playbook Validation</option>
                    <option value="external_connector">External EDR Connector</option>
                  </select>
                  <button
                    type="submit"
                    disabled={busyAction === 'req_resp'}
                    className="md:col-span-3 px-3 py-2 bg-amber-600 hover:bg-amber-500 text-white rounded-lg font-medium"
                  >
                    Request Approval
                  </button>
                  <input
                    type="text"
                    value={respRollbackPlan}
                    onChange={(e) => setRespRollbackPlan(e.target.value)}
                    placeholder="Mandatory Rollback Plan..."
                    className="md:col-span-12 px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded-lg text-slate-300 text-[11px]"
                  />
                </form>

                <div className="space-y-2 max-h-56 overflow-y-auto">
                  {overview?.responseActions.map((ra) => (
                    <div key={ra.id} className="p-2.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs flex flex-col gap-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-slate-200">
                          {ra.action_type} → {ra.target_entity} ({ra.execution_mode})
                        </span>
                        <span className={`font-mono text-[11px] uppercase ${statusColorClass(ra.status)}`}>
                          {ra.status}
                        </span>
                      </div>
                      {ra.result_notes && <div className="text-[11px] text-slate-400">{ra.result_notes}</div>}
                      <div className="flex flex-wrap gap-2 text-[11px]">
                        {ra.status === 'pending_approval' && (
                          <>
                            <button
                              onClick={() => handleResponseControl('decide', ra.id, 'approved')}
                              className="px-2 py-0.5 bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 rounded flex items-center gap-1"
                            >
                              <CheckCircle2 className="w-3 h-3" /> Approve
                            </button>
                            <button
                              onClick={() => handleResponseControl('decide', ra.id, 'rejected')}
                              className="px-2 py-0.5 bg-rose-600/20 border border-rose-500/40 text-rose-300 rounded flex items-center gap-1"
                            >
                              <XCircle className="w-3 h-3" /> Reject
                            </button>
                          </>
                        )}
                        {ra.status === 'approved' && (
                          <button
                            onClick={() => handleResponseControl('execute', ra.id)}
                            className="px-2 py-0.5 bg-sky-600 text-white rounded flex items-center gap-1"
                          >
                            <Terminal className="w-3 h-3" /> Execute Approved Action
                          </button>
                        )}
                        {(ra.status === 'executed' || ra.status === 'simulated') && (
                          <button
                            onClick={() => handleResponseControl('rollback', ra.id)}
                            className="px-2 py-0.5 bg-slate-800 border border-slate-600 text-slate-200 rounded flex items-center gap-1"
                          >
                            <RotateCcw className="w-3 h-3" /> Rollback
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: THREAT INTEL & DIGITAL FORENSICS */}
      {activeTab === 'intel_forensics' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Threat Intelligence &amp; IOC Enrichment Engine</h2>
            <form onSubmit={handleLookupIoc} className="flex gap-2 text-xs">
              <input
                type="text"
                value={iocLookupQuery}
                onChange={(e) => setIocLookupQuery(e.target.value)}
                placeholder="Lookup IP, Domain, URL, or SHA-256 across SIEM + Pentest Assets..."
                className="flex-1 px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
              />
              <button type="submit" className="px-3 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg">
                Lookup IOC
              </button>
            </form>

            {iocLookupResult && (
              <div className="p-3 bg-[#070b14] border border-sky-500/40 rounded-lg text-xs space-y-1">
                <div className="font-semibold text-sky-300">
                  Lookup &quot;{iocLookupResult.indicator}&quot;:
                </div>
                <div className="text-slate-300">
                  Intel Catalog Match: {iocLookupResult.iocRecord ? `${iocLookupResult.iocRecord.threat_family} (${iocLookupResult.iocRecord.severity})` : 'None'}
                </div>
                <div className="text-slate-400">
                  SIEM Telemetry Hits: {iocLookupResult.matchingEvents.length} | Pentest Discovered Assets Hits:{' '}
                  {iocLookupResult.matchingDiscoveredAssets.length}
                </div>
              </div>
            )}

            <form onSubmit={handleAddIoc} className="grid grid-cols-12 gap-2 text-xs pt-2 border-t border-slate-800">
              <select
                value={iocType}
                onChange={(e) => setIocType(e.target.value as 'ip' | 'domain' | 'url' | 'sha256')}
                className="col-span-3 px-2 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="ip">IP</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="sha256">SHA-256</option>
              </select>
              <input
                type="text"
                value={iocValue}
                onChange={(e) => setIocValue(e.target.value)}
                placeholder="Indicator value"
                className="col-span-4 px-2.5 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
              />
              <input
                type="text"
                value={iocFamily}
                onChange={(e) => setIocFamily(e.target.value)}
                placeholder="Threat family"
                className="col-span-3 px-2.5 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
              <button type="submit" className="col-span-2 py-2 bg-emerald-600 text-white rounded-lg">
                Add IOC
              </button>
            </form>

            <form onSubmit={handleImportFeed} className="flex gap-2 text-xs">
              <input
                type="url"
                value={feedUrl}
                onChange={(e) => setFeedUrl(e.target.value)}
                placeholder="https://... external text IOC feed (SSRF-validated)"
                className="flex-1 px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
              <button type="submit" className="px-3 py-2 bg-[#070b14] border border-slate-700 text-slate-200 rounded-lg">
                Import Feed
              </button>
            </form>

            <div className="max-h-72 overflow-y-auto divide-y divide-slate-800/60 border border-slate-800 rounded-lg p-2 bg-[#070b14]">
              {overview?.iocs.map((ioc) => (
                <div key={ioc.id} className="py-2 flex items-center justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <div className="font-mono text-slate-200 truncate">{ioc.value}</div>
                    <div className="text-[11px] text-slate-500">
                      {ioc.indicator_type} · {ioc.threat_family} · Hits: {ioc.hit_count}
                    </div>
                  </div>
                  <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(ioc.severity)}`}>
                    {ioc.severity}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Digital Forensics &amp; SHA-256 Chain-of-Custody</h2>
            <form onSubmit={handleCollectForensic} className="space-y-2.5 text-xs">
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  required
                  value={forensicTitle}
                  onChange={(e) => setForensicTitle(e.target.value)}
                  placeholder="Artifact Title (e.g. Compromised SSH Auth Slice)"
                  className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                />
                <input
                  type="text"
                  required
                  value={forensicHost}
                  onChange={(e) => setForensicHost(e.target.value)}
                  placeholder="Source Host (e.g. web-prod-01)"
                  className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                />
              </div>
              <select
                value={forensicType}
                onChange={(e) => setForensicType(e.target.value as SocForensicArtifactRecord['artifact_type'])}
                className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="linux_log">Linux Security Log Extract</option>
                <option value="windows_event_log">Windows Event Log Extract</option>
                <option value="process_tree">Process Execution Tree</option>
                <option value="auth_record">Authentication Record</option>
                <option value="network_flow">Network Flow Capture Summary</option>
                <option value="file_hash">Suspicious File Hash Manifest</option>
                <option value="timeline_package">Timeline Evidence Package</option>
              </select>
              <textarea
                rows={4}
                required
                value={forensicExcerpt}
                onChange={(e) => setForensicExcerpt(e.target.value)}
                placeholder="Paste immutable evidence excerpt to SHA-256 hash & seal..."
                className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono text-[11px]"
              />
              <button
                type="submit"
                disabled={busyAction === 'collect_forensics'}
                className="w-full py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium flex items-center justify-center gap-1.5"
              >
                <Database className="w-3.5 h-3.5" />
                <span>Preserve Forensic Artifact &amp; Seal SHA-256</span>
              </button>
            </form>

            <div className="space-y-2 max-h-72 overflow-y-auto pt-2 border-t border-slate-800">
              {forensicArtifacts.length === 0 ? (
                <p className="text-xs text-slate-500">No forensic artifacts preserved yet.</p>
              ) : (
                forensicArtifacts.map((art) => (
                  <div key={art.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">{art.title}</span>
                      <button
                        onClick={() => handleVerifyForensic(art.id)}
                        className="px-2 py-0.5 bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 rounded text-[11px]"
                      >
                        Verify Integrity
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Host: {art.source_host} · Type: {art.artifact_type}
                    </div>
                    <div className="font-mono text-[10px] text-sky-400 break-all">
                      SHA-256: {art.sha256_hash}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function SocKpi({
  label,
  value,
  sub,
  accent = 'text-white',
}: {
  label: string;
  value: number;
  sub: string;
  accent?: string;
}) {
  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-3.5">
      <div className="text-[11px] text-slate-400">{label}</div>
      <div className={`text-xl font-semibold font-mono tabular-nums mt-1 ${accent}`}>{value}</div>
      <div className="text-[10px] text-slate-500 mt-0.5 truncate">{sub}</div>
    </div>
  );
}
