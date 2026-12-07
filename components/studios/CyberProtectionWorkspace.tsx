'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  Box,
  CheckCircle2,
  Clock,
  Cloud,
  Cpu,
  Database,
  FileCheck2,
  FileLock2,
  FileText,
  Globe,
  HardDrive,
  Laptop,
  Lock,
  Mail,
  Network,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  UserCheck,
  Webhook,
  Wifi,
} from 'lucide-react';
import { apiFetch } from '../awm-api';
import type {
  AccountCategory,
  CpAiAgentDefinition,
  CpAiInvestigationRecord,
  CpAlertRecord,
  CpAssetCategory,
  CpConnectorRecord,
  CpConnectorType,
  CpDeploymentMode,
  CpDomainScope,
  CpEngineHealthRecord,
  CpIncidentLifecycleStage,
  CpIncidentRecord,
  CpMonitoringJobRecord,
  CpOperatingMode,
  CpOsFamily,
  CpProtectedAssetRecord,
  CpProtectionAgentRecord,
  CpProtectionPolicyRecord,
  CpRecoveryPlanRecord,
  CpReportRecord,
  CpResponseActionRecord,
  CpResponseActionType,
  CpTelemetryEventRecord,
  UserRecord,
} from '@/lib/types';

type CpTabId =
  | 'overview'
  | 'assets_onboarding'
  | 'personal_identity'
  | 'personal_email'
  | 'personal_devices'
  | 'personal_web_dns'
  | 'personal_home_net'
  | 'ent_websites'
  | 'ent_apis'
  | 'ent_email'
  | 'ent_endpoints'
  | 'ent_network'
  | 'ent_databases'
  | 'ent_dlp'
  | 'ent_identity'
  | 'infra_servers'
  | 'infra_os'
  | 'infra_cloud_k8s'
  | 'infra_recovery'
  | 'connectors'
  | 'native_engines'
  | 'ai_agents'
  | 'alerts'
  | 'incidents'
  | 'approvals'
  | 'policies'
  | 'jobs_reports';

interface ConnectorMatrixItem {
  connectorType: CpConnectorType;
  label: string;
  domain: string;
  capabilities: string[];
  notes: string;
  id: string | null;
  status: string;
  endpointUrl: string | null;
  hasCredentials: boolean;
  lastCheckedAt: string | null;
  lastError: string | null;
}

interface CpWorkspaceBundle {
  scope: {
    organizationId: string;
    departmentId: string | null;
    isOrgAdmin: boolean;
    isSuperAdmin: boolean;
  };
  summary: {
    totalAssets: number;
    protectedCount: number;
    monitoredCount: number;
    partiallyProtectedCount: number;
    atRiskCount: number;
    offlineCount: number;
    notTestedCount: number;
    openCriticalHighAlerts: number;
    openIncidents: number;
    pendingApprovals: number;
    connectedAgents: number;
    geminiConfigured: boolean;
  };
  assets: CpProtectedAssetRecord[];
  agents: CpProtectionAgentRecord[];
  connectors: CpConnectorRecord[];
  connectorMatrix: ConnectorMatrixItem[];
  policies: CpProtectionPolicyRecord[];
  engines: CpEngineHealthRecord[];
  aiAgents: CpAiAgentDefinition[];
  monitoringJobs: CpMonitoringJobRecord[];
  telemetryEvents: CpTelemetryEventRecord[];
  alerts: CpAlertRecord[];
  incidents: CpIncidentRecord[];
  responseActions: CpResponseActionRecord[];
  recoveryPlans: CpRecoveryPlanRecord[];
  aiInvestigations: CpAiInvestigationRecord[];
  reports: CpReportRecord[];
  monitoringGaps: Array<{ resource: string; severity: string; issue: string }>;
  blockedEntities: Array<{ actionId: string; type: string; entity: string; createdAt: string }>;
}

const TAB_GROUPS: Array<{
  group: string;
  items: Array<{ id: CpTabId; label: string; icon: React.ComponentType<{ className?: string }> }>;
}> = [
  {
    group: 'Command & Inventory',
    items: [
      { id: 'overview', label: 'Protection Overview', icon: ShieldCheck },
      { id: 'assets_onboarding', label: 'Assets & Onboarding', icon: Plus },
    ],
  },
  {
    group: 'Domain A: Personal & Citizen (5)',
    items: [
      { id: 'personal_identity', label: 'Identity Safety', icon: UserCheck },
      { id: 'personal_email', label: 'Personal Email & Phishing', icon: Mail },
      { id: 'personal_devices', label: 'Phone & Devices', icon: Smartphone },
      { id: 'personal_web_dns', label: 'Web & DNS Safety', icon: Globe },
      { id: 'personal_home_net', label: 'Home Network', icon: Wifi },
    ],
  },
  {
    group: 'Domain B: Enterprise Defense (8)',
    items: [
      { id: 'ent_websites', label: 'Websites Guard', icon: Globe },
      { id: 'ent_apis', label: 'API Security Monitor', icon: Webhook },
      { id: 'ent_email', label: 'Org Email & BEC', icon: Mail },
      { id: 'ent_endpoints', label: 'Endpoints & EDR', icon: Laptop },
      { id: 'ent_network', label: 'Network & Firewall', icon: Network },
      { id: 'ent_databases', label: 'Databases', icon: Database },
      { id: 'ent_dlp', label: 'Data & DLP', icon: FileLock2 },
      { id: 'ent_identity', label: 'Org Identity', icon: Lock },
    ],
  },
  {
    group: 'Domain C: Compute & Recovery (4)',
    items: [
      { id: 'infra_servers', label: 'Servers & VMs', icon: Server },
      { id: 'infra_os', label: 'Multi-OS Hardening', icon: HardDrive },
      { id: 'infra_cloud_k8s', label: 'Cloud & Kubernetes', icon: Cloud },
      { id: 'infra_recovery', label: 'Backup & Recovery', icon: RotateCcw },
    ],
  },
  {
    group: 'Engines, AI & Connectors (3)',
    items: [
      { id: 'connectors', label: 'External Connectors (15)', icon: Box },
      { id: 'native_engines', label: 'Native Engines (26)', icon: Cpu },
      { id: 'ai_agents', label: 'AI Protection Agents (15)', icon: Bot },
    ],
  },
  {
    group: 'SOC Operations & Governance (5)',
    items: [
      { id: 'alerts', label: 'Alerts & Detections', icon: AlertTriangle },
      { id: 'incidents', label: '13-Stage Incidents', icon: ShieldAlert },
      { id: 'approvals', label: 'Response & Approvals', icon: Shield },
      { id: 'policies', label: 'Policy & Modes', icon: Activity },
      { id: 'jobs_reports', label: '24/7 Jobs & Reports', icon: FileText },
    ],
  },
];

const INCIDENT_STAGES: CpIncidentLifecycleStage[] = [
  'DETECTED',
  'TELEMETRY_VERIFIED',
  'TRIAGED',
  'AI_EXPLAINED',
  'HUMAN_APPROVED',
  'CONTAINED',
  'ERADICATED',
  'RECOVERING',
  'VERIFIED_RESTORED',
  'POST_INCIDENT_REVIEW',
  'CLOSED',
  'FAILED',
  'FALSE_POSITIVE',
];

function statusBadge(status: string): string {
  switch (status) {
    case 'PROTECTED':
    case 'VERIFIED_RESTORED':
    case 'CONNECTED':
    case 'OPERATIONAL':
    case 'executed':
    case 'completed':
      return 'text-emerald-300 border-emerald-500/40 bg-emerald-950/40';
    case 'MONITORED':
    case 'scheduled':
    case 'simulated':
    case 'approved':
    case 'auto_approved':
      return 'text-sky-300 border-sky-500/40 bg-sky-950/40';
    case 'PARTIALLY PROTECTED':
    case 'pending_approval':
    case 'IN_PROGRESS':
    case 'DEGRADED':
    case 'NOT TESTED':
    case 'NOT CONFIGURED':
    case 'unavailable':
    case 'disabled':
      return 'text-amber-300 border-amber-500/40 bg-amber-950/40';
    case 'AT RISK':
    case 'CRITICAL':
    case 'FAILED':
    case 'OFFLINE':
    case 'ERROR':
    case 'blocked_no_connector':
    case 'rejected':
      return 'text-rose-300 border-rose-500/40 bg-rose-950/40';
    default:
      return 'text-slate-300 border-slate-700 bg-slate-900/60';
  }
}

export default function CyberProtectionWorkspace({ currentUser }: { currentUser: UserRecord }) {
  const [bundle, setBundle] = useState<CpWorkspaceBundle | null>(null);
  const [activeTab, setActiveTab] = useState<CpTabId>('overview');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Asset Registration state
  const [regDomain, setRegDomain] = useState<CpDomainScope>('enterprise');
  const [regCat, setRegCat] = useState<CpAssetCategory>('website');
  const [regOs, setRegOs] = useState<CpOsFamily>('none');
  const [regName, setRegName] = useState('');
  const [regTarget, setRegTarget] = useState('');
  const [regEnv, setRegEnv] = useState<'production' | 'staging' | 'development' | 'personal' | 'local_fixture'>('local_fixture');
  const [regDeploy, setRegDeploy] = useState<CpDeploymentMode>('hybrid');
  const [regOpMode, setRegOpMode] = useState<CpOperatingMode>('ai_assisted');
  const [regInterval, setRegInterval] = useState(300);
  const [regConfirmed, setRegConfirmed] = useState(false);

  // Email / Phishing state
  const [emailDomain, setEmailDomain] = useState('');
  const [emailSender, setEmailSender] = useState('');
  const [emailReplyTo, setEmailReplyTo] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [emailBody, setEmailBody] = useState('');
  const [emailAttachments, setEmailAttachments] = useState('');
  const [emailLiveDns, setEmailLiveDns] = useState(false);

  // Agent Enrollment state
  const [enrollAssetId, setEnrollAssetId] = useState('');
  const [enrollHost, setEnrollHost] = useState('');
  const [enrollOs, setEnrollOs] = useState<Exclude<CpOsFamily, 'none'>>('linux');
  const [enrolledCreds, setEnrolledCreds] = useState<{ token: string; cmd: string } | null>(null);

  // Telemetry ingestion form
  const [telAssetId, setTelAssetId] = useState('');
  const [telSource, setTelSource] = useState('endpoint_edr');
  const [telCategory, setTelCategory] = useState('security_event');
  const [telSummary, setTelSummary] = useState('');
  const [telPayloadJson, setTelPayloadJson] = useState('{"cpu_percent":45,"firewall_enabled":true}');

  // Connector form
  const [connType, setConnType] = useState<CpConnectorType>('firewall');
  const [connName, setConnName] = useState('');
  const [connUrl, setConnUrl] = useState('');
  const [connSecret, setConnSecret] = useState('');

  // Response request form
  const [respAssetId, setRespAssetId] = useState('');
  const [respActionType, setRespActionType] = useState<CpResponseActionType>('block_ip');
  const [respMode, setRespMode] = useState<'dry_run' | 'controlled_local' | 'external_connector'>('controlled_local');
  const [respTarget, setRespTarget] = useState('');
  const [respReason, setRespReason] = useState('');
  const [respRollback, setRespRollback] = useState('Revert enforcement rule from tenant protection table.');

  // Recovery plan & verification form
  const [recAssetId, setRecAssetId] = useState('');
  const [recPlanName, setRecPlanName] = useState('');
  const [recBackupSource, setRecBackupSource] = useState('');
  const [recSha256, setRecSha256] = useState('');
  const [verifyPlanId, setVerifyPlanId] = useState('');
  const [verifyObservedSha, setVerifyObservedSha] = useState('');
  const [verifyHealthy, setVerifyHealthy] = useState(true);

  // AI Agent invocation
  const [selectedAiAgentId, setSelectedAiAgentId] = useState('ai_cp_threat_triage');
  const [aiTargetType, setAiTargetType] = useState<'asset' | 'alert' | 'incident' | 'telemetry_batch' | 'phishing' | 'recovery'>('asset');
  const [aiTargetId, setAiTargetId] = useState('workspace');
  const [aiMode, setAiMode] = useState<CpOperatingMode>('ai_assisted');

  // Incident & Policy forms
  const [incTitle, setIncTitle] = useState('');
  const [incSummary, setIncSummary] = useState('');
  const [incSeverity, setIncSeverity] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'>('HIGH');
  const [incAssetId, setIncAssetId] = useState('');

  const [polMode, setPolMode] = useState<CpOperatingMode>('ai_assisted');
  const [polAutoLow, setPolAutoLow] = useState(true);
  const [polRequireHigh, setPolRequireHigh] = useState(true);
  const [polInterval, setPolInterval] = useState(300);
  const [polHbTimeout, setPolHbTimeout] = useState(180);

  // Report generation
  const [rptCustomerMode, setRptCustomerMode] = useState<AccountCategory>(currentUser.account_category || 'enterprise');
  const [rptType, setRptType] = useState<'protection_posture' | 'incident_response' | 'recovery_audit' | 'executive_summary'>('protection_posture');
  const [selectedReport, setSelectedReport] = useState<CpReportRecord | null>(null);

  const loadWorkspace = useCallback(async () => {
    try {
      const data = await apiFetch<CpWorkspaceBundle>('/api/cp');
      setBundle(data);
      if (data.assets.length > 0) {
        setEnrollAssetId((p) => p || data.assets[0].id);
        setTelAssetId((p) => p || data.assets[0].id);
        setRespAssetId((p) => p || data.assets[0].id);
        setRecAssetId((p) => p || data.assets[0].id);
      }
      if (data.recoveryPlans.length > 0) {
        setVerifyPlanId((p) => p || data.recoveryPlans[0].id);
      }
      if (data.policies.length > 0) {
        const pol = data.policies[0];
        setPolMode(pol.operating_mode);
        setPolAutoLow(Boolean(pol.auto_respond_low_risk));
        setPolRequireHigh(Boolean(pol.require_human_approval_high_risk));
        setPolInterval(pol.monitoring_interval_sec);
        setPolHbTimeout(pol.heartbeat_timeout_sec);
      }
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to load Cyber Protection workspace' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    async function init() {
      try {
        const data = await apiFetch<CpWorkspaceBundle>('/api/cp');
        if (!active) return;
        setBundle(data);
        if (data.assets.length > 0) {
          setEnrollAssetId(data.assets[0].id);
          setTelAssetId(data.assets[0].id);
          setRespAssetId(data.assets[0].id);
          setRecAssetId(data.assets[0].id);
        }
        if (data.recoveryPlans.length > 0) {
          setVerifyPlanId(data.recoveryPlans[0].id);
        }
      } catch (err) {
        if (active) {
          setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to load Cyber Protection workspace' });
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void init();
    return () => {
      active = false;
    };
  }, []);

  async function runAction<T = unknown>(label: string, payload: Record<string, unknown>, onOk?: (res: T) => void) {
    setBusy(label);
    setNotice(null);
    try {
      const res = await apiFetch<T>('/api/cp', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (onOk) onOk(res);
      await loadWorkspace();
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : `${label} failed` });
    } finally {
      setBusy(null);
    }
  }

  async function deleteAsset(assetId: string) {
    setBusy('Deleting asset');
    setNotice(null);
    try {
      await apiFetch(`/api/cp?assetId=${encodeURIComponent(assetId)}`, { method: 'DELETE' });
      setNotice({ kind: 'ok', text: 'Protected asset deleted.' });
      await loadWorkspace();
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Delete failed' });
    } finally {
      setBusy(null);
    }
  }

  if (loading || !bundle) {
    return (
      <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-8 text-xs text-slate-300 font-mono">
        Loading AWM Cyber Protection Infrastructure (26 Native Engines · 15 AI Agents · 15 Connectors)...
      </div>
    );
  }

  const filterAssets = (categories?: CpAssetCategory[], scope?: CpDomainScope) =>
    bundle.assets.filter((a) => (!scope || a.domain_scope === scope) && (!categories || categories.includes(a.asset_category)));

  const renderAssetTable = (list: CpProtectedAssetRecord[], emptyMsg: string) => (
    <div className="bg-[#0c1322] border border-slate-800 rounded-xl overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#070b14] text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2.5 px-3 font-medium">Asset</th>
              <th className="py-2.5 px-3 font-medium">Category / OS</th>
              <th className="py-2.5 px-3 font-medium">Target</th>
              <th className="py-2.5 px-3 font-medium">Status</th>
              <th className="py-2.5 px-3 font-medium">Last Check / Heartbeat</th>
              <th className="py-2.5 px-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {list.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 px-3 text-center text-slate-500">
                  {emptyMsg}
                </td>
              </tr>
            ) : (
              list.map((a) => (
                <tr key={a.id} className="hover:bg-[#111a2e]/50">
                  <td className="py-2.5 px-3 font-medium text-white">
                    <div>{a.name}</div>
                    <div className="text-[10px] font-mono text-slate-500">{a.operating_mode} · {a.deployment_mode}</div>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 font-mono text-[11px]">
                    {a.asset_category} / {a.os_family}
                  </td>
                  <td className="py-2.5 px-3 text-sky-300 font-mono text-[11px] max-w-[240px] truncate">{a.target_value}</td>
                  <td className="py-2.5 px-3">
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(a.protection_status)}`}>
                      {a.protection_status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-[11px] text-slate-400 font-mono">
                    {a.last_checked_at ? new Date(a.last_checked_at).toLocaleString() : 'Never tested'}
                  </td>
                  <td className="py-2.5 px-3 text-right space-x-2 whitespace-nowrap">
                    <button
                      onClick={() =>
                        void runAction('Running asset check', { action: 'run_asset_check', assetId: a.id }, (r: { summary?: string }) =>
                          setNotice({ kind: 'ok', text: r.summary || 'Asset check completed.' })
                        )
                      }
                      disabled={Boolean(busy)}
                      className="px-2.5 py-1 bg-sky-600/20 hover:bg-sky-600/30 border border-sky-500/40 text-sky-300 rounded text-[11px]"
                    >
                      Run Check
                    </button>
                    <button
                      onClick={() => void deleteAsset(a.id)}
                      disabled={Boolean(busy)}
                      className="p-1 text-slate-400 hover:text-rose-400"
                      title="Delete Protected Asset"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );

  const renderEmailPhishingPanel = (title: string, defaultDomainScope: 'personal' | 'enterprise') => (
    <div className="space-y-4">
      <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white">{title}</h3>
            <p className="text-xs text-slate-400">
              Native SPF/DMARC DNS analyzer + Reply-To spoofing, malicious executable attachment, and IP-literal phishing detector.
            </p>
          </div>
          <span className="text-[11px] font-mono text-sky-400">{defaultDomainScope.toUpperCase()} EMAIL SHIELD</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <input
            value={emailDomain}
            onChange={(e) => setEmailDomain(e.target.value)}
            placeholder="Domain for SPF/DMARC (e.g. company.com)"
            className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
          <input
            value={emailSender}
            onChange={(e) => setEmailSender(e.target.value)}
            placeholder="From sender (e.g. cfo@company.com)"
            className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
          <input
            value={emailReplyTo}
            onChange={(e) => setEmailReplyTo(e.target.value)}
            placeholder="Reply-To (e.g. attacker@lookalike.tld)"
            className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <input
            value={emailSubject}
            onChange={(e) => setEmailSubject(e.target.value)}
            placeholder="Email Subject"
            className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
          <input
            value={emailAttachments}
            onChange={(e) => setEmailAttachments(e.target.value)}
            placeholder="Attachment filenames comma-separated (e.g. invoice.pdf.exe)"
            className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <textarea
          rows={3}
          value={emailBody}
          onChange={(e) => setEmailBody(e.target.value)}
          placeholder="Paste suspicious email body text or URLs for inspection..."
          className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200"
        />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input type="checkbox" checked={emailLiveDns} onChange={(e) => setEmailLiveDns(e.target.checked)} />
            <span>Query live DNS TXT records for SPF &amp; DMARC</span>
          </label>
          <button
            onClick={() =>
              void runAction(
                'Analyzing Email/Phishing',
                {
                  action: 'analyze_email_phishing',
                  domain: emailDomain || undefined,
                  sender: emailSender || undefined,
                  replyTo: emailReplyTo || undefined,
                  subject: emailSubject || undefined,
                  bodyText: emailBody || undefined,
                  attachmentNames: emailAttachments
                    .split(',')
                    .map((s) => s.trim())
                    .filter(Boolean),
                  checkLiveDns: emailLiveDns,
                },
                (r: { alerts?: unknown[] }) =>
                  setNotice({ kind: 'ok', text: `Email analysis completed (${r.alerts?.length || 0} alert(s) raised).` })
              )
            }
            disabled={Boolean(busy)}
            className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
          >
            Analyze Email &amp; BEC Indicators
          </button>
        </div>
      </div>
      {renderAssetTable(
        filterAssets(defaultDomainScope === 'personal' ? ['personal_email'] : ['org_email']),
        `No ${defaultDomainScope} email assets registered yet.`
      )}
    </div>
  );

  const renderTelemetryIngestCard = (defaultSource: string, defaultCategory: string) => (
    <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
      <h4 className="text-xs font-semibold text-white">Ingest Verified Telemetry / Sensor Snapshot</h4>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
        <select
          value={telAssetId}
          onChange={(e) => setTelAssetId(e.target.value)}
          className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        >
          <option value="">Tenant-Wide Telemetry</option>
          {bundle.assets.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name} ({a.asset_category})
            </option>
          ))}
        </select>
        <input
          value={telSource}
          onChange={(e) => setTelSource(e.target.value)}
          placeholder={defaultSource}
          className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        />
        <input
          value={telCategory}
          onChange={(e) => setTelCategory(e.target.value)}
          placeholder={defaultCategory}
          className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        />
      </div>
      <input
        value={telSummary}
        onChange={(e) => setTelSummary(e.target.value)}
        placeholder="Event summary (e.g. Anomalous shadow-copy command or DB auth spike)"
        className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200"
      />
      <textarea
        rows={3}
        value={telPayloadJson}
        onChange={(e) => setTelPayloadJson(e.target.value)}
        className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs font-mono text-slate-200"
      />
      <button
        onClick={() => {
          let parsedPayload: Record<string, unknown> = {};
          try {
            parsedPayload = JSON.parse(telPayloadJson || '{}');
          } catch {
            setNotice({ kind: 'err', text: 'Telemetry payload must be valid JSON.' });
            return;
          }
          void runAction(
            'Ingesting telemetry',
            {
              action: 'ingest_telemetry',
              assetId: telAssetId || null,
              sourceType: telSource || defaultSource,
              eventCategory: telCategory || defaultCategory,
              summary: telSummary || `${defaultCategory} snapshot ingested`,
              payload: parsedPayload,
            },
            (r: { findingsCount?: number }) =>
              setNotice({ kind: 'ok', text: `Telemetry sealed & evaluated (${r.findingsCount || 0} detection(s)).` })
          );
        }}
        disabled={Boolean(busy)}
        className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
      >
        Evaluate &amp; Bridge to SOC/SIEM
      </button>
    </div>
  );

  return (
    <div className="space-y-5">
      {/* Division Header */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-sky-400" />
            <h1 className="text-lg font-semibold text-white">AWM CYBER PROTECTION INFRASTRUCTURE</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Universal Personal, Enterprise &amp; Infrastructure Defense · 26 Native Engines · 15 AI Agents · 24/7 Monitoring · Controlled Response &amp; Clean Recovery
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            onClick={() =>
              void runAction('Running 24/7 monitor tick', { action: 'run_monitor_tick' }, (r: { executedJobs?: number; sweptOffline?: number }) =>
                setNotice({
                  kind: 'ok',
                  text: `Monitor tick completed: ${r.executedJobs || 0} scheduled job(s) ran, ${r.sweptOffline || 0} stale agent(s) marked OFFLINE.`,
                })
              )
            }
            disabled={Boolean(busy)}
            className="px-3 py-1.5 bg-[#070b14] hover:bg-slate-800 border border-slate-700 rounded-lg text-slate-200 flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5 text-sky-400" />
            <span>Run 24/7 Tick</span>
          </button>
          <button
            onClick={() =>
              void runAction('Sweeping stale heartbeats', { action: 'sweep_heartbeats' }, (r: { offlinedCount?: number }) =>
                setNotice({ kind: 'ok', text: `Heartbeat sweep complete (${r.offlinedCount || 0} transitioned to OFFLINE).` })
              )
            }
            disabled={Boolean(busy)}
            className="px-3 py-1.5 bg-[#070b14] hover:bg-slate-800 border border-slate-700 rounded-lg text-slate-200 flex items-center gap-1.5"
          >
            <Clock className="w-3.5 h-3.5 text-amber-400" />
            <span>Sweep Heartbeats</span>
          </button>
          <button
            onClick={() => void loadWorkspace()}
            disabled={Boolean(busy)}
            className="px-3 py-1.5 bg-sky-600/20 hover:bg-sky-600/30 border border-sky-500/40 rounded-lg text-sky-300 flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            <span>{busy || 'Refresh'}</span>
          </button>
        </div>
      </div>

      {notice && (
        <div
          className={`px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3 ${
            notice.kind === 'ok'
              ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
              : 'bg-rose-950/30 border-rose-500/40 text-rose-200'
          }`}
        >
          <span>{notice.text}</span>
          <button onClick={() => setNotice(null)} className="text-[11px] underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Navigation Layout: Grouped 27 Workspaces */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <aside className="xl:col-span-3 bg-[#0c1322] border border-slate-800 rounded-xl p-3 space-y-4 self-start">
          {TAB_GROUPS.map((grp) => (
            <div key={grp.group} className="space-y-1">
              <div className="px-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500">{grp.group}</div>
              {grp.items.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => setActiveTab(item.id)}
                    className={`w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs text-left transition-colors ${
                      active
                        ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40 font-medium'
                        : 'text-slate-400 hover:text-white hover:bg-[#111a2e] border border-transparent'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </aside>

        <section className="xl:col-span-9 space-y-5 min-w-0">
          {/* 1. OVERVIEW */}
          {activeTab === 'overview' && (
            <div className="space-y-5">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                {[
                  { label: 'Total Protected Assets', value: bundle.summary.totalAssets, cls: 'text-white' },
                  { label: 'Monitored / Protected', value: bundle.summary.monitoredCount + bundle.summary.protectedCount, cls: 'text-emerald-300' },
                  { label: 'AT RISK / OFFLINE', value: bundle.summary.atRiskCount + bundle.summary.offlineCount, cls: 'text-rose-300' },
                  { label: 'NOT TESTED (Honest)', value: bundle.summary.notTestedCount, cls: 'text-amber-300' },
                  { label: 'Open Critical/High Alerts', value: bundle.summary.openCriticalHighAlerts, cls: 'text-rose-300' },
                  { label: 'Pending Approvals', value: bundle.summary.pendingApprovals, cls: 'text-amber-300' },
                  { label: 'Connected Host Agents', value: bundle.summary.connectedAgents, cls: 'text-sky-300' },
                  {
                    label: 'AI Provider State',
                    value: bundle.summary.geminiConfigured ? 'READY' : 'UNAVAILABLE',
                    cls: bundle.summary.geminiConfigured ? 'text-emerald-300' : 'text-amber-300',
                  },
                ].map((kpi) => (
                  <div key={kpi.label} className="bg-[#0c1322] border border-slate-800 rounded-xl p-4">
                    <div className="text-[11px] text-slate-400">{kpi.label}</div>
                    <div className={`text-xl font-semibold mt-1 font-mono ${kpi.cls}`}>{kpi.value}</div>
                  </div>
                ))}
              </div>

              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">Explicit Monitoring Gaps &amp; Honesty Telemetry</h3>
                  <span className="text-[11px] font-mono text-slate-400">{bundle.monitoringGaps.length} item(s)</span>
                </div>
                {bundle.monitoringGaps.length === 0 ? (
                  <div className="text-xs text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>All registered assets have active monitoring baselines and no critical telemetry gaps.</span>
                  </div>
                ) : (
                  <div className="space-y-2 max-h-60 overflow-y-auto">
                    {bundle.monitoringGaps.map((g, i) => (
                      <div key={i} className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs flex items-start gap-2.5">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono shrink-0 ${statusBadge(g.severity)}`}>
                          {g.severity}
                        </span>
                        <div>
                          <span className="font-medium text-white">{g.resource}: </span>
                          <span className="text-slate-300">{g.issue}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {renderAssetTable(bundle.assets, 'No protected assets onboarded yet. Register an asset in Assets & Onboarding.')}
            </div>
          )}

          {/* 2. ASSETS ONBOARDING */}
          {activeTab === 'assets_onboarding' && (
            <div className="space-y-5">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-4">
                <h3 className="text-sm font-semibold text-white">Register Protected Asset (Authorization Required)</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <div>
                    <label className="block text-slate-400 mb-1">Protection Domain</label>
                    <select
                      value={regDomain}
                      onChange={(e) => setRegDomain(e.target.value as CpDomainScope)}
                      className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                    >
                      <option value="personal">Personal &amp; Citizen</option>
                      <option value="enterprise">Enterprise &amp; Organization</option>
                      <option value="infrastructure">Compute, OS &amp; Infrastructure</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Asset Category</label>
                    <select
                      value={regCat}
                      onChange={(e) => setRegCat(e.target.value as CpAssetCategory)}
                      className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                    >
                      <option value="website">Website (HTTP/TLS/Defacement)</option>
                      <option value="api">API Endpoint</option>
                      <option value="org_email">Organization Email / Domain</option>
                      <option value="endpoint_workstation">Workstation / Endpoint</option>
                      <option value="network_perimeter">Network / Firewall Perimeter</option>
                      <option value="database">Database Cluster</option>
                      <option value="data_dlp">Sensitive Data / DLP Store</option>
                      <option value="org_identity">Organization Identity Provider</option>
                      <option value="personal_identity">Personal Identity / Email Watch</option>
                      <option value="personal_email">Personal Email Account</option>
                      <option value="personal_device">Phone / Personal Device</option>
                      <option value="personal_browser_dns">Browser / DNS Watch</option>
                      <option value="home_network">Home Network / Router</option>
                      <option value="physical_server">Physical Server</option>
                      <option value="virtual_machine">Virtual Machine</option>
                      <option value="operating_system">Operating System Host</option>
                      <option value="cloud_infra">Cloud Infrastructure</option>
                      <option value="container_k8s">Container / Kubernetes</option>
                      <option value="backup_recovery">Backup &amp; Recovery Target</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Operating System</label>
                    <select
                      value={regOs}
                      onChange={(e) => setRegOs(e.target.value as CpOsFamily)}
                      className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                    >
                      <option value="none">N/A (Web/API/Cloud)</option>
                      <option value="linux">Linux (Ubuntu/Debian/RHEL)</option>
                      <option value="windows_server">Windows Server</option>
                      <option value="windows_desktop">Windows Desktop</option>
                      <option value="macos">macOS</option>
                      <option value="android">Android</option>
                      <option value="ios">iOS</option>
                      <option value="container_os">Container OS</option>
                      <option value="appliance">Network Appliance</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <input
                    value={regName}
                    onChange={(e) => setRegName(e.target.value)}
                    placeholder="Display Name (e.g. Primary Customer Web Portal)"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                  <input
                    value={regTarget}
                    onChange={(e) => setRegTarget(e.target.value)}
                    placeholder="Target URL, Hostname, IP, or Email (e.g. http://127.0.0.1:3000/api/fixtures/site)"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                  />
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                  <select
                    value={regEnv}
                    onChange={(e) => setRegEnv(e.target.value as typeof regEnv)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="local_fixture">Local Fixture</option>
                    <option value="production">Production</option>
                    <option value="staging">Staging</option>
                    <option value="development">Development</option>
                    <option value="personal">Personal</option>
                  </select>
                  <select
                    value={regDeploy}
                    onChange={(e) => setRegDeploy(e.target.value as CpDeploymentMode)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="hybrid">Hybrid</option>
                    <option value="local">Local / On-Prem</option>
                    <option value="cloud">Cloud</option>
                  </select>
                  <select
                    value={regOpMode}
                    onChange={(e) => setRegOpMode(e.target.value as CpOperatingMode)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="ai_assisted">AI-Assisted</option>
                    <option value="autonomous_policy">Autonomous Policy</option>
                    <option value="human_supervised">Human-Supervised</option>
                    <option value="human_manual">Human-Only Manual</option>
                  </select>
                  <input
                    type="number"
                    min={30}
                    max={86400}
                    value={regInterval}
                    onChange={(e) => setRegInterval(Number(e.target.value) || 300)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                  />
                </div>

                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input type="checkbox" checked={regConfirmed} onChange={(e) => setRegConfirmed(e.target.checked)} />
                  <span>I confirm legal ownership / explicit authorization to continuously monitor and protect this asset.</span>
                </label>

                <button
                  onClick={() =>
                    void runAction(
                      'Registering protected asset',
                      {
                        action: 'register_asset',
                        domainScope: regDomain,
                        assetCategory: regCat,
                        osFamily: regOs,
                        name: regName,
                        targetValue: regTarget,
                        environment: regEnv,
                        deploymentMode: regDeploy,
                        operatingMode: regOpMode,
                        monitorIntervalSec: regInterval,
                        ownerConfirmedAuth: regConfirmed,
                      },
                      () => {
                        setRegName('');
                        setRegTarget('');
                        setNotice({ kind: 'ok', text: 'Asset registered in honest NOT TESTED state with scheduled monitoring.' });
                      }
                    )
                  }
                  disabled={Boolean(busy)}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
                >
                  Register Protected Asset
                </button>
              </div>
              {renderAssetTable(bundle.assets, 'No protected assets registered yet.')}
            </div>
          )}

          {/* 3-7. PERSONAL & CITIZEN DOMAIN */}
          {activeTab === 'personal_identity' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['personal_identity'], 'personal'), 'No personal identity assets registered yet.')}
              {renderTelemetryIngestCard('personal_identity', 'credential_exposure_check')}
            </div>
          )}
          {activeTab === 'personal_email' && renderEmailPhishingPanel('Personal Email Safety & Phishing Analyzer', 'personal')}
          {activeTab === 'personal_devices' && (
            <div className="space-y-4">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 text-xs text-slate-300">
                Android &amp; iOS devices are evaluated from uploaded posture snapshots or Mobile MDM telemetry; direct remote mobile locking requires Mobile MDM connector configuration.
              </div>
              {renderAssetTable(filterAssets(['personal_device'], 'personal'), 'No Android/iOS personal devices onboarded yet.')}
              {renderTelemetryIngestCard('mobile_device', 'mobile_posture_snapshot')}
            </div>
          )}
          {activeTab === 'personal_web_dns' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['personal_browser_dns'], 'personal'), 'No personal web/DNS safety targets onboarded yet.')}
            </div>
          )}
          {activeTab === 'personal_home_net' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['home_network'], 'personal'), 'No home network / router guards onboarded yet.')}
              {renderTelemetryIngestCard('home_router', 'home_network_audit')}
            </div>
          )}

          {/* 8-15. ENTERPRISE DOMAIN */}
          {activeTab === 'ent_websites' &&
            renderAssetTable(filterAssets(['website']), 'No protected enterprise websites registered yet.')}
          {activeTab === 'ent_apis' &&
            renderAssetTable(filterAssets(['api']), 'No protected enterprise APIs registered yet.')}
          {activeTab === 'ent_email' && renderEmailPhishingPanel('Enterprise Email & BEC Protection Guard', 'enterprise')}
          {activeTab === 'ent_endpoints' && (
            <div className="space-y-4">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Enroll Host / Workstation / Server Protection Agent</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <select
                    value={enrollAssetId}
                    onChange={(e) => setEnrollAssetId(e.target.value)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="">Select target asset...</option>
                    {bundle.assets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.asset_category})
                      </option>
                    ))}
                  </select>
                  <input
                    value={enrollHost}
                    onChange={(e) => setEnrollHost(e.target.value)}
                    placeholder="Hostname (e.g. prod-core-01)"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                  <select
                    value={enrollOs}
                    onChange={(e) => setEnrollOs(e.target.value as Exclude<CpOsFamily, 'none'>)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="linux">Linux</option>
                    <option value="windows_server">Windows Server</option>
                    <option value="windows_desktop">Windows Desktop</option>
                    <option value="macos">macOS</option>
                    <option value="container_os">Container OS</option>
                  </select>
                </div>
                <button
                  onClick={() =>
                    void runAction(
                      'Enrolling agent',
                      { action: 'enroll_agent', assetId: enrollAssetId, hostname: enrollHost, osFamily: enrollOs },
                      (r: { enrollmentToken: string; cliCommand: string }) => {
                        setEnrolledCreds({ token: r.enrollmentToken, cmd: r.cliCommand });
                        setNotice({ kind: 'ok', text: 'Agent enrolled. Copy the one-time Bearer command below.' });
                      }
                    )
                  }
                  disabled={Boolean(busy) || !enrollAssetId}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
                >
                  Generate Agent Enrollment Token
                </button>
                {enrolledCreds && (
                  <div className="p-3 bg-[#070b14] border border-emerald-500/40 rounded-lg text-[11px] font-mono text-emerald-300 space-y-1">
                    <div>One-Time Token: {enrolledCreds.token}</div>
                    <div className="break-all text-slate-200">{enrolledCreds.cmd}</div>
                  </div>
                )}
              </div>
              {renderAssetTable(filterAssets(['endpoint_workstation']), 'No workstations onboarded yet.')}
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2">
                <h4 className="text-xs font-semibold text-white">Enrolled Protection Agents ({bundle.agents.length})</h4>
                {bundle.agents.map((ag) => (
                  <div key={ag.id} className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="font-mono text-slate-200">
                      {ag.hostname} ({ag.os_family} {ag.os_version})
                    </div>
                    <div className="flex items-center gap-2">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(ag.status)}`}>{ag.status}</span>
                      <span className="text-[11px] text-slate-500 font-mono">
                        HB: {ag.last_heartbeat_at ? new Date(ag.last_heartbeat_at).toLocaleString() : 'Never'}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
          {activeTab === 'ent_network' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['network_perimeter']), 'No network perimeter assets registered yet.')}
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2">
                <h4 className="text-xs font-semibold text-white">Tenant Controlled Enforcement Blocklist ({bundle.blockedEntities.length})</h4>
                {bundle.blockedEntities.length === 0 ? (
                  <div className="text-xs text-slate-500">No active local IP/domain blocks recorded.</div>
                ) : (
                  bundle.blockedEntities.map((b, i) => (
                    <div key={i} className="text-xs font-mono text-amber-300 bg-[#070b14] border border-slate-800 px-3 py-1.5 rounded">
                      {b.type}: {b.entity} ({b.createdAt})
                    </div>
                  ))
                )}
              </div>
              {renderTelemetryIngestCard('firewall_ids', 'network_anomaly')}
            </div>
          )}
          {activeTab === 'ent_databases' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['database']), 'No protected database assets registered yet.')}
              {renderTelemetryIngestCard('database_audit', 'db_auth_anomaly')}
            </div>
          )}
          {activeTab === 'ent_dlp' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['data_dlp']), 'No DLP data protection targets registered yet.')}
              {renderTelemetryIngestCard('dlp_sensor', 'dlp_exposure_scan')}
            </div>
          )}
          {activeTab === 'ent_identity' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['org_identity']), 'No organization identity directories registered yet.')}
              {renderTelemetryIngestCard('idp_audit', 'identity_auth_anomaly')}
            </div>
          )}

          {/* 16-19. INFRASTRUCTURE & RECOVERY */}
          {activeTab === 'infra_servers' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['physical_server', 'virtual_machine']), 'No servers or VMs registered yet.')}
            </div>
          )}
          {activeTab === 'infra_os' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['operating_system', 'physical_server', 'endpoint_workstation']), 'No OS baselines monitored yet.')}
            </div>
          )}
          {activeTab === 'infra_cloud_k8s' && (
            <div className="space-y-4">
              {renderAssetTable(filterAssets(['cloud_infra', 'container_k8s']), 'No cloud or Kubernetes assets registered yet.')}
              {renderTelemetryIngestCard('k8s_cloud_audit', 'cloud_posture_drift')}
            </div>
          )}
          {activeTab === 'infra_recovery' && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                  <h3 className="text-sm font-semibold text-white">Create Backup &amp; Recovery Plan</h3>
                  <select
                    value={recAssetId}
                    onChange={(e) => setRecAssetId(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200"
                  >
                    {bundle.assets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                  <input
                    value={recPlanName}
                    onChange={(e) => setRecPlanName(e.target.value)}
                    placeholder="Plan Name (e.g. Clean Immutable Vault Restore)"
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200"
                  />
                  <input
                    value={recBackupSource}
                    onChange={(e) => setRecBackupSource(e.target.value)}
                    placeholder="Backup Archive URI"
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200 font-mono"
                  />
                  <input
                    value={recSha256}
                    onChange={(e) => setRecSha256(e.target.value)}
                    placeholder="Expected 64-char SHA-256 Backup Digest"
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200 font-mono"
                  />
                  <button
                    onClick={() =>
                      void runAction('Creating recovery plan', {
                        action: 'create_recovery_plan',
                        assetId: recAssetId,
                        planName: recPlanName,
                        backupSource: recBackupSource,
                        backupSha256: recSha256,
                      })
                    }
                    disabled={Boolean(busy) || !recAssetId}
                    className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
                  >
                    Create Recovery Plan
                  </button>
                </div>

                <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                  <h3 className="text-sm font-semibold text-white">Verify Clean Restoration (SHA-256 + Alert Gate)</h3>
                  <select
                    value={verifyPlanId}
                    onChange={(e) => setVerifyPlanId(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200"
                  >
                    <option value="">Select recovery plan...</option>
                    {bundle.recoveryPlans.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.plan_name} ({p.verification_status})
                      </option>
                    ))}
                  </select>
                  <input
                    value={verifyObservedSha}
                    onChange={(e) => setVerifyObservedSha(e.target.value)}
                    placeholder="Observed 64-char SHA-256 checksum after restore"
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200 font-mono"
                  />
                  <label className="flex items-center gap-2 text-xs text-slate-300">
                    <input type="checkbox" checked={verifyHealthy} onChange={(e) => setVerifyHealthy(e.target.checked)} />
                    <span>Restored service availability &amp; integrity probe confirmed</span>
                  </label>
                  <button
                    onClick={() =>
                      void runAction(
                        'Verifying recovery plan',
                        {
                          action: 'verify_recovery',
                          planId: verifyPlanId,
                          observedBackupSha256: verifyObservedSha,
                          serviceHealthyConfirmed: verifyHealthy,
                        },
                        (r: { passed?: boolean; reasons?: string[] }) =>
                          setNotice({
                            kind: r.passed ? 'ok' : 'err',
                            text: r.passed
                              ? 'Recovery verified clean -> VERIFIED_RESTORED.'
                              : `Verification FAILED: ${(r.reasons || []).join(' | ')}`,
                          })
                      )
                    }
                    disabled={Boolean(busy) || !verifyPlanId}
                    className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-medium"
                  >
                    Execute Clean Recovery Verification
                  </button>
                </div>
              </div>

              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2">
                {bundle.recoveryPlans.map((rp) => (
                  <div key={rp.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <div className="font-medium text-white">{rp.plan_name}</div>
                      <div className="text-[11px] font-mono text-slate-400">{rp.backup_source} · sha256:{rp.backup_sha256.slice(0, 16)}...</div>
                    </div>
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(rp.verification_status)}`}>
                      {rp.verification_status}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 20. CONNECTORS */}
          {activeTab === 'connectors' && (
            <div className="space-y-5">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Configure External Security Integration Connector (AES-256-GCM Encrypted)</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <select
                    value={connType}
                    onChange={(e) => setConnType(e.target.value as CpConnectorType)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    {bundle.connectorMatrix.map((cm) => (
                      <option key={cm.connectorType} value={cm.connectorType}>
                        {cm.label} ({cm.connectorType})
                      </option>
                    ))}
                  </select>
                  <input
                    value={connName}
                    onChange={(e) => setConnName(e.target.value)}
                    placeholder="Connector Name"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                  <input
                    value={connUrl}
                    onChange={(e) => setConnUrl(e.target.value)}
                    placeholder="HTTPS API Endpoint URL"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                  />
                  <input
                    type="password"
                    value={connSecret}
                    onChange={(e) => setConnSecret(e.target.value)}
                    placeholder="Bearer / API Secret Token (optional)"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                </div>
                <button
                  onClick={() =>
                    void runAction('Saving connector', {
                      action: 'upsert_connector',
                      connectorType: connType,
                      name: connName || `${connType} connector`,
                      endpointUrl: connUrl,
                      secretToken: connSecret || undefined,
                    })
                  }
                  disabled={Boolean(busy)}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
                >
                  Save Encrypted Connector
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {bundle.connectorMatrix.map((cm) => (
                  <div key={cm.connectorType} className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">{cm.label}</span>
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(cm.status)}`}>
                        {cm.status}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400">{cm.notes}</p>
                    {cm.id && (
                      <div className="flex items-center justify-between pt-1">
                        <span className="text-[10px] font-mono text-sky-300 truncate max-w-[220px]">{cm.endpointUrl}</span>
                        <button
                          onClick={() => void runAction('Testing connector', { action: 'test_connector', connectorId: cm.id })}
                          className="px-2.5 py-1 bg-sky-600/20 border border-sky-500/40 text-sky-300 rounded text-[11px]"
                        >
                          Verify Live
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 21. 26 NATIVE ENGINES */}
          {activeTab === 'native_engines' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {bundle.engines.map((eng) => (
                <div key={eng.engine_id} className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white">{eng.name}</span>
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(eng.health_status)}`}>
                      {eng.health_status}
                    </span>
                  </div>
                  <div className="text-[10px] font-mono text-sky-400">
                    {eng.domain_scope.toUpperCase()} · {eng.category} · Runs: {eng.executions_count}
                  </div>
                  <p className="text-[11px] text-slate-400">{eng.limitations}</p>
                </div>
              ))}
            </div>
          )}

          {/* 22. 15 AI AGENTS */}
          {activeTab === 'ai_agents' && (
            <div className="space-y-5">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">Invoke Specialized AI Protection Agent</h3>
                  <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(bundle.summary.geminiConfigured ? 'OPERATIONAL' : 'unavailable')}`}>
                    {bundle.summary.geminiConfigured ? 'GEMINI READY' : 'UNAVAILABLE (NO KEY)'}
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
                  <select
                    value={selectedAiAgentId}
                    onChange={(e) => setSelectedAiAgentId(e.target.value)}
                    className="md:col-span-2 px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    {bundle.aiAgents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.order}. {a.name}
                      </option>
                    ))}
                  </select>
                  <select
                    value={aiTargetType}
                    onChange={(e) => setAiTargetType(e.target.value as typeof aiTargetType)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="asset">Asset</option>
                    <option value="alert">Alert</option>
                    <option value="incident">Incident</option>
                    <option value="telemetry_batch">Telemetry Batch</option>
                    <option value="phishing">Phishing</option>
                    <option value="recovery">Recovery</option>
                  </select>
                  <select
                    value={aiMode}
                    onChange={(e) => setAiMode(e.target.value as CpOperatingMode)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="ai_assisted">AI-Assisted</option>
                    <option value="autonomous_policy">Autonomous Policy</option>
                    <option value="human_supervised">Human-Supervised</option>
                    <option value="human_manual">Human-Manual (AI Disabled)</option>
                  </select>
                </div>
                <div className="flex gap-3">
                  <input
                    value={aiTargetId}
                    onChange={(e) => setAiTargetId(e.target.value)}
                    placeholder="Target ID (or 'workspace')"
                    className="flex-1 px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200 font-mono"
                  />
                  <button
                    onClick={() =>
                      void runAction('Running AI Protection Agent', {
                        action: 'run_ai_agent',
                        agentId: selectedAiAgentId,
                        targetType: aiTargetType,
                        targetId: aiTargetId || 'workspace',
                        operatingMode: aiMode,
                      })
                    }
                    disabled={Boolean(busy)}
                    className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
                  >
                    Run AI Agent
                  </button>
                </div>
              </div>

              <div className="space-y-3">
                {bundle.aiInvestigations.map((inv) => (
                  <div key={inv.id} className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">{inv.agent_name}</span>
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(inv.ai_status)}`}>
                          {inv.ai_status}
                        </span>
                        <span className="px-2 py-0.5 rounded border border-slate-700 text-[10px] font-mono text-slate-300">
                          {inv.evidence_classification}
                        </span>
                      </div>
                    </div>
                    <p className="text-slate-300">{inv.summary}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 23. ALERTS */}
          {activeTab === 'alerts' && (
            <div className="space-y-3">
              {bundle.alerts.length === 0 ? (
                <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-6 text-xs text-slate-500 text-center">
                  No protection alerts recorded yet.
                </div>
              ) : (
                bundle.alerts.map((al) => (
                  <div key={al.id} className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-semibold text-white">{al.title}</div>
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(al.severity)}`}>
                          {al.severity}
                        </span>
                        <span className="px-2 py-0.5 rounded border border-slate-700 text-[10px] font-mono text-slate-300">
                          {al.status}
                        </span>
                        {al.soc_alert_id && (
                          <span className="text-[10px] font-mono text-sky-400">SOC:{al.soc_alert_id}</span>
                        )}
                      </div>
                    </div>
                    <p className="text-slate-300">{al.description}</p>
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {(['triaged', 'contained', 'resolved', 'false_positive'] as const).map((st) => (
                        <button
                          key={st}
                          onClick={() => void runAction('Updating alert status', { action: 'update_alert_status', alertId: al.id, status: st })}
                          className="px-2.5 py-1 bg-[#070b14] hover:bg-slate-800 border border-slate-700 rounded text-[11px] text-slate-300"
                        >
                          Mark {st}
                        </button>
                      ))}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* 24. 13-STAGE INCIDENTS */}
          {activeTab === 'incidents' && (
            <div className="space-y-5">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Create Protection Incident (Bridged to SOC Incidents)</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <input
                    value={incTitle}
                    onChange={(e) => setIncTitle(e.target.value)}
                    placeholder="Incident Title"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                  <select
                    value={incSeverity}
                    onChange={(e) => setIncSeverity(e.target.value as typeof incSeverity)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                  <select
                    value={incAssetId}
                    onChange={(e) => setIncAssetId(e.target.value)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="">Optional Asset...</option>
                    {bundle.assets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                </div>
                <textarea
                  rows={2}
                  value={incSummary}
                  onChange={(e) => setIncSummary(e.target.value)}
                  placeholder="Incident summary & containment objective"
                  className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-200"
                />
                <button
                  onClick={() =>
                    void runAction('Creating incident', {
                      action: 'create_incident',
                      title: incTitle,
                      summary: incSummary,
                      severity: incSeverity,
                      assetId: incAssetId || null,
                    })
                  }
                  disabled={Boolean(busy)}
                  className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white rounded-lg text-xs font-medium"
                >
                  Open Protection Incident
                </button>
              </div>

              <div className="space-y-3">
                {bundle.incidents.map((inc) => (
                  <div key={inc.id} className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-semibold text-white">{inc.title}</div>
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(inc.severity)}`}>{inc.severity}</span>
                        <span className="px-2 py-0.5 rounded border border-sky-500/40 bg-sky-950/30 text-[10px] font-mono text-sky-300">
                          {inc.lifecycle_stage}
                        </span>
                      </div>
                    </div>
                    <p className="text-slate-300">{inc.summary}</p>
                    <div className="flex flex-wrap gap-1.5">
                      {INCIDENT_STAGES.map((st) => (
                        <button
                          key={st}
                          onClick={() =>
                            void runAction('Advancing incident stage', {
                              action: 'advance_incident',
                              incidentId: inc.id,
                              stage: st,
                              note: `Stage updated to ${st} via operator console`,
                            })
                          }
                          className={`px-2 py-1 rounded border text-[10px] font-mono ${
                            inc.lifecycle_stage === st
                              ? 'bg-sky-600 text-white border-sky-500'
                              : 'bg-[#070b14] text-slate-400 border-slate-800 hover:text-white'
                          }`}
                        >
                          {st}
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 25. RESPONSE & APPROVALS */}
          {activeTab === 'approvals' && (
            <div className="space-y-5">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Request Protective Containment / Response Action</h3>
                <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
                  <select
                    value={respAssetId}
                    onChange={(e) => setRespAssetId(e.target.value)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="">Tenant Scope</option>
                    {bundle.assets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                  <select
                    value={respActionType}
                    onChange={(e) => setRespActionType(e.target.value as CpResponseActionType)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="block_ip">Block IP</option>
                    <option value="rate_limit_endpoint">Rate Limit Endpoint</option>
                    <option value="notify_owner">Notify Owner (Low Risk)</option>
                    <option value="dns_sinkhole_blocklist">DNS Sinkhole Blocklist</option>
                    <option value="quarantine_email_rule">Quarantine Email Rule</option>
                    <option value="revoke_user_session">Revoke User Session (High Risk)</option>
                    <option value="isolate_host">Isolate Host (Critical Gate)</option>
                    <option value="waf_virtual_patch">WAF Virtual Patch (High Risk)</option>
                    <option value="backup_snapshot_lock">Backup Snapshot Lock (Critical Gate)</option>
                  </select>
                  <select
                    value={respMode}
                    onChange={(e) => setRespMode(e.target.value as typeof respMode)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="controlled_local">Controlled Local</option>
                    <option value="dry_run">Dry Run</option>
                    <option value="external_connector">External Connector</option>
                  </select>
                  <input
                    value={respTarget}
                    onChange={(e) => setRespTarget(e.target.value)}
                    placeholder="Target IP, User Email, or Host"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                  />
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <input
                    value={respReason}
                    onChange={(e) => setRespReason(e.target.value)}
                    placeholder="Containment reason"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                  <input
                    value={respRollback}
                    onChange={(e) => setRespRollback(e.target.value)}
                    placeholder="Explicit rollback plan"
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                </div>
                <button
                  onClick={() =>
                    void runAction('Requesting response action', {
                      action: 'request_response',
                      assetId: respAssetId || null,
                      actionType: respActionType,
                      executionMode: respMode,
                      targetEntity: respTarget,
                      reason: respReason || `Response ${respActionType}`,
                      rollbackPlan: respRollback,
                    })
                  }
                  disabled={Boolean(busy)}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
                >
                  Submit Response Action
                </button>
              </div>

              <div className="space-y-2.5">
                {bundle.responseActions.map((ra) => (
                  <div key={ra.id} className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-mono text-white">
                        {ra.action_type} -&gt; {ra.target_entity} ({ra.execution_mode})
                      </div>
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(ra.approval_status)}`}>
                          {ra.approval_status}
                        </span>
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(ra.execution_status)}`}>
                          {ra.execution_status}
                        </span>
                      </div>
                    </div>
                    {ra.result_notes && <p className="text-slate-300">{ra.result_notes}</p>}
                    <div className="flex flex-wrap gap-2">
                      {ra.approval_status === 'pending_approval' && (
                        <>
                          <button
                            onClick={() =>
                              void runAction('Approving response', {
                                action: 'decide_response',
                                actionId: ra.id,
                                decision: 'approved',
                              })
                            }
                            className="px-3 py-1 bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 rounded text-[11px]"
                          >
                            Human Approve &amp; Execute
                          </button>
                          <button
                            onClick={() =>
                              void runAction('Rejecting response', {
                                action: 'decide_response',
                                actionId: ra.id,
                                decision: 'rejected',
                              })
                            }
                            className="px-3 py-1 bg-rose-600/20 border border-rose-500/40 text-rose-300 rounded text-[11px]"
                          >
                            Reject
                          </button>
                        </>
                      )}
                      {ra.execution_status === 'executed' && (
                        <button
                          onClick={() => void runAction('Rolling back action', { action: 'rollback_response', actionId: ra.id })}
                          className="px-3 py-1 bg-amber-600/20 border border-amber-500/40 text-amber-300 rounded text-[11px]"
                        >
                          Rollback Enforcement
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 26. POLICIES */}
          {activeTab === 'policies' && (
            <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-4 text-xs">
              <h3 className="text-sm font-semibold text-white">Protection Autonomy &amp; Governance Policy</h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <select
                  value={polMode}
                  onChange={(e) => setPolMode(e.target.value as CpOperatingMode)}
                  className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                >
                  <option value="autonomous_policy">Autonomous Protection (Policy-Gated)</option>
                  <option value="ai_assisted">AI-Assisted Protection</option>
                  <option value="human_supervised">Human-Supervised Protection</option>
                  <option value="human_manual">Human-Only Manual (AI Off)</option>
                </select>
                <input
                  type="number"
                  min={30}
                  value={polInterval}
                  onChange={(e) => setPolInterval(Number(e.target.value) || 300)}
                  placeholder="Monitor Interval (sec)"
                  className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                />
                <input
                  type="number"
                  min={30}
                  value={polHbTimeout}
                  onChange={(e) => setPolHbTimeout(Number(e.target.value) || 180)}
                  placeholder="Agent Heartbeat Timeout (sec)"
                  className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                />
              </div>
              <div className="flex flex-wrap gap-4">
                <label className="flex items-center gap-2 text-slate-300">
                  <input type="checkbox" checked={polAutoLow} onChange={(e) => setPolAutoLow(e.target.checked)} />
                  <span>Auto-respond on low-risk actions (e.g. owner alerts)</span>
                </label>
                <label className="flex items-center gap-2 text-slate-300">
                  <input type="checkbox" checked={polRequireHigh} onChange={(e) => setPolRequireHigh(e.target.checked)} />
                  <span>Enforce human approval gate for high-risk containment (isolate host / session revoke / WAF)</span>
                </label>
              </div>
              <button
                onClick={() =>
                  void runAction('Saving protection policy', {
                    action: 'upsert_policy',
                    policyId: bundle.policies[0]?.id,
                    name: bundle.policies[0]?.name || 'AWM Universal Baseline Protection Policy',
                    domainScope: 'universal',
                    operatingMode: polMode,
                    autoRespondLowRisk: polAutoLow,
                    requireHumanApprovalHighRisk: polRequireHigh,
                    allowedActions: [
                      'notify_owner',
                      'block_ip',
                      'rate_limit_endpoint',
                      'dns_sinkhole_blocklist',
                      'quarantine_email_rule',
                      'revoke_user_session',
                      'isolate_host',
                      'quarantine_process_notice',
                      'waf_virtual_patch',
                      'backup_snapshot_lock',
                    ],
                    monitoringIntervalSec: polInterval,
                    heartbeatTimeoutSec: polHbTimeout,
                  })
                }
                disabled={Boolean(busy)}
                className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
              >
                Save Tenant Protection Policy
              </button>
            </div>
          )}

          {/* 27. JOBS & REPORTS */}
          {activeTab === 'jobs_reports' && (
            <div className="space-y-5">
              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Generate SHA-256 Cyber Protection Posture Report</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <select
                    value={rptCustomerMode}
                    onChange={(e) => setRptCustomerMode(e.target.value as AccountCategory)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="personal">Personal User Profile</option>
                    <option value="enterprise">Enterprise CISO Profile</option>
                    <option value="government">Government Oversight Profile</option>
                  </select>
                  <select
                    value={rptType}
                    onChange={(e) => setRptType(e.target.value as typeof rptType)}
                    className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    <option value="protection_posture">Protection Posture Report</option>
                    <option value="incident_response">Incident Response Audit</option>
                    <option value="recovery_audit">Backup &amp; Recovery Verification Audit</option>
                    <option value="executive_summary">Executive Protection Summary</option>
                  </select>
                  <button
                    onClick={() =>
                      void runAction(
                        'Generating SHA-256 report',
                        { action: 'generate_report', customerMode: rptCustomerMode, reportType: rptType },
                        (r: { report?: CpReportRecord }) => {
                          if (r.report) setSelectedReport(r.report);
                        }
                      )
                    }
                    disabled={Boolean(busy)}
                    className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-medium"
                  >
                    Generate Report
                  </button>
                </div>
              </div>

              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-2">
                <h4 className="text-xs font-semibold text-white">24/7 Continuous Monitoring Jobs ({bundle.monitoringJobs.length})</h4>
                {bundle.monitoringJobs.map((j) => (
                  <div key={j.id} className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <span className="font-mono text-white">{j.job_type}</span>
                      <span className="text-slate-500 ml-2 font-mono">Runs: {j.run_count} · Every {j.schedule_interval_sec}s</span>
                      <div className="text-[11px] text-slate-400">{j.last_summary}</div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${statusBadge(j.status)}`}>{j.status}</span>
                      <button
                        onClick={() =>
                          void runAction('Updating job status', {
                            action: 'toggle_monitoring_job',
                            jobId: j.id,
                            status: j.status === 'paused' ? 'scheduled' : 'paused',
                          })
                        }
                        className="px-2 py-1 bg-slate-800 rounded text-[11px] text-slate-200"
                      >
                        {j.status === 'paused' ? 'Resume' : 'Pause'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>

              <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-4 space-y-3">
                <h4 className="text-xs font-semibold text-white">Generated Protection Reports ({bundle.reports.length})</h4>
                {bundle.reports.map((rep) => (
                  <div key={rep.id} className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <div className="font-medium text-white">{rep.title}</div>
                      <div className="text-[10px] font-mono text-slate-400">
                        <FileCheck2 className="w-3 h-3 inline mr-1 text-emerald-400" />
                        SHA-256: {rep.integrity_sha256}
                      </div>
                    </div>
                    <button
                      onClick={() => setSelectedReport(rep)}
                      className="px-2.5 py-1 bg-sky-600/20 border border-sky-500/40 text-sky-300 rounded text-[11px]"
                    >
                      Inspect Markdown
                    </button>
                  </div>
                ))}
                {selectedReport && (
                  <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg text-[11px] font-mono text-slate-200 whitespace-pre-wrap overflow-x-auto">
                    {selectedReport.markdown_content}
                  </pre>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
