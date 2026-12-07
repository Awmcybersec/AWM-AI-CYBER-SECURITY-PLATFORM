'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
  Wrench,
  XCircle,
} from 'lucide-react';
import { apiFetch, severityLabelClass, statusColorClass } from '../awm-api';
import type {
  ApprovalRecord,
  AssetRecord,
  EngineId,
  EvidenceRecord,
  FindingRecord,
  FindingStatus,
  ScanJobRecord,
} from '@/lib/types';

export type StudioMode = 'professional' | 'learning';

export interface LearningGuideContent {
  whatIsTested: string;
  whyItMatters: string;
  engineMechanism: string;
  interpretingResults: string;
  remediationFocus: string;
}

export interface EngineTelemetryState {
  assets: AssetRecord[];
  approvals: ApprovalRecord[];
  scans: ScanJobRecord[];
  findings: FindingRecord[];
  evidence: EvidenceRecord[];
  activeScan: ScanJobRecord | null;
  latestScan: ScanJobRecord | null;
  cancelling: boolean;
  refresh: () => Promise<void>;
  cancelActiveScan: () => Promise<void>;
  updateFindingStatus: (id: string, status: FindingStatus) => Promise<void>;
  requestOrApproveAccess: (assetId: string, scopeSummary: string) => Promise<{ ok: boolean; message: string }>;
}

export function useEngineTelemetry(engineId: EngineId, isBusy = false): EngineTelemetryState {
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [scans, setScans] = useState<ScanJobRecord[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [cancelling, setCancelling] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [assetsRes, approvalsRes, scansRes, findingsRes, evidenceRes] = await Promise.all([
        apiFetch<{ assets: AssetRecord[] }>('/api/assets').catch(() => ({ assets: [] })),
        apiFetch<{ approvals: ApprovalRecord[] }>('/api/approvals').catch(() => ({ approvals: [] })),
        apiFetch<{ scans: ScanJobRecord[] }>(`/api/scans?engine_id=${encodeURIComponent(engineId)}`).catch(() => ({
          scans: [],
        })),
        apiFetch<{ findings: FindingRecord[] }>(`/api/findings?engine_id=${encodeURIComponent(engineId)}`).catch(
          () => ({ findings: [] })
        ),
        apiFetch<{ evidence: EvidenceRecord[] }>(`/api/evidence?engine_id=${encodeURIComponent(engineId)}`).catch(
          () => ({ evidence: [] })
        ),
      ]);
      setAssets(assetsRes.assets || []);
      setApprovals(approvalsRes.approvals || []);
      setScans(scansRes.scans || []);
      setFindings(findingsRes.findings || []);
      setEvidence(evidenceRes.evidence || []);
    } catch {
      // ignore transient polling failure
    }
  }, [engineId]);

  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<{ assets: AssetRecord[] }>('/api/assets').catch(() => ({ assets: [] })),
      apiFetch<{ approvals: ApprovalRecord[] }>('/api/approvals').catch(() => ({ approvals: [] })),
      apiFetch<{ scans: ScanJobRecord[] }>(`/api/scans?engine_id=${encodeURIComponent(engineId)}`).catch(() => ({
        scans: [],
      })),
      apiFetch<{ findings: FindingRecord[] }>(`/api/findings?engine_id=${encodeURIComponent(engineId)}`).catch(
        () => ({ findings: [] })
      ),
      apiFetch<{ evidence: EvidenceRecord[] }>(`/api/evidence?engine_id=${encodeURIComponent(engineId)}`).catch(
        () => ({ evidence: [] })
      ),
    ])
      .then(([assetsRes, approvalsRes, scansRes, findingsRes, evidenceRes]) => {
        if (!active) return;
        setAssets(assetsRes.assets || []);
        setApprovals(approvalsRes.approvals || []);
        setScans(scansRes.scans || []);
        setFindings(findingsRes.findings || []);
        setEvidence(evidenceRes.evidence || []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [engineId]);

  useEffect(() => {
    if (!isBusy) return;
    const timer = setInterval(() => {
      apiFetch<{ scans: ScanJobRecord[] }>(`/api/scans?engine_id=${encodeURIComponent(engineId)}`)
        .then((res) => setScans(res.scans || []))
        .catch(() => {});
    }, 550);
    return () => clearInterval(timer);
  }, [isBusy, engineId]);

  const activeScan = useMemo(
    () => scans.find((s) => s.status === 'running' || s.status === 'queued') || null,
    [scans]
  );
  const latestScan = scans[0] || null;

  const cancelActiveScan = useCallback(async () => {
    if (!activeScan) return;
    setCancelling(true);
    try {
      await apiFetch(`/api/scans/${encodeURIComponent(activeScan.id)}/cancel`, { method: 'POST' });
      await refresh();
    } finally {
      setCancelling(false);
    }
  }, [activeScan, refresh]);

  const updateFindingStatus = useCallback(
    async (id: string, status: FindingStatus) => {
      await apiFetch('/api/findings', {
        method: 'PATCH',
        body: JSON.stringify({ id, status }),
      });
      await refresh();
    },
    [refresh]
  );

  const requestOrApproveAccess = useCallback(
    async (assetId: string, scopeSummary: string): Promise<{ ok: boolean; message: string }> => {
      try {
        const res = await apiFetch<{ approval?: ApprovalRecord }>('/api/approvals', {
          method: 'POST',
          body: JSON.stringify({
            asset_id: assetId,
            engine_id: engineId,
            scope_summary: scopeSummary,
            justification: `Authorized ${engineId} studio execution request`,
            auto_approve_if_authorized_lead: true,
          }),
        });
        await refresh();
        const st = res.approval?.status || 'pending';
        return {
          ok: true,
          message:
            st === 'approved'
              ? 'Human Approval granted for this authorized asset and engine.'
              : 'Human Approval request submitted (pending Lead Analyst / Admin approval in Security Operations).',
        };
      } catch (err) {
        return { ok: false, message: err instanceof Error ? err.message : 'Approval request failed' };
      }
    },
    [engineId, refresh]
  );

  return {
    assets,
    approvals,
    scans,
    findings,
    evidence,
    activeScan,
    latestScan,
    cancelling,
    refresh,
    cancelActiveScan,
    updateFindingStatus,
    requestOrApproveAccess,
  };
}

function matchTargetToAsset(target: string | undefined, assets: AssetRecord[]): AssetRecord | null {
  if (!target) return null;
  const trimmed = target.trim().toLowerCase();
  if (!trimmed) return null;
  let host = trimmed;
  try {
    if (trimmed.includes('://')) {
      host = new URL(trimmed.replace(/§[^§]*§/g, 'x').replace(/FUZZ/g, 'x').replace(/\{id\}/g, '1')).hostname.toLowerCase();
    } else {
      host = trimmed.split('/')[0].split(':')[0];
    }
  } catch {
    host = trimmed;
  }

  for (const a of assets) {
    if (a.authorization_status !== 'authorized') continue;
    const patterns = a.authorized_scope_patterns
      .split(/[\n,]/)
      .map((p) => p.trim().toLowerCase())
      .filter(Boolean);
    if (
      a.target_value.toLowerCase() === trimmed ||
      patterns.some((p) => trimmed.includes(p) || host === p || host.endsWith(`.${p}`))
    ) {
      return a;
    }
  }
  return assets.find((a) => a.authorization_status === 'authorized') || null;
}

export function StudioWorkspaceHeader({
  engineId,
  title,
  subtitle,
  mode,
  onModeChange,
  targetInput,
  requiresApproval = false,
  telemetry,
  learningGuide,
  capabilityBadge,
  rightToolbar,
}: {
  engineId: EngineId;
  title: string;
  subtitle: string;
  mode: StudioMode;
  onModeChange: (m: StudioMode) => void;
  targetInput?: string;
  requiresApproval?: boolean;
  telemetry: EngineTelemetryState;
  learningGuide: LearningGuideContent;
  capabilityBadge?: string;
  rightToolbar?: React.ReactNode;
}) {
  const [workflowExpanded, setWorkflowExpanded] = useState(false);
  const [approvalFeedback, setApprovalFeedback] = useState<string | null>(null);
  const [mountNow] = useState(() => Date.now());

  const matchedAsset = useMemo(
    () => matchTargetToAsset(targetInput, telemetry.assets),
    [targetInput, telemetry.assets]
  );

  const matchingApproval = useMemo(() => {
    if (!matchedAsset) return null;
    return (
      telemetry.approvals.find(
        (ap) =>
          ap.asset_id === matchedAsset.id &&
          ap.engine_id === engineId &&
          ap.status === 'approved' &&
          (!ap.expires_at || new Date(ap.expires_at).getTime() > mountNow)
      ) ||
      telemetry.approvals.find((ap) => ap.asset_id === matchedAsset.id && ap.engine_id === engineId) ||
      null
    );
  }, [matchedAsset, telemetry.approvals, engineId, mountNow]);

  const latest = telemetry.latestScan;
  const active = telemetry.activeScan;

  const workflowStages = useMemo(() => {
    const hasTarget = Boolean(targetInput?.trim());
    const scopeAuthorized = matchedAsset?.authorization_status === 'authorized';
    const approvalOk = !requiresApproval || matchingApproval?.status === 'approved';
    const scanRunning = Boolean(active);
    const scanCompleted = latest?.status === 'completed';
    const scanFailed = latest?.status === 'failed' || latest?.status === 'cancelled';
    const hasEvidence = latest ? telemetry.evidence.some((e) => e.scan_id === latest.id) : telemetry.evidence.length > 0;
    const hasFindings = latest ? telemetry.findings.some((f) => f.scan_id === latest.id) : telemetry.findings.length > 0;

    return [
      {
        step: '01',
        label: 'Target Selection',
        status: hasTarget ? 'done' : 'idle',
        detail: targetInput?.trim() ? targetInput.trim().slice(0, 48) : 'Awaiting target',
      },
      {
        step: '02',
        label: 'Scope Validation',
        status: scopeAuthorized ? 'done' : 'warn',
        detail: matchedAsset ? `${matchedAsset.name} (${matchedAsset.authorization_status})` : 'No matching asset',
      },
      {
        step: '03',
        label: 'Configuration',
        status: hasTarget ? 'done' : 'idle',
        detail: latest?.mode ? `${latest.mode.toUpperCase()} profile` : 'Engine parameters ready',
      },
      {
        step: '04',
        label: 'Human Approval',
        status: !requiresApproval ? 'skip' : approvalOk ? 'done' : 'warn',
        detail: !requiresApproval
          ? 'Passive / Local (Not Required)'
          : matchingApproval
            ? `${matchingApproval.status.toUpperCase()} (${matchingApproval.approved_by || matchingApproval.requested_by})`
            : 'Required before active probe',
      },
      {
        step: '05',
        label: 'Engine Init',
        status: latest ? 'done' : 'idle',
        detail: latest?.started_at ? new Date(latest.started_at).toLocaleTimeString() : 'Standby',
      },
      {
        step: '06',
        label: 'Live Execution',
        status: scanRunning ? 'running' : scanCompleted ? 'done' : scanFailed ? 'error' : 'idle',
        detail: scanRunning
          ? `${Math.round(active?.progress ?? 0)}% executing`
          : latest
            ? `${latest.status.toUpperCase()} (${Math.round(latest.progress)}%)`
            : 'Not executed yet',
      },
      {
        step: '07',
        label: 'Processing',
        status: scanCompleted ? 'done' : scanRunning ? 'running' : scanFailed ? 'error' : 'idle',
        detail: latest?.error_message ? latest.error_message : scanCompleted ? 'Deterministic checks complete' : 'Pending',
      },
      {
        step: '08',
        label: 'Evidence',
        status: hasEvidence ? 'done' : scanCompleted ? 'done' : 'idle',
        detail: `${telemetry.evidence.length} record(s)`,
      },
      {
        step: '09',
        label: 'Findings',
        status: hasFindings ? 'done' : scanCompleted ? 'done' : 'idle',
        detail: `${telemetry.findings.length} persisted`,
      },
      {
        step: '10',
        label: 'Reporting',
        status: scanCompleted ? 'done' : 'idle',
        detail: scanCompleted ? 'Ready in Reports / Export' : 'Awaiting scan completion',
      },
    ];
  }, [targetInput, matchedAsset, requiresApproval, matchingApproval, active, latest, telemetry.evidence, telemetry.findings]);

  return (
    <div className="space-y-3">
      {/* Top Studio Command Toolbar */}
      <div className="bg-[#0c1322] border border-slate-800/90 rounded-lg px-4 py-3 space-y-2.5">
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-mono text-[11px] font-semibold text-sky-400 uppercase tracking-wider">
                AWM // {engineId.toUpperCase()}
              </span>
              <span className="text-slate-700">/</span>
              <h1 className="text-base font-semibold text-white tracking-tight truncate">{title}</h1>
              {capabilityBadge && (
                <span className="text-[11px] font-mono text-amber-300/90 border border-amber-500/30 bg-amber-950/30 px-2 py-0.5 rounded">
                  {capabilityBadge}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {rightToolbar}

            {active && (
              <button
                onClick={telemetry.cancelActiveScan}
                disabled={telemetry.cancelling}
                className="px-2.5 py-1.5 text-xs font-medium bg-rose-700 hover:bg-rose-600 text-white rounded flex items-center gap-1.5"
              >
                <Square className="w-3 h-3 fill-current" />
                <span>{telemetry.cancelling ? 'Stopping...' : `Cancel (${Math.round(active.progress)}%)`}</span>
              </button>
            )}

            <button
              onClick={() => setWorkflowExpanded((v) => !v)}
              className="px-2.5 py-1.5 text-xs font-medium bg-[#070b14] hover:bg-[#111a2e] border border-slate-700/80 text-slate-300 rounded flex items-center gap-1.5"
            >
              <Activity className={`w-3.5 h-3.5 ${active ? 'text-amber-400' : 'text-sky-400'}`} />
              <span>Workflow</span>
              {workflowExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>

            <div className="inline-flex bg-[#070b14] border border-slate-800 rounded p-0.5">
              <button
                onClick={() => onModeChange('professional')}
                className={`px-2.5 py-1 text-xs font-medium rounded flex items-center gap-1.5 transition-colors ${
                  mode === 'professional' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Wrench className="w-3 h-3" />
                <span>Professional</span>
              </button>
              <button
                onClick={() => onModeChange('learning')}
                className={`px-2.5 py-1 text-xs font-medium rounded flex items-center gap-1.5 transition-colors ${
                  mode === 'learning' ? 'bg-cyan-700 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <BookOpen className="w-3 h-3" />
                <span>Learning</span>
              </button>
            </div>
          </div>
        </div>

        {/* Scope & Approval Pre-Flight Strip */}
        <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
          <div className="flex flex-wrap items-center gap-4 text-slate-400">
            <span className="flex items-center gap-1.5">
              {matchedAsset?.authorization_status === 'authorized' ? (
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
              )}
              <span>
                Scope:{' '}
                <strong className={matchedAsset ? 'text-slate-200' : 'text-amber-300'}>
                  {matchedAsset ? `${matchedAsset.name} [${matchedAsset.environment}]` : 'Unmatched / Check Asset Registry'}
                </strong>
              </span>
            </span>

            {requiresApproval && (
              <span className="flex items-center gap-1.5">
                <Lock className={`w-3.5 h-3.5 ${matchingApproval?.status === 'approved' ? 'text-emerald-400' : 'text-amber-400'}`} />
                <span>
                  Human Approval:{' '}
                  <strong
                    className={
                      matchingApproval?.status === 'approved'
                        ? 'text-emerald-400'
                        : matchingApproval?.status === 'pending'
                          ? 'text-amber-300'
                          : 'text-rose-400'
                    }
                  >
                    {matchingApproval ? matchingApproval.status.toUpperCase() : 'NOT GRANTED'}
                  </strong>
                </span>
                {matchedAsset && matchingApproval?.status !== 'approved' && (
                  <button
                    onClick={async () => {
                      const res = await telemetry.requestOrApproveAccess(
                        matchedAsset.id,
                        targetInput || matchedAsset.target_value
                      );
                      setApprovalFeedback(res.message);
                    }}
                    className="ml-1 px-2 py-0.5 bg-[#111a2e] hover:bg-sky-700 border border-sky-500/40 text-sky-300 rounded text-[10px]"
                  >
                    Request / Grant Approval
                  </button>
                )}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 text-slate-400 tabular-nums">
            <span>Scans: {telemetry.scans.length}</span>
            <span>·</span>
            <span>Evidence: {telemetry.evidence.length}</span>
            <span>·</span>
            <span>Findings: {telemetry.findings.length}</span>
            {latest && (
              <>
                <span>·</span>
                <span className={statusColorClass(latest.status)}>
                  Last: {latest.status.toUpperCase()} ({Math.round(latest.progress)}%)
                </span>
              </>
            )}
          </div>
        </div>

        {approvalFeedback && (
          <div className="px-3 py-1.5 bg-[#070b14] border border-sky-500/40 rounded text-[11px] text-sky-300">
            {approvalFeedback}
          </div>
        )}
      </div>

      {/* Live 10-Stage Technical Workflow Strip */}
      {workflowExpanded && (
        <div className="bg-[#090f1d] border border-slate-800 rounded-lg p-3 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <div className="flex items-center gap-2 font-medium text-slate-200">
              <Terminal className="w-3.5 h-3.5 text-sky-400" />
              <span>Live Technical Execution Workflow (Backend-Verified State)</span>
            </div>
            {latest && (
              <span className="font-mono text-[11px] text-slate-400">
                Scan ID: {latest.id.slice(0, 8)}… · Started by {latest.started_by}
              </span>
            )}
          </div>
          <div className="grid grid-cols-2 md:grid-cols-5 xl:grid-cols-10 gap-1.5">
            {workflowStages.map((s) => (
              <div
                key={s.step}
                className={`p-2 rounded border text-[11px] ${
                  s.status === 'done'
                    ? 'bg-[#0c1322] border-emerald-500/30'
                    : s.status === 'running'
                      ? 'bg-sky-950/30 border-sky-500/50'
                      : s.status === 'warn'
                        ? 'bg-amber-950/20 border-amber-500/30'
                        : s.status === 'error'
                          ? 'bg-rose-950/30 border-rose-500/40'
                          : 'bg-[#070b14] border-slate-800/80'
                }`}
              >
                <div className="flex items-center justify-between font-mono text-[10px] text-slate-500 mb-0.5">
                  <span>{s.step}</span>
                  {s.status === 'done' && <CheckCircle2 className="w-3 h-3 text-emerald-400" />}
                  {s.status === 'running' && <Clock className="w-3 h-3 text-sky-400" />}
                  {s.status === 'error' && <XCircle className="w-3 h-3 text-rose-400" />}
                </div>
                <div className="font-medium text-slate-200 truncate">{s.label}</div>
                <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5" title={s.detail}>
                  {s.detail}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Contextual Learning Mode Guide */}
      {mode === 'learning' && (
        <div className="bg-[#091324] border border-cyan-500/30 rounded-lg p-4 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3 text-xs">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400 mb-1">1. What Is Tested</div>
            <p className="text-slate-300 leading-relaxed">{learningGuide.whatIsTested}</p>
          </div>
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400 mb-1">2. Why It Matters</div>
            <p className="text-slate-300 leading-relaxed">{learningGuide.whyItMatters}</p>
          </div>
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400 mb-1">3. Engine Mechanics</div>
            <p className="text-slate-300 leading-relaxed">{learningGuide.engineMechanism}</p>
          </div>
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400 mb-1">4. Reading Output</div>
            <p className="text-slate-300 leading-relaxed">{learningGuide.interpretingResults}</p>
          </div>
          <div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400 mb-1">5. Remediation Focus</div>
            <p className="text-slate-300 leading-relaxed">{learningGuide.remediationFocus}</p>
          </div>
        </div>
      )}
    </div>
  );
}

export function StudioFindingsPane({
  telemetry,
  title = 'Persisted Engine Findings & Triage',
}: {
  telemetry: EngineTelemetryState;
  title?: string;
}) {
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [selected, setSelected] = useState<FindingRecord | null>(null);

  const filtered = useMemo(
    () =>
      telemetry.findings.filter((f) => (sevFilter === 'all' ? true : f.severity === sevFilter)),
    [telemetry.findings, sevFilter]
  );

  const active = selected || filtered[0] || null;

  return (
    <div className="bg-[#0c1322] border border-slate-800/90 rounded-lg overflow-hidden">
      <div className="px-4 py-2.5 bg-[#090f1d] border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs font-semibold text-white">
          {title} <span className="font-mono text-slate-400">({filtered.length})</span>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="px-2 py-1 text-xs bg-[#070b14] border border-slate-700 rounded text-slate-200"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="p-6 text-xs text-slate-500 text-center">
          No persisted findings for this studio yet. Execute an authorized scan above to generate findings and evidence.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12">
          <div className="lg:col-span-7 border-b lg:border-b-0 lg:border-r border-slate-800/80 max-h-72 overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#070b14] text-slate-400 sticky top-0 font-mono text-[11px]">
                <tr>
                  <th className="p-2.5">Severity</th>
                  <th className="p-2.5">Title</th>
                  <th className="p-2.5">Confidence</th>
                  <th className="p-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filtered.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelected(f)}
                    className={`cursor-pointer hover:bg-[#111a2e] ${
                      active?.id === f.id ? 'bg-[#111a2e]' : ''
                    }`}
                  >
                    <td className="p-2.5">
                      <span className={`px-1.5 py-0.5 border rounded font-mono text-[10px] uppercase ${severityLabelClass(f.severity)}`}>
                        {f.severity}
                      </span>
                    </td>
                    <td className="p-2.5 text-slate-200 font-medium truncate max-w-[260px]">{f.title}</td>
                    <td className="p-2.5 font-mono text-slate-400">{f.confidence}</td>
                    <td className="p-2.5 font-mono text-slate-300">{f.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="lg:col-span-5 p-4 bg-[#070b14] space-y-3 text-xs max-h-72 overflow-y-auto">
            {active && (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="font-semibold text-white">{active.title}</div>
                  <select
                    value={active.status}
                    onChange={(e) => telemetry.updateFindingStatus(active.id, e.target.value as FindingStatus)}
                    className="px-2 py-1 text-[11px] font-mono bg-[#0c1322] border border-slate-700 rounded text-slate-200"
                  >
                    <option value="open">open</option>
                    <option value="in_review">in_review</option>
                    <option value="verified">verified</option>
                    <option value="false_positive">false_positive</option>
                    <option value="remediated">remediated</option>
                  </select>
                </div>
                <div className="font-mono text-[11px] text-sky-400 break-all">
                  Component: {active.affected_component}
                </div>
                <div className="text-[11px] text-slate-400">
                  Method: <span className="text-slate-200">{active.detection_method}</span>
                </div>
                <div>
                  <div className="text-[11px] font-medium text-slate-400 mb-0.5">Verification</div>
                  <div className="text-slate-300 font-mono text-[11px] bg-[#0c1322] p-2 rounded border border-slate-800/80">
                    {active.verification_instructions}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium text-slate-400 mb-0.5">Remediation Guidance</div>
                  <div className="text-slate-300 text-[11px] leading-relaxed">{active.remediation_guidance}</div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
