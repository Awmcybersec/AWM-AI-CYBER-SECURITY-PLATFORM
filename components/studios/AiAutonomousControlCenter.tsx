'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  Play,
  Pause,
  Square,
  RotateCcw,
  CheckCircle2,
  XCircle,
  ShieldAlert,
  Wrench,
  RefreshCw,
  FileCode2,
  Layers,
  Activity,
} from 'lucide-react';
import { apiFetch, severityLabelClass, statusColorClass } from '../awm-api';
import type {
  AiAgentDefinition,
  AiAgentTaskRecord,
  AiAssessmentRecord,
  AssetRecord,
  CapabilityMatrixEntry,
  DiscoveredAssetRecord,
  EngagementRecord,
  ExecutionMode,
  FindingRecord,
  RemediationProposalRecord,
} from '@/lib/types';

interface AutonomousBundle {
  agents: AiAgentDefinition[];
  capabilityMatrix: CapabilityMatrixEntry[];
  assessments: AiAssessmentRecord[];
  selectedAssessmentId: string | null;
  tasks: AiAgentTaskRecord[];
  findings: Array<FindingRecord & { evidence_excerpt?: string }>;
  proposals: Array<
    RemediationProposalRecord & {
      finding_title?: string;
      finding_severity?: string;
      finding_engine?: string;
    }
  >;
  discoveredAssets: DiscoveredAssetRecord[];
}

const STAGES: Array<{ id: string; label: string }> = [
  { id: 'target_registration', label: '1. Target Scope' },
  { id: 'reconnaissance', label: '2. Recon' },
  { id: 'asset_discovery', label: '3. Discovery' },
  { id: 'attack_surface_analysis', label: '4. Attack Surface' },
  { id: 'security_testing', label: '5. Security Testing' },
  { id: 'vulnerability_investigation', label: '6. Investigation' },
  { id: 'ai_validation', label: '7. AI Validation' },
  { id: 'remediation', label: '8. Remediation' },
  { id: 'retesting', label: '9. Retesting' },
  { id: 'completed', label: '10. Reporting' },
];

function tierBadgeClass(tier?: string): string {
  switch (tier) {
    case 'confirmed':
      return 'bg-rose-950/60 text-rose-300 border-rose-500/40';
    case 'probable':
      return 'bg-orange-950/60 text-orange-300 border-orange-500/40';
    case 'potential':
      return 'bg-amber-950/60 text-amber-300 border-amber-500/40';
    case 'informational':
      return 'bg-sky-950/60 text-sky-300 border-sky-500/40';
    case 'false_positive':
      return 'bg-slate-800 text-slate-400 border-slate-700';
    default:
      return 'bg-slate-900 text-slate-300 border-slate-700';
  }
}

function capabilityBadgeClass(status: CapabilityMatrixEntry['status']): string {
  switch (status) {
    case 'IMPLEMENTED':
      return 'bg-emerald-950/50 text-emerald-300 border-emerald-500/40';
    case 'PARTIALLY IMPLEMENTED':
      return 'bg-amber-950/50 text-amber-300 border-amber-500/40';
    case 'BLOCKED':
    case 'FAILED':
      return 'bg-rose-950/50 text-rose-300 border-rose-500/40';
    default:
      return 'bg-slate-900 text-slate-300 border-slate-700';
  }
}

export default function AiAutonomousControlCenter() {
  const [bundle, setBundle] = useState<AutonomousBundle | null>(null);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [engagements, setEngagements] = useState<EngagementRecord[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('engagement-local-lab');
  const [executionMode, setExecutionMode] = useState<ExecutionMode>('autonomous_ai');
  const [targetOverride, setTargetOverride] = useState('');
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>('');
  const [activeTab, setActiveTab] = useState<'tasks' | 'agents' | 'findings' | 'remediation' | 'matrix'>('tasks');
  const [showStaticInputs, setShowStaticInputs] = useState(false);
  const [sastSnippet, setSastSnippet] = useState('');
  const [dockerfileSnippet, setDockerfileSnippet] = useState('');
  const [assigneeInputs, setAssigneeInputs] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (aid?: string) => {
    const qs = aid ? `?assessmentId=${encodeURIComponent(aid)}` : '';
    const [bRes, aRes, eRes] = await Promise.all([
      apiFetch<AutonomousBundle>(`/api/ai/autonomous${qs}`),
      apiFetch<{ assets: AssetRecord[] }>('/api/assets'),
      apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements'),
    ]);
    setBundle(bRes);
    setAssets(aRes.assets);
    setEngagements(eRes.engagements);
    setSelectedAssetId((prev) => prev || aRes.assets[0]?.id || '');
    if (bRes.selectedAssessmentId && !aid) {
      setSelectedAssessmentId(bRes.selectedAssessmentId);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const qs = selectedAssessmentId ? `?assessmentId=${encodeURIComponent(selectedAssessmentId)}` : '';
    Promise.all([
      apiFetch<AutonomousBundle>(`/api/ai/autonomous${qs}`),
      apiFetch<{ assets: AssetRecord[] }>('/api/assets'),
      apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements'),
    ])
      .then(([bRes, aRes, eRes]) => {
        if (!active) return;
        setBundle(bRes);
        setAssets(aRes.assets);
        setEngagements(eRes.engagements);
        setSelectedAssetId((prev) => prev || aRes.assets[0]?.id || '');
        if (bRes.selectedAssessmentId && !selectedAssessmentId) {
          setSelectedAssessmentId(bRes.selectedAssessmentId);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load AI Control Center');
      });
    return () => {
      active = false;
    };
  }, [selectedAssessmentId]);

  const launchAssessment = async (autoRun: boolean) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ assessment: AiAssessmentRecord; note?: string }>('/api/ai/autonomous', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create',
          assetId: selectedAssetId,
          engagementId: selectedEngagementId,
          targetUrl: targetOverride.trim() || undefined,
          executionMode,
          autoRun,
          sourceFiles: sastSnippet.trim()
            ? [{ path: 'submitted/sample.js', content: sastSnippet }]
            : undefined,
          dockerfileContent: dockerfileSnippet.trim() || undefined,
        }),
      });
      setSelectedAssessmentId(res.assessment.id);
      setNotice(res.note || `Assessment ${res.assessment.id} initialized.`);
      await load(res.assessment.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start autonomous assessment');
    } finally {
      setBusy(false);
    }
  };

  const control = async (
    action:
      | 'run'
      | 'pause'
      | 'resume'
      | 'stop'
      | 'approve_task'
      | 'reject_task'
      | 'assign_task'
      | 'investigate_validate'
      | 'complete',
    extra?: { taskId?: string; assignee?: string }
  ) => {
    if (!currentAssessment) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ note: string }>('/api/ai/autonomous', {
        method: 'POST',
        body: JSON.stringify({
          action,
          assessmentId: currentAssessment.id,
          ...extra,
        }),
      });
      setNotice(res.note);
      await load(currentAssessment.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Action ${action} failed`);
    } finally {
      setBusy(false);
    }
  };

  const generateRemediation = async (findingId: string) => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/ai/remediation', {
        method: 'POST',
        body: JSON.stringify({
          action: 'generate',
          findingId,
          assessmentId: currentAssessment?.id ?? null,
        }),
      });
      setNotice('Remediation diff & configuration fix proposal generated (requires human approval).');
      setActiveTab('remediation');
      await load(currentAssessment?.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to propose remediation');
    } finally {
      setBusy(false);
    }
  };

  const decideProposal = async (proposalId: string, action: 'approve' | 'reject') => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/ai/remediation', {
        method: 'POST',
        body: JSON.stringify({ action, proposalId }),
      });
      setNotice(`Remediation proposal ${action === 'approve' ? 'approved' : 'rejected'}.`);
      await load(currentAssessment?.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Remediation approval failed');
    } finally {
      setBusy(false);
    }
  };

  const retestProposal = async (proposalId: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ proposal: RemediationProposalRecord }>('/api/ai/remediation', {
        method: 'POST',
        body: JSON.stringify({ action: 'retest', proposalId }),
      });
      setNotice(`Retest complete: ${res.proposal.retest_status.toUpperCase()} — ${res.proposal.retest_notes}`);
      await load(currentAssessment?.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Retest failed');
    } finally {
      setBusy(false);
    }
  };

  const currentAssessment =
    bundle?.assessments.find((a) => a.id === selectedAssessmentId) || bundle?.assessments[0] || null;
  const planObj = currentAssessment
    ? (JSON.parse(currentAssessment.plan_json || '{}') as {
        rationale?: string;
        aiProviderUsed?: string;
        fallbackNote?: string | null;
      })
    : {};
  const limitations = currentAssessment
    ? (JSON.parse(currentAssessment.limitations_json || '[]') as string[])
    : [];

  return (
    <div className="space-y-6">
      {/* Control Center Header & Launch Panel */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold text-white flex items-center gap-2">
              <Bot className="w-5 h-5 text-sky-400" />
              <span>AWM AI BUG HUNTER — Autonomous AI Control Center</span>
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Engine-First, AI-Driven, Human-Governed (~70% automated eligible assessment lifecycle across 20 specialized AI agents).
              Native System A engines execute all real scanning; external LLMs remain optional.
            </p>
          </div>
          <button
            onClick={() => load(selectedAssessmentId || undefined)}
            className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-xs text-slate-200 rounded-lg flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh State
          </button>
        </div>

        {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>}
        {notice && <div className="p-3 rounded-lg bg-sky-950/40 border border-sky-500/40 text-xs text-sky-300">{notice}</div>}

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Authorized Target Asset</label>
            <select
              value={selectedAssetId}
              onChange={(e) => setSelectedAssetId(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            >
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.type} · {a.authorization_status})
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Engagement Workspace</label>
            <select
              value={selectedEngagementId}
              onChange={(e) => setSelectedEngagementId(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            >
              {engagements.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name} ({e.status})
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Execution Mode</label>
            <select
              value={executionMode}
              onChange={(e) => setExecutionMode(e.target.value as ExecutionMode)}
              className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            >
              <option value="autonomous_ai">Mode 1: Autonomous AI (~70% Auto)</option>
              <option value="human_supervised_ai">Mode 2: Human Supervised AI (Approval Gates)</option>
              <option value="human_manual">Mode 3: Human Manual Operator</option>
            </select>
          </div>
          <div className="md:col-span-3 flex gap-2">
            <button
              onClick={() => launchAssessment(true)}
              disabled={busy || !selectedAssetId}
              className="flex-1 py-2 px-3 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Start &amp; Run AI
            </button>
            <button
              onClick={() => launchAssessment(false)}
              disabled={busy || !selectedAssetId}
              className="py-2 px-3 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg"
            >
              Plan Only
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
          <div className="md:col-span-8">
            <input
              value={targetOverride}
              onChange={(e) => setTargetOverride(e.target.value)}
              placeholder="Optional target URL/path override within authorized scope (leave blank to use registered asset target)"
              className="w-full px-3 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-300"
            />
          </div>
          <div className="md:col-span-4 text-right">
            <button
              type="button"
              onClick={() => setShowStaticInputs((v) => !v)}
              className="text-xs text-sky-400 hover:text-sky-300 inline-flex items-center gap-1"
            >
              <FileCode2 className="w-3.5 h-3.5" />
              {showStaticInputs ? 'Hide Source/Container Artifacts' : 'Attach Source/Dockerfile for Static Agents'}
            </button>
          </div>
        </div>

        {showStaticInputs && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-slate-800/80">
            <textarea
              rows={4}
              value={sastSnippet}
              onChange={(e) => setSastSnippet(e.target.value)}
              placeholder="Optional JavaScript/TS snippet for AI Source Code Analysis Agent (e.g. eval(req.query.q))"
              className="p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            />
            <textarea
              rows={4}
              value={dockerfileSnippet}
              onChange={(e) => setDockerfileSnippet(e.target.value)}
              placeholder="Optional Dockerfile content for AI Container Security Agent"
              className="p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            />
          </div>
        )}
      </div>

      {/* Active Assessment Lifecycle Bar */}
      {currentAssessment && (
        <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={currentAssessment.id}
                  onChange={(e) => setSelectedAssessmentId(e.target.value)}
                  className="px-2.5 py-1 text-xs font-mono bg-[#070b14] border border-slate-700 rounded text-white"
                >
                  {(bundle?.assessments || []).map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.target_url} · {a.execution_mode} ({a.status})
                    </option>
                  ))}
                </select>
                <span className={`px-2 py-0.5 rounded border text-[11px] font-mono uppercase ${statusColorClass(currentAssessment.status)}`}>
                  {currentAssessment.status}
                </span>
                <span className="px-2 py-0.5 rounded bg-sky-950/50 border border-sky-500/30 text-[11px] font-mono text-sky-300">
                  Automation Target: {currentAssessment.automation_ratio_pct}%
                </span>
              </div>
              <div className="text-[11px] text-slate-400 font-mono">
                Planner: {planObj.aiProviderUsed || 'Deterministic Offline'} · Discovered Assets: {bundle?.discoveredAssets.length || 0} · Findings: {bundle?.findings.length || 0}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <button
                onClick={() => control('run')}
                disabled={busy || currentAssessment.status === 'stopped'}
                className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded-lg flex items-center gap-1"
              >
                <Play className="w-3.5 h-3.5" /> Execute Queue
              </button>
              <button
                onClick={() => control(currentAssessment.status === 'paused' ? 'resume' : 'pause')}
                disabled={busy || currentAssessment.status === 'stopped' || currentAssessment.status === 'completed'}
                className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-amber-300 rounded-lg flex items-center gap-1"
              >
                {currentAssessment.status === 'paused' ? <RotateCcw className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
                {currentAssessment.status === 'paused' ? 'Resume' : 'Pause'}
              </button>
              <button
                onClick={() => control('stop')}
                disabled={busy || currentAssessment.status === 'stopped'}
                className="px-3 py-1.5 bg-rose-950/50 hover:bg-rose-900/50 border border-rose-500/40 text-rose-300 rounded-lg flex items-center gap-1"
              >
                <Square className="w-3.5 h-3.5" /> Emergency Stop
              </button>
              <button
                onClick={() => control('investigate_validate')}
                disabled={busy}
                className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-emerald-300 rounded-lg flex items-center gap-1"
              >
                <ShieldAlert className="w-3.5 h-3.5" /> Run AI Validation
              </button>
            </div>
          </div>

          {/* 10-stage workflow strip */}
          <div className="grid grid-cols-2 sm:grid-cols-5 lg:grid-cols-10 gap-1.5 text-[11px] font-mono">
            {STAGES.map((st) => {
              const active = currentAssessment.current_stage === st.id;
              return (
                <div
                  key={st.id}
                  className={`px-2 py-1.5 rounded border text-center truncate ${
                    active
                      ? 'bg-sky-600/25 border-sky-500 text-sky-200 font-semibold'
                      : 'bg-[#070b14] border-slate-800 text-slate-400'
                  }`}
                >
                  {st.label}
                </div>
              );
            })}
          </div>

          {planObj.rationale && (
            <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-300">
              <span className="text-sky-400 font-semibold">Attack Surface Plan: </span>
              {planObj.rationale}
            </div>
          )}

          {limitations.length > 0 && (
            <div className="p-3 bg-amber-950/20 border border-amber-500/30 rounded-lg text-xs text-amber-200/90 space-y-1">
              <div className="font-semibold">Recorded Runtime &amp; Scope Limitations</div>
              {limitations.map((lim, i) => (
                <div key={i} className="font-mono text-[11px]">• {lim}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Workspace Tabs */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3 text-xs">
          {[
            { id: 'tasks', label: `Agent Queue & Approvals (${bundle?.tasks.length || 0})` },
            { id: 'agents', label: `20 Specialized AI Agents (${bundle?.agents.length || 20})` },
            { id: 'findings', label: `Validation & Evidence Triage (${bundle?.findings.length || 0})` },
            { id: 'remediation', label: `Remediation Diffs & Retesting (${bundle?.proposals.length || 0})` },
            { id: 'matrix', label: `Capability Matrix (${bundle?.capabilityMatrix.length || 0})` },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setActiveTab(t.id as typeof activeTab)}
              className={`px-3 py-1.5 rounded-lg font-medium border ${
                activeTab === t.id
                  ? 'bg-sky-600/20 border-sky-500/50 text-sky-300'
                  : 'bg-[#070b14] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {activeTab === 'tasks' && (
          <div className="space-y-3">
            {!bundle || bundle.tasks.length === 0 ? (
              <p className="text-xs text-slate-500 py-8 text-center">
                Launch an assessment above to inspect autonomous agent tasks, approval gates, and real System A engine runs.
              </p>
            ) : (
              bundle.tasks.map((task) => {
                const evIds = JSON.parse(task.evidence_ids_json || '[]') as string[];
                return (
                  <div key={task.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-semibold text-white">{task.agent_name}</span>
                        <span className="text-slate-500 mx-2">·</span>
                        <span className="text-slate-300">{task.task_title}</span>
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[11px]">
                        {task.engine_id && <span className="px-2 py-0.5 bg-[#0c1322] border border-slate-700 rounded text-sky-300">{task.engine_id}</span>}
                        <span className={`px-2 py-0.5 border rounded uppercase ${statusColorClass(task.status)}`}>{task.status}</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                      <div>
                        Stage: {task.stage} · Scan ID: {task.scan_id || '—'} · Evidence Items: {evIds.length}
                        {task.assigned_operator && ` · Assigned: ${task.assigned_operator}`}
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {task.status === 'awaiting_approval' && (
                          <>
                            <button
                              onClick={() => control('approve_task', { taskId: task.id })}
                              disabled={busy}
                              className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded flex items-center gap-1"
                            >
                              <CheckCircle2 className="w-3 h-3" /> Approve
                            </button>
                            <button
                              onClick={() => control('reject_task', { taskId: task.id })}
                              disabled={busy}
                              className="px-2.5 py-1 bg-rose-900/60 hover:bg-rose-800 text-rose-200 rounded flex items-center gap-1"
                            >
                              <XCircle className="w-3 h-3" /> Reject
                            </button>
                          </>
                        )}
                        <input
                          value={assigneeInputs[task.id] || ''}
                          onChange={(e) => setAssigneeInputs((prev) => ({ ...prev, [task.id]: e.target.value }))}
                          placeholder="Assign operator email"
                          className="px-2 py-1 bg-[#0c1322] border border-slate-700 rounded text-slate-200 w-40"
                        />
                        <button
                          onClick={() =>
                            control('assign_task', {
                              taskId: task.id,
                              assignee: assigneeInputs[task.id] || 'lead@awm-security.local',
                            })
                          }
                          disabled={busy}
                          className="px-2 py-1 bg-[#111a2e] border border-slate-700 text-slate-300 rounded"
                        >
                          Assign
                        </button>
                      </div>
                    </div>

                    {task.error_message && (
                      <div className="text-rose-300 font-mono text-[11px]">{task.error_message}</div>
                    )}
                    {task.output_json && task.output_json !== '{}' && (
                      <pre className="p-2.5 bg-[#0c1322] border border-slate-800 rounded text-[11px] font-mono text-slate-300 overflow-x-auto">
                        {task.output_json}
                      </pre>
                    )}
                  </div>
                );
              })
            )}
          </div>
        )}

        {activeTab === 'agents' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {(bundle?.agents || []).map((ag) => (
              <div key={ag.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-semibold text-white">
                    {ag.order}. {ag.name}
                  </div>
                  <span className="px-2 py-0.5 rounded bg-[#0c1322] border border-slate-700 font-mono text-[10px] text-sky-300">
                    {ag.stage}
                  </span>
                </div>
                <p className="text-slate-300 leading-relaxed">{ag.role}</p>
                <div className="text-[11px] font-mono text-slate-400">
                  Native Engines: {ag.nativeEngines.join(', ')}
                </div>
                <div className="text-[11px] text-slate-400">Permissions: {ag.requiredPermissions}</div>
                <div className="text-[11px] text-emerald-300/90">Evidence Rule: {ag.evidenceRequirements}</div>
                <div className="text-[11px] text-amber-300/80">Limits: {ag.resourceLimits}</div>
              </div>
            ))}
          </div>
        )}

        {activeTab === 'findings' && (
          <div className="space-y-3">
            {!bundle || bundle.findings.length === 0 ? (
              <p className="text-xs text-slate-500 py-8 text-center">
                No findings recorded yet. Execute an assessment to verify findings with traceable evidence.
              </p>
            ) : (
              bundle.findings.map((f) => (
                <div key={f.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-medium text-white">{f.title}</div>
                    <div className="flex items-center gap-2">
                      <span className={`px-2 py-0.5 border rounded text-[10px] uppercase ${tierBadgeClass(f.validation_tier)}`}>
                        Tier: {f.validation_tier || 'not_verified'}
                      </span>
                      <span className={`px-2 py-0.5 border rounded text-[10px] uppercase ${severityLabelClass(f.severity)}`}>
                        {f.severity}
                      </span>
                    </div>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    Engine: {f.engine_id} · Status: {f.status} · Evidence ID: {f.evidence_id || 'MISSING'} · Component: {f.affected_component}
                  </div>
                  {f.evidence_excerpt && (
                    <pre className="p-2.5 bg-[#0c1322] border border-slate-800 rounded font-mono text-[11px] text-sky-300 overflow-x-auto whitespace-pre-wrap">
                      {f.evidence_excerpt.slice(0, 400)}
                    </pre>
                  )}
                  <div>
                    <button
                      onClick={() => generateRemediation(f.id)}
                      disabled={busy}
                      className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded text-[11px] font-medium inline-flex items-center gap-1.5"
                    >
                      <Wrench className="w-3 h-3" /> Propose AI Remediation Diff
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === 'remediation' && (
          <div className="space-y-4">
            {!bundle || bundle.proposals.length === 0 ? (
              <p className="text-xs text-slate-500 py-8 text-center">
                Generate a remediation proposal from any finding in Validation &amp; Evidence Triage.
              </p>
            ) : (
              bundle.proposals.map((p) => (
                <div key={p.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-white">{p.title}</div>
                      <div className="text-[11px] text-slate-400 font-mono">
                        Finding: {p.finding_title || p.finding_id} · Proposed By: {p.proposed_by}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[11px]">
                      <span className={`px-2 py-0.5 border rounded uppercase ${statusColorClass(p.status)}`}>
                        Approval: {p.status}
                      </span>
                      <span className="px-2 py-0.5 border border-sky-500/40 bg-sky-950/40 text-sky-300 rounded uppercase">
                        Retest: {p.retest_status}
                      </span>
                    </div>
                  </div>
                  <p className="text-slate-300 whitespace-pre-wrap">{p.rationale}</p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <div className="text-[11px] text-rose-300 font-mono mb-1">Before (Vulnerable Pattern)</div>
                      <pre className="p-2.5 bg-[#0c1322] border border-rose-500/30 rounded font-mono text-[11px] text-rose-200 overflow-x-auto whitespace-pre-wrap">
                        {p.patch_before}
                      </pre>
                    </div>
                    <div>
                      <div className="text-[11px] text-emerald-300 font-mono mb-1">After (Proposed Patch)</div>
                      <pre className="p-2.5 bg-[#0c1322] border border-emerald-500/30 rounded font-mono text-[11px] text-emerald-200 overflow-x-auto whitespace-pre-wrap">
                        {p.patch_after}
                      </pre>
                    </div>
                  </div>
                  <div className="text-[11px] text-slate-300 bg-[#0c1322] border border-slate-800 rounded p-2.5">
                    <span className="text-sky-400 font-semibold">Configuration Hardening: </span>
                    {p.config_fix}
                  </div>
                  {p.retest_notes && (
                    <div className="text-[11px] font-mono text-amber-200 bg-amber-950/20 border border-amber-500/30 rounded p-2">
                      Retest Evidence ({p.retest_scan_id || 'N/A'}): {p.retest_notes}
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    {p.status === 'pending_approval' && (
                      <>
                        <button
                          onClick={() => decideProposal(p.id, 'approve')}
                          disabled={busy}
                          className="px-3 py-1.5 bg-emerald-700 hover:bg-emerald-600 text-white rounded flex items-center gap-1"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" /> Approve Remediation
                        </button>
                        <button
                          onClick={() => decideProposal(p.id, 'reject')}
                          disabled={busy}
                          className="px-3 py-1.5 bg-rose-900/60 hover:bg-rose-800 text-rose-200 rounded flex items-center gap-1"
                        >
                          <XCircle className="w-3.5 h-3.5" /> Reject
                        </button>
                      </>
                    )}
                    {p.status === 'approved' && (
                      <button
                        onClick={() => retestProposal(p.id)}
                        disabled={busy}
                        className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded flex items-center gap-1.5"
                      >
                        <Activity className="w-3.5 h-3.5" /> Run Native Retest Verification
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === 'matrix' && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Capability Group</th>
                  <th className="py-2 pr-4">Implemented Tools &amp; Engines</th>
                  <th className="py-2 pr-4">Honest Status</th>
                  <th className="py-2">Verified Scope &amp; Limitations</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {(bundle?.capabilityMatrix || []).map((row) => (
                  <tr key={row.group}>
                    <td className="py-3 pr-4 font-semibold text-white align-top whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <Layers className="w-3.5 h-3.5 text-sky-400" />
                        <span>{row.group}</span>
                      </div>
                    </td>
                    <td className="py-3 pr-4 text-slate-300 align-top max-w-sm">
                      <div>{row.capability}</div>
                      <div className="text-[11px] font-mono text-slate-500 mt-1">{row.engines.join(', ')}</div>
                    </td>
                    <td className="py-3 pr-4 align-top">
                      <span className={`px-2 py-0.5 border rounded font-mono text-[11px] whitespace-nowrap ${capabilityBadgeClass(row.status)}`}>
                        {row.status}
                      </span>
                    </td>
                    <td className="py-3 align-top text-slate-400 space-y-1">
                      <div className="text-slate-200">{row.details}</div>
                      <div className="text-[11px] text-amber-300/80">Limitation: {row.limitations}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
