'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  BrainCircuit,
  FileUp,
  Play,
  OctagonAlert,
  Search,
  Briefcase,
  GitFork,
  Download,
  RefreshCw,
  ShieldAlert,
  UserCheck,
  WifiOff,
} from 'lucide-react';
import { apiFetch, severityLabelClass } from '../awm-api';
import HumanInvestigationWorkspace from './HumanInvestigationWorkspace';
import type {
  AccountCategory,
  IntelligenceRunRecord,
  InvestigationCaseRecord,
  OsintInvestigationRecord,
} from '@/lib/types';

interface EntityNode {
  id: string;
  entity_type: string;
  entity_value: string;
  confidence_tier: string;
  source_engine: string;
}

interface EntityEdge {
  id: string;
  source_entity_id: string;
  target_entity_id: string;
  relation_type: string;
  confidence_tier: string;
}

interface CapabilityRegistryItem {
  id: string;
  name: string;
  domain: string;
  requiresApprovalForActive: boolean;
  status: 'OPERATIONAL' | 'BLOCKED' | 'NOT CONFIGURED';
  detail: string;
}

interface CenterData {
  accountCategory: AccountCategory;
  organizationId: string;
  departmentId: string | null;
  runs: IntelligenceRunRecord[];
  entities: EntityNode[];
  relationships: EntityEdge[];
  telecomStatusBanner: string;
  capabilityRegistry?: CapabilityRegistryItem[];
}

export default function AiIntelligenceCenter() {
  const [operatingMode, setOperatingMode] = useState<'human' | 'ai'>('human');
  const [tab, setTab] = useState<'orchestrator' | 'graph' | 'osint' | 'cases'>('orchestrator');
  const [data, setData] = useState<CenterData | null>(null);
  const [cases, setCases] = useState<InvestigationCaseRecord[]>([]);
  const [osintList, setOsintList] = useState<OsintInvestigationRecord[]>([]);

  const [prompt, setPrompt] = useState('');
  const [targetInput, setTargetInput] = useState('');
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [attachments, setAttachments] = useState<Array<{ filename: string; content: string }>>([]);
  const [selectedRun, setSelectedRun] = useState<IntelligenceRunRecord | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // OSINT inputs
  const [osintType, setOsintType] = useState<'person_public' | 'organization' | 'business' | 'domain_footprint'>('domain_footprint');
  const [osintQuery, setOsintQuery] = useState('');
  const [osintPurpose, setOsintPurpose] = useState('');
  const [osintAuthRef, setOsintAuthRef] = useState('');

  // Case inputs
  const [caseTitle, setCaseTitle] = useState('');
  const [casePurpose, setCasePurpose] = useState('');
  const [caseLegalRef, setCaseLegalRef] = useState('');

  const loadAll = useCallback(async () => {
    try {
      const [cRes, casesRes, osRes] = await Promise.all([
        apiFetch<CenterData>('/api/intelligence/center'),
        apiFetch<{ cases: InvestigationCaseRecord[] }>('/api/intelligence/cases'),
        apiFetch<{ investigations: OsintInvestigationRecord[] }>('/api/intelligence/osint'),
      ]);
      setData(cRes);
      setCases(casesRes.cases || []);
      setOsintList(osRes.investigations || []);
      if (cRes.runs?.length) {
        setSelectedRun((prev) => prev || cRes.runs[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Intelligence Center');
    }
  }, []);

  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<CenterData>('/api/intelligence/center'),
      apiFetch<{ cases: InvestigationCaseRecord[] }>('/api/intelligence/cases'),
      apiFetch<{ investigations: OsintInvestigationRecord[] }>('/api/intelligence/osint'),
    ])
      .then(([cRes, casesRes, osRes]) => {
        if (!active) return;
        setData(cRes);
        setCases(casesRes.cases || []);
        setOsintList(osRes.investigations || []);
        if (cRes.runs?.length) setSelectedRun(cRes.runs[0]);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load Intelligence Center');
      });
    return () => {
      active = false;
    };
  }, []);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files || []).slice(0, 5);
    const loaded: Array<{ filename: string; content: string }> = [];
    for (const file of files) {
      const text = await file.text();
      loaded.push({ filename: file.name, content: text.slice(0, 200_000) });
    }
    setAttachments((prev) => [...prev, ...loaded].slice(0, 8));
  };

  const executeRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prompt.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ run: IntelligenceRunRecord }>('/api/intelligence/center', {
        method: 'POST',
        body: JSON.stringify({
          action: 'execute',
          prompt,
          targetInput: targetInput || undefined,
          caseId: selectedCaseId || null,
          attachments,
          executeNow: true,
        }),
      });
      setSelectedRun(res.run);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Intelligence execution failed');
    } finally {
      setLoading(false);
    }
  };

  const emergencyStop = async (runId: string) => {
    setError(null);
    try {
      const res = await apiFetch<{ run: IntelligenceRunRecord }>('/api/intelligence/center', {
        method: 'POST',
        body: JSON.stringify({ action: 'emergency_stop', runId }),
      });
      setSelectedRun(res.run);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Emergency stop failed');
    }
  };

  const submitOsint = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await apiFetch('/api/intelligence/osint', {
        method: 'POST',
        body: JSON.stringify({
          subjectType: osintType,
          subjectQuery: osintQuery,
          purpose: osintPurpose,
          authorizationRef: osintAuthRef,
          caseId: selectedCaseId || null,
        }),
      });
      setOsintQuery('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OSINT investigation blocked or failed');
    } finally {
      setLoading(false);
    }
  };

  const submitCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await apiFetch('/api/intelligence/cases', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create',
          title: caseTitle,
          purpose: casePurpose,
          legalAuthReference: caseLegalRef || undefined,
          restricted: data?.accountCategory === 'government',
        }),
      });
      setCaseTitle('');
      setCasePurpose('');
      setCaseLegalRef('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Case creation failed');
    } finally {
      setLoading(false);
    }
  };

  const downloadReport = (run: IntelligenceRunRecord) => {
    const blob = new Blob([run.report_markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `awm-intelligence-report-${run.id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const parsedEngines = (() => {
    try {
      return JSON.parse(selectedRun?.executed_engines_json || '[]') as Array<{
        engine: string;
        status: string;
        summary: string;
      }>;
    } catch {
      return [];
    }
  })();

  const parsedFindings = (() => {
    try {
      return JSON.parse(selectedRun?.findings_summary_json || '[]') as Array<{
        title: string;
        severity: string;
        detail: string;
        remediation: string;
        confidenceTier: string;
      }>;
    } catch {
      return [];
    }
  })();

  const parsedPlan = (() => {
    try {
      return JSON.parse(selectedRun?.plan_json || '{}') as {
        rationale?: string;
        detectedIndicators?: string[];
        approvalRequiredEngines?: string[];
        stages?: Array<{ stage: string; status: string; timestamp: string }>;
      };
    } catch {
      return {};
    }
  })();

  return (
    <div className="space-y-5">
      {/* Header Banner */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <BrainCircuit className="w-5 h-5 text-sky-400" />
            <h1 className="text-lg font-semibold text-white">AWM AI INTELLIGENCE CENTER</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Unified 19-type input classifier, compatible native engine router, entity graph, lawful public OSINT, and 22-section Investigation Reporting.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <div className="flex p-1 bg-[#070b14] border border-slate-800 rounded-md">
            <button
              type="button"
              onClick={() => setOperatingMode('human')}
              className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap ${
                operatingMode === 'human'
                  ? 'bg-emerald-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <WifiOff className="w-3.5 h-3.5" />
              <span>Human Investigation Mode (Offline-First)</span>
            </button>
            <button
              type="button"
              onClick={() => setOperatingMode('ai')}
              className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap ${
                operatingMode === 'ai'
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <BrainCircuit className="w-3.5 h-3.5" />
              <span>AI-Assisted Orchestrator (Optional)</span>
            </button>
          </div>
          <span className="px-2.5 py-1 rounded bg-[#070b14] border border-slate-700 text-sky-300 font-mono uppercase">
            Tenant: {data?.accountCategory || 'enterprise'} ({data?.organizationId || 'loading'})
          </span>
          <button
            onClick={loadAll}
            className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded text-slate-200 flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      {operatingMode === 'human' && (
        <HumanInvestigationWorkspace
          selectedCaseId={selectedCaseId}
          onSelectCase={(id) => setSelectedCaseId(id)}
          restrictedDefault={data?.accountCategory === 'government'}
        />
      )}

      {operatingMode === 'ai' && (
        <>
      {/* Sub-Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'orchestrator', label: 'Unified Orchestrator & 22-Section Report', icon: BrainCircuit },
          { id: 'graph', label: 'Entity & Relationship Graph', icon: GitFork },
          { id: 'osint', label: 'Lawful People & Public OSINT', icon: Search },
          { id: 'cases', label: 'Investigation Cases', icon: Briefcase },
        ].map((t) => {
          const Icon = t.icon;
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setTab(t.id as typeof tab)}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium flex items-center gap-2 border transition-colors ${
                active
                  ? 'bg-sky-600/20 text-sky-300 border-sky-500/40'
                  : 'bg-[#0c1322] text-slate-400 border-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {tab === 'orchestrator' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-4">
            <form onSubmit={executeRun} className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <h2 className="text-sm font-semibold text-white">Intelligence Request &amp; Attachment Input</h2>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Link to Case (Optional)</label>
                <select
                  value={selectedCaseId}
                  onChange={(e) => setSelectedCaseId(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                >
                  <option value="">Standalone Investigation Run</option>
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.case_number} — {c.title}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Target Indicator / URL / Hash / JWT / Domain</label>
                <input
                  type="text"
                  value={targetInput}
                  onChange={(e) => setTargetInput(e.target.value)}
                  placeholder="example.org, JWT token, Dockerfile, syslog line..."
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Investigative Prompt or Raw Artifact</label>
                <textarea
                  rows={5}
                  required
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                  placeholder="Describe the security investigation or paste code, IaC, dependency manifest, syslog, or OSINT query..."
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5">
                  Attach Artifacts (.js, .py, package.json, Dockerfile, .tf, .yaml, .xml, .log)
                </label>
                <label className="flex items-center gap-2 px-3 py-2 bg-[#070b14] border border-dashed border-slate-700 rounded-lg text-xs text-slate-300 cursor-pointer hover:border-sky-500">
                  <FileUp className="w-4 h-4 text-sky-400" />
                  <span>Select file(s) ({attachments.length} attached)</span>
                  <input type="file" multiple className="hidden" onChange={handleFileUpload} />
                </label>
                {attachments.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {attachments.map((a, i) => (
                      <span key={i} className="px-2 py-0.5 bg-[#070b14] border border-slate-700 rounded text-[11px] font-mono text-sky-300">
                        {a.filename}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="flex items-center gap-2.5">
                <button
                  type="submit"
                  disabled={loading}
                  className="flex-1 py-2.5 px-4 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-2"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{loading ? 'Executing Engines...' : 'Classify & Execute Intelligence Run'}</span>
                </button>
                {selectedRun && (selectedRun.status === 'running' || selectedRun.status === 'planned') && (
                  <button
                    type="button"
                    onClick={() => emergencyStop(selectedRun.id)}
                    className="py-2.5 px-3 bg-rose-700 hover:bg-rose-600 text-white text-xs font-medium rounded-lg flex items-center gap-1.5"
                  >
                    <OctagonAlert className="w-3.5 h-3.5" />
                    <span>Emergency Stop</span>
                  </button>
                )}
              </div>
            </form>

            {/* Run History */}
            <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5">
              <h3 className="text-xs font-semibold text-slate-300 uppercase mb-3">Recent Intelligence Runs</h3>
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {(data?.runs || []).map((r) => (
                  <button
                    key={r.id}
                    onClick={() => setSelectedRun(r)}
                    className={`w-full text-left p-2.5 rounded-lg border text-xs transition-colors ${
                      selectedRun?.id === r.id
                        ? 'bg-sky-950/40 border-sky-500/50 text-white'
                        : 'bg-[#070b14] border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[11px] text-sky-400">{r.classified_target_type}</span>
                      <span className="text-[11px] uppercase">{r.status}</span>
                    </div>
                    <div className="truncate mt-1 text-slate-200">{r.target_input}</div>
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Right Result / 22-Section Report Panel */}
          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
            {!selectedRun ? (
              <div className="py-16 text-center text-xs text-slate-500">
                Submit a prompt or file artifact to inspect automated classification, native engine outputs, and the 22-section Investigation Report.
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                  <div>
                    <div className="text-xs text-slate-400">
                      Classified As: <span className="font-mono text-sky-400">{selectedRun.classified_target_type}</span>
                    </div>
                    <h2 className="text-sm font-semibold text-white mt-0.5">{selectedRun.target_input}</h2>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="px-2 py-1 rounded bg-[#070b14] border border-slate-700 text-[11px] font-mono text-slate-300">
                      {selectedRun.ai_provider_used || 'Offline Deterministic'}
                    </span>
                    <button
                      onClick={() => downloadReport(selectedRun)}
                      className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white text-xs rounded flex items-center gap-1.5"
                    >
                      <Download className="w-3.5 h-3.5" /> Export 22-Section Report
                    </button>
                  </div>
                </div>

                {/* 9-Stage Orchestration Pipeline */}
                {parsedPlan.stages && parsedPlan.stages.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-medium text-slate-300">
                      9-Stage Orchestration Pipeline
                    </div>
                    {parsedPlan.rationale && (
                      <p className="text-[11px] text-slate-400">{parsedPlan.rationale}</p>
                    )}
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      {parsedPlan.stages.map((st, idx) => (
                        <div
                          key={st.stage}
                          className="p-2.5 bg-[#070b14] border border-slate-800 rounded text-[11px] font-mono flex items-center justify-between gap-2"
                        >
                          <span className="text-slate-300 truncate">
                            {idx + 1}. {st.stage.replace(/^\d+_/, '').replace(/_/g, ' ')}
                          </span>
                          <span
                            className={
                              st.status === 'completed'
                                ? 'text-emerald-400 uppercase shrink-0'
                                : st.status === 'running'
                                  ? 'text-sky-400 uppercase shrink-0'
                                  : 'text-amber-300 uppercase shrink-0'
                            }
                          >
                            {st.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Selected Engines */}
                <div className="space-y-2">
                  <div className="text-xs font-medium text-slate-300">Executed Native Engines</div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {parsedEngines.map((eng, idx) => (
                      <div key={idx} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs">
                        <div className="flex items-center justify-between font-medium text-white">
                          <span>{eng.engine}</span>
                          <span className="font-mono text-[11px] text-sky-400">{eng.status}</span>
                        </div>
                        <p className="text-slate-400 mt-1">{eng.summary}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Findings */}
                {parsedFindings.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-medium text-slate-300">
                      Evidence-Backed Findings ({parsedFindings.length})
                    </div>
                    <div className="space-y-2 max-h-56 overflow-y-auto">
                      {parsedFindings.map((f, i) => (
                        <div key={i} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-slate-100">{f.title}</span>
                            <span className={`px-2 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(f.severity)}`}>
                              {f.severity}
                            </span>
                          </div>
                          <p className="text-slate-400 mt-1">{f.detail}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Full 22-Section Markdown Report Preview */}
                <div>
                  <div className="text-xs font-medium text-slate-300 mb-2">22-Section Investigation Report</div>
                  <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg text-[11px] font-mono text-slate-300 whitespace-pre-wrap max-h-96 overflow-y-auto">
                    {selectedRun.report_markdown}
                  </pre>
                </div>
              </>
            )}
          </div>

          {data?.capabilityRegistry && data.capabilityRegistry.length > 0 && (
            <div className="lg:col-span-12 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-white">
                  20-Domain Live Engine Capability Matrix
                </h2>
                <span className="text-[11px] font-mono text-slate-400">
                  {data.capabilityRegistry.filter((c) => c.status === 'OPERATIONAL').length} OPERATIONAL ·{' '}
                  {data.capabilityRegistry.filter((c) => c.status !== 'OPERATIONAL').length} GATED / UNCONFIGURED
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2.5">
                {data.capabilityRegistry.map((cap) => {
                  const statusColor =
                    cap.status === 'OPERATIONAL'
                      ? 'text-emerald-400 border-emerald-500/30 bg-emerald-950/25'
                      : cap.status === 'BLOCKED'
                        ? 'text-rose-400 border-rose-500/30 bg-rose-950/25'
                        : 'text-amber-300 border-amber-500/30 bg-amber-950/25';
                  return (
                    <div
                      key={cap.id}
                      className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-1.5"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="font-medium text-white leading-snug">{cap.name}</span>
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono shrink-0 ${statusColor}`}>
                          {cap.status}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400">
                        {cap.domain} · {cap.requiresApprovalForActive ? 'Approval-Gated Active' : 'Direct Safe Analysis'}
                      </div>
                      <p className="text-[11px] text-slate-400 leading-snug">{cap.detail}</p>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'graph' && (
        <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Intelligence Entity &amp; Relationship Graph</h2>
              <p className="text-xs text-slate-400">
                Explicitly separates verified sourced facts from inferred relationships.
              </p>
            </div>
            <span className="text-xs font-mono text-sky-400">
              {data?.entities?.length || 0} Entities · {data?.relationships?.length || 0} Relationships
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {(data?.entities || []).map((ent) => (
              <div key={ent.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] text-sky-400">{ent.entity_type}</span>
                  <span className="px-1.5 py-0.5 rounded bg-emerald-950/40 border border-emerald-500/30 text-[10px] text-emerald-300">
                    {ent.confidence_tier}
                  </span>
                </div>
                <div className="font-medium text-white break-all">{ent.entity_value}</div>
                <div className="text-[11px] text-slate-500">Engine: {ent.source_engine}</div>
              </div>
            ))}
          </div>

          {(data?.relationships || []).length > 0 && (
            <div className="pt-3 border-t border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-300">Attributed Relationships</div>
              <div className="space-y-1.5">
                {(data?.relationships || []).map((rel) => (
                  <div key={rel.id} className="p-2.5 bg-[#070b14] border border-slate-800 rounded text-xs font-mono flex items-center justify-between">
                    <span className="text-slate-300">
                      {rel.source_entity_id} --[{rel.relation_type}]--&gt; {rel.target_entity_id}
                    </span>
                    <span className="text-[11px] text-amber-300">{rel.confidence_tier}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'osint' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <form onSubmit={submitOsint} className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3.5">
            <h2 className="text-sm font-semibold text-white">People &amp; Public Footprint OSINT</h2>
            <p className="text-xs text-slate-400">
              Lawful public-source intelligence only. Private intrusion, credential theft, and covert personal surveillance are strictly blocked (HTTP 403).
            </p>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Subject Classification</label>
              <select
                value={osintType}
                onChange={(e) => setOsintType(e.target.value as typeof osintType)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="domain_footprint">Domain / Infrastructure Footprint</option>
                <option value="organization">Organization / Institution</option>
                <option value="business">Registered Business Entity</option>
                <option value="person_public">Public Official / Authorized Person Profile</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Public Subject / Domain</label>
              <input
                type="text"
                required
                value={osintQuery}
                onChange={(e) => setOsintQuery(e.target.value)}
                placeholder="example.org"
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorized Purpose</label>
              <input
                type="text"
                required
                value={osintPurpose}
                onChange={(e) => setOsintPurpose(e.target.value)}
                placeholder="External attack surface verification"
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorization Reference</label>
              <input
                type="text"
                required
                value={osintAuthRef}
                onChange={(e) => setOsintAuthRef(e.target.value)}
                placeholder="AUTH-SOC-2026-01"
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
            >
              Execute Lawful OSINT Lookup
            </button>
          </form>

          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">OSINT Investigation History</h3>
            {osintList.map((inv) => {
              const facts = JSON.parse(inv.sourced_facts_json || '[]') as Array<{ fact: string; source: string }>;
              return (
                <div key={inv.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{inv.subject_query}</span>
                    <span className={`font-mono text-[11px] ${inv.status === 'blocked_policy' ? 'text-rose-400' : 'text-emerald-400'}`}>
                      {inv.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Purpose: {inv.purpose} | Ref: {inv.authorization_ref}
                  </div>
                  <div className="text-slate-300">{inv.notes}</div>
                  {facts.length > 0 && (
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {facts.map((f, idx) => (
                        <li key={idx}>
                          {f.fact} <span className="text-slate-500">({f.source})</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {tab === 'cases' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <form onSubmit={submitCase} className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3.5">
            <h2 className="text-sm font-semibold text-white">Create Tenant-Isolated Investigation Case</h2>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Case Title</label>
              <input
                type="text"
                required
                value={caseTitle}
                onChange={(e) => setCaseTitle(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Purpose &amp; Scope</label>
              <textarea
                rows={3}
                required
                value={casePurpose}
                onChange={(e) => setCasePurpose(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">
                Legal Authorization Reference {data?.accountCategory === 'government' ? '(Required)' : '(Optional)'}
              </label>
              <input
                type="text"
                required={data?.accountCategory === 'government'}
                value={caseLegalRef}
                onChange={(e) => setCaseLegalRef(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
            >
              Create Investigation Case
            </button>
          </form>

          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Visible Tenant Cases ({cases.length})</h3>
            {cases.map((c) => (
              <div key={c.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sky-400">{c.case_number}</span>
                  <span className="text-[11px] text-slate-400">{c.classification_label}</span>
                </div>
                <div className="font-medium text-white mt-1">{c.title}</div>
                <div className="text-slate-400 mt-1">{c.purpose}</div>
              </div>
            ))}
          </div>
        </div>
      )}
        </>
      )}
    </div>
  );
}
