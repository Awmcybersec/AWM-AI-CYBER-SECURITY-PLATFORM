'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Image from 'next/image';
import {
  Plus,
  Download,
  RefreshCw,
  Ban,
  Cpu,
  CheckCircle2,
  AlertTriangle,
  Sparkles,
  UserPlus,
  Archive,
  ShieldCheck,
} from 'lucide-react';
import { AWM_LOGO_PATH, apiFetch, getAuthToken, severityLabelClass, statusColorClass } from './awm-api';
import TenantGovernancePanel from './studios/TenantGovernancePanel';
import type {
  AiAnalysisRecord,
  AiProviderRecord,
  AssetRecord,
  EngineHealthRecord,
  EvidenceRecord,
  FindingRecord,
  ScanJobRecord,
  UserRecord,
} from '@/lib/types';

export function AssetInventoryView() {
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [name, setName] = useState('');
  const [type, setType] = useState('web');
  const [targetValue, setTargetValue] = useState('');
  const [environment, setEnvironment] = useState('staging');
  const [patterns, setPatterns] = useState('');
  const [owner, setOwner] = useState('Security Engineering');
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    const res = await apiFetch<{ assets: AssetRecord[] }>('/api/assets');
    setAssets(res.assets);
  };

  useEffect(() => {
    let active = true;
    apiFetch<{ assets: AssetRecord[] }>('/api/assets')
      .then((res) => {
        if (active) setAssets(res.assets);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const createAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch('/api/assets', {
        method: 'POST',
        body: JSON.stringify({
          name,
          type,
          target_value: targetValue,
          environment,
          authorized_scope_patterns: patterns || targetValue,
          owner,
        }),
      });
      setName('');
      setTargetValue('');
      setPatterns('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register asset');
    }
  };

  const updateAuth = async (id: string, authorization_status: string) => {
    await apiFetch('/api/assets', {
      method: 'PATCH',
      body: JSON.stringify({ id, authorization_status }),
    });
    await load();
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <h1 className="text-lg font-semibold text-white">Universal Asset Registry</h1>
        <p className="text-xs text-slate-400">
          Every target must be registered and authorized before active or network security studios can probe it.
        </p>
        {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>}
        <form onSubmit={createAsset} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Asset Name</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Customer Portal"
              className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Type</label>
            <select
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            >
              <option value="web">Web</option>
              <option value="api">API</option>
              <option value="network">Network</option>
              <option value="repo">Repository</option>
              <option value="container">Container</option>
              <option value="iac">Cloud/IaC</option>
              <option value="mobile">Mobile</option>
              <option value="websocket">WebSocket</option>
            </select>
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Target URL / Host</label>
            <input
              required
              value={targetValue}
              onChange={(e) => setTargetValue(e.target.value)}
              placeholder="https://staging.example.com"
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Scope Patterns</label>
            <input
              value={patterns}
              onChange={(e) => setPatterns(e.target.value)}
              placeholder="example.com,*.example.com"
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <button
              type="submit"
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> Register Asset
            </button>
          </div>
        </form>
      </div>

      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 pr-4">Name</th>
              <th className="py-2 pr-4">Type</th>
              <th className="py-2 pr-4">Target</th>
              <th className="py-2 pr-4">Scope Patterns</th>
              <th className="py-2 pr-4">Authorization</th>
              <th className="py-2 text-right">Controls</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {assets.map((a) => (
              <tr key={a.id}>
                <td className="py-2.5 pr-4 font-medium text-white">{a.name}</td>
                <td className="py-2.5 pr-4 font-mono text-slate-300">{a.type}</td>
                <td className="py-2.5 pr-4 font-mono text-sky-400">{a.target_value}</td>
                <td className="py-2.5 pr-4 font-mono text-slate-400">{a.authorized_scope_patterns}</td>
                <td className={`py-2.5 pr-4 font-medium ${statusColorClass(a.authorization_status)}`}>
                  {a.authorization_status}
                </td>
                <td className="py-2.5 text-right space-x-2">
                  {a.authorization_status !== 'authorized' && (
                    <button
                      onClick={() => updateAuth(a.id, 'authorized')}
                      className="text-emerald-400 hover:text-emerald-300"
                    >
                      Authorize
                    </button>
                  )}
                  {a.authorization_status === 'authorized' && a.id !== 'asset-local-fixture' && (
                    <button
                      onClick={() => updateAuth(a.id, 'revoked')}
                      className="text-rose-400 hover:text-rose-300"
                    >
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function FindingsView() {
  const [findings, setFindings] = useState<Array<FindingRecord & { evidence_excerpt?: string }>>([]);
  const [selected, setSelected] = useState<(FindingRecord & { evidence_excerpt?: string }) | null>(null);
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const load = useCallback(async () => {
    const qs = new URLSearchParams();
    if (severityFilter) qs.set('severity', severityFilter);
    if (statusFilter) qs.set('status', statusFilter);
    const res = await apiFetch<{ findings: typeof findings }>(`/api/findings?${qs.toString()}`);
    setFindings(res.findings);
  }, [severityFilter, statusFilter]);

  useEffect(() => {
    let active = true;
    const qs = new URLSearchParams();
    if (severityFilter) qs.set('severity', severityFilter);
    if (statusFilter) qs.set('status', statusFilter);
    apiFetch<{ findings: Array<FindingRecord & { evidence_excerpt?: string }> }>(`/api/findings?${qs.toString()}`)
      .then((res) => {
        if (active) setFindings(res.findings);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [severityFilter, statusFilter]);

  const updateStatus = async (id: string, status: string) => {
    await apiFetch('/api/findings', {
      method: 'PATCH',
      body: JSON.stringify({ id, status }),
    });
    await load();
    if (selected?.id === id) {
      setSelected({ ...selected, status: status as FindingRecord['status'] });
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-white">Findings &amp; Vulnerability Triage</h1>
          <p className="text-xs text-slate-400">
            Deterministic findings produced exclusively by System A engines with linked immutable evidence.
          </p>
        </div>
        <div className="flex gap-2">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="in_review">In Review</option>
            <option value="verified">Verified</option>
            <option value="false_positive">False Positive</option>
            <option value="remediated">Remediated</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl overflow-hidden">
          {findings.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No findings match the current filter. Run a native security engine to populate verified findings.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70 max-h-[560px] overflow-y-auto">
              {findings.map((f) => (
                <div
                  key={f.id}
                  onClick={() => setSelected(f)}
                  className={`p-4 cursor-pointer hover:bg-[#111a2e] transition-colors ${
                    selected?.id === f.id ? 'bg-[#111a2e]' : ''
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="text-xs font-medium text-white">{f.title}</div>
                    <span className={`px-2 py-0.5 rounded border text-[10px] uppercase shrink-0 ${severityLabelClass(f.severity)}`}>
                      {f.severity}
                    </span>
                  </div>
                  <div className="mt-1.5 text-[11px] text-slate-400 font-mono">
                    {f.engine_id} · {f.confidence} · {f.status} · {f.affected_component}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5">
          {selected ? (
            <div className="space-y-4 text-xs">
              <div className="flex items-start justify-between gap-2">
                <h2 className="text-sm font-semibold text-white">{selected.title}</h2>
                <span className={`px-2 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(selected.severity)}`}>
                  {selected.severity}
                </span>
              </div>
              <div className="text-slate-400 space-y-1 font-mono text-[11px]">
                <div>ID: {selected.id}</div>
                <div>Engine: {selected.engine_id} · Confidence: {selected.confidence}</div>
                <div>Component: {selected.affected_component}</div>
                <div>Method: {selected.detection_method}</div>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Triage Status</label>
                <div className="flex flex-wrap gap-1.5">
                  {(['open', 'in_review', 'verified', 'false_positive', 'remediated'] as const).map((st) => (
                    <button
                      key={st}
                      onClick={() => updateStatus(selected.id, st)}
                      className={`px-2.5 py-1 rounded text-[11px] font-medium border ${
                        selected.status === st
                          ? 'bg-sky-600 border-sky-500 text-white'
                          : 'bg-[#070b14] border-slate-800 text-slate-300'
                      }`}
                    >
                      {st}
                    </button>
                  ))}
                </div>
              </div>
              <div>
                <div className="text-slate-300 font-medium mb-1">Verification Instructions</div>
                <p className="text-slate-400 leading-relaxed">{selected.verification_instructions}</p>
              </div>
              <div>
                <div className="text-slate-300 font-medium mb-1">Remediation Guidance</div>
                <p className="text-slate-400 leading-relaxed">{selected.remediation_guidance}</p>
              </div>
              {selected.evidence_excerpt && (
                <div>
                  <div className="text-slate-300 font-medium mb-1">Reproducible Technical Evidence</div>
                  <pre className="p-3 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-sky-300 overflow-x-auto whitespace-pre-wrap">
                    {selected.evidence_excerpt}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <p className="text-xs text-slate-500 py-12 text-center">
              Select a finding to inspect evidence, verification steps, remediation, and triage controls.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

export function EvidenceVaultView() {
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);

  useEffect(() => {
    apiFetch<{ evidence: EvidenceRecord[] }>('/api/evidence')
      .then((r) => setEvidence(r.evidence))
      .catch(() => {});
  }, []);

  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
      <h1 className="text-lg font-semibold text-white">Immutable Evidence Vault</h1>
      <p className="text-xs text-slate-400">
        Raw technical telemetry, AST slices, HTTP transcripts, TLS certificates, and callback records stored by System A engines.
      </p>
      {evidence.length === 0 ? (
        <p className="text-xs text-slate-500 py-8 text-center">No evidence artifacts stored yet.</p>
      ) : (
        <div className="space-y-3">
          {evidence.map((ev) => (
            <div key={ev.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-white">{ev.title}</span>
                <span className="font-mono text-[11px] text-slate-400">
                  {ev.engine_id} · {ev.evidence_type} · {ev.created_at}
                </span>
              </div>
              <pre className="p-3 bg-[#0c1322] border border-slate-800/80 rounded font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap">
                {ev.raw_excerpt}
              </pre>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function ReportsView() {
  const [includeAi, setIncludeAi] = useState(false);
  const [printHtml, setPrintHtml] = useState<string | null>(null);
  const [report, setReport] = useState<{
    reportTitle: string;
    brandStatement: string;
    generatedAt: string;
    generatedBy: string;
    systemA_assets: AssetRecord[];
    systemA_scans: ScanJobRecord[];
    systemA_findings: FindingRecord[];
    systemA_remediations?: Array<{ id: string; title: string; status: string; retest_status: string }>;
    testingLimitations?: string[];
    systemB_aiHypotheses: AiAnalysisRecord[];
  } | null>(null);

  useEffect(() => {
    let active = true;
    apiFetch<typeof report>(`/api/reports?format=json&include_ai=${includeAi}`)
      .then((res) => {
        if (active) setReport(res);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [includeAi]);

  const downloadMarkdown = async () => {
    const md = await apiFetch<string>(`/api/reports?format=markdown&include_ai=${includeAi}`);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([md], { type: 'text/markdown' }));
    a.download = 'awm-security-report.md';
    a.click();
  };

  const downloadHtml = async () => {
    const html = await apiFetch<string>(`/api/reports?format=html&include_ai=${includeAi}`);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
    a.download = 'awm-security-report.html';
    a.click();
  };

  const printPdfReport = async () => {
    const html = await apiFetch<string>(`/api/reports?format=html&include_ai=${includeAi}`);
    setPrintHtml(html);
  };

  const downloadJson = () => {
    if (!report) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    a.download = 'awm-security-report.json';
    a.click();
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="bg-white rounded p-1.5 border border-slate-200">
            <Image src={AWM_LOGO_PATH} alt="AWM Logo" width={40} height={40} referrerPolicy="no-referrer" className="h-10 w-auto object-contain" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white">Enterprise Assessment Reports</h1>
            <p className="text-xs text-slate-400">
              Separates verified System A findings, retesting outcomes, approvals, and limitations from optional System B AI hypotheses.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 text-xs text-slate-300 mr-2">
            <input type="checkbox" checked={includeAi} onChange={(e) => setIncludeAi(e.target.checked)} />
            <span>Append System B AI Hypotheses</span>
          </label>
          <button
            onClick={downloadMarkdown}
            className="px-3 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Markdown
          </button>
          <button
            onClick={downloadHtml}
            className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> HTML
          </button>
          <button
            onClick={printPdfReport}
            className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-sky-300 text-xs font-medium rounded-lg flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Print / Save PDF
          </button>
          <button
            onClick={downloadJson}
            className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> JSON
          </button>
        </div>
      </div>

      {printHtml && (
        <iframe
          title="AWM Print Preview"
          srcDoc={printHtml}
          className="w-full h-[500px] bg-white rounded-xl border border-slate-700"
          onLoad={(e) => {
            try {
              e.currentTarget.contentWindow?.focus();
              e.currentTarget.contentWindow?.print();
            } catch {
              // preview still visible cleanly inside iframe if print dialog blocked
            }
          }}
        />
      )}

      {report && (
        <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4 text-xs">
          <div className="pb-4 border-b border-slate-800">
            <div className="text-base font-semibold text-white">{report.reportTitle}</div>
            <div className="text-slate-400 mt-1">
              {report.brandStatement} · Generated {report.generatedAt} by {report.generatedBy}
            </div>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 font-mono tabular-nums">
            <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
              Assets: {report.systemA_assets.length}
            </div>
            <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
              Scans: {report.systemA_scans.length}
            </div>
            <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
              Active Findings: {report.systemA_findings.length}
            </div>
            <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
              Remediations: {report.systemA_remediations?.length || 0}
            </div>
          </div>
          <div className="space-y-2">
            {report.systemA_findings.map((f) => (
              <div key={f.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg flex justify-between gap-4">
                <div>
                  <div className="font-medium text-white">{f.title}</div>
                  <div className="text-slate-400 font-mono text-[11px] mt-0.5">
                    {f.engine_id} · Tier: {f.validation_tier || 'not_verified'} · {f.affected_component}
                  </div>
                </div>
                <span className={`px-2 py-0.5 h-fit rounded border text-[10px] uppercase ${severityLabelClass(f.severity)}`}>
                  {f.severity}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export function ScanHistoryView() {
  const [scans, setScans] = useState<ScanJobRecord[]>([]);

  const load = async () => {
    const res = await apiFetch<{ scans: ScanJobRecord[] }>('/api/scans');
    setScans(res.scans);
  };

  useEffect(() => {
    let active = true;
    apiFetch<{ scans: ScanJobRecord[] }>('/api/scans')
      .then((res) => {
        if (active) setScans(res.scans);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const cancel = async (id: string) => {
    await apiFetch(`/api/scans/${id}/cancel`, { method: 'POST' });
    await load();
  };

  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-semibold text-white">Scan Execution History</h1>
        <button onClick={load} className="text-xs text-sky-400 flex items-center gap-1">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 pr-4">Engine</th>
              <th className="py-2 pr-4">Target</th>
              <th className="py-2 pr-4">Mode</th>
              <th className="py-2 pr-4">Status</th>
              <th className="py-2 pr-4">Started By</th>
              <th className="py-2 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {scans.map((s) => (
              <tr key={s.id}>
                <td className="py-2.5 pr-4 text-white">{s.engine_name}</td>
                <td className="py-2.5 pr-4 font-mono text-slate-400 truncate max-w-xs">{s.target_summary}</td>
                <td className="py-2.5 pr-4 text-slate-300">{s.mode}</td>
                <td className={`py-2.5 pr-4 font-medium ${statusColorClass(s.status)}`}>{s.status}</td>
                <td className="py-2.5 pr-4 text-slate-400">{s.started_by}</td>
                <td className="py-2.5 text-right">
                  {(s.status === 'running' || s.status === 'queued') && (
                    <button onClick={() => cancel(s.id)} className="text-rose-400 inline-flex items-center gap-1">
                      <Ban className="w-3.5 h-3.5" /> Cancel
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AiIntelligenceView() {
  const [providers, setProviders] = useState<AiProviderRecord[]>([]);
  const [geminiEnvConfigured, setGeminiEnvConfigured] = useState(false);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [selectedFindingIds, setSelectedFindingIds] = useState<string[]>([]);
  const [analysisType, setAnalysisType] = useState<AiAnalysisRecord['analysis_type']>('finding_explanation');
  const [question, setQuestion] = useState('');
  const [analyses, setAnalyses] = useState<AiAnalysisRecord[]>([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    const [pRes, fRes, aRes] = await Promise.all([
      apiFetch<{ providers: AiProviderRecord[]; geminiEnvConfigured: boolean }>('/api/ai/providers'),
      apiFetch<{ findings: FindingRecord[] }>('/api/findings'),
      apiFetch<{ analyses: AiAnalysisRecord[] }>('/api/ai/analyze'),
    ]);
    setProviders(pRes.providers);
    setGeminiEnvConfigured(pRes.geminiEnvConfigured);
    setFindings(fRes.findings);
    setAnalyses(aRes.analyses);
  };

  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<{ providers: AiProviderRecord[]; geminiEnvConfigured: boolean }>('/api/ai/providers'),
      apiFetch<{ findings: FindingRecord[] }>('/api/findings'),
      apiFetch<{ analyses: AiAnalysisRecord[] }>('/api/ai/analyze'),
    ])
      .then(([pRes, fRes, aRes]) => {
        if (!active) return;
        setProviders(pRes.providers);
        setGeminiEnvConfigured(pRes.geminiEnvConfigured);
        setFindings(fRes.findings);
        setAnalyses(aRes.analyses);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const toggleProvider = async (p: AiProviderRecord) => {
    setError(null);
    await apiFetch('/api/ai/providers', {
      method: 'POST',
      body: JSON.stringify({ action: 'toggle', id: p.id, enabled: !p.enabled }),
    });
    await load();
  };

  const updateModel = async (id: string, model_id: string) => {
    await apiFetch('/api/ai/providers', {
      method: 'POST',
      body: JSON.stringify({ action: 'update_model', id, model_id }),
    });
    await load();
  };

  const testProvider = async (id: string) => {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const res = await apiFetch<{ operational: boolean; message: string }>('/api/ai/providers', {
        method: 'POST',
        body: JSON.stringify({ action: 'test', id }),
      });
      setMsg(res.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Test failed');
    } finally {
      setBusy(false);
    }
  };

  const runAnalysis = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/ai/analyze', {
        method: 'POST',
        body: JSON.stringify({
          analysisType,
          findingIds: selectedFindingIds,
          analystQuestion: question || undefined,
        }),
      });
      setQuestion('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI analysis failed');
    } finally {
      setBusy(false);
    }
  };

  const toggleFinding = (id: string) => {
    setSelectedFindingIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  return (
    <div className="space-y-6">
      {/* System B Architecture Banner */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold text-white flex items-center gap-2">
              <Sparkles className="w-5 h-5 text-sky-400" />
              <span>System B — AWM AI Security Intelligence</span>
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Optional analytical subsystem strictly separated from System A native scanners. Analyzes genuine database findings only;
              if disconnected or disabled, all 19 native security tools remain 100% operational.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-300">
            Server GEMINI_API_KEY: {geminiEnvConfigured ? 'Configured in Secrets' : 'Not Configured'}
          </span>
        </div>

        {error && <div className="mt-4 p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>}
        {msg && <div className="mt-4 p-3 rounded-lg bg-sky-950/40 border border-sky-500/40 text-xs text-sky-300">{msg}</div>}
      </div>

      {/* AI Provider Manager */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <h2 className="text-sm font-semibold text-white">AI Provider Manager (Primary / Secondary / Fallback Metering)</h2>
        <div className="space-y-3">
          {providers.map((p) => (
            <div key={p.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-4 text-xs">
              <div>
                <div className="font-medium text-white">{p.name}</div>
                <div className="text-slate-400 font-mono mt-0.5">
                  Type: {p.provider_type} · Role: {p.role || 'primary'} · Status: <span className={statusColorClass(p.status)}>{p.status}</span> · Requests: {p.request_count || 0} · Tokens: {p.tokens_used || 0}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={p.role || 'primary'}
                  onChange={async (e) => {
                    await apiFetch('/api/ai/providers', {
                      method: 'POST',
                      body: JSON.stringify({ action: 'update_policy', id: p.id, role: e.target.value }),
                    });
                    await load();
                  }}
                  className="px-2.5 py-1.5 bg-[#0c1322] border border-slate-700 rounded text-xs font-mono text-slate-200"
                >
                  <option value="primary">Primary</option>
                  <option value="secondary">Secondary</option>
                  <option value="local">Local</option>
                </select>
                {p.provider_type === 'gemini' && (
                  <select
                    value={p.model_id}
                    onChange={(e) => updateModel(p.id, e.target.value)}
                    className="px-2.5 py-1.5 bg-[#0c1322] border border-slate-700 rounded text-xs font-mono text-slate-200"
                  >
                    <option value="gemini-4-hydrogen">gemini-4-hydrogen</option>
                    <option value="gemini-3.1-flash-lite">gemini-3.1-flash-lite</option>
                  </select>
                )}
                <button
                  onClick={() => toggleProvider(p)}
                  className={`px-3 py-1.5 rounded text-xs font-medium ${
                    p.enabled ? 'bg-emerald-700 text-white' : 'bg-slate-800 text-slate-300'
                  }`}
                >
                  {p.enabled ? 'Enabled' : 'Disabled'}
                </button>
                <button
                  onClick={() => testProvider(p.id)}
                  disabled={busy}
                  className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded text-xs font-medium"
                >
                  Test Connection
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Grounded Analyst Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">Select Genuine System A Findings</h2>
          <div className="max-h-60 overflow-y-auto space-y-2">
            {findings.length === 0 ? (
              <p className="text-xs text-slate-500">No System A findings available yet. Run a native scanner first.</p>
            ) : (
              findings.slice(0, 25).map((f) => (
                <label
                  key={f.id}
                  className="flex items-start gap-2.5 p-2.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={selectedFindingIds.includes(f.id)}
                    onChange={() => toggleFinding(f.id)}
                    className="mt-0.5"
                  />
                  <div className="min-w-0">
                    <div className="text-slate-200 font-medium truncate">{f.title}</div>
                    <div className="text-slate-500 font-mono text-[11px]">
                      {f.severity} · {f.engine_id}
                    </div>
                  </div>
                </label>
              ))
            )}
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Intelligence Task</label>
            <select
              value={analysisType}
              onChange={(e) => setAnalysisType(e.target.value as AiAnalysisRecord['analysis_type'])}
              className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            >
              <option value="finding_explanation">Explain Technical Evidence &amp; Root Cause</option>
              <option value="correlation">Correlate Attack Paths Across Findings</option>
              <option value="prioritization">Prioritize Risk &amp; Blast Radius</option>
              <option value="remediation">Generate Remediation Patches</option>
              <option value="executive_summary">Generate Executive Security Summary</option>
              <option value="analyst_chat">Analyst Question</option>
            </select>
          </div>

          <textarea
            rows={3}
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Optional analyst prompt or remediation focus..."
            className="w-full p-3 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />

          <button
            onClick={runAnalysis}
            disabled={busy}
            className="w-full py-2.5 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
          >
            {busy ? 'Running Grounded AI Analysis...' : 'Analyze Selected Findings (Hypothesis)'}
          </button>
        </div>

        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">AI Hypotheses &amp; Summaries</h2>
          {analyses.length === 0 ? (
            <p className="text-xs text-slate-500 py-10 text-center">
              No AI analyses recorded yet.
            </p>
          ) : (
            <div className="space-y-4 max-h-[540px] overflow-y-auto">
              {analyses.map((a) => (
                <div key={a.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-amber-300 flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5" />
                      AI-Generated Hypothesis — Requires Human Verification
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {a.model_id} · {a.tokens_used} tokens
                    </span>
                  </div>
                  <div className="text-slate-400 font-mono text-[11px]">{a.prompt_summary}</div>
                  <div className="p-3 bg-[#0c1322] border border-slate-800/80 rounded text-slate-200 whitespace-pre-wrap leading-relaxed">
                    {a.response_markdown}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function EngineHealthView() {
  const [engines, setEngines] = useState<EngineHealthRecord[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = async () => {
    const res = await apiFetch<{ engines: EngineHealthRecord[] }>('/api/engines/health');
    setEngines(res.engines);
  };

  useEffect(() => {
    let active = true;
    apiFetch<{ engines: EngineHealthRecord[] }>('/api/engines/health')
      .then((res) => {
        if (active) setEngines(res.engines);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const verifyEngine = async (engineId: string) => {
    setBusyId(engineId);
    try {
      await apiFetch('/api/engines/health', {
        method: 'POST',
        body: JSON.stringify({ engineId }),
      });
      await load();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-white">Engine Management &amp; Operational Health</h1>
          <p className="text-xs text-slate-400">
            Truthful runtime status, supported capabilities, permissions, limitations, and live self-tests for all 19 native AWM engines.
          </p>
        </div>
        <button onClick={load} className="text-xs text-sky-400 flex items-center gap-1">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {engines.map((e) => {
          const caps = JSON.parse(e.capabilities_json || '[]') as string[];
          return (
            <div key={e.engine_id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="font-semibold text-white flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-sky-400" />
                  <span>{e.name}</span>
                </div>
                <span className={`font-mono font-semibold ${statusColorClass(e.status)}`}>{e.status}</span>
              </div>
              <div className="text-[11px] text-slate-400">
                {e.category} · v{e.version} · Last Run: {e.last_execution_at || 'Not executed yet'}
              </div>
              <div className="text-[11px] text-slate-300">Capabilities: {caps.join(', ')}</div>
              <div className="text-[11px] text-slate-400">Permissions: {e.required_permissions}</div>
              <div className="text-[11px] text-amber-300/80">Limitations: {e.runtime_limitations}</div>
              {e.last_test_status && (
                <div className="text-[11px] text-emerald-400 font-mono flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" /> {e.last_test_status}
                </div>
              )}
              <button
                onClick={() => verifyEngine(e.engine_id)}
                disabled={busyId === e.engine_id}
                className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded text-[11px] text-slate-200"
              >
                {busyId === e.engine_id ? 'Verifying...' : 'Run Runtime Check'}
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function AdministrationView({ currentUser }: { currentUser: UserRecord }) {
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [logs, setLogs] = useState<
    Array<{ id: string; user_email: string; action: string; resource_type: string; created_at: string }>
  >([]);
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState<'analyst' | 'lead_analyst' | 'viewer' | 'admin'>('analyst');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [adminNotice, setAdminNotice] = useState<string | null>(null);
  const [exportBusy, setExportBusy] = useState<string | null>(null);
  const restoreInputRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const aRes = await apiFetch<{ logs: typeof logs }>('/api/audit');
      setLogs(aRes.logs);
      if (currentUser.role === 'admin') {
        const uRes = await apiFetch<{ users: UserRecord[] }>('/api/admin/users');
        setUsers(uRes.users);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Admin view load error');
    }
  }, [currentUser.role]);

  useEffect(() => {
    let active = true;
    apiFetch<{ logs: Array<{ id: string; user_email: string; action: string; resource_type: string; created_at: string }> }>('/api/audit')
      .then((aRes) => {
        if (active) setLogs(aRes.logs);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Admin view load error');
      });
    if (currentUser.role === 'admin') {
      apiFetch<{ users: UserRecord[] }>('/api/admin/users')
        .then((uRes) => {
          if (active) setUsers(uRes.users);
        })
        .catch((err) => {
          if (active) setError(err instanceof Error ? err.message : 'Admin view load error');
        });
    }
    return () => {
      active = false;
    };
  }, [currentUser.role]);

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch('/api/admin/users', {
        method: 'POST',
        body: JSON.stringify({ email, name, role, password }),
      });
      setEmail('');
      setName('');
      setPassword('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create user');
    }
  };

  const downloadProtectedBlob = async (url: string, fallbackName: string, label: string) => {
    setExportBusy(label);
    setError(null);
    setAdminNotice(null);
    try {
      const token = getAuthToken();
      const res = await fetch(url, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new Error(bodyText || `HTTP ${res.status} exporting ${label}`);
      }
      const blob = await res.blob();
      const cd = res.headers.get('content-disposition') || '';
      const fnMatch = /filename="([^"]+)"/.exec(cd);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = fnMatch?.[1] || fallbackName;
      a.click();
      setAdminNotice(`${label} exported (${Math.max(1, Math.round(blob.size / 1024))} KB).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to export ${label}`);
    } finally {
      setExportBusy(null);
    }
  };

  const verifyIntegrity = async () => {
    setExportBusy('verify');
    setError(null);
    setAdminNotice(null);
    try {
      const res = await apiFetch<{
        dbIntegrity: { ok: boolean; result: string };
        auditChain: { ok: boolean; checkedCount: number; brokenAtId?: string };
      }>('/api/admin/backup', {
        method: 'POST',
        body: JSON.stringify({ action: 'verify' }),
      });
      setAdminNotice(
        `SQLite Integrity: ${res.dbIntegrity.ok ? 'PASS' : 'FAIL'} (${res.dbIntegrity.result}) · Audit Chain: ${res.auditChain.ok ? 'VALID' : 'BROKEN'} (${res.auditChain.checkedCount} entries verified)`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Integrity check failed');
    } finally {
      setExportBusy(null);
    }
  };

  const verifyBackupRestore = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setExportBusy('restore');
    setError(null);
    setAdminNotice(null);
    try {
      const token = getAuthToken();
      const response = await fetch('/api/admin/backup/restore-verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/vnd.awm.encrypted-backup',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: file,
      });
      const responseText = await response.text();
      let payload: {
        error?: string;
        verification?: {
          schemaVersion: number;
          sourceSchemaVersion: number;
          tenantIsolation: { organizationCount: number };
          plaintextBytes: number;
        };
      } = {};
      try {
        payload = JSON.parse(responseText) as typeof payload;
      } catch {
        throw new Error('Restore verification returned an invalid response.');
      }
      if (!response.ok || !payload.verification) {
        throw new Error(payload.error || `Restore verification failed (HTTP ${response.status}).`);
      }
      setAdminNotice(
        `Isolated restore verification PASS · schema ${payload.verification.sourceSchemaVersion} → ${payload.verification.schemaVersion} · ${payload.verification.tenantIsolation.organizationCount} organizations · ${Math.max(1, Math.round(payload.verification.plaintextBytes / 1024))} KB`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Restore verification failed.');
    } finally {
      event.target.value = '';
      setExportBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      {currentUser.role === 'admin' && (
        <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-white">Project Deliverables, Backups &amp; Integrity</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Export the project archive or an encrypted database snapshot; verify backups in an isolated temporary database without replacing live data.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <input
                ref={restoreInputRef}
                type="file"
                accept=".awmbackup,application/vnd.awm.encrypted-backup"
                className="hidden"
                onChange={verifyBackupRestore}
              />
              <button
                onClick={() => downloadProtectedBlob('/api/admin/export-zip', 'awm-ai-cyber-security-platform.zip', 'Project ZIP')}
                disabled={Boolean(exportBusy)}
                className="px-3 py-2 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-medium rounded-lg flex items-center gap-1.5 whitespace-nowrap"
              >
                <Archive className="w-3.5 h-3.5" />
                {exportBusy === 'Project ZIP' ? 'Building ZIP...' : 'Download Full Project ZIP'}
              </button>
              <button
                onClick={() => downloadProtectedBlob('/api/admin/backup', 'awm-platform-backup.awmbackup', 'Encrypted Backup')}
                disabled={Boolean(exportBusy)}
                className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 font-medium rounded-lg flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5 text-sky-400" />
                {exportBusy === 'Encrypted Backup' ? 'Encrypting snapshot...' : 'Download Encrypted Backup'}
              </button>
              <button
                onClick={() => restoreInputRef.current?.click()}
                disabled={Boolean(exportBusy)}
                className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 font-medium rounded-lg flex items-center gap-1.5 whitespace-nowrap"
              >
                <ShieldCheck className="w-3.5 h-3.5 text-amber-300" />
                {exportBusy === 'restore' ? 'Verifying restore...' : 'Verify Backup Restore'}
              </button>
              <button
                onClick={verifyIntegrity}
                disabled={Boolean(exportBusy)}
                className="px-3 py-2 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-emerald-300 font-medium rounded-lg flex items-center gap-1.5 whitespace-nowrap"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                {exportBusy === 'verify' ? 'Verifying...' : 'Verify DB & Audit Chain'}
              </button>
            </div>
          </div>
          {adminNotice && (
            <div className="p-3 rounded-lg bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-300 font-mono">
              {adminNotice}
            </div>
          )}
        </div>
      )}

      {currentUser.role === 'admin' && (
        <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <h1 className="text-lg font-semibold text-white">RBAC User &amp; Access Administration</h1>
          {error && <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>}
          <form onSubmit={createUser} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-3">
              <label className="block text-xs text-slate-400 mb-1">Full Name</label>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div className="md:col-span-3">
              <label className="block text-xs text-slate-400 mb-1">Email</label>
              <input
                required
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Role</label>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value as 'analyst' | 'lead_analyst' | 'viewer' | 'admin')}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              >
                <option value="analyst">Analyst</option>
                <option value="lead_analyst">Lead Analyst</option>
                <option value="viewer">Viewer</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Password (8+)</label>
              <input
                required
                type="password"
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div className="md:col-span-2">
              <button
                type="submit"
                className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1"
              >
                <UserPlus className="w-3.5 h-3.5" /> Add User
              </button>
            </div>
          </form>

          <div className="overflow-x-auto pt-2">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Name</th>
                  <th className="py-2 pr-4">Email</th>
                  <th className="py-2 pr-4">Role</th>
                  <th className="py-2">Last Login</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2 pr-4 text-white">{u.name}</td>
                    <td className="py-2 pr-4 font-mono text-slate-300">{u.email}</td>
                    <td className="py-2 pr-4 font-mono text-sky-400">{u.role}</td>
                    <td className="py-2 font-mono text-slate-400">{u.last_login_at || 'Never'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {(currentUser.role === 'admin' ||
        currentUser.granular_role === 'platform_super_admin' ||
        currentUser.permissions?.includes('manage_users') ||
        currentUser.permissions?.includes('manage_departments') ||
        currentUser.permissions?.includes('manage_organization_settings')) && (
        <TenantGovernancePanel currentUser={currentUser} />
      )}

      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-3">
        <h2 className="text-base font-semibold text-white">Immutable Audit Log</h2>
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-xs text-left font-mono">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-4">Timestamp</th>
                <th className="py-2 pr-4">Operator</th>
                <th className="py-2 pr-4">Action</th>
                <th className="py-2">Resource</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="py-2 pr-4 text-slate-400">{l.created_at}</td>
                  <td className="py-2 pr-4 text-slate-200">{l.user_email}</td>
                  <td className="py-2 pr-4 text-sky-400">{l.action}</td>
                  <td className="py-2 text-slate-400">{l.resource_type}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function SettingsView({ currentUser }: { currentUser: UserRecord }) {
  const activeDeptMemberships = (currentUser.department_memberships || []).filter(
    (m) => m.status === 'active'
  );
  const resolvedPermissions = currentUser.permissions || [];

  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-5 text-xs">
      <div>
        <h1 className="text-lg font-semibold text-white">Platform Security &amp; Governance Settings</h1>
        <p className="text-slate-400 mt-1">
          AWM AI CYBER SECURITY PLATFORM · Built by AWM. Engineered by Eng. Abdulkadir Mohamud.
        </p>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-1.5">
          <div className="font-semibold text-white">Active Scope &amp; Safety Controls</div>
          <p className="text-slate-400">Cloud metadata SSRF protection: Enforced on all HTTP/WebSocket engines</p>
          <p className="text-slate-400">SQL Security Studio: Non-destructive probes only (data extraction disabled)</p>
          <p className="text-slate-400">Host shell execution: Disabled across all scanner APIs</p>
          <p className="text-slate-400">Secrets masking: Enforced prior to persistence and UI rendering</p>
        </div>
        <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-1.5">
          <div className="font-semibold text-white">Operator Tenant &amp; Identity Context</div>
          <p className="text-slate-300">Authenticated User: {currentUser.name} ({currentUser.email})</p>
          <p className="text-slate-400 font-mono">
            Account Category: {currentUser.account_category || 'enterprise'} · Status: {currentUser.account_status || 'active'}
          </p>
          <p className="text-slate-400 font-mono">
            Organization ID: {currentUser.organization_id || 'org-default-enterprise'}
          </p>
          <p className="text-slate-400 font-mono">
            Active Department Scope: {currentUser.department_id || 'Institution-Wide / Unscoped'}
          </p>
          <p className="text-slate-400 font-mono">
            Base Role: {currentUser.role} · Granular Role: {currentUser.granular_role || currentUser.role}
          </p>
          <p className="text-slate-400">Token Storage: In-memory Bearer session (zero browser storage persistence)</p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2">
          <div className="font-semibold text-white">
            Department Memberships ({activeDeptMemberships.length})
          </div>
          {activeDeptMemberships.length === 0 ? (
            <p className="text-slate-500">No specific department restrictions assigned.</p>
          ) : (
            <div className="space-y-1 font-mono text-[11px] text-slate-300">
              {activeDeptMemberships.map((dm) => (
                <div key={dm.id} className="flex items-center justify-between border-b border-slate-800/70 pb-1">
                  <span>{dm.department_id}</span>
                  <span className="text-sky-400">{dm.department_role}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2">
          <div className="font-semibold text-white">
            Resolved Permission Matrix ({resolvedPermissions.length})
          </div>
          {resolvedPermissions.length === 0 ? (
            <p className="text-slate-500">Standard base RBAC role mapping active.</p>
          ) : (
            <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
              {resolvedPermissions.map((perm) => (
                <span
                  key={perm}
                  className="px-2 py-0.5 bg-[#0c1322] border border-slate-800 rounded text-slate-300"
                >
                  {perm}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
