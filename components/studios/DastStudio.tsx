'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { FolderTree, Globe, Play, Radar, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../awm-api';
import HttpMessageViewer from '../studio/HttpMessageViewer';
import {
  StudioFindingsPane,
  StudioMode,
  StudioWorkspaceHeader,
  useEngineTelemetry,
} from '../studio/StudioChrome';
import type { ExecutionRuntimeRecord } from '@/lib/types';

interface DastForm {
  action: string;
  method: string;
  inputs: string[];
}

interface DastResult {
  scanId: string;
  discoveredEndpoints: string[];
  discoveredForms?: DastForm[];
  alertsCreated: number;
  mode: 'passive' | 'active';
  rawOutput?: string;
  runtimeUsed?: string;
}

interface HistorySample {
  url: string;
  method: string;
  status_code: number;
  content_type: string;
  request_headers_json: string;
  request_body: string;
  response_headers_json: string;
  response_body: string;
  duration_ms: number;
  size_bytes: number;
}

const DAST_LEARNING_GUIDE = {
  whatIsTested:
    'Discovered web routes, HTML forms, JavaScript fetch() API endpoints, security headers, sensitive JSON leaks, and reflected XSS input sinks.',
  whyItMatters:
    'Dynamic crawling uncovers hidden endpoints, legacy admin forms, and runtime header misconfigurations invisible to static code inspection.',
  engineMechanism:
    'Passive mode inspects recorded HTTP history without attack probes. Active mode executes bounded crawling and controlled reflection probes after Human Approval.',
  interpretingResults:
    'Review the Sites Tree & Forms list to verify attack surface coverage, then inspect persisted alerts and raw HTTP request/response pairs.',
  remediationFocus:
    'Apply CSP and HSTS headers, strip internal fields from JSON DTOs, and HTML-encode dynamic query/form outputs.',
};

export default function DastStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:3000/api/fixtures/site');
  const [scanMode, setScanMode] = useState<'passive' | 'active'>('passive');
  const [maxDepth, setMaxDepth] = useState(2);
  const [maxPages, setMaxPages] = useState(12);
  const [openApiJson, setOpenApiJson] = useState('');
  const [runtimeId, setRuntimeId] = useState('native_awm');
  const [externalTool, setExternalTool] = useState<'whatweb' | 'nikto'>('whatweb');
  const [runtimes, setRuntimes] = useState<ExecutionRuntimeRecord[]>([]);
  const [result, setResult] = useState<DastResult | null>(null);
  const [selectedEndpoint, setSelectedEndpoint] = useState<string | null>(null);
  const [endpointTraffic, setEndpointTraffic] = useState<HistorySample | null>(null);
  const [centerTab, setCenterTab] = useState<'coverage' | 'forms' | 'openapi'>('coverage');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('dast', busy);

  useEffect(() => {
    let active = true;
    apiFetch<{ runtimes: ExecutionRuntimeRecord[] }>('/api/runtimes')
      .then((res) => {
        if (active) setRuntimes(res.runtimes || []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const runDast = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<DastResult>('/api/engines/dast', {
        method: 'POST',
        body: JSON.stringify({
          targetUrl,
          mode: scanMode,
          maxDepth,
          maxPages,
          openApiJson: openApiJson.trim() || undefined,
          runtimeId,
          externalTool,
        }),
      });
      setResult(res);
      setSelectedEndpoint(res.discoveredEndpoints[0] || null);
      if (res.discoveredEndpoints[0]) {
        await inspectEndpointTraffic(res.discoveredEndpoints[0]);
      }
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'DAST scan failed');
    } finally {
      setBusy(false);
    }
  };

  const inspectEndpointTraffic = async (url: string) => {
    setSelectedEndpoint(url);
    try {
      const res = await apiFetch<{ history: HistorySample[] }>(
        `/api/engines/web?q=${encodeURIComponent(new URL(url).pathname)}`
      );
      const exact = res.history.find((h) => h.url === url) || res.history[0] || null;
      setEndpointTraffic(exact);
    } catch {
      setEndpointTraffic(null);
    }
  };

  const coverageEndpoints = useMemo(() => {
    if (result?.discoveredEndpoints?.length) return result.discoveredEndpoints;
    const latestEv = telemetry.evidence.find((e) => e.evidence_type === 'dast_coverage');
    if (!latestEv) return [];
    try {
      const parsed = JSON.parse(latestEv.content_json) as { discovered?: string[] };
      return parsed.discovered || [];
    } catch {
      return [];
    }
  }, [result, telemetry.evidence]);

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="dast"
        title="AWM DAST Studio (Spider, Passive & Active Scanner)"
        subtitle="Crawls HTML/fetch links, parses forms & OpenAPI specs, runs zero-attack passive checks, and executes approval-gated active XSS/exposure probes."
        mode={mode}
        onModeChange={setMode}
        targetInput={targetUrl}
        requiresApproval={scanMode === 'active' || runtimeId !== 'native_awm'}
        telemetry={telemetry}
        learningGuide={DAST_LEARNING_GUIDE}
        capabilityBadge="STATIC HTML/FETCH CRAWLER + KALI WEB PROBES"
      />

      {/* DAST Execution Control Bar */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-400 mb-1">Authorized Target URL</label>
            <input
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">Scan Mode</label>
            <select
              value={scanMode}
              onChange={(e) => setScanMode(e.target.value as 'passive' | 'active')}
              className="w-full px-2.5 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option value="passive">Passive (Zero Attack Requests)</option>
              <option value="active">Spider + Active Probes (Requires Approval)</option>
            </select>
          </div>
          <div className="md:col-span-1">
            <label className="block text-[11px] text-slate-400 mb-1">Depth</label>
            <input
              type="number"
              min={1}
              max={3}
              value={maxDepth}
              onChange={(e) => setMaxDepth(Number(e.target.value) || 2)}
              className="w-full px-2 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-1">
            <label className="block text-[11px] text-slate-400 mb-1">Max Pages</label>
            <input
              type="number"
              min={1}
              max={25}
              value={maxPages}
              onChange={(e) => setMaxPages(Number(e.target.value) || 12)}
              className="w-full px-2 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <button
              onClick={runDast}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> {busy ? 'Running...' : 'Launch DAST'}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs pt-1 border-t border-slate-800/80">
          <span className="text-[11px] text-slate-400">Execution Engine / Runtime:</span>
          <select
            value={runtimeId}
            onChange={(e) => setRuntimeId(e.target.value)}
            className="px-2.5 py-1 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
          >
            <option value="native_awm">Native AWM DAST Engine</option>
            {runtimes.map((rt) => (
              <option key={rt.id} value={rt.id}>
                External ({rt.name})
              </option>
            ))}
          </select>
          {runtimeId !== 'native_awm' && (
            <select
              value={externalTool}
              onChange={(e) => setExternalTool(e.target.value as 'whatweb' | 'nikto')}
              className="px-2.5 py-1 font-mono bg-[#070b14] border border-slate-800 rounded text-sky-300"
            >
              <option value="whatweb">WhatWeb Tech Fingerprinter</option>
              <option value="nikto">Nikto Web Vulnerability Scanner</option>
            </select>
          )}
        </div>

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* ZAP-style 3-Pane Workspace: Sites Tree | Center Controls/Forms/OpenAPI | Evidence Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Sites & Discovered Surface Tree */}
        <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden flex flex-col">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <FolderTree className="w-3.5 h-3.5 text-sky-400" /> Sites &amp; URL Tree
            </span>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">{coverageEndpoints.length}</span>
          </div>
          <div className="p-2 max-h-[380px] overflow-y-auto space-y-1 font-mono text-[11px]">
            {coverageEndpoints.length === 0 ? (
              <p className="text-slate-500 p-4 text-center">Run Passive or Active DAST to populate discovered endpoints.</p>
            ) : (
              coverageEndpoints.map((ep) => (
                <button
                  key={ep}
                  onClick={() => inspectEndpointTraffic(ep)}
                  className={`w-full px-2.5 py-1.5 rounded text-left flex items-center gap-1.5 truncate ${
                    selectedEndpoint === ep
                      ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                      : 'text-slate-300 hover:bg-[#111a2e] border border-transparent'
                  }`}
                >
                  <Globe className="w-3 h-3 text-sky-400 shrink-0" />
                  <span className="truncate">{ep}</span>
                </button>
              ))
            )}
          </div>
        </div>

        {/* Center/Right: Tabs + Live HTTP Evidence */}
        <div className="lg:col-span-8 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden flex flex-col">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex gap-1">
              {(
                [
                  ['coverage', 'Endpoint Inspector'],
                  ['forms', `Discovered Forms (${result?.discoveredForms?.length ?? 0})`],
                  ['openapi', 'OpenAPI Seed'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  onClick={() => setCenterTab(id)}
                  className={`px-2.5 py-1 text-xs rounded ${
                    centerTab === id ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            {result && (
              <div className="text-[11px] font-mono text-emerald-400 flex items-center gap-1.5">
                <Radar className="w-3.5 h-3.5" />
                <span>
                  {result.mode.toUpperCase()} · {result.discoveredEndpoints.length} URLs · {result.alertsCreated} new alerts
                </span>
              </div>
            )}
          </div>

          <div className="p-3">
            {centerTab === 'coverage' && (
              <div className="space-y-3">
                {endpointTraffic ? (
                  <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
                    <HttpMessageViewer
                      title="Spider Request"
                      kind="request"
                      maxHeightClass="max-h-72"
                      payload={{
                        method: endpointTraffic.method,
                        url: endpointTraffic.url,
                        headers: endpointTraffic.request_headers_json,
                        body: endpointTraffic.request_body,
                      }}
                    />
                    <HttpMessageViewer
                      title="Observed Response"
                      kind="response"
                      maxHeightClass="max-h-72"
                      payload={{
                        statusCode: endpointTraffic.status_code,
                        headers: endpointTraffic.response_headers_json,
                        body: endpointTraffic.response_body,
                        contentType: endpointTraffic.content_type,
                        durationMs: endpointTraffic.duration_ms,
                        sizeBytes: endpointTraffic.size_bytes,
                      }}
                    />
                  </div>
                ) : (
                  <div className="p-8 text-center text-xs text-slate-500">
                    Select any discovered URL from the left Sites Tree to inspect its captured HTTP request and response.
                  </div>
                )}
              </div>
            )}

            {centerTab === 'forms' && (
              <div className="border border-slate-800 rounded overflow-hidden">
                {!result?.discoveredForms?.length ? (
                  <div className="p-6 text-center text-xs text-slate-500">
                    No HTML forms discovered yet (run Spider + Active Scan on an HTML target).
                  </div>
                ) : (
                  <table className="w-full text-xs text-left font-mono">
                    <thead className="bg-[#070b14] text-slate-400">
                      <tr>
                        <th className="p-2">Method</th>
                        <th className="p-2">Form Action</th>
                        <th className="p-2">Input Fields</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {result.discoveredForms.map((f, idx) => (
                        <tr key={idx}>
                          <td className="p-2 text-sky-400">{f.method}</td>
                          <td className="p-2 text-slate-200">{f.action}</td>
                          <td className="p-2 text-amber-300">{f.inputs.join(', ') || '(none)'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {centerTab === 'openapi' && (
              <div className="space-y-2">
                <div className="text-xs text-slate-400 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-sky-400" />
                  <span>Paste an OpenAPI JSON snippet to seed DAST discovery paths prior to crawling.</span>
                </div>
                <textarea
                  rows={8}
                  value={openApiJson}
                  onChange={(e) => setOpenApiJson(e.target.value)}
                  placeholder='{"paths": {"/api/fixtures/api/users": {"get": {}}}}'
                  className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
            )}
          </div>
        </div>
      </div>

      {result?.rawOutput && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Raw External DAST Output ({result.runtimeUsed || 'runtime'})</span>
          </div>
          <pre className="p-3 text-[11px] font-mono text-slate-300 bg-[#070b14] max-h-56 overflow-auto whitespace-pre-wrap break-all">
            {result.rawOutput}
          </pre>
        </div>
      )}

      <StudioFindingsPane telemetry={telemetry} title="DAST Active & Passive Security Alerts" />
    </div>
  );
}
