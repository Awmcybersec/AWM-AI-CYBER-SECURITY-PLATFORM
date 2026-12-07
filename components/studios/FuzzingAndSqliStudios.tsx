'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Database, Download, Play, ShieldCheck, Zap } from 'lucide-react';
import { apiFetch } from '../awm-api';
import HttpMessageViewer from '../studio/HttpMessageViewer';
import {
  StudioFindingsPane,
  StudioMode,
  StudioWorkspaceHeader,
  useEngineTelemetry,
} from '../studio/StudioChrome';
import type { ExecutionRuntimeRecord } from '@/lib/types';

interface FuzzHit {
  word: string;
  url: string;
  statusCode: number;
  sizeBytes: number;
  durationMs: number;
  contentType: string;
}

interface HttpHistorySample {
  method: string;
  url: string;
  status_code: number;
  content_type: string;
  request_headers_json: string;
  request_body: string;
  response_headers_json: string;
  response_body: string;
  duration_ms: number;
  size_bytes: number;
}

const FUZZ_PRESETS: Record<string, string> = {
  common: 'admin\nbackup\nrobots.txt\nhealth\nconfig\nsecret\nlogin\nopenapi.json',
  api: 'users\nadmin/config\nhealth\ngraphql\nmetrics\nopenapi.json\ntokens',
  files: '.env\n.git/HEAD\nbackup.sql\nconfig.json\nrobots.txt\nsitemap.xml',
};

const FUZZ_LEARNING_GUIDE = {
  whatIsTested:
    'Hidden directories, backup files, unlinked API routes, parameters, and virtual hosts using concurrent dictionary probes.',
  whyItMatters:
    'Orphaned backup files, admin consoles, or debug routes often bypass authentication or reveal source artifacts.',
  engineMechanism:
    'Executes bounded concurrent HTTP requests substituting FUZZ in URL/Host with status-code and byte-length filters.',
  interpretingResults:
    'Look for HTTP 200/301/403 outliers and unusual response byte lengths compared to baseline 404 responses.',
  remediationFocus:
    'Remove backup/config files from web roots, disable directory indexing, and enforce default-deny routing.',
};

export function FuzzingStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [urlTemplate, setUrlTemplate] = useState('http://127.0.0.1:3000/api/fixtures/site/FUZZ');
  const [fuzzMode, setFuzzMode] = useState<'directory' | 'file' | 'parameter' | 'vhost'>('directory');
  const [method, setMethod] = useState('GET');
  const [wordlist, setWordlist] = useState(FUZZ_PRESETS.common);
  const [includeCodes, setIncludeCodes] = useState('');
  const [excludeCodes, setExcludeCodes] = useState('404');
  const [minSize, setMinSize] = useState('');
  const [maxSize, setMaxSize] = useState('');
  const [concurrency, setConcurrency] = useState(4);
  const [delayMs, setDelayMs] = useState(20);
  const [runtimeId, setRuntimeId] = useState('native_awm');
  const [externalTool, setExternalTool] = useState<'ffuf' | 'gobuster'>('ffuf');
  const [runtimes, setRuntimes] = useState<ExecutionRuntimeRecord[]>([]);
  const [result, setResult] = useState<{ scanId: string; totalTested: number; hits: FuzzHit[]; rawOutput?: string; runtimeUsed?: string } | null>(null);
  const [selectedHit, setSelectedHit] = useState<FuzzHit | null>(null);
  const [hitExchange, setHitExchange] = useState<HttpHistorySample | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('fuzzing', busy);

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

  const runFuzz = async () => {
    setBusy(true);
    setError(null);
    try {
      const parseNumList = (s: string) =>
        s
          .split(',')
          .map((c) => parseInt(c.trim(), 10))
          .filter((n) => !Number.isNaN(n));
      const res = await apiFetch<{ scanId: string; totalTested: number; hits: FuzzHit[]; rawOutput?: string; runtimeUsed?: string }>('/api/engines/fuzzing', {
        method: 'POST',
        body: JSON.stringify({
          urlTemplate,
          mode: fuzzMode,
          method,
          wordlist: wordlist.split(/\r?\n/).filter(Boolean),
          filterStatusCodes: parseNumList(includeCodes),
          excludeStatusCodes: parseNumList(excludeCodes),
          minSize: minSize.trim() ? Number(minSize) : undefined,
          maxSize: maxSize.trim() ? Number(maxSize) : undefined,
          concurrency,
          delayMs,
          runtimeId,
          externalTool,
        }),
      });
      setResult(res);
      if (res.hits[0]) await inspectHit(res.hits[0]);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Fuzzing scan failed');
    } finally {
      setBusy(false);
    }
  };

  const inspectHit = async (hit: FuzzHit) => {
    setSelectedHit(hit);
    try {
      const res = await apiFetch<{ history: HttpHistorySample[] }>(
        `/api/engines/web?q=${encodeURIComponent(new URL(hit.url).pathname)}`
      );
      setHitExchange(res.history.find((h) => h.url === hit.url) || res.history[0] || null);
    } catch {
      setHitExchange(null);
    }
  };

  const exportCsv = () => {
    if (!result) return;
    const csv = [
      'word,status,size_bytes,duration_ms,content_type,url',
      ...result.hits.map(
        (h) => `${h.word},${h.statusCode},${h.sizeBytes},${h.durationMs},"${h.contentType}",${h.url}`
      ),
    ].join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    a.download = 'awm-fuzzing-hits.csv';
    a.click();
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="fuzzing"
        title="AWM Fuzzing Studio (FFUF-Style)"
        subtitle="Concurrent directory, file, parameter, and virtual-host fuzzer with status/size filters, rate limits, and captured exchange inspector."
        mode={mode}
        onModeChange={setMode}
        targetInput={urlTemplate}
        requiresApproval={true}
        telemetry={telemetry}
        learningGuide={FUZZ_LEARNING_GUIDE}
      />

      {/* Config Toolbar */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Method</label>
            <select
              value={method}
              onChange={(e) => setMethod(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option>GET</option>
              <option>POST</option>
              <option>HEAD</option>
            </select>
          </div>
          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-400 mb-1">Target URL Template (FUZZ marker)</label>
            <input
              value={urlTemplate}
              onChange={(e) => setUrlTemplate(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">Fuzz Mode</label>
            <select
              value={fuzzMode}
              onChange={(e) => setFuzzMode(e.target.value as 'directory' | 'file' | 'parameter' | 'vhost')}
              className="w-full px-2.5 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option value="directory">Directory Discovery</option>
              <option value="file">File / Backup Discovery</option>
              <option value="parameter">Parameter Fuzzing</option>
              <option value="vhost">Virtual Host Header</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <button
              onClick={runFuzz}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Zap className="w-3.5 h-3.5" /> {busy ? 'Fuzzing...' : 'Start Fuzz'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5 text-xs">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Match Codes (CSV)</label>
            <input
              value={includeCodes}
              onChange={(e) => setIncludeCodes(e.target.value)}
              placeholder="e.g. 200,403"
              className="w-full px-2 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Exclude Codes</label>
            <input
              value={excludeCodes}
              onChange={(e) => setExcludeCodes(e.target.value)}
              className="w-full px-2 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Min Size (B)</label>
            <input
              value={minSize}
              onChange={(e) => setMinSize(e.target.value)}
              placeholder="0"
              className="w-full px-2 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Max Size (B)</label>
            <input
              value={maxSize}
              onChange={(e) => setMaxSize(e.target.value)}
              placeholder="unlimited"
              className="w-full px-2 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Threads (1–8)</label>
            <input
              type="number"
              min={1}
              max={8}
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value) || 4)}
              className="w-full px-2 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Delay (ms)</label>
            <input
              type="number"
              min={0}
              max={1000}
              value={delayMs}
              onChange={(e) => setDelayMs(Number(e.target.value) || 0)}
              className="w-full px-2 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs pt-1 border-t border-slate-800/80">
          <span className="text-[11px] text-slate-400">Execution Engine / Runtime:</span>
          <select
            value={runtimeId}
            onChange={(e) => setRuntimeId(e.target.value)}
            className="px-2.5 py-1 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
          >
            <option value="native_awm">Native AWM HTTP Fuzzer</option>
            {runtimes.map((rt) => (
              <option key={rt.id} value={rt.id}>
                External ({rt.name})
              </option>
            ))}
          </select>
          {runtimeId !== 'native_awm' && (
            <select
              value={externalTool}
              onChange={(e) => setExternalTool(e.target.value as 'ffuf' | 'gobuster')}
              className="px-2.5 py-1 font-mono bg-[#070b14] border border-slate-800 rounded text-sky-300"
            >
              <option value="ffuf">ffuf (JSON)</option>
              <option value="gobuster">gobuster dir</option>
            </select>
          )}
        </div>

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* Split Workspace: Wordlist | Hits Table + Live Response Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-3 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Wordlist</span>
            <div className="flex gap-1 text-[10px]">
              <button onClick={() => setWordlist(FUZZ_PRESETS.common)} className="px-1.5 py-0.5 bg-[#070b14] border border-slate-800 rounded text-slate-300">
                Common
              </button>
              <button onClick={() => setWordlist(FUZZ_PRESETS.api)} className="px-1.5 py-0.5 bg-[#070b14] border border-slate-800 rounded text-slate-300">
                API
              </button>
              <button onClick={() => setWordlist(FUZZ_PRESETS.files)} className="px-1.5 py-0.5 bg-[#070b14] border border-slate-800 rounded text-slate-300">
                Files
              </button>
            </div>
          </div>
          <textarea
            rows={11}
            value={wordlist}
            onChange={(e) => setWordlist(e.target.value)}
            className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
          />
          <div className="text-[11px] font-mono text-slate-500">
            {wordlist.split(/\r?\n/).filter(Boolean).length} entries (max 120/run)
          </div>
        </div>

        <div className="lg:col-span-9 space-y-3">
          <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
              <span className="font-semibold text-white">
                {result ? `Discovered Hits (${result.hits.length} / ${result.totalTested} probes)` : 'Fuzzing Results'}
              </span>
              {result && (
                <button onClick={exportCsv} className="text-sky-400 flex items-center gap-1 text-[11px]">
                  <Download className="w-3 h-3" /> Export CSV
                </button>
              )}
            </div>
            <div className="max-h-56 overflow-y-auto">
              <table className="w-full text-xs text-left font-mono">
                <thead className="bg-[#070b14] text-slate-400 sticky top-0">
                  <tr>
                    <th className="p-2">Word</th>
                    <th className="p-2">Status</th>
                    <th className="p-2">Size</th>
                    <th className="p-2">Duration</th>
                    <th className="p-2">MIME</th>
                    <th className="p-2">URL</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {!result?.hits.length ? (
                    <tr>
                      <td colSpan={6} className="p-6 text-center text-slate-500">
                        Start Fuzzing to inspect filtered HTTP responses.
                      </td>
                    </tr>
                  ) : (
                    result.hits.map((h, i) => (
                      <tr
                        key={`${h.word}-${i}`}
                        onClick={() => inspectHit(h)}
                        className={`cursor-pointer hover:bg-[#111a2e] ${selectedHit === h ? 'bg-[#111a2e]' : ''}`}
                      >
                        <td className="p-2 text-slate-200">{h.word}</td>
                        <td className="p-2 tabular-nums text-emerald-400">{h.statusCode}</td>
                        <td className="p-2 tabular-nums text-slate-400">{h.sizeBytes}B</td>
                        <td className="p-2 tabular-nums text-slate-400">{h.durationMs}ms</td>
                        <td className="p-2 text-slate-400 truncate max-w-[120px]">{h.contentType || '—'}</td>
                        <td className="p-2 text-sky-400 truncate max-w-xs">{h.url}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {hitExchange && (
            <HttpMessageViewer
              title={`Hit Response — "${selectedHit?.word}"`}
              kind="response"
              maxHeightClass="max-h-56"
              payload={{
                statusCode: hitExchange.status_code,
                headers: hitExchange.response_headers_json,
                body: hitExchange.response_body,
                contentType: hitExchange.content_type,
                durationMs: hitExchange.duration_ms,
                sizeBytes: hitExchange.size_bytes,
              }}
            />
          )}
          {result?.rawOutput && (
            <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
              <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
                <span className="font-semibold text-white">Raw External Fuzzer Output ({result.runtimeUsed || 'runtime'})</span>
              </div>
              <pre className="p-3 text-[11px] font-mono text-slate-300 bg-[#070b14] max-h-48 overflow-auto whitespace-pre-wrap break-all">
                {result.rawOutput}
              </pre>
            </div>
          )}
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} title="Sensitive Discovery Findings" />
    </div>
  );
}

interface SqliObservation {
  technique: 'error_based' | 'boolean_based' | 'time_based' | 'union_indicator';
  parameter: string;
  probe: string;
  indicatorMatched: boolean;
  dbmsHint: string | null;
  baselineLength: number;
  probeLength: number;
  baselineMs: number;
  probeMs: number;
  statusCode: number;
  excerpt: string;
}

const SQLI_LEARNING_GUIDE = {
  whatIsTested:
    'SQL syntax error signatures, boolean predicate response-size differentials (1 AND 1=1 vs 1 AND 1=2), and bounded latency deltas.',
  whyItMatters:
    'Unparameterized SQL queries allow attackers to read, tamper, or bypass authentication logic across backend datastores.',
  engineMechanism:
    'Executes strictly non-destructive differential probes on a single parameter; table enumeration and data dumping are prohibited.',
  interpretingResults:
    'Compare Baseline vs Probe response lengths and milliseconds alongside DBMS error fingerprints (SQLite, PostgreSQL, MySQL).',
  remediationFocus:
    'Use parameterized queries / prepared statements for every SQL parameter and suppress verbose database error traces.',
};

export function SqliStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:3000/api/fixtures/site/search');
  const [parameter, setParameter] = useState('id');
  const [method, setMethod] = useState<'GET' | 'POST'>('GET');
  const [runtimeId, setRuntimeId] = useState('native_awm');
  const [runtimes, setRuntimes] = useState<ExecutionRuntimeRecord[]>([]);
  const [result, setResult] = useState<{
    scanId: string;
    observations: SqliObservation[];
    findingsCreated: number;
    rawOutput?: string;
    runtimeUsed?: string;
  } | null>(null);
  const [selectedObs, setSelectedObs] = useState<SqliObservation | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('sqli', busy);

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

  const runSqli = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{
        scanId: string;
        observations: SqliObservation[];
        findingsCreated: number;
        rawOutput?: string;
        runtimeUsed?: string;
      }>('/api/engines/sqli', {
        method: 'POST',
        body: JSON.stringify({ targetUrl, parameter, method, runtimeId }),
      });
      setResult(res);
      setSelectedObs(res.observations.find((o) => o.indicatorMatched) || res.observations[0] || null);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SQL Security probe failed');
    } finally {
      setBusy(false);
    }
  };

  const maxObservedMs = useMemo(() => {
    if (!result?.observations.length) return 100;
    return Math.max(100, ...result.observations.flatMap((o) => [o.baselineMs, o.probeMs]));
  }, [result]);

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="sqli"
        title="AWM SQL Security Studio (Non-Destructive Detection)"
        subtitle="Error-based DBMS fingerprinting, boolean response differential analysis, and bounded latency probes."
        mode={mode}
        onModeChange={setMode}
        targetInput={targetUrl}
        requiresApproval={true}
        telemetry={telemetry}
        learningGuide={SQLI_LEARNING_GUIDE}
        capabilityBadge="SAFE DETECTION ONLY · DATA DUMPING PROHIBITED"
      />

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
        <div className="flex items-center gap-2 text-xs text-emerald-300 bg-[#070b14] border border-emerald-500/30 rounded px-3 py-2">
          <ShieldCheck className="w-4 h-4 shrink-0" />
          <span>
            Non-Destructive Guard Active: AWM executes read-only syntax, boolean, and 1-second bounded timing probes only. Schema extraction/dumping is blocked by design.
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-6">
            <label className="block text-[11px] text-slate-400 mb-1">Authorized Endpoint URL</label>
            <input
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Parameter</label>
            <input
              value={parameter}
              onChange={(e) => setParameter(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">HTTP Method</label>
            <select
              value={method}
              onChange={(e) => setMethod(e.target.value as 'GET' | 'POST')}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <button
              onClick={runSqli}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> {busy ? 'Probing...' : 'Run Probes'}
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
            <option value="native_awm">Native AWM SQL Security Engine</option>
            {runtimes.map((rt) => (
              <option key={rt.id} value={rt.id}>
                SQLMap Non-Destructive ({rt.name})
              </option>
            ))}
          </select>
        </div>

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* Probe Matrix + Differential Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5 text-sky-400" /> Differential Probe Matrix
            </span>
            {result && (
              <span className="font-mono text-emerald-400 text-[11px]">
                {result.findingsCreated} new finding(s) persisted
              </span>
            )}
          </div>

          <table className="w-full text-xs text-left font-mono">
            <thead className="bg-[#070b14] text-slate-400 text-[11px]">
              <tr>
                <th className="p-2.5">Technique</th>
                <th className="p-2.5">Probe Payload</th>
                <th className="p-2.5">Length Δ</th>
                <th className="p-2.5">Latency Δ</th>
                <th className="p-2.5">Verdict</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {!result?.observations.length ? (
                <tr>
                  <td colSpan={5} className="p-6 text-center text-slate-500">
                    Run safe probes to compare baseline vs syntax/boolean/latency responses.
                  </td>
                </tr>
              ) : (
                result.observations.map((o, i) => (
                  <tr
                    key={`${o.technique}-${i}`}
                    onClick={() => setSelectedObs(o)}
                    className={`cursor-pointer hover:bg-[#111a2e] ${selectedObs === o ? 'bg-[#111a2e]' : ''}`}
                  >
                    <td className="p-2.5 text-sky-400">{o.technique}</td>
                    <td className="p-2.5 text-slate-200">{o.probe}</td>
                    <td className="p-2.5 tabular-nums text-slate-400">
                      {o.baselineLength}B / {o.probeLength}B
                    </td>
                    <td className="p-2.5 tabular-nums text-slate-400">
                      {o.baselineMs}ms / {o.probeMs}ms
                    </td>
                    <td className={`p-2.5 ${o.indicatorMatched ? 'text-rose-400 font-semibold' : 'text-slate-500'}`}>
                      {o.indicatorMatched ? `MATCH (${o.dbmsHint || 'Diff'})` : 'Negative'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3 text-xs">
          <div className="font-semibold text-white">Timing &amp; Response Comparison</div>
          {selectedObs ? (
            <div className="space-y-3 font-mono text-[11px]">
              <div className="space-y-1.5">
                <div className="flex justify-between text-slate-400">
                  <span>Baseline ({selectedObs.baselineMs}ms)</span>
                  <span>Probe ({selectedObs.probeMs}ms)</span>
                </div>
                <div className="space-y-1">
                  <div className="h-2 bg-[#070b14] rounded overflow-hidden">
                    <div
                      className="h-full bg-sky-500"
                      style={{ width: `${Math.min(100, (selectedObs.baselineMs / maxObservedMs) * 100)}%` }}
                    />
                  </div>
                  <div className="h-2 bg-[#070b14] rounded overflow-hidden">
                    <div
                      className={`h-full ${selectedObs.indicatorMatched ? 'bg-rose-500' : 'bg-cyan-400'}`}
                      style={{ width: `${Math.min(100, (selectedObs.probeMs / maxObservedMs) * 100)}%` }}
                    />
                  </div>
                </div>
              </div>

              <div>
                <div className="text-slate-400 mb-1">Response Excerpt (HTTP {selectedObs.statusCode})</div>
                <pre className="p-2.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 whitespace-pre-wrap break-all max-h-40 overflow-y-auto">
                  {selectedObs.excerpt}
                </pre>
              </div>
            </div>
          ) : (
            <p className="text-slate-500">Select a probe observation row to inspect response delta and excerpt.</p>
          )}
        </div>
      </div>

      {result?.rawOutput && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Raw SQLMap Output ({result.runtimeUsed || 'runtime'})</span>
          </div>
          <pre className="p-3 text-[11px] font-mono text-slate-300 bg-[#070b14] max-h-56 overflow-auto whitespace-pre-wrap break-all">
            {result.rawOutput}
          </pre>
        </div>
      )}

      <StudioFindingsPane telemetry={telemetry} title="Persisted SQL Security Findings" />
    </div>
  );
}
