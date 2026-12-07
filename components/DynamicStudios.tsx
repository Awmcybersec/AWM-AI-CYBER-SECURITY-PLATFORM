'use client';

import React, { useEffect, useState } from 'react';
import { Play, Download, Plus, CheckCircle2, ShieldCheck } from 'lucide-react';
import { apiFetch, severityLabelClass } from './awm-api';

export function DastStudioView() {
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:3000/api/fixtures/site');
  const [mode, setMode] = useState<'passive' | 'active'>('passive');
  const [openApiJson, setOpenApiJson] = useState('');
  const [result, setResult] = useState<{
    scanId: string;
    discoveredEndpoints: string[];
    alertsCreated: number;
    mode: string;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<typeof result>('/api/engines/dast', {
        method: 'POST',
        body: JSON.stringify({ targetUrl, mode, openApiJson }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'DAST failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM DAST Studio (OWASP ZAP-Style)"
      subtitle="Traditional & JS-aware endpoint spider, OpenAPI import, zero-attack Passive Analyzer, and Human-Approved Active Scanner."
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-6">
          <label className="block text-xs text-slate-400 mb-1">Target Application URL</label>
          <input
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-3">
          <label className="block text-xs text-slate-400 mb-1">Scan Mode</label>
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value as 'passive' | 'active')}
            className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="passive">Passive Analysis (Zero Attack Probes)</option>
            <option value="active">Spider + Active Scan (Requires Approval)</option>
          </select>
        </div>
        <div className="md:col-span-3">
          <button
            onClick={run}
            disabled={busy}
            className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> {busy ? 'Running DAST...' : 'Execute DAST'}
          </button>
        </div>
      </div>

      <div>
        <label className="block text-xs text-slate-400 mb-1">Optional OpenAPI JSON Seed</label>
        <textarea
          rows={3}
          value={openApiJson}
          onChange={(e) => setOpenApiJson(e.target.value)}
          placeholder='{"paths": {"/api/fixtures/api/users": {"get": {}}}}'
          className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        />
      </div>

      {result && (
        <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2 text-xs">
          <div className="font-medium text-emerald-400">
            Completed ({result.mode}) · Scan ID: {result.scanId} · Alerts Created: {result.alertsCreated}
          </div>
          <div className="text-slate-400">Discovered Endpoints ({result.discoveredEndpoints.length}):</div>
          <div className="font-mono text-slate-300 space-y-1 max-h-48 overflow-y-auto">
            {result.discoveredEndpoints.map((ep) => (
              <div key={ep}>{ep}</div>
            ))}
          </div>
        </div>
      )}
    </StudioCard>
  );
}

export function NetworkDiscoveryView() {
  const [targetHost, setTargetHost] = useState('127.0.0.1');
  const [profile, setProfile] = useState<'quick' | 'web' | 'database' | 'custom'>('web');
  const [customPorts, setCustomPorts] = useState('80,443,3000,5432,8080');
  const [result, setResult] = useState<{
    scanId: string;
    host: string;
    resolvedIps: string[];
    capabilityNote: string;
    results: Array<{
      port: number;
      state: string;
      serviceEstimate: string;
      confidence: string;
      banner: string;
      latencyMs: number;
    }>;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const ports = customPorts
        .split(',')
        .map((p) => parseInt(p.trim(), 10))
        .filter((n) => !Number.isNaN(n));
      const res = await apiFetch<typeof result>('/api/engines/network', {
        method: 'POST',
        body: JSON.stringify({ targetHost, profile, customPorts: ports }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network scan failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM Network Discovery Studio (Nmap-Style)"
      subtitle="TCP connect port inventory, banner grabbing, confirmed vs estimated service identification, and exportable results."
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-4">
          <label className="block text-xs text-slate-400 mb-1">Authorized Host / IP</label>
          <input
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-3">
          <label className="block text-xs text-slate-400 mb-1">Scan Profile</label>
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value as 'quick' | 'web' | 'database' | 'custom')}
            className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="quick">Quick Common Ports</option>
            <option value="web">Web Ports</option>
            <option value="database">Database Ports</option>
            <option value="custom">Custom Port List</option>
          </select>
        </div>
        <div className="md:col-span-3">
          <label className="block text-xs text-slate-400 mb-1">Custom Ports (CSV)</label>
          <input
            value={customPorts}
            onChange={(e) => setCustomPorts(e.target.value)}
            disabled={profile !== 'custom'}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 disabled:opacity-50"
          />
        </div>
        <div className="md:col-span-2">
          <button
            onClick={run}
            disabled={busy}
            className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> {busy ? 'Scanning...' : 'Scan Ports'}
          </button>
        </div>
      </div>

      {result && (
        <div className="space-y-3">
          <div className="text-xs text-slate-400">
            Resolved IPs: <span className="font-mono text-slate-200">{result.resolvedIps.join(', ')}</span> ·{' '}
            {result.capabilityNote}
          </div>
          <div className="overflow-x-auto border border-slate-800 rounded-lg">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#070b14] text-slate-400">
                <tr>
                  <th className="p-2.5">Port</th>
                  <th className="p-2.5">State</th>
                  <th className="p-2.5">Service</th>
                  <th className="p-2.5">Confidence</th>
                  <th className="p-2.5">Latency</th>
                  <th className="p-2.5">Observed Banner</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {result.results.map((r) => (
                  <tr key={r.port}>
                    <td className="p-2.5 tabular-nums text-sky-400">{r.port}/tcp</td>
                    <td className={`p-2.5 ${r.state === 'open' ? 'text-emerald-400' : 'text-slate-500'}`}>{r.state}</td>
                    <td className="p-2.5 text-slate-200">{r.serviceEstimate}</td>
                    <td className="p-2.5 text-slate-400">{r.confidence}</td>
                    <td className="p-2.5 tabular-nums text-slate-400">{r.latencyMs}ms</td>
                    <td className="p-2.5 text-slate-400 truncate max-w-xs">{r.banner || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </StudioCard>
  );
}

export function FuzzingStudioView() {
  const [urlTemplate, setUrlTemplate] = useState('http://127.0.0.1:3000/api/fixtures/site/FUZZ');
  const [mode, setMode] = useState<'directory' | 'file' | 'parameter' | 'vhost'>('directory');
  const [wordlist, setWordlist] = useState('admin\nbackup\nrobots.txt\nhealth\nconfig\nsecret\nlogin');
  const [excludeCodes, setExcludeCodes] = useState('404');
  const [result, setResult] = useState<{
    scanId: string;
    totalTested: number;
    hits: Array<{ word: string; url: string; statusCode: number; sizeBytes: number; durationMs: number }>;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const ex = excludeCodes
        .split(',')
        .map((c) => parseInt(c.trim(), 10))
        .filter((n) => !Number.isNaN(n));
      const res = await apiFetch<typeof result>('/api/engines/fuzzing', {
        method: 'POST',
        body: JSON.stringify({
          urlTemplate,
          mode,
          wordlist: wordlist.split(/\r?\n/).filter(Boolean),
          excludeStatusCodes: ex,
        }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Fuzzing failed');
    } finally {
      setBusy(false);
    }
  };

  const exportCsv = () => {
    if (!result) return;
    const csv = [
      'word,status,size_bytes,duration_ms,url',
      ...result.hits.map((h) => `${h.word},${h.statusCode},${h.sizeBytes},${h.durationMs},${h.url}`),
    ].join('\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    a.download = 'awm-fuzzing-hits.csv';
    a.click();
  };

  return (
    <StudioCard
      title="AWM Fuzzing Studio (FFUF-Style)"
      subtitle="Concurrent directory, file, parameter, and virtual-host discovery with status/size/time filters and rate control."
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-6">
          <label className="block text-xs text-slate-400 mb-1">Target URL Template (use FUZZ keyword)</label>
          <input
            value={urlTemplate}
            onChange={(e) => setUrlTemplate(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs text-slate-400 mb-1">Mode</label>
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value as 'directory' | 'file' | 'parameter' | 'vhost')}
            className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="directory">Directory</option>
            <option value="file">File</option>
            <option value="parameter">Parameter</option>
            <option value="vhost">Virtual Host</option>
          </select>
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs text-slate-400 mb-1">Exclude Codes</label>
          <input
            value={excludeCodes}
            onChange={(e) => setExcludeCodes(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-2">
          <button
            onClick={run}
            disabled={busy}
            className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> {busy ? 'Fuzzing...' : 'Start Fuzz'}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4">
          <label className="block text-xs text-slate-400 mb-1">Wordlist</label>
          <textarea
            rows={7}
            value={wordlist}
            onChange={(e) => setWordlist(e.target.value)}
            className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="lg:col-span-8">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs text-slate-400">
              {result ? `Discovered ${result.hits.length} / ${result.totalTested} probes` : 'Results table'}
            </span>
            {result && (
              <button onClick={exportCsv} className="text-xs text-sky-400 flex items-center gap-1">
                <Download className="w-3.5 h-3.5" /> Export CSV
              </button>
            )}
          </div>
          <div className="border border-slate-800 rounded-lg overflow-x-auto max-h-56 overflow-y-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="bg-[#070b14] text-slate-400">
                <tr>
                  <th className="p-2">Word</th>
                  <th className="p-2">Status</th>
                  <th className="p-2">Size</th>
                  <th className="p-2">Time</th>
                  <th className="p-2">URL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {result?.hits.map((h, i) => (
                  <tr key={i}>
                    <td className="p-2 text-slate-200">{h.word}</td>
                    <td className="p-2 text-emerald-400 tabular-nums">{h.statusCode}</td>
                    <td className="p-2 text-slate-400 tabular-nums">{h.sizeBytes}B</td>
                    <td className="p-2 text-slate-400 tabular-nums">{h.durationMs}ms</td>
                    <td className="p-2 text-slate-300 truncate max-w-xs">{h.url}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </StudioCard>
  );
}

export function SqliStudioView() {
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:3000/api/fixtures/site/search');
  const [parameter, setParameter] = useState('id');
  const [result, setResult] = useState<{
    scanId: string;
    findingsCreated: number;
    observations: Array<{
      technique: string;
      probe: string;
      indicatorMatched: boolean;
      dbmsHint: string | null;
      baselineMs: number;
      probeMs: number;
      excerpt: string;
    }>;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<typeof result>('/api/engines/sqli', {
        method: 'POST',
        body: JSON.stringify({ targetUrl, parameter }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SQLi check failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM SQL Security Studio (SQLMap-Style Safe Detection)"
      subtitle="Non-destructive error-based, boolean differential, and bounded time-based parameter checks. Destructive extraction/dumping is strictly prohibited."
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-7">
          <label className="block text-xs text-slate-400 mb-1">Target Endpoint URL</label>
          <input
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs text-slate-400 mb-1">Parameter</label>
          <input
            value={parameter}
            onChange={(e) => setParameter(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-3">
          <button
            onClick={run}
            disabled={busy}
            className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> {busy ? 'Testing...' : 'Run Safe SQLi Probes'}
          </button>
        </div>
      </div>

      {result && (
        <div className="space-y-3">
          <div className="text-xs text-emerald-400">
            Completed · Scan ID: {result.scanId} · New Findings Persisted: {result.findingsCreated}
          </div>
          <div className="space-y-2">
            {result.observations.map((o, i) => (
              <div key={i} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-medium text-slate-200">
                    {o.technique} · probe: {o.probe}
                  </span>
                  <span className={o.indicatorMatched ? 'text-rose-400 font-semibold' : 'text-slate-500'}>
                    {o.indicatorMatched ? `INDICATOR MATCHED (${o.dbmsHint || 'Differential'})` : 'Negative'}
                  </span>
                </div>
                <div className="text-slate-400 font-mono text-[11px] mt-1">{o.excerpt}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </StudioCard>
  );
}

export function TemplatesStudioView() {
  const [baseUrl, setBaseUrl] = useState('http://127.0.0.1:3000/api/fixtures/site');
  const [customYaml, setCustomYaml] = useState(`id: awm-custom-robots-check
info:
  name: Robots.txt Administrative Path Disclosure
  severity: info
  category: Reconnaissance
  description: Checks if robots.txt exposes admin or backup paths.
  remediation: Avoid relying on robots.txt for access control.
http:
  - method: GET
    path: /api/fixtures/site/robots.txt
    matchers_condition: and
    matchers:
      - type: status
        values: [200]
      - type: word
        values: ['Disallow:']`);
  const [feedInfo, setFeedInfo] = useState<{ catalogVersion: string; lastUpdated: string } | null>(null);
  const [matches, setMatches] = useState<Array<{ templateId: string; name: string; severity: string; matchedUrl: string; evidence: string }>>([]);
  const [validationMsg, setValidationMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{ feedMetadata: { catalogVersion: string; lastUpdated: string } }>('/api/engines/templates')
      .then((r) => setFeedInfo(r.feedMetadata))
      .catch(() => {});
  }, []);

  const validateTemplate = async () => {
    setError(null);
    try {
      const res = await apiFetch<{ valid: boolean; error?: string }>('/api/engines/templates', {
        method: 'POST',
        body: JSON.stringify({ action: 'validate', yamlContent: customYaml }),
      });
      setValidationMsg(res.valid ? 'YAML Template Schema Validated Successfully' : `Invalid: ${res.error}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Validation failed');
    }
  };

  const runScan = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{
        matches: typeof matches;
        templatesExecuted: number;
      }>('/api/engines/templates', {
        method: 'POST',
        body: JSON.stringify({ baseUrl, customTemplateYaml: customYaml }),
      });
      setMatches(res.matches);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Template scan failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM Vulnerability Template Scanner"
      subtitle={`Multi-signal YAML template engine (${feedInfo ? `${feedInfo.catalogVersion} · Updated ${feedInfo.lastUpdated}` : 'Curated AWM Catalog'}). Never confirms CVEs from version strings alone.`}
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-7">
          <label className="block text-xs text-slate-400 mb-1">Target Base URL</label>
          <input
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-2">
          <button
            onClick={validateTemplate}
            className="w-full py-2 px-3 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg"
          >
            Validate YAML
          </button>
        </div>
        <div className="md:col-span-3">
          <button
            onClick={runScan}
            disabled={busy}
            className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> {busy ? 'Scanning...' : 'Execute Templates'}
          </button>
        </div>
      </div>

      {validationMsg && <div className="text-xs text-sky-300">{validationMsg}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div>
          <label className="block text-xs text-slate-400 mb-1">Custom AWM YAML Template</label>
          <textarea
            rows={10}
            value={customYaml}
            onChange={(e) => setCustomYaml(e.target.value)}
            className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="space-y-2">
          <div className="text-xs text-slate-400">Template Matches ({matches.length})</div>
          {matches.map((m, i) => (
            <div key={i} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs">
              <div className="flex items-center justify-between">
                <span className="font-medium text-white">{m.name}</span>
                <span className={`px-2 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(m.severity)}`}>
                  {m.severity}
                </span>
              </div>
              <div className="font-mono text-[11px] text-slate-400 mt-1">{m.evidence}</div>
            </div>
          ))}
        </div>
      </div>
    </StudioCard>
  );
}

export function ReconStudioView() {
  const [domain, setDomain] = useState('localhost');
  const [result, setResult] = useState<{
    domain: string;
    wildcardDetected: boolean;
    ctLogStatus: string;
    records: Record<string, unknown>;
    discoveredSubdomains: Array<{ subdomain: string; ips: string[]; source: string }>;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<typeof result>('/api/engines/recon', {
        method: 'POST',
        body: JSON.stringify({ domain }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recon failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM Reconnaissance Studio"
      subtitle="DNS record enumeration (A, AAAA, MX, NS, TXT, CNAME, SOA), wildcard DNS detection, subdomain probing, and CT log lookup."
      error={error}
    >
      <div className="flex gap-3 items-end">
        <div className="flex-1">
          <label className="block text-xs text-slate-400 mb-1">Authorized Domain (register external domains in Asset Inventory first)</label>
          <input
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <button
          onClick={run}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
        >
          {busy ? 'Enumerating...' : 'Run Reconnaissance'}
        </button>
      </div>
      {result && (
        <div className="space-y-3 text-xs">
          <div className="text-slate-300">
            Wildcard DNS: <span className="font-mono">{String(result.wildcardDetected)}</span> · CT Logs: {result.ctLogStatus}
          </div>
          <pre className="p-3 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto">
            {JSON.stringify(result.records, null, 2)}
          </pre>
        </div>
      )}
    </StudioCard>
  );
}

export function DnsTlsStudioView() {
  const [targetHost, setTargetHost] = useState('localhost');
  const [port, setPort] = useState('443');
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/engines/dns-tls', {
        method: 'POST',
        body: JSON.stringify({ targetHost, port: Number(port) }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'DNS & TLS inspection failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM DNS &amp; TLS Analyzer"
      subtitle="Live TLS certificate chain & expiry audit, cipher suite inspection, HSTS verification, and SPF/DMARC/CAA DNS security checks."
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-7">
          <label className="block text-xs text-slate-400 mb-1">Authorized Hostname</label>
          <input
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs text-slate-400 mb-1">TLS Port</label>
          <input
            value={port}
            onChange={(e) => setPort(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-3">
          <button
            onClick={run}
            disabled={busy}
            className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
          >
            {busy ? 'Inspecting...' : 'Inspect DNS & TLS'}
          </button>
        </div>
      </div>
      {result && (
        <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto">
          {JSON.stringify(result, null, 2)}
        </pre>
      )}
    </StudioCard>
  );
}

export function ApiSecurityView() {
  const [baseUrl, setBaseUrl] = useState('http://127.0.0.1:3000/api/fixtures/api');
  const [bolaTemplateUrl, setBolaTemplateUrl] = useState('http://127.0.0.1:3000/api/fixtures/api/users/{id}');
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/engines/api-security', {
        method: 'POST',
        body: JSON.stringify({ baseUrl, bolaTemplateUrl }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API security audit failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM API Security Studio"
      subtitle="REST OpenAPI specification ingestion, GraphQL introspection testing, rate-limit header checks, sensitive field exposure, and BOLA/IDOR checks."
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-5">
          <label className="block text-xs text-slate-400 mb-1">API Base URL</label>
          <input
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-5">
          <label className="block text-xs text-slate-400 mb-1">BOLA / IDOR Probe Template</label>
          <input
            value={bolaTemplateUrl}
            onChange={(e) => setBolaTemplateUrl(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-2">
          <button
            onClick={run}
            disabled={busy}
            className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
          >
            {busy ? 'Auditing...' : 'Audit API'}
          </button>
        </div>
      </div>
      {result && (
        <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto">
          {JSON.stringify(result, null, 2)}
        </pre>
      )}
    </StudioCard>
  );
}

export function AuthAndJwtStudioView() {
  // Sample unsigned/weak JWT for instant deterministic demonstration (never a real credential)
  const [jwtToken, setJwtToken] = useState(
    'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJsYWJfMTAxIiwicm9sZSI6InVzZXIiLCJwYXNzd29yZEhhc2giOiJzeW50aGV0aWMifQ.'
  );
  const [jwtResult, setJwtResult] = useState<Record<string, unknown> | null>(null);

  const [protectedAdminUrl, setProtectedAdminUrl] = useState('http://127.0.0.1:3000/api/fixtures/api/admin/config');
  const [lowPrivilegeToken, setLowPrivilegeToken] = useState('lab-user-token');
  const [authResult, setAuthResult] = useState<Record<string, unknown> | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const analyzeJwt = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/engines/jwt', {
        method: 'POST',
        body: JSON.stringify({ token: jwtToken, targetLabel: 'Submitted JWT Token' }),
      });
      setJwtResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JWT analysis failed');
    } finally {
      setBusy(false);
    }
  };

  const testRbac = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/engines/auth-access', {
        method: 'POST',
        body: JSON.stringify({ protectedAdminUrl, lowPrivilegeToken }),
      });
      setAuthResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'RBAC boundary test failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <StudioCard
        title="AWM JWT Security Analyzer"
        subtitle="Deterministic header/claim inspection, alg=none & signature checks, expiry/lifetime validation, and sensitive claim detection. Never forges tokens."
        error={error}
      >
        <textarea
          rows={3}
          value={jwtToken}
          onChange={(e) => setJwtToken(e.target.value)}
          className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        />
        <button
          onClick={analyzeJwt}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
        >
          Analyze JWT Structure &amp; Claims
        </button>
        {jwtResult && (
          <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto">
            {JSON.stringify(jwtResult, null, 2)}
          </pre>
        )}
      </StudioCard>

      <StudioCard
        title="AWM Authentication &amp; Access Control Boundary Tester"
        subtitle="Verifies server-side RBAC enforcement by comparing unauthenticated vs low-privilege authorized test credentials against privileged endpoints."
        error={null}
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-6">
            <label className="block text-xs text-slate-400 mb-1">Privileged Endpoint URL</label>
            <input
              value={protectedAdminUrl}
              onChange={(e) => setProtectedAdminUrl(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            />
          </div>
          <div className="md:col-span-4">
            <label className="block text-xs text-slate-400 mb-1">Low-Privilege Test Token</label>
            <input
              value={lowPrivilegeToken}
              onChange={(e) => setLowPrivilegeToken(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <button
              onClick={testRbac}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
            >
              Test Boundary
            </button>
          </div>
        </div>
        {authResult && (
          <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto">
            {JSON.stringify(authResult, null, 2)}
          </pre>
        )}
      </StudioCard>
    </div>
  );
}

export function WebSocketStudioView() {
  const [wsUrl, setWsUrl] = useState('ws://127.0.0.1:3000/ws');
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/engines/websocket', {
        method: 'POST',
        body: JSON.stringify({ wsUrl }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'WebSocket audit failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM WebSocket Security Studio"
      subtitle="RFC 6455 upgrade handshake inspection, Cross-Site WebSocket Hijacking (Origin validation) test, and unauthenticated upgrade verification."
      error={error}
    >
      <div className="flex gap-3 items-end">
        <div className="flex-1">
          <label className="block text-xs text-slate-400 mb-1">Authorized WebSocket Endpoint (ws:// or wss://)</label>
          <input
            value={wsUrl}
            onChange={(e) => setWsUrl(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <button
          onClick={run}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
        >
          {busy ? 'Testing Handshake...' : 'Audit WebSocket'}
        </button>
      </div>
      {result && (
        <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto">
          {JSON.stringify(result, null, 2)}
        </pre>
      )}
    </StudioCard>
  );
}

export function OastStudioView() {
  const [label, setLabel] = useState('SSRF / Blind Callback Probe');
  const [tokens, setTokens] = useState<Array<{ token: string; label: string; created_at: string }>>([]);
  const [callbacks, setCallbacks] = useState<
    Array<{ id: string; token: string; protocol: string; method: string; source_ip: string; recorded_at: string; body: string }>
  >([]);
  const [selfTestMsg, setSelfTestMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    const res = await apiFetch<{ tokens: typeof tokens; callbacks: typeof callbacks }>('/api/engines/oast');
    setTokens(res.tokens);
    setCallbacks(res.callbacks);
  };

  useEffect(() => {
    let active = true;
    apiFetch<{ tokens: typeof tokens; callbacks: typeof callbacks }>('/api/engines/oast')
      .then((res) => {
        if (active) {
          setTokens(res.tokens);
          setCallbacks(res.callbacks);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const issueToken = async () => {
    setBusy(true);
    try {
      await apiFetch('/api/engines/oast', {
        method: 'POST',
        body: JSON.stringify({ label }),
      });
      await load();
    } finally {
      setBusy(false);
    }
  };

  const runSelfTest = async () => {
    setBusy(true);
    try {
      const res = await apiFetch<{ verified: boolean; callbackUrl: string }>('/api/engines/oast', {
        method: 'POST',
        body: JSON.stringify({ action: 'self_test' }),
      });
      setSelfTestMsg(
        res.verified
          ? `OAST HTTP Callback Verified Operational (${res.callbackUrl})`
          : 'Callback verification did not record interaction'
      );
      await load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <StudioCard
      title="AWM OAST Engine (Out-of-Band Callback Correlator)"
      subtitle="Generates unique callback identifiers and records real incoming HTTP interactions at /api/oast/cb/[token]. Raw UDP/53 DNS listener is unavailable in unprivileged runtime."
      error={null}
    >
      <div className="flex flex-wrap gap-3 items-end">
        <div className="flex-1 min-w-[240px]">
          <label className="block text-xs text-slate-400 mb-1">Callback Label</label>
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <button
          onClick={issueToken}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center gap-1.5"
        >
          <Plus className="w-3.5 h-3.5" /> Issue HTTP Callback Token
        </button>
        <button
          onClick={runSelfTest}
          disabled={busy}
          className="px-4 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg flex items-center gap-1.5"
        >
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /> Verify HTTP Callback Live
        </button>
      </div>

      {selfTestMsg && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-500/40 rounded-lg text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4" />
          <span>{selfTestMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#070b14] border border-slate-800 rounded-lg p-4 space-y-2">
          <div className="text-xs font-semibold text-white">Issued Callback Endpoints ({tokens.length})</div>
          <div className="space-y-1.5 max-h-56 overflow-y-auto font-mono text-[11px]">
            {tokens.map((t) => (
              <div key={t.token} className="p-2 bg-[#0c1322] rounded border border-slate-800/80">
                <div className="text-sky-400">/api/oast/cb/{t.token}</div>
                <div className="text-slate-500">{t.label}</div>
              </div>
            ))}
          </div>
        </div>
        <div className="bg-[#070b14] border border-slate-800 rounded-lg p-4 space-y-2">
          <div className="text-xs font-semibold text-white">Recorded Interactions ({callbacks.length})</div>
          <div className="space-y-1.5 max-h-56 overflow-y-auto font-mono text-[11px]">
            {callbacks.map((c) => (
              <div key={c.id} className="p-2 bg-[#0c1322] rounded border border-slate-800/80">
                <div className="text-emerald-400">
                  {c.method} · token={c.token} · ip={c.source_ip}
                </div>
                <div className="text-slate-400 truncate">{c.body || '(empty body)'}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </StudioCard>
  );
}

function StudioCard({
  title,
  subtitle,
  error,
  children,
}: {
  title: string;
  subtitle: string;
  error: string | null;
  children: React.ReactNode;
}) {
  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
      <div>
        <h1 className="text-lg font-semibold text-white">{title}</h1>
        <p className="text-xs text-slate-400 mt-1">{subtitle}</p>
      </div>
      {error && (
        <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">
          {error}
        </div>
      )}
      {children}
    </div>
  );
}
