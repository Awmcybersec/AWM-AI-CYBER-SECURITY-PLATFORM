'use client';

import React, { useEffect, useState } from 'react';
import { CheckCircle2, Globe, Lock, Play, Search, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../awm-api';
import {
  StudioFindingsPane,
  StudioMode,
  StudioWorkspaceHeader,
  useEngineTelemetry,
} from '../studio/StudioChrome';
import type { ExecutionRuntimeRecord } from '@/lib/types';

interface ReconResult {
  scanId: string;
  domain: string;
  wildcardDetected: boolean;
  ctLogStatus: string;
  records: {
    a?: string[] | null;
    aaaa?: string[] | null;
    mx?: Array<{ exchange: string; priority: number }> | null;
    ns?: string[] | null;
    txt?: string[][] | null;
    cname?: string[] | null;
    soa?: Record<string, unknown> | null;
  };
  discoveredSubdomains: Array<{ subdomain: string; ips: string[]; source: string }>;
  rawOutput?: string;
  runtimeUsed?: string;
}

const RECON_LEARNING_GUIDE = {
  whatIsTested:
    'Authoritative DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA), wildcard DNS detection, subdomain resolution, and Certificate Transparency logs.',
  whyItMatters:
    'Subdomain sprawl and stale CNAME/A records frequently expose forgotten staging environments or unclaimed services.',
  engineMechanism:
    'Queries Node DNS resolvers directly, detects wildcard DNS to prevent false-positive enumeration, and queries crt.sh when egress allows.',
  interpretingResults:
    'Inspect the Domain -> Subdomain -> IP tree and TXT records for missing SPF policies or unexpected subdomains.',
  remediationFocus:
    'Decommission unused DNS records, configure SPF/DMARC policies, and restrict internal staging domains.',
};

export function ReconStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [domain, setDomain] = useState('localhost');
  const [includeSubdomains, setIncludeSubdomains] = useState(true);
  const [includeCtLogs, setIncludeCtLogs] = useState(true);
  const [recordTab, setRecordTab] = useState<'a_ns' | 'mx_txt' | 'soa_raw'>('a_ns');
  const [runtimeId, setRuntimeId] = useState('native_awm');
  const [runtimes, setRuntimes] = useState<ExecutionRuntimeRecord[]>([]);
  const [result, setResult] = useState<ReconResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('recon', busy);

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

  const runRecon = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<ReconResult>('/api/engines/recon', {
        method: 'POST',
        body: JSON.stringify({ domain, includeSubdomains, includeCtLogs, runtimeId }),
      });
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reconnaissance failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="recon"
        title="AWM Reconnaissance Studio"
        subtitle="DNS record enumeration, wildcard DNS detection, subdomain mapping, and Certificate Transparency ingestion."
        mode={mode}
        onModeChange={setMode}
        targetInput={domain}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={RECON_LEARNING_GUIDE}
      />

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2.5">
        <div className="flex flex-wrap gap-3 items-end">
          <div className="flex-1 min-w-[240px]">
            <label className="block text-[11px] text-slate-400 mb-1">Authorized Domain</label>
            <input
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <label className="flex items-center gap-1.5 text-xs text-slate-300 py-2">
            <input
              type="checkbox"
              checked={includeSubdomains}
              onChange={(e) => setIncludeSubdomains(e.target.checked)}
            />
            <span>Enumerate Subdomains</span>
          </label>
          <label className="flex items-center gap-1.5 text-xs text-slate-300 py-2">
            <input
              type="checkbox"
              checked={includeCtLogs}
              onChange={(e) => setIncludeCtLogs(e.target.checked)}
            />
            <span>Query CT Logs (crt.sh)</span>
          </label>
          <button
            onClick={runRecon}
            disabled={busy}
            className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center gap-1.5"
          >
            <Search className="w-3.5 h-3.5" /> {busy ? 'Enumerating...' : 'Run Reconnaissance'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs pt-1 border-t border-slate-800/80">
          <span className="text-[11px] text-slate-400">Execution Engine / Runtime:</span>
          <select
            value={runtimeId}
            onChange={(e) => setRuntimeId(e.target.value)}
            className="px-2.5 py-1 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
          >
            <option value="native_awm">Native AWM Node DNS + crt.sh</option>
            {runtimes.map((rt) => (
              <option key={rt.id} value={rt.id}>
                DiG DNS Binary ({rt.name})
              </option>
            ))}
          </select>
        </div>

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* Split Subdomain Topology Tree + DNS Record Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Domain &amp; Subdomain Map</span>
            {result && (
              <span className="font-mono text-[11px] text-slate-400">
                Wildcard: {result.wildcardDetected ? 'YES' : 'NO'} · {result.discoveredSubdomains.length} subdomains
              </span>
            )}
          </div>
          <div className="p-3 space-y-2 text-xs">
            {result ? (
              <>
                <div className="p-2 bg-[#070b14] border border-slate-800 rounded font-mono text-[11px] flex items-center justify-between">
                  <span className="text-sky-400 flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5" /> {result.domain}
                  </span>
                  <span className="text-slate-400">{result.ctLogStatus}</span>
                </div>
                <div className="border border-slate-800 rounded max-h-60 overflow-y-auto">
                  <table className="w-full text-left font-mono text-[11px]">
                    <thead className="bg-[#070b14] text-slate-400">
                      <tr>
                        <th className="p-2">Subdomain</th>
                        <th className="p-2">Resolved IPs</th>
                        <th className="p-2">Source</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {result.discoveredSubdomains.length === 0 ? (
                        <tr>
                          <td colSpan={3} className="p-4 text-center text-slate-500">
                            No additional subdomains resolved for {result.domain}.
                          </td>
                        </tr>
                      ) : (
                        result.discoveredSubdomains.map((s) => (
                          <tr key={s.subdomain}>
                            <td className="p-2 text-sky-300">{s.subdomain}</td>
                            <td className="p-2 text-slate-300">{s.ips.join(', ') || '—'}</td>
                            <td className="p-2 text-slate-400">{s.source}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </>
            ) : (
              <p className="text-slate-500 py-8 text-center">Run reconnaissance to map DNS topology and subdomains.</p>
            )}
          </div>
        </div>

        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">DNS Resource Records</span>
            <div className="flex gap-1">
              {(
                [
                  ['a_ns', 'A / AAAA / NS'],
                  ['mx_txt', 'MX / TXT'],
                  ['soa_raw', 'SOA / CNAME'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  onClick={() => setRecordTab(id)}
                  className={`px-2 py-0.5 rounded text-[11px] ${
                    recordTab === id ? 'bg-sky-600 text-white' : 'text-slate-400'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div className="p-3 font-mono text-[11px] max-h-72 overflow-y-auto">
            {!result ? (
              <p className="text-slate-500 py-8 text-center">DNS records appear here after enumeration.</p>
            ) : (
              <pre className="p-2.5 bg-[#070b14] border border-slate-800 rounded text-slate-300 whitespace-pre-wrap">
                {recordTab === 'a_ns' &&
                  JSON.stringify({ A: result.records.a, AAAA: result.records.aaaa, NS: result.records.ns }, null, 2)}
                {recordTab === 'mx_txt' &&
                  JSON.stringify({ MX: result.records.mx, TXT: result.records.txt }, null, 2)}
                {recordTab === 'soa_raw' &&
                  JSON.stringify({ CNAME: result.records.cname, SOA: result.records.soa }, null, 2)}
              </pre>
            )}
          </div>
        </div>
      </div>

      {result?.rawOutput && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Raw DiG Output ({result.runtimeUsed || 'runtime'})</span>
          </div>
          <pre className="p-3 text-[11px] font-mono text-slate-300 bg-[#070b14] max-h-48 overflow-auto whitespace-pre-wrap break-all">
            {result.rawOutput}
          </pre>
        </div>
      )}

      <StudioFindingsPane telemetry={telemetry} title="Reconnaissance Findings" />
    </div>
  );
}

interface DnsTlsResult {
  scanId: string;
  host: string;
  port: number;
  tls: {
    connected: boolean;
    protocol: string | null;
    cipherName: string | null;
    authorized: boolean;
    authorizationError: string | null;
    subject: Record<string, unknown> | null;
    issuer: Record<string, unknown> | null;
    validFrom: string | null;
    validTo: string | null;
    daysRemaining: number | null;
    subjectAltNames: string[];
    fingerprint256: string | null;
    error?: string;
  };
  dnsSecurity: {
    spfPresent: boolean;
    dmarcPresent: boolean;
    caaPresent: boolean;
    txtRecords: string[];
    dmarcRecords: string[];
    caaRecords: unknown[];
  };
  hstsHeader: string | null;
  rawOutput?: string;
  runtimeUsed?: string;
}

const TLS_LEARNING_GUIDE = {
  whatIsTested:
    'X.509 leaf/chain trust, certificate expiration countdown, SANs, negotiated TLS protocol/cipher, HSTS header, and SPF/DMARC/CAA DNS policies.',
  whyItMatters:
    'Expired certificates, weak TLS ciphers, or missing CAA/HSTS/DMARC controls expose users to MitM downgrade or domain spoofing.',
  engineMechanism:
    'Establishes a real Node tls.connect handshake to extract peer certificate metadata and queries DNS TXT/CAA records.',
  interpretingResults:
    'Check Certificate Trust (authorized=true), Days Remaining (>14 days), and ensure SPF/DMARC/CAA/HSTS show PRESENT.',
  remediationFocus:
    'Automate ACME certificate rotation, enforce TLS 1.2/1.3 strong ciphers, publish HSTS, and configure SPF/DMARC/CAA DNS records.',
};

export function DnsTlsStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [targetHost, setTargetHost] = useState('localhost');
  const [port, setPort] = useState('443');
  const [runtimeId, setRuntimeId] = useState('native_awm');
  const [runtimes, setRuntimes] = useState<ExecutionRuntimeRecord[]>([]);
  const [result, setResult] = useState<DnsTlsResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('dns_tls', busy);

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

  const inspect = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<DnsTlsResult>('/api/engines/dns-tls', {
        method: 'POST',
        body: JSON.stringify({ targetHost, port: Number(port) || 443, runtimeId }),
      });
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'DNS & TLS inspection failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="dns_tls"
        title="AWM DNS & TLS Certificate Studio"
        subtitle="Live X.509 certificate chain & expiry audit, cipher suite inspection, HSTS header check, and SPF/DMARC/CAA policy verification."
        mode={mode}
        onModeChange={setMode}
        targetInput={targetHost}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={TLS_LEARNING_GUIDE}
      />

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2.5">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-7">
            <label className="block text-[11px] text-slate-400 mb-1">Authorized Hostname</label>
            <input
              value={targetHost}
              onChange={(e) => setTargetHost(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">TLS Port</label>
            <input
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-3">
            <button
              onClick={inspect}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> {busy ? 'Inspecting...' : 'Inspect DNS & TLS'}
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
            <option value="native_awm">Native AWM Node TLS + DNS</option>
            {runtimes.map((rt) => (
              <option key={rt.id} value={rt.id}>
                SSLScan Binary ({rt.name})
              </option>
            ))}
          </select>
        </div>

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {result && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          {/* X.509 Certificate Inspector */}
          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-sky-400" /> X.509 Certificate &amp; Handshake
              </span>
              <span className={`font-mono text-[11px] ${result.tls.connected ? 'text-emerald-400' : 'text-amber-300'}`}>
                {result.tls.connected
                  ? `${result.tls.protocol || 'TLS'} · ${result.tls.cipherName || 'Unknown Cipher'}`
                  : result.tls.error || 'TLS Not Reachable'}
              </span>
            </div>

            {result.tls.connected ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px]">
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                  <div className="text-slate-400">Trust Validation</div>
                  <div className={result.tls.authorized ? 'text-emerald-400' : 'text-rose-400'}>
                    {result.tls.authorized ? 'TRUSTED CHAIN' : `UNTRUSTED (${result.tls.authorizationError || 'Error'})`}
                  </div>
                </div>
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                  <div className="text-slate-400">Validity Countdown</div>
                  <div
                    className={
                      (result.tls.daysRemaining ?? 0) > 14 ? 'text-emerald-400 tabular-nums' : 'text-rose-400 tabular-nums'
                    }
                  >
                    {result.tls.daysRemaining !== null ? `${result.tls.daysRemaining} days remaining` : 'N/A'}
                  </div>
                </div>
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded md:col-span-2">
                  <div className="text-slate-400">Subject / Issuer</div>
                  <div className="text-slate-200 break-all">
                    Subject: {JSON.stringify(result.tls.subject)} | Issuer: {JSON.stringify(result.tls.issuer)}
                  </div>
                </div>
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded md:col-span-2">
                  <div className="text-slate-400">SHA-256 Fingerprint &amp; SANs</div>
                  <div className="text-sky-300 break-all">{result.tls.fingerprint256 || '—'}</div>
                  <div className="text-slate-400 mt-1">{result.tls.subjectAltNames.join(', ') || 'No SANs'}</div>
                </div>
              </div>
            ) : (
              <div className="p-4 bg-[#070b14] border border-slate-800 rounded text-xs text-slate-400">
                No TLS listener responded on {result.host}:{result.port}. Note: local development preview runs HTTP on port 3000; test external authorized HTTPS domains for full X.509 handshake inspection.
              </div>
            )}
          </div>

          {/* DNS & HSTS Policy Matrix */}
          <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
            <div className="font-semibold text-white">Security Policy Matrix</div>
            <div className="space-y-1.5 font-mono text-[11px]">
              {[
                ['HSTS Header', Boolean(result.hstsHeader), result.hstsHeader || 'Absent'],
                ['SPF (v=spf1)', result.dnsSecurity.spfPresent, result.dnsSecurity.spfPresent ? 'Present' : 'Missing'],
                ['DMARC (v=DMARC1)', result.dnsSecurity.dmarcPresent, result.dnsSecurity.dmarcPresent ? 'Present' : 'Missing'],
                ['CAA Record', result.dnsSecurity.caaPresent, result.dnsSecurity.caaPresent ? 'Configured' : 'Not Published'],
              ].map(([label, ok, detail]) => (
                <div
                  key={String(label)}
                  className="p-2 bg-[#070b14] border border-slate-800 rounded flex items-center justify-between gap-2"
                >
                  <span className="flex items-center gap-1.5 text-slate-200">
                    {ok ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                    )}
                    {String(label)}
                  </span>
                  <span className={ok ? 'text-emerald-400 truncate max-w-[180px]' : 'text-amber-300 truncate max-w-[180px]'}>
                    {String(detail)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {result?.rawOutput && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Raw SSLScan Output ({result.runtimeUsed || 'runtime'})</span>
          </div>
          <pre className="p-3 text-[11px] font-mono text-slate-300 bg-[#070b14] max-h-48 overflow-auto whitespace-pre-wrap break-all">
            {result.rawOutput}
          </pre>
        </div>
      )}

      <StudioFindingsPane telemetry={telemetry} title="DNS & TLS Findings" />
    </div>
  );
}
