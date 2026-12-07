'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Download, Network, Play, Server } from 'lucide-react';
import { apiFetch } from '../awm-api';
import {
  StudioFindingsPane,
  StudioMode,
  StudioWorkspaceHeader,
  useEngineTelemetry,
} from '../studio/StudioChrome';
import type { ExecutionRuntimeRecord } from '@/lib/types';

interface PortRow {
  port: number;
  protocol: string;
  state: 'open' | 'closed' | 'timeout';
  serviceEstimate: string;
  confidence: 'confirmed' | 'estimate';
  banner: string;
  latencyMs: number;
}

interface NetworkScanResult {
  scanId: string;
  host: string;
  resolvedIps: string[];
  results: PortRow[];
  capabilityNote: string;
  rawOutput?: string;
  pid?: number | null;
  exitCode?: number | null;
  runtimeUsed?: string;
}

const NETWORK_LEARNING_GUIDE = {
  whatIsTested:
    'TCP port reachability, latency, DNS resolution to IPv4/IPv6 addresses, and lightweight HTTP/SSH/Redis/MySQL banner identification.',
  whyItMatters:
    'Unexpectedly exposed administrative or datastore ports (3306, 5432, 6379, 2375) widen the external attack surface.',
  engineMechanism:
    'Opens non-blocking userspace Node TCP sockets with configurable timeouts and HTTP HEAD probes on web ports—without raw packet forgery.',
  interpretingResults:
    'Distinguish "confirmed" service banners (observed protocol handshake) from "estimate" (well-known IANA port mapping).',
  remediationFocus:
    'Close unused services, restrict database/daemon ports behind VPC security groups, and enforce TLS.',
};

export default function NetworkStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [targetHost, setTargetHost] = useState('127.0.0.1');
  const [profile, setProfile] = useState<'quick' | 'web' | 'database' | 'custom'>('web');
  const [customPorts, setCustomPorts] = useState('80,443,3000,5432,8080');
  const [timeoutMs, setTimeoutMs] = useState(900);
  const [runtimeId, setRuntimeId] = useState('native_awm');
  const [runtimes, setRuntimes] = useState<ExecutionRuntimeRecord[]>([]);
  const [stateFilter, setStateFilter] = useState<'all' | 'open'>('all');
  const [result, setResult] = useState<NetworkScanResult | null>(null);
  const [selectedPort, setSelectedPort] = useState<PortRow | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('network', busy);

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

  const runScan = async () => {
    setBusy(true);
    setError(null);
    try {
      const ports = customPorts
        .split(',')
        .map((p) => parseInt(p.trim(), 10))
        .filter((n) => !Number.isNaN(n));
      const res = await apiFetch<NetworkScanResult>('/api/engines/network', {
        method: 'POST',
        body: JSON.stringify({ targetHost, profile, customPorts: ports, timeoutMs, runtimeId }),
      });
      setResult(res);
      setSelectedPort(res.results.find((r) => r.state === 'open') || res.results[0] || null);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network discovery scan failed');
    } finally {
      setBusy(false);
    }
  };

  // Load historical scan inventory if user hasn't run one in current mount yet
  const activeInventory = useMemo(() => {
    if (result) return result;
    const latestEv = telemetry.evidence.find((e) => e.evidence_type === 'port_inventory');
    if (!latestEv) return null;
    try {
      const parsed = JSON.parse(latestEv.content_json) as {
        host: string;
        resolvedIps: string[];
        results: PortRow[];
      };
      return {
        scanId: latestEv.scan_id,
        host: parsed.host,
        resolvedIps: parsed.resolvedIps || [],
        results: parsed.results || [],
        capabilityNote:
          'Userspace TCP connect + banner probing executed. Raw SYN/ICMP/UDP packet scans require OS CAP_NET_RAW privileges.',
      };
    } catch {
      return null;
    }
  }, [result, telemetry.evidence]);

  const displayedPorts = useMemo(() => {
    const rows = activeInventory?.results || [];
    return stateFilter === 'open' ? rows.filter((r) => r.state === 'open') : rows;
  }, [activeInventory, stateFilter]);

  const exportCsv = () => {
    if (!activeInventory) return;
    const lines = [
      'host,resolved_ips,port,protocol,state,service,confidence,latency_ms,banner',
      ...activeInventory.results.map(
        (r) =>
          `${activeInventory.host},"${activeInventory.resolvedIps.join(';')}",${r.port},${r.protocol},${r.state},${r.serviceEstimate},${r.confidence},${r.latencyMs},"${(r.banner || '').replace(/"/g, '""')}"`
      ),
    ];
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' }));
    a.download = `awm-network-${activeInventory.host}.csv`;
    a.click();
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="network"
        title="AWM Network Discovery Studio (Zenmap-Style)"
        subtitle="TCP connect port scanning, service banner grabbing, DNS IP resolution, and historical scan inventory."
        mode={mode}
        onModeChange={setMode}
        targetInput={targetHost}
        requiresApproval={true}
        telemetry={telemetry}
        learningGuide={NETWORK_LEARNING_GUIDE}
        capabilityBadge="TCP CONNECT · NO CAP_NET_RAW (UDP / SYN / OS FP UNAVAILABLE)"
      />

      {/* Target & Profile Toolbar */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">Authorized Host / IP</label>
            <input
              value={targetHost}
              onChange={(e) => setTargetHost(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Port Profile</label>
            <select
              value={profile}
              onChange={(e) => setProfile(e.target.value as 'quick' | 'web' | 'database' | 'custom')}
              className="w-full px-2.5 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option value="quick">Quick Common (10 ports)</option>
              <option value="web">Web Services (10 ports)</option>
              <option value="database">Database &amp; Cache (7 ports)</option>
              <option value="custom">Custom Port List</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Custom Ports (CSV)</label>
            <input
              value={customPorts}
              onChange={(e) => setCustomPorts(e.target.value)}
              disabled={profile !== 'custom'}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200 disabled:opacity-45"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Execution Engine / Runtime</label>
            <select
              value={runtimeId}
              onChange={(e) => setRuntimeId(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option value="native_awm">Native AWM TCP Engine</option>
              {runtimes.map((rt) => (
                <option key={rt.id} value={rt.id}>
                  Nmap ({rt.name})
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-1">
            <label className="block text-[11px] text-slate-400 mb-1">Timeout ms</label>
            <input
              type="number"
              min={300}
              max={3000}
              value={timeoutMs}
              onChange={(e) => setTimeoutMs(Number(e.target.value) || 900)}
              className="w-full px-2 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <button
              onClick={runScan}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> {busy ? 'Scanning...' : 'Scan Target'}
            </button>
          </div>
        </div>

        {result?.rawOutput && (
          <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded space-y-1">
            <div className="text-[11px] font-mono text-sky-400">
              Nmap Runtime Output · PID {result.pid ?? '—'} · Exit {result.exitCode ?? '—'}
            </div>
            <pre className="text-[10px] font-mono text-slate-300 max-h-32 overflow-y-auto whitespace-pre-wrap">
              {result.rawOutput.slice(0, 4000)}
            </pre>
          </div>
        )}

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* Split Workspace: Host Summary & History | Port Inventory Table | Banner Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Host & Capability Panel */}
        <div className="lg:col-span-3 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3 text-xs">
          <div className="font-semibold text-white flex items-center gap-1.5">
            <Server className="w-3.5 h-3.5 text-sky-400" /> Host Inventory
          </div>
          {activeInventory ? (
            <div className="space-y-2 font-mono text-[11px]">
              <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-400">Target Host</div>
                <div className="text-sky-300 font-semibold">{activeInventory.host}</div>
              </div>
              <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-400">Resolved IPs</div>
                <div className="text-slate-200 break-all">{activeInventory.resolvedIps.join(', ') || '—'}</div>
              </div>
              <div className="p-2 bg-[#070b14] border border-slate-800 rounded flex justify-between">
                <span className="text-slate-400">Open Ports</span>
                <span className="text-emerald-400 font-semibold tabular-nums">
                  {activeInventory.results.filter((r) => r.state === 'open').length} / {activeInventory.results.length}
                </span>
              </div>
            </div>
          ) : (
            <p className="text-slate-500 text-xs">Run a port scan to inspect host topology and open ports.</p>
          )}

          <div className="p-2.5 bg-[#070b14] border border-amber-500/30 rounded text-[11px] text-amber-200/90 space-y-1">
            <div className="font-semibold text-amber-300">Runtime Privilege Boundary</div>
            <p className="text-slate-400">
              TCP connect &amp; banner capture are operational. Raw SYN stealth, ICMP ping sweeps, UDP scans, and OS fingerprinting require CAP_NET_RAW and are disabled in unprivileged containers.
            </p>
          </div>
        </div>

        {/* Center Port Table */}
        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden flex flex-col">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-sky-400" /> Discovered Ports ({displayedPorts.length})
            </span>
            <div className="flex items-center gap-2">
              <select
                value={stateFilter}
                onChange={(e) => setStateFilter(e.target.value as 'all' | 'open')}
                className="px-2 py-1 text-[11px] bg-[#070b14] border border-slate-700 rounded text-slate-200"
              >
                <option value="all">All States</option>
                <option value="open">Open Only</option>
              </select>
              {activeInventory && (
                <button
                  onClick={exportCsv}
                  className="px-2 py-1 text-[11px] bg-[#070b14] border border-slate-700 rounded text-slate-300 flex items-center gap-1"
                >
                  <Download className="w-3 h-3" /> CSV
                </button>
              )}
            </div>
          </div>

          <div className="max-h-80 overflow-y-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="bg-[#070b14] text-slate-400 sticky top-0 text-[11px]">
                <tr>
                  <th className="p-2">Port</th>
                  <th className="p-2">State</th>
                  <th className="p-2">Service</th>
                  <th className="p-2">Confidence</th>
                  <th className="p-2">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {displayedPorts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="p-6 text-center text-slate-500">
                      No port scan results matching filter.
                    </td>
                  </tr>
                ) : (
                  displayedPorts.map((r) => (
                    <tr
                      key={r.port}
                      onClick={() => setSelectedPort(r)}
                      className={`cursor-pointer hover:bg-[#111a2e] ${
                        selectedPort?.port === r.port ? 'bg-[#111a2e]' : ''
                      }`}
                    >
                      <td className="p-2 tabular-nums text-sky-400">
                        {r.port}/{r.protocol}
                      </td>
                      <td
                        className={`p-2 ${
                          r.state === 'open'
                            ? 'text-emerald-400 font-semibold'
                            : r.state === 'timeout'
                              ? 'text-amber-300'
                              : 'text-slate-500'
                        }`}
                      >
                        {r.state}
                      </td>
                      <td className="p-2 text-slate-200">{r.serviceEstimate}</td>
                      <td className="p-2 text-slate-400">{r.confidence}</td>
                      <td className="p-2 tabular-nums text-slate-400">{r.latencyMs}ms</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Banner & Probe Detail */}
        <div className="lg:col-span-3 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2 text-xs">
          <div className="font-semibold text-white">Port &amp; Banner Inspector</div>
          {selectedPort ? (
            <div className="space-y-2 font-mono text-[11px]">
              <div className="text-sky-400">
                {activeInventory?.host}:{selectedPort.port}/{selectedPort.protocol} ({selectedPort.state})
              </div>
              <div className="text-slate-400">
                Service: <span className="text-slate-200">{selectedPort.serviceEstimate}</span> ({selectedPort.confidence})
              </div>
              <div className="text-slate-400">Observed Socket Banner</div>
              <pre className="p-2.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 whitespace-pre-wrap break-all max-h-56 overflow-y-auto">
                {selectedPort.banner || '(No banner returned within probe window)'}
              </pre>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Click a row in the Port Table to view socket banner output.</p>
          )}
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} title="Exposed Network Service Findings" />
    </div>
  );
}
