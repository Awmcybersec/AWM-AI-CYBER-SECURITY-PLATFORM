'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  Briefcase,
  GitBranch,
  Layers,
  Plus,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch } from './awm-api';
import type {
  AttackPathEdge,
  AttackPathNode,
  AttackPathRecord,
  DiscoveredAssetRecord,
  EngagementRecord,
} from '@/lib/types';

interface EnrichedEngagement extends EngagementRecord {
  stats: {
    scans: number;
    findings: number;
    discoveredAssets: number;
    attackPaths: number;
    terminalExecutions: number;
  };
}

export function EngagementsView() {
  const [engagements, setEngagements] = useState<EnrichedEngagement[]>([]);
  const [name, setName] = useState('');
  const [targetScope, setTargetScope] = useState('127.0.0.1, localhost');
  const [exclusions, setExclusions] = useState('');
  const [roe, setRoe] = useState('Authorized non-destructive offensive verification only.');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<{ engagements: EnrichedEngagement[] }>('/api/engagements');
      setEngagements(res.engagements || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load engagements');
    }
  }, []);

  useEffect(() => {
    let active = true;
    apiFetch<{ engagements: EnrichedEngagement[] }>('/api/engagements')
      .then((res) => {
        if (active) setEngagements(res.engagements || []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const createEngagement = async () => {
    if (!name.trim() || !targetScope.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/engagements', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          target_scope: targetScope.trim(),
          exclusions: exclusions.trim(),
          rules_of_engagement: roe.trim(),
        }),
      });
      setName('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create engagement');
    } finally {
      setBusy(false);
    }
  };

  const toggleStatus = async (eng: EnrichedEngagement, status: 'active' | 'paused' | 'completed') => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/engagements', {
        method: 'PATCH',
        body: JSON.stringify({ id: eng.id, status }),
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status update failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex items-center gap-2">
          <Briefcase className="w-4 h-4 text-sky-400" />
          <h1 className="text-base font-semibold text-white">Engagement Scope &amp; Rules of Engagement Manager</h1>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end text-xs">
          <div className="md:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">Engagement Name</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Q4 External API Assessment"
              className="w-full px-2.5 py-2 bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">Authorized Scope Patterns</label>
            <input
              value={targetScope}
              onChange={(e) => setTargetScope(e.target.value)}
              className="w-full px-2.5 py-2 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Exclusions (comma/newline)</label>
            <input
              value={exclusions}
              onChange={(e) => setExclusions(e.target.value)}
              placeholder="/billing, prod-db"
              className="w-full px-2.5 py-2 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Rules of Engagement</label>
            <input
              value={roe}
              onChange={(e) => setRoe(e.target.value)}
              className="w-full px-2.5 py-2 bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <button
              onClick={createEngagement}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded flex items-center justify-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> Create Engagement
            </button>
          </div>
        </div>
        {error && (
          <div className="p-2.5 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {engagements.map((eng) => (
          <div key={eng.id} className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-2.5 text-xs">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-sm font-semibold text-white">{eng.name}</div>
                <div className="font-mono text-[11px] text-slate-500">{eng.id}</div>
              </div>
              <select
                value={eng.status}
                onChange={(e) => toggleStatus(eng, e.target.value as 'active' | 'paused' | 'completed')}
                className="px-2 py-1 text-[11px] font-mono bg-[#070b14] border border-slate-700 rounded text-slate-200"
              >
                <option value="active">active</option>
                <option value="paused">paused</option>
                <option value="completed">completed</option>
              </select>
            </div>
            <div className="p-2 bg-[#070b14] border border-slate-800 rounded font-mono text-[11px] space-y-1">
              <div className="text-sky-300">Scope: {eng.target_scope}</div>
              <div className="text-amber-300">Exclusions: {eng.exclusions || '(none)'}</div>
              <div className="text-slate-400 font-sans">RoE: {eng.rules_of_engagement}</div>
            </div>
            <div className="grid grid-cols-5 gap-1.5 font-mono text-[11px] tabular-nums">
              <div className="p-1.5 bg-[#070b14] border border-slate-800 rounded text-center">
                <div className="text-slate-500 text-[10px]">SCANS</div>
                <div className="text-white">{eng.stats?.scans ?? 0}</div>
              </div>
              <div className="p-1.5 bg-[#070b14] border border-slate-800 rounded text-center">
                <div className="text-slate-500 text-[10px]">FINDINGS</div>
                <div className="text-rose-400">{eng.stats?.findings ?? 0}</div>
              </div>
              <div className="p-1.5 bg-[#070b14] border border-slate-800 rounded text-center">
                <div className="text-slate-500 text-[10px]">ASSETS</div>
                <div className="text-sky-400">{eng.stats?.discoveredAssets ?? 0}</div>
              </div>
              <div className="p-1.5 bg-[#070b14] border border-slate-800 rounded text-center">
                <div className="text-slate-500 text-[10px]">PATHS</div>
                <div className="text-amber-300">{eng.stats?.attackPaths ?? 0}</div>
              </div>
              <div className="p-1.5 bg-[#070b14] border border-slate-800 rounded text-center">
                <div className="text-slate-500 text-[10px]">TERM RUNS</div>
                <div className="text-emerald-400">{eng.stats?.terminalExecutions ?? 0}</div>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function AssetIntelligenceView() {
  const [engagements, setEngagements] = useState<EngagementRecord[]>([]);
  const [engagementId, setEngagementId] = useState('engagement-local-lab');
  const [typeFilter, setTypeFilter] = useState('');
  const [query, setQuery] = useState('');
  const [assets, setAssets] = useState<DiscoveredAssetRecord[]>([]);
  const [newType, setNewType] = useState<DiscoveredAssetRecord['asset_type']>('host');
  const [newVal, setNewVal] = useState('');

  const load = useCallback(async (engId = engagementId, t = typeFilter, q = query) => {
    const qs = new URLSearchParams();
    if (engId) qs.set('engagementId', engId);
    if (t) qs.set('assetType', t);
    if (q.trim()) qs.set('q', q.trim());
    const [aRes, eRes] = await Promise.all([
      apiFetch<{ discoveredAssets: DiscoveredAssetRecord[] }>(`/api/intelligence/assets?${qs.toString()}`),
      apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements').catch(() => ({ engagements: [] })),
    ]);
    setAssets(aRes.discoveredAssets || []);
    setEngagements(eRes.engagements || []);
  }, [engagementId, typeFilter, query]);

  useEffect(() => {
    let active = true;
    const qs = new URLSearchParams();
    if (engagementId) qs.set('engagementId', engagementId);
    if (typeFilter) qs.set('assetType', typeFilter);
    if (query.trim()) qs.set('q', query.trim());
    Promise.all([
      apiFetch<{ discoveredAssets: DiscoveredAssetRecord[] }>(`/api/intelligence/assets?${qs.toString()}`),
      apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements').catch(() => ({ engagements: [] })),
    ])
      .then(([aRes, eRes]) => {
        if (!active) return;
        setAssets(aRes.discoveredAssets || []);
        setEngagements(eRes.engagements || []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [engagementId, typeFilter, query]);

  const addAsset = async () => {
    if (!newVal.trim()) return;
    await apiFetch('/api/intelligence/assets', {
      method: 'POST',
      body: JSON.stringify({ engagementId, assetType: newType, value: newVal.trim() }),
    });
    setNewVal('');
    await load();
  };

  return (
    <div className="space-y-3">
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Layers className="w-4 h-4 text-sky-400" />
            <h1 className="text-base font-semibold text-white">Shared Asset Intelligence Graph</h1>
          </div>
          <p className="text-xs text-slate-400">
            Unified discovered hosts, IPs, ports, URLs, and services shared automatically across all AWM studios and runtimes.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={engagementId}
            onChange={(e) => setEngagementId(e.target.value)}
            className="px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200"
          >
            {engagements.map((e) => (
              <option key={e.id} value={e.id}>
                {e.name}
              </option>
            ))}
          </select>
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200 font-mono"
          >
            <option value="">All Asset Types</option>
            <option value="host">host</option>
            <option value="ip">ip</option>
            <option value="port">port</option>
            <option value="url">url</option>
            <option value="service">service</option>
            <option value="subdomain">subdomain</option>
          </select>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter assets..."
            className="px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200"
          />
        </div>
      </div>

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 flex flex-wrap items-center gap-2 text-xs">
        <select
          value={newType}
          onChange={(e) => setNewType(e.target.value as DiscoveredAssetRecord['asset_type'])}
          className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
        >
          <option value="host">host</option>
          <option value="ip">ip</option>
          <option value="port">port</option>
          <option value="url">url</option>
          <option value="subdomain">subdomain</option>
        </select>
        <input
          value={newVal}
          onChange={(e) => setNewVal(e.target.value)}
          placeholder="Record discovered host, port, or endpoint..."
          className="flex-1 min-w-[200px] px-2.5 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
        />
        <button
          onClick={addAsset}
          className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded flex items-center gap-1"
        >
          <Plus className="w-3.5 h-3.5" /> Add Asset Node
        </button>
      </div>

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden">
        <table className="w-full text-xs text-left font-mono">
          <thead className="bg-[#090f1d] text-slate-400 text-[11px]">
            <tr>
              <th className="p-2.5">Type</th>
              <th className="p-2.5">Value</th>
              <th className="p-2.5">Parent</th>
              <th className="p-2.5">Source Engine</th>
              <th className="p-2.5">Metadata</th>
              <th className="p-2.5">Discovered</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {assets.length === 0 ? (
              <tr>
                <td colSpan={6} className="p-8 text-center text-slate-500">
                  No discovered assets recorded for this engagement yet. Run Network Discovery, Nmap, Fuzzing, or Template scans to populate.
                </td>
              </tr>
            ) : (
              assets.map((a) => (
                <tr key={a.id} className="hover:bg-[#111a2e]">
                  <td className="p-2.5 text-sky-400 uppercase">{a.asset_type}</td>
                  <td className="p-2.5 text-white font-semibold">{a.value}</td>
                  <td className="p-2.5 text-slate-400">{a.parent_value || '—'}</td>
                  <td className="p-2.5 text-emerald-400">{a.source_engine}</td>
                  <td className="p-2.5 text-slate-400 truncate max-w-xs">{a.metadata_json}</td>
                  <td className="p-2.5 text-slate-500">{new Date(a.created_at).toLocaleString()}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AttackPathView() {
  const [engagements, setEngagements] = useState<EngagementRecord[]>([]);
  const [engagementId, setEngagementId] = useState('engagement-local-lab');
  const [tierFilter, setTierFilter] = useState<string>('all');
  const [paths, setPaths] = useState<AttackPathRecord[]>([]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (engId = engagementId) => {
    const [pRes, eRes] = await Promise.all([
      apiFetch<{ paths: AttackPathRecord[] }>(`/api/intelligence/attack-paths?engagementId=${encodeURIComponent(engId)}`),
      apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements').catch(() => ({ engagements: [] })),
    ]);
    setPaths(pRes.paths || []);
    setEngagements(eRes.engagements || []);
  }, [engagementId]);

  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<{ paths: AttackPathRecord[] }>(`/api/intelligence/attack-paths?engagementId=${encodeURIComponent(engagementId)}`),
      apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements').catch(() => ({ engagements: [] })),
    ])
      .then(([pRes, eRes]) => {
        if (!active) return;
        setPaths(pRes.paths || []);
        setEngagements(eRes.engagements || []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [engagementId]);

  const rebuildPaths = async () => {
    setBusy(true);
    try {
      const res = await apiFetch<{ paths: AttackPathRecord[] }>('/api/intelligence/attack-paths', {
        method: 'POST',
        body: JSON.stringify({ engagementId }),
      });
      setPaths(res.paths || []);
    } finally {
      setBusy(false);
    }
  };

  const filtered = paths.filter((p) => (tierFilter === 'all' ? true : p.confidence_tier === tierFilter));

  return (
    <div className="space-y-3">
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-sky-400" />
            <h1 className="text-base font-semibold text-white">Evidence-Backed Attack Path Engine</h1>
          </div>
          <p className="text-xs text-slate-400">
            Distinguishes CONFIRMED exploited/verified paths from POTENTIAL chains and UNVERIFIED_HYPOTHESIS surfaces.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={engagementId}
            onChange={(e) => setEngagementId(e.target.value)}
            className="px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200"
          >
            {engagements.map((e) => (
              <option key={e.id} value={e.id}>
                {e.name}
              </option>
            ))}
          </select>
          <select
            value={tierFilter}
            onChange={(e) => setTierFilter(e.target.value)}
            className="px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200 font-mono"
          >
            <option value="all">All Confidence Tiers</option>
            <option value="CONFIRMED">CONFIRMED</option>
            <option value="POTENTIAL">POTENTIAL</option>
            <option value="UNVERIFIED_HYPOTHESIS">UNVERIFIED_HYPOTHESIS</option>
          </select>
          <button
            onClick={rebuildPaths}
            disabled={busy}
            className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} /> Correlate &amp; Build Paths
          </button>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-8 text-center text-xs text-slate-500">
          No attack paths generated for this engagement yet. Click &quot;Correlate &amp; Build Paths&quot; after running scans or validations.
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((p) => {
            let nodes: AttackPathNode[] = [];
            let edges: AttackPathEdge[] = [];
            let evIds: string[] = [];
            try {
              nodes = JSON.parse(p.nodes_json) as AttackPathNode[];
              edges = JSON.parse(p.edges_json) as AttackPathEdge[];
              evIds = JSON.parse(p.evidence_ids_json) as string[];
            } catch {
              // ignore
            }
            return (
              <div key={p.id} className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-semibold text-white">{p.title}</div>
                  <span
                    className={`px-2 py-0.5 border rounded font-mono text-[11px] ${
                      p.confidence_tier === 'CONFIRMED'
                        ? 'text-rose-400 border-rose-500/40 bg-rose-950/40'
                        : p.confidence_tier === 'POTENTIAL'
                          ? 'text-amber-300 border-amber-500/40 bg-amber-950/40'
                          : 'text-sky-300 border-sky-500/40 bg-sky-950/40'
                    }`}
                  >
                    {p.confidence_tier}
                  </span>
                </div>

                {/* Node -> Edge Chain */}
                <div className="flex flex-wrap items-center gap-2 bg-[#070b14] border border-slate-800 rounded p-3">
                  {nodes.map((n, idx) => (
                    <React.Fragment key={n.id}>
                      <div className="px-2.5 py-1.5 bg-[#0c1322] border border-slate-700 rounded max-w-xs">
                        <div className="font-mono text-[10px] uppercase text-sky-400">{n.kind}</div>
                        <div className="font-medium text-slate-100 truncate">{n.label}</div>
                        <div className="text-[10px] text-slate-400 truncate">{n.detail}</div>
                      </div>
                      {idx < nodes.length - 1 && (
                        <div className="flex items-center gap-1 text-slate-500 font-mono text-[10px]">
                          <ArrowRight className="w-3.5 h-3.5 text-sky-500" />
                          <span>{edges[idx]?.relation || 'leads_to'}</span>
                        </div>
                      )}
                    </React.Fragment>
                  ))}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                    <div className="font-mono text-[10px] uppercase text-slate-400 mb-1">Impact Assessment</div>
                    <p className="text-slate-200">{p.impact}</p>
                  </div>
                  <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                    <div className="font-mono text-[10px] uppercase text-slate-400 mb-1">
                      Verification Steps · Linked Evidence ({evIds.length})
                    </div>
                    <p className="text-slate-300 font-mono text-[11px] whitespace-pre-wrap">{p.validation_steps}</p>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
