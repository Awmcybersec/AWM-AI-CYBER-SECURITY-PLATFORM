'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Cloud,
  Copy,
  Cpu,
  Download,
  HardDrive,
  Laptop,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCw,
  Server,
  ShieldAlert,
  Square,
  Terminal,
  Trash2,
  Wrench,
  XCircle,
  Monitor,
  Package,
  Search,
  SlidersHorizontal,
} from 'lucide-react';
import { apiFetch, getAuthToken } from '../awm-api';
import type {
  ExecutionRuntimeRecord,
  HostResourceTelemetry,
  KaliInstallPolicy,
  KaliPackageCatalogItem,
  KaliPackageStatus,
  RuntimeResourcePolicyRecord,
  ToolCapabilityInfo,
} from '@/lib/types';

interface RuntimeWithTools extends ExecutionRuntimeRecord {
  tools: ToolCapabilityInfo[];
}

interface LocalSystemTelemetry {
  platform: string;
  release: string;
  arch: string;
  hostname: string;
  cpuCores: number;
  totalMemMb: number;
  freeMemMb: number;
  nodeVersion: string;
  uptimeSeconds: number;
}

interface CloudHealthState {
  configured: boolean;
  reachable: boolean;
  status: string;
  baseUrl: string | null;
  detail: string;
  tools: ToolCapabilityInfo[];
}

interface ManagedKaliTelemetry {
  runtimeId: 'runtime-awm-kali';
  status: string;
  distro: string;
  arch: string;
  kernel: string;
  rootfsPath?: string;
  isolationMode: string;
  nonRootUser: string;
  workspaceMount: string;
  homeMount?: string;
  mounts: { proc: boolean; dev: boolean; pts: boolean; workspace: boolean; home?: boolean };
  persistedPackages?: string[];
  installPolicy?: KaliInstallPolicy;
  diskFreeMb?: number;
  diskTotalMb?: number;
  cpuCores: number;
  totalMemMb: number;
  freeMemMb: number;
  loadAvg1m: number;
  activePtyCount: number;
  activeJobCount: number;
  installedCount: number;
  totalCatalogCount: number;
  limitations: string[];
  logs: Array<{ id: string; action: string; status: string; output: string; created_by: string; created_at: string }>;
}

interface DesktopTelemetrySummary {
  status: string;
  display: string;
  vncPort: number;
  vncRunning: boolean;
  xfceRunning: boolean;
  resolution: string;
}

const PACKAGE_STATUS_STYLE: Record<KaliPackageStatus, string> = {
  INSTALLED: 'border-emerald-500/40 bg-emerald-950/30 text-emerald-300',
  'AVAILABLE TO INSTALL': 'border-slate-700 bg-[#070b14] text-slate-300',
  INSTALLING: 'border-sky-500/40 bg-sky-950/30 text-sky-300',
  'UPDATE AVAILABLE': 'border-cyan-500/40 bg-cyan-950/30 text-cyan-300',
  FAILED: 'border-rose-500/40 bg-rose-950/30 text-rose-300',
  'BLOCKED BY HOST CAPABILITY': 'border-amber-500/40 bg-amber-950/30 text-amber-300',
  'LICENSE REQUIRED': 'border-amber-500/40 bg-amber-950/30 text-amber-300',
  'NOT SUPPORTED': 'border-slate-700 bg-slate-900/60 text-slate-400',
};

export default function RuntimeManagerView() {
  const [runtimes, setRuntimes] = useState<RuntimeWithTools[]>([]);
  const [localSystem, setLocalSystem] = useState<LocalSystemTelemetry | null>(null);
  const [cloudHealth, setCloudHealth] = useState<CloudHealthState | null>(null);
  const [kaliTelemetry, setKaliTelemetry] = useState<ManagedKaliTelemetry | null>(null);
  const [kaliPackages, setKaliPackages] = useState<KaliPackageCatalogItem[]>([]);
  const [hostResources, setHostResources] = useState<HostResourceTelemetry | null>(null);
  const [resourcePolicies, setResourcePolicies] = useState<RuntimeResourcePolicyRecord[]>([]);
  const [desktopStatus, setDesktopStatus] = useState<DesktopTelemetrySummary | null>(null);
  const [pkgSearch, setPkgSearch] = useState('');
  const [pkgCategory, setPkgCategory] = useState('All');
  const [pkgStatusFilter, setPkgStatusFilter] = useState<string>('All');
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [policyRam, setPolicyRam] = useState('');
  const [policyCpu, setPolicyCpu] = useState('');
  const [policyDisk, setPolicyDisk] = useState('');
  const [policyResolution, setPolicyResolution] = useState('1280x800');
  const [policyAutoRecover, setPolicyAutoRecover] = useState(true);
  const [policyMsg, setPolicyMsg] = useState<string | null>(null);
  const [newAgentName, setNewAgentName] = useState('Kali Workstation Agent');
  const [issuedPairing, setIssuedPairing] = useState<{
    runtimeId: string;
    token: string;
    name: string;
  } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [installingPkg, setInstallingPkg] = useState<string | null>(null);
  const [installOutput, setInstallOutput] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const applyRuntimesPayload = useCallback(
    (res: {
      runtimes: RuntimeWithTools[];
      localSystem: LocalSystemTelemetry;
      cloudHealth: CloudHealthState;
      kaliTelemetry: ManagedKaliTelemetry;
      kaliPackages?: KaliPackageCatalogItem[];
      hostResources?: HostResourceTelemetry;
      resourcePolicies?: RuntimeResourcePolicyRecord[];
      desktopStatus?: DesktopTelemetrySummary;
    }) => {
      setRuntimes(res.runtimes || []);
      setLocalSystem(res.localSystem || null);
      setCloudHealth(res.cloudHealth || null);
      setKaliTelemetry(res.kaliTelemetry || null);
      if (Array.isArray(res.kaliPackages)) {
        setKaliPackages(res.kaliPackages);
      }
      setHostResources(res.hostResources || null);
      setResourcePolicies(res.resourcePolicies || []);
      setDesktopStatus(res.desktopStatus || null);
      const kaliPolicy = (res.resourcePolicies || []).find((p) => p.runtime_id === 'runtime-awm-kali');
      if (kaliPolicy) {
        setPolicyRam(kaliPolicy.max_ram_mb ? String(kaliPolicy.max_ram_mb) : '');
        setPolicyCpu(kaliPolicy.max_cpu_percent ? String(kaliPolicy.max_cpu_percent) : '');
        setPolicyDisk(kaliPolicy.max_disk_mb ? String(kaliPolicy.max_disk_mb) : '');
        setPolicyResolution(kaliPolicy.desktop_resolution || '1280x800');
        setPolicyAutoRecover(Boolean(kaliPolicy.auto_recover));
      }
    },
    []
  );

  const loadRuntimes = useCallback(
    async (probe = false, checkUpdates = false) => {
      setBusy(true);
      if (checkUpdates) setCheckingUpdates(true);
      setError(null);
      try {
        const qs = new URLSearchParams();
        if (probe) qs.set('probe', 'true');
        if (checkUpdates) qs.set('checkUpdates', 'true');
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        const res = await apiFetch<{
          runtimes: RuntimeWithTools[];
          localSystem: LocalSystemTelemetry;
          cloudHealth: CloudHealthState;
          kaliTelemetry: ManagedKaliTelemetry;
          kaliPackages?: KaliPackageCatalogItem[];
          hostResources?: HostResourceTelemetry;
          resourcePolicies?: RuntimeResourcePolicyRecord[];
          desktopStatus?: DesktopTelemetrySummary;
        }>(`/api/runtimes${suffix}`);
        applyRuntimesPayload(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load runtimes');
      } finally {
        setBusy(false);
        setCheckingUpdates(false);
      }
    },
    [applyRuntimesPayload]
  );

  useEffect(() => {
    let active = true;
    apiFetch<{
      runtimes: RuntimeWithTools[];
      localSystem: LocalSystemTelemetry;
      cloudHealth: CloudHealthState;
      kaliTelemetry: ManagedKaliTelemetry;
      kaliPackages?: KaliPackageCatalogItem[];
      hostResources?: HostResourceTelemetry;
      resourcePolicies?: RuntimeResourcePolicyRecord[];
      desktopStatus?: DesktopTelemetrySummary;
    }>('/api/runtimes')
      .then((res) => {
        if (active) applyRuntimesPayload(res);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load runtimes');
      });
    return () => {
      active = false;
    };
  }, [applyRuntimesPayload]);

  const kaliLifecycleAction = async (action: 'kali_start' | 'kali_stop' | 'kali_restart') => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action }),
      });
      await loadRuntimes(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Kali lifecycle action failed');
    } finally {
      setBusy(false);
    }
  };

  const installKaliTool = async (packageName: string, upgrade = false) => {
    setInstallingPkg(packageName);
    setInstallOutput(null);
    setError(null);
    try {
      const res = await apiFetch<{
        installResult: { ok: boolean; packageName: string; exitCode: number | null; output: string };
        kaliTelemetry?: ManagedKaliTelemetry;
        kaliPackages?: KaliPackageCatalogItem[];
      }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action: 'kali_install_tool', packageName, upgrade }),
      });
      setInstallOutput(res.installResult.output || `Exit code: ${res.installResult.exitCode}`);
      if (res.kaliTelemetry) setKaliTelemetry(res.kaliTelemetry);
      if (res.kaliPackages) setKaliPackages(res.kaliPackages);
      await loadRuntimes(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${upgrade ? 'upgrade' : 'install'} ${packageName}`);
    } finally {
      setInstallingPkg(null);
    }
  };

  const removeKaliTool = async (packageName: string) => {
    setInstallingPkg(packageName);
    setInstallOutput(null);
    setError(null);
    try {
      const res = await apiFetch<{
        removeResult: { ok: boolean; packageName: string; exitCode: number | null; output: string };
        kaliTelemetry?: ManagedKaliTelemetry;
        kaliPackages?: KaliPackageCatalogItem[];
      }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action: 'kali_remove_tool', packageName }),
      });
      setInstallOutput(res.removeResult.output || `Exit code: ${res.removeResult.exitCode}`);
      if (res.kaliTelemetry) setKaliTelemetry(res.kaliTelemetry);
      if (res.kaliPackages) setKaliPackages(res.kaliPackages);
      await loadRuntimes(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to remove ${packageName}`);
    } finally {
      setInstallingPkg(null);
    }
  };

  const installKaliCategoryTools = async (category: string) => {
    setInstallingPkg(`category:${category}`);
    setInstallOutput(null);
    setError(null);
    try {
      const res = await apiFetch<{
        categoryResult: { ok: boolean; category: string; installedPackages: string[]; exitCode: number | null; output: string };
        kaliTelemetry?: ManagedKaliTelemetry;
        kaliPackages?: KaliPackageCatalogItem[];
      }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action: 'kali_install_category', category }),
      });
      setInstallOutput(res.categoryResult.output || `Category ${category} exit: ${res.categoryResult.exitCode}`);
      if (res.kaliTelemetry) setKaliTelemetry(res.kaliTelemetry);
      if (res.kaliPackages) setKaliPackages(res.kaliPackages);
      await loadRuntimes(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to install category ${category}`);
    } finally {
      setInstallingPkg(null);
    }
  };

  const updateInstallPolicy = async (policy: KaliInstallPolicy) => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{
        kaliTelemetry?: ManagedKaliTelemetry;
        kaliPackages?: KaliPackageCatalogItem[];
      }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action: 'kali_set_package_policy', policy }),
      });
      if (res.kaliTelemetry) setKaliTelemetry(res.kaliTelemetry);
      if (res.kaliPackages) setKaliPackages(res.kaliPackages);
      setPolicyMsg(`Kali restore policy saved as "${policy}" in ./data/kali-packages.json.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update Kali package restore policy');
    } finally {
      setBusy(false);
    }
  };

  const saveResourcePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setPolicyMsg(null);
    try {
      const res = await apiFetch<{ resourcePolicies: RuntimeResourcePolicyRecord[] }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({
          action: 'update_resource_policy',
          runtimeId: 'runtime-awm-kali',
          maxRamMb: policyRam.trim() === '' ? null : Number(policyRam),
          maxCpuPercent: policyCpu.trim() === '' ? null : Number(policyCpu),
          maxDiskMb: policyDisk.trim() === '' ? null : Number(policyDisk),
          desktopResolution: policyResolution,
          autoRecover: policyAutoRecover,
        }),
      });
      setResourcePolicies(res.resourcePolicies || []);
      setPolicyMsg('Kali runtime resource policy updated cleanly.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save resource policy');
    } finally {
      setBusy(false);
    }
  };

  const registerAgent = async () => {
    if (!newAgentName.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ runtime: ExecutionRuntimeRecord; pairingToken: string }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action: 'register_agent', name: newAgentName.trim() }),
      });
      setIssuedPairing({
        runtimeId: res.runtime.id,
        token: res.pairingToken,
        name: res.runtime.name,
      });
      await loadRuntimes(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Agent registration failed');
    } finally {
      setBusy(false);
    }
  };

  const rotateToken = async (runtimeId: string, name: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ runtimeId: string; pairingToken: string }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action: 'rotate_token', runtimeId }),
      });
      setIssuedPairing({ runtimeId: res.runtimeId, token: res.pairingToken, name });
      await loadRuntimes(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Token rotation failed');
    } finally {
      setBusy(false);
    }
  };

  const deleteAgent = async (runtimeId: string) => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/runtimes?id=${encodeURIComponent(runtimeId)}`, { method: 'DELETE' });
      await loadRuntimes(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete agent runtime');
    } finally {
      setBusy(false);
    }
  };

  const downloadAgentScript = async () => {
    setError(null);
    try {
      const token = getAuthToken();
      const res = await fetch('/api/runtimes/agent', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} downloading agent script`);
      const text = await res.text();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([text], { type: 'application/javascript' }));
      a.download = 'awm-local-agent.mjs';
      a.click();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Agent script download failed');
    }
  };

  const copyCommand = (id: string, cmd: string) => {
    navigator.clipboard?.writeText(cmd).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://YOUR-AWM-SERVER';
  const managedKaliRuntime = runtimes.find((r) => r.runtime_type === 'managed_kali');
  const localServerRuntime = runtimes.find((r) => r.runtime_type === 'local_server');
  const agentRuntimes = runtimes.filter((r) => r.runtime_type === 'local_agent');

  const kaliStatus = kaliTelemetry?.status || managedKaliRuntime?.status || 'DEGRADED';

  const pkgCategories = ['All', ...Array.from(new Set(kaliPackages.map((p) => p.category)))];
  const filteredPackages = kaliPackages.filter((p) => {
    if (pkgCategory !== 'All' && p.category !== pkgCategory) return false;
    if (pkgStatusFilter !== 'All' && p.status !== pkgStatusFilter) return false;
    if (pkgSearch.trim()) {
      const q = pkgSearch.trim().toLowerCase();
      return (
        p.name.toLowerCase().includes(q) ||
        p.packageName.toLowerCase().includes(q) ||
        p.binary.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q)
      );
    }
    return true;
  });
  const canInstallCategoryBatch =
    pkgCategory !== 'All' &&
    pkgCategory !== 'Kali Metapackages' &&
    kaliPackages.some((p) => p.category === pkgCategory && !p.isMetapackage && p.allowInstall && p.status !== 'INSTALLED');

  return (
    <div className="space-y-4">
      {/* Header Toolbar */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="font-mono text-[11px] font-semibold text-sky-400 uppercase tracking-wider">
            AWM // HYBRID EXECUTION INFRASTRUCTURE
          </div>
          <h1 className="text-base font-semibold text-white">
            Kali Linux &amp; Hybrid Execution Runtime Manager
          </h1>
          <p className="text-xs text-slate-400">
            Built-in AWM-Managed Kali Linux chroot runtime (zero external setup required), host container telemetry, and optional external agents.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={downloadAgentScript}
            className="px-3 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5 text-sky-400" /> Download Agent (.mjs)
          </button>
          <button
            onClick={() => loadRuntimes(true, true)}
            disabled={busy || checkingUpdates}
            className="px-3 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-cyan-300 rounded flex items-center gap-1.5 disabled:opacity-50"
          >
            <Package className="w-3.5 h-3.5" /> {checkingUpdates ? 'Checking APT...' : 'Check APT Updates'}
          </button>
          <button
            onClick={() => loadRuntimes(true, false)}
            disabled={busy}
            className="px-3 py-1.5 text-xs bg-sky-600 hover:bg-sky-500 text-white font-medium rounded flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} /> Health Check &amp; Probe Tools
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      {/* PRIMARY PANEL: AWM-MANAGED KALI LINUX RUNTIME */}
      <div className="bg-[#0c1322] border border-sky-500/30 rounded-lg p-4 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-sky-400" />
              <span className="text-sm font-semibold text-white">
                AWM-Managed Kali Linux Execution Runtime
              </span>
              <span
                className={`px-2 py-0.5 text-[11px] font-mono rounded border ${
                  kaliStatus === 'OPERATIONAL'
                    ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-400'
                    : kaliStatus === 'STOPPED'
                      ? 'border-rose-500/40 bg-rose-950/30 text-rose-300'
                      : 'border-amber-500/40 bg-amber-950/30 text-amber-300'
                }`}
              >
                {kaliStatus}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              {kaliTelemetry?.distro || 'Kali GNU/Linux Rolling'} · {kaliTelemetry?.isolationMode || 'Isolated Linux chroot sandbox'} · Non-root user{' '}
              <code className="text-sky-300">{kaliTelemetry?.nonRootUser || 'awmkali (uid=10001)'}</code>
              {kaliTelemetry?.rootfsPath ? (
                <> · Rootfs <code className="text-slate-300">{kaliTelemetry.rootfsPath}</code></>
              ) : null}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              onClick={() => kaliLifecycleAction('kali_start')}
              disabled={busy || kaliStatus === 'OPERATIONAL'}
              className="px-2.5 py-1.5 bg-emerald-700 hover:bg-emerald-600 disabled:opacity-45 text-white rounded flex items-center gap-1"
            >
              <Play className="w-3 h-3" /> Start
            </button>
            <button
              onClick={() => kaliLifecycleAction('kali_restart')}
              disabled={busy}
              className="px-2.5 py-1.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1"
            >
              <RotateCw className="w-3 h-3 text-sky-400" /> Restart
            </button>
            <button
              onClick={() => kaliLifecycleAction('kali_stop')}
              disabled={busy || kaliStatus === 'STOPPED'}
              className="px-2.5 py-1.5 bg-rose-800 hover:bg-rose-700 disabled:opacity-45 text-white rounded flex items-center gap-1"
            >
              <Square className="w-3 h-3 fill-current" /> Stop
            </button>
          </div>
        </div>

        {/* Resource & Mount Telemetry */}
        <div className="grid grid-cols-2 sm:grid-cols-6 gap-2 text-xs font-mono">
          <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
            <div className="text-slate-500 text-[10px]">DISTRIBUTION</div>
            <div className="text-sky-300 truncate">{kaliTelemetry?.distro || 'Kali Rolling'}</div>
          </div>
          <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
            <div className="text-slate-500 text-[10px]">ARCH / KERNEL</div>
            <div className="text-slate-200 truncate">
              {kaliTelemetry?.arch || 'x64'} · {kaliTelemetry?.kernel?.split('-')[0] || '4.19'}
            </div>
          </div>
          <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
            <div className="text-slate-500 text-[10px]">CPU / LOAD 1M</div>
            <div className="text-slate-200 tabular-nums">
              {kaliTelemetry?.cpuCores ?? 0}c · {kaliTelemetry?.loadAvg1m ?? 0}
            </div>
          </div>
          <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
            <div className="text-slate-500 text-[10px]">RAM FREE / TOTAL</div>
            <div className="text-slate-200 tabular-nums">
              {kaliTelemetry?.freeMemMb ?? 0} / {kaliTelemetry?.totalMemMb ?? 0} MB
            </div>
          </div>
          <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
            <div className="text-slate-500 text-[10px]">DISK HEADROOM</div>
            <div className="text-emerald-400 tabular-nums">
              {kaliTelemetry?.diskFreeMb ? `${Math.round(kaliTelemetry.diskFreeMb / 102.4) / 10} GB free` : '—'}
            </div>
          </div>
          <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
            <div className="text-slate-500 text-[10px]">CHROOT MOUNTS</div>
            <div className="text-slate-200 text-[10px]">
              proc:{kaliTelemetry?.mounts?.proc ? 'OK' : 'NO'} pts:{kaliTelemetry?.mounts?.pts ? 'OK' : 'NO'} ws:{kaliTelemetry?.mounts?.workspace ? 'OK' : 'NO'} home:{kaliTelemetry?.mounts?.home ? 'OK' : 'NO'}
            </div>
          </div>
        </div>

        {/* Dynamic Host / Cgroup Resource Telemetry & Desktop Policy */}
        {hostResources && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 text-xs">
            <div className="lg:col-span-6 p-3 bg-[#070b14] border border-slate-800 rounded space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white flex items-center gap-1.5">
                  <Monitor className="w-3.5 h-3.5 text-sky-400" /> Host &amp; Cgroup Resource Ceiling (Uncapped Default)
                </span>
                <span className="font-mono text-[11px] text-emerald-400 uppercase">
                  {hostResources.memoryPressure}
                </span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-[11px] tabular-nums">
                <div>
                  <div className="text-slate-500 text-[10px]">EFFECTIVE RAM</div>
                  <div className="text-slate-200">
                    {hostResources.effectiveMemFreeMb}/{hostResources.effectiveMemLimitMb} MB
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 text-[10px]">DISK FREE</div>
                  <div className="text-slate-200">
                    {hostResources.diskFreeGb}/{hostResources.diskTotalGb} GB
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 text-[10px]">XFCE DESKTOP</div>
                  <div className={desktopStatus?.vncRunning ? 'text-emerald-400' : 'text-slate-400'}>
                    {desktopStatus?.vncRunning ? `${desktopStatus.display} (${desktopStatus.resolution})` : 'STOPPED'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 text-[10px]">UID 10001 PIDS</div>
                  <div className="text-sky-300">{hostResources.kaliProcessCount} procs</div>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 pt-1 border-t border-slate-800/80">
                <span className="truncate">
                  Home: {kaliTelemetry?.homeMount || '/home/awmkali -> ./data/kali-home'}
                </span>
                <div className="flex items-center gap-1.5">
                  <span className="text-slate-500">Restore Policy:</span>
                  <select
                    value={kaliTelemetry?.installPolicy || 'on_demand'}
                    onChange={(e) => void updateInstallPolicy(e.target.value as KaliInstallPolicy)}
                    disabled={busy}
                    aria-label="Kali Package Restore Policy"
                    className="px-2 py-0.5 bg-[#0c1322] border border-slate-700 rounded text-sky-300"
                  >
                    <option value="on_demand">On-Demand (Minimal Core)</option>
                    <option value="auto_core">Auto-Core Extras</option>
                  </select>
                </div>
              </div>
            </div>

            <form
              onSubmit={saveResourcePolicy}
              className="lg:col-span-6 p-3 bg-[#070b14] border border-slate-800 rounded space-y-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-white flex items-center gap-1.5">
                  <SlidersHorizontal className="w-3.5 h-3.5 text-sky-400" /> Admin Resource Policy (Blank = Full Host Ceiling)
                </span>
                <div className="flex items-center gap-3">
                  <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={policyAutoRecover}
                      onChange={(e) => setPolicyAutoRecover(e.target.checked)}
                    />
                    <span>Auto-recover</span>
                  </label>
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-2.5 py-1 bg-sky-600 hover:bg-sky-500 text-white rounded text-[11px] font-medium whitespace-nowrap"
                  >
                    Save Policy
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-[11px]">
                <div>
                  <label className="block text-[10px] text-slate-500 mb-0.5">MAX RAM (MB)</label>
                  <input
                    value={policyRam}
                    onChange={(e) => setPolicyRam(e.target.value)}
                    placeholder={`Full (${hostResources.effectiveMemLimitMb})`}
                    className="w-full px-2 py-1 bg-[#0c1322] border border-slate-700 rounded text-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-[10px] text-slate-500 mb-0.5">MAX CPU (%)</label>
                  <input
                    value={policyCpu}
                    onChange={(e) => setPolicyCpu(e.target.value)}
                    placeholder={`Full (${hostResources.cgroupCpuQuotaPercent ?? hostResources.cpuCores * 100}%)`}
                    className="w-full px-2 py-1 bg-[#0c1322] border border-slate-700 rounded text-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-[10px] text-slate-500 mb-0.5">MAX DISK (MB)</label>
                  <input
                    value={policyDisk}
                    onChange={(e) => setPolicyDisk(e.target.value)}
                    placeholder="Full"
                    className="w-full px-2 py-1 bg-[#0c1322] border border-slate-700 rounded text-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-[10px] text-slate-500 mb-0.5">DEFAULT DISPLAY</label>
                  <select
                    value={policyResolution}
                    onChange={(e) => setPolicyResolution(e.target.value)}
                    className="w-full px-2 py-1 bg-[#0c1322] border border-slate-700 rounded text-slate-200"
                  >
                    <option value="1280x800">1280x800</option>
                    <option value="1440x900">1440x900</option>
                    <option value="1600x900">1600x900</option>
                    <option value="1920x1080">1920x1080</option>
                  </select>
                </div>
              </div>
              {policyMsg && <div className="text-[11px] text-emerald-400 font-mono">{policyMsg}</div>}
              {resourcePolicies.length === 0 && (
                <div className="text-[10px] text-slate-500">Using full host/cgroup capacity (no artificial caps).</div>
              )}
            </form>
          </div>
        )}

        {/* Kali Linux Package & Metapackage Manager */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <Wrench className="w-3.5 h-3.5 text-sky-400" />
              Kali Linux Package &amp; Metapackage Manager ({kaliTelemetry?.installedCount ?? 0} / {kaliTelemetry?.totalCatalogCount ?? 0} CLI tools installed · {kaliPackages.length} catalog items)
            </span>
            <span className="font-mono text-[11px] text-slate-400">
              Persisted in ./data/kali-packages.json ({kaliTelemetry?.persistedPackages?.length ?? 0} extra packages tracked)
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
              <input
                value={pkgSearch}
                onChange={(e) => setPkgSearch(e.target.value)}
                placeholder="Search tool, APT package, or binary..."
                className="w-full pl-8 pr-3 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
              />
            </div>
            <select
              value={pkgCategory}
              onChange={(e) => setPkgCategory(e.target.value)}
              aria-label="Filter Kali Package Category"
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              {pkgCategories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
            <select
              value={pkgStatusFilter}
              onChange={(e) => setPkgStatusFilter(e.target.value)}
              aria-label="Filter Kali Package Status"
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
            >
              <option value="All">All Statuses</option>
              <option value="INSTALLED">INSTALLED</option>
              <option value="AVAILABLE TO INSTALL">AVAILABLE TO INSTALL</option>
              <option value="UPDATE AVAILABLE">UPDATE AVAILABLE</option>
              <option value="INSTALLING">INSTALLING</option>
              <option value="FAILED">FAILED</option>
              <option value="BLOCKED BY HOST CAPABILITY">BLOCKED BY HOST CAPABILITY</option>
              <option value="LICENSE REQUIRED">LICENSE REQUIRED</option>
              <option value="NOT SUPPORTED">NOT SUPPORTED</option>
            </select>
            {canInstallCategoryBatch && (
              <button
                onClick={() => void installKaliCategoryTools(pkgCategory)}
                disabled={Boolean(installingPkg) || kaliStatus === 'STOPPED'}
                className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 disabled:opacity-45 text-white rounded font-medium whitespace-nowrap"
              >
                {installingPkg === `category:${pkgCategory}` ? 'Installing Category...' : `Install Category (${pkgCategory})`}
              </button>
            )}
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded-md max-h-[520px] overflow-y-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="bg-[#070b14] text-slate-400 text-[11px] sticky top-0 z-10">
                <tr>
                  <th className="p-2">Package / Tool</th>
                  <th className="p-2">APT Pkg</th>
                  <th className="p-2">Category</th>
                  <th className="p-2">Status</th>
                  <th className="p-2">Version / Note</th>
                  <th className="p-2 text-right">Est. Size</th>
                  <th className="p-2">Action (Admin)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredPackages.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="p-6 text-center text-slate-500">
                      No Kali packages match the active filters.
                    </td>
                  </tr>
                ) : (
                  filteredPackages.map((item) => {
                    const isBusyPkg = installingPkg === item.packageName || item.status === 'INSTALLING';
                    const isInstalled = item.status === 'INSTALLED' || item.status === 'UPDATE AVAILABLE';
                    const canInstallNow =
                      item.allowInstall &&
                      !isInstalled &&
                      item.status !== 'BLOCKED BY HOST CAPABILITY' &&
                      item.status !== 'LICENSE REQUIRED' &&
                      item.status !== 'NOT SUPPORTED';

                    return (
                      <tr key={item.packageName} className="hover:bg-[#111a2e]">
                        <td className="p-2 font-sans">
                          <div className="font-medium text-slate-200 flex items-center gap-1.5">
                            <span>{item.name}</span>
                            {item.isMetapackage && (
                              <span className="px-1.5 py-0.2 bg-sky-950/50 border border-sky-500/40 text-sky-300 rounded text-[10px] font-mono">
                                META
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-400 truncate max-w-xs" title={item.description}>
                            {item.description}
                          </div>
                        </td>
                        <td className="p-2 text-sky-300">
                          <div>{item.packageName}</div>
                          <div className="text-[10px] text-slate-500">{item.path || item.binary}</div>
                        </td>
                        <td className="p-2 text-slate-400 font-sans text-[11px]">{item.category}</td>
                        <td className="p-2">
                          <span
                            className={`inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] rounded border whitespace-nowrap ${PACKAGE_STATUS_STYLE[item.status]}`}
                          >
                            {item.status === 'INSTALLED' && <CheckCircle2 className="w-3 h-3" />}
                            {item.status === 'FAILED' && <XCircle className="w-3 h-3" />}
                            {item.status}
                          </span>
                        </td>
                        <td
                          className="p-2 text-slate-300 max-w-xs truncate"
                          title={item.lastError || item.capabilityNote || item.installedVersion || ''}
                        >
                          {item.status === 'UPDATE AVAILABLE' ? (
                            <span className="text-cyan-300">
                              {item.installedVersion} → {item.candidateVersion}
                            </span>
                          ) : item.installedVersion ? (
                            <span>{item.installedVersion}</span>
                          ) : item.lastError ? (
                            <span className="text-rose-300">{item.lastError}</span>
                          ) : (
                            <span className="text-slate-400">{item.capabilityNote || 'On-demand APT install'}</span>
                          )}
                        </td>
                        <td className="p-2 text-right text-slate-400 tabular-nums whitespace-nowrap">
                          {item.estimatedSizeMb} MB
                        </td>
                        <td className="p-2">
                          <div className="flex items-center gap-1">
                            {canInstallNow && (
                              <button
                                onClick={() => void installKaliTool(item.packageName, false)}
                                disabled={Boolean(installingPkg) || kaliStatus === 'STOPPED'}
                                className="px-2 py-0.5 bg-sky-700 hover:bg-sky-600 text-white rounded text-[11px] disabled:opacity-45 whitespace-nowrap"
                              >
                                {isBusyPkg ? 'Installing...' : item.status === 'FAILED' ? 'Retry' : 'Install'}
                              </button>
                            )}
                            {item.status === 'UPDATE AVAILABLE' && item.allowInstall && (
                              <button
                                onClick={() => void installKaliTool(item.packageName, true)}
                                disabled={Boolean(installingPkg) || kaliStatus === 'STOPPED'}
                                className="px-2 py-0.5 bg-cyan-700 hover:bg-cyan-600 text-white rounded text-[11px] disabled:opacity-45 whitespace-nowrap"
                              >
                                {isBusyPkg ? 'Updating...' : 'Upgrade'}
                              </button>
                            )}
                            {isInstalled && item.allowRemove && (
                              <button
                                onClick={() => void removeKaliTool(item.packageName)}
                                disabled={Boolean(installingPkg) || kaliStatus === 'STOPPED'}
                                className="px-2 py-0.5 bg-[#070b14] hover:bg-rose-900 border border-slate-700 text-rose-300 rounded text-[11px] disabled:opacity-45 whitespace-nowrap"
                              >
                                Remove
                              </button>
                            )}
                            {!canInstallNow && !isInstalled && !item.allowRemove && (
                              <span className="text-[10px] text-slate-500">—</span>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {installOutput && (
          <div className="bg-[#070b14] border border-slate-800 rounded p-3 space-y-1">
            <div className="text-[11px] font-mono text-sky-400">APT Package Operation Output</div>
            <pre className="text-[10px] font-mono text-slate-300 max-h-44 overflow-y-auto whitespace-pre-wrap">
              {installOutput}
            </pre>
          </div>
        )}

        {/* Limitations & Lifecycle Logs */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
          <div className="p-3 bg-[#070b14] border border-amber-500/30 rounded space-y-1">
            <div className="font-semibold text-amber-300 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5" /> Sandbox &amp; Kernel Capability Disclosures
            </div>
            <ul className="list-disc pl-4 text-slate-400 space-y-0.5 text-[11px]">
              {(kaliTelemetry?.limitations || []).map((l, i) => (
                <li key={i}>{l}</li>
              ))}
            </ul>
          </div>

          <div className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1.5">
            <div className="font-semibold text-slate-200 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-sky-400" /> Recent Kali Lifecycle &amp; Install Audit Logs
            </div>
            <div className="max-h-24 overflow-y-auto space-y-1 font-mono text-[10px]">
              {!kaliTelemetry?.logs?.length ? (
                <div className="text-slate-500">No lifecycle or package logs recorded yet.</div>
              ) : (
                kaliTelemetry.logs.map((lg) => (
                  <div key={lg.id} className="flex items-center justify-between gap-2 text-slate-300">
                    <span className="truncate">
                      [{lg.status.toUpperCase()}] {lg.action} — {lg.created_by}
                    </span>
                    <span className="text-slate-500 shrink-0">
                      {new Date(lg.created_at).toLocaleTimeString()}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* One-time Pairing Token Banner */}
      {issuedPairing && (
        <div className="bg-[#091324] border border-cyan-500/50 rounded-lg p-4 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-cyan-300">
              One-Time Pairing Token Issued for &quot;{issuedPairing.name}&quot; (Displayed Once)
            </span>
            <button
              onClick={() => setIssuedPairing(null)}
              className="text-slate-400 hover:text-white font-mono text-[11px]"
            >
              Dismiss
            </button>
          </div>
          <p className="text-slate-300">
            Download <code className="text-sky-300">awm-local-agent.mjs</code> and run the command below on your external workstation:
          </p>
          <div className="flex items-center gap-2 bg-[#070b14] border border-slate-800 rounded p-2.5 font-mono text-[11px] text-emerald-300 overflow-x-auto">
            <code className="flex-1 whitespace-nowrap">
              {`node awm-local-agent.mjs --server ${origin} --runtime ${issuedPairing.runtimeId} --token ${issuedPairing.token}`}
            </code>
            <button
              onClick={() =>
                copyCommand(
                  issuedPairing.runtimeId,
                  `node awm-local-agent.mjs --server ${origin} --runtime ${issuedPairing.runtimeId} --token ${issuedPairing.token}`
                )
              }
              className="px-2 py-1 bg-[#111a2e] border border-slate-700 rounded text-slate-200 flex items-center gap-1 shrink-0"
            >
              <Copy className="w-3 h-3" /> {copiedId === issuedPairing.runtimeId ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>
      )}

      {/* Secondary Row: Local Server Container + Optional Remote Cloud Kali */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-sky-400" />
              <span className="text-sm font-semibold text-white">Host Container / Node.js Runtime</span>
            </div>
            <span className="px-2 py-0.5 text-[11px] font-mono rounded border border-emerald-500/40 bg-emerald-950/30 text-emerald-400">
              {localServerRuntime?.status || 'OPERATIONAL'}
            </span>
          </div>

          {localSystem && (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs font-mono">
              <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">OS / ARCH</div>
                <div className="text-slate-200">{localSystem.platform}/{localSystem.arch}</div>
              </div>
              <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">CPU CORES</div>
                <div className="text-slate-200 tabular-nums">{localSystem.cpuCores} cores</div>
              </div>
              <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">FREE RAM</div>
                <div className="text-slate-200 tabular-nums">{localSystem.freeMemMb} / {localSystem.totalMemMb} MB</div>
              </div>
              <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">NODE RUNTIME</div>
                <div className="text-slate-200 tabular-nums">{localSystem.nodeVersion}</div>
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 font-mono text-[11px]">
            {(localServerRuntime?.tools || []).filter((t) => t.installed).map((t) => (
              <div key={t.binary} className="p-2 rounded border bg-emerald-950/20 border-emerald-500/30 text-emerald-300">
                <div className="font-semibold">{t.binary}</div>
                <div className="text-[10px] truncate" title={t.version || ''}>
                  {t.version || 'installed'}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Cloud className="w-4 h-4 text-cyan-400" />
              <span className="text-sm font-semibold text-white">Optional Dedicated Remote Cloud Kali</span>
            </div>
            <span
              className={`px-2 py-0.5 text-[11px] font-mono rounded border ${
                cloudHealth?.reachable
                  ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-400'
                  : 'border-slate-700 bg-[#070b14] text-slate-400'
              }`}
            >
              {cloudHealth?.status || 'NOT DEPLOYED'}
            </span>
          </div>

          <div className="p-3 bg-[#070b14] border border-slate-800 rounded text-xs space-y-1.5">
            <div className="font-mono text-[11px] text-slate-400">
              Endpoint: <span className="text-slate-200">{cloudHealth?.baseUrl || 'Not configured (using AWM-Managed Kali)'}</span>
            </div>
            <p className="text-slate-400 leading-relaxed">{cloudHealth?.detail || 'Optional remote worker disabled; AWM-Managed Kali runs built-in.'}</p>
          </div>

          <div className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1.5 text-[11px]">
            <div className="font-semibold text-slate-200 flex items-center gap-1.5">
              <HardDrive className="w-3.5 h-3.5 text-sky-400" /> Optional External Deployment
            </div>
            <p className="text-slate-400">
              For dedicated bare-metal GPU cracking (`hashcat`) or full Metasploit RPC clusters, optionally deploy{' '}
              <code className="text-sky-300">/deploy/kali-runtime/Dockerfile</code> and set{' '}
              <code className="text-sky-300">AWM_CLOUD_KALI_URL</code>.
            </p>
          </div>
        </div>
      </div>

      {/* Optional External Workstation Agents */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Laptop className="w-4 h-4 text-sky-400" />
            <span className="text-sm font-semibold text-white">Optional External Workstation Agents</span>
          </div>
          <div className="flex items-center gap-2">
            <input
              value={newAgentName}
              onChange={(e) => setNewAgentName(e.target.value)}
              placeholder="Workstation label"
              className="px-2.5 py-1.5 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
            <button
              onClick={registerAgent}
              disabled={busy}
              className="px-3 py-1.5 text-xs bg-[#111a2e] hover:bg-sky-600 border border-slate-700 text-white font-medium rounded flex items-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> Register Agent
            </button>
          </div>
        </div>

        {agentRuntimes.length === 0 ? (
          <div className="p-5 text-center text-xs text-slate-500 bg-[#070b14] border border-slate-800 rounded">
            No optional external agents registered. All core Kali Linux tools already run directly on AWM-Managed Kali above.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="bg-[#070b14] text-slate-400 text-[11px]">
                <tr>
                  <th className="p-2.5">Agent Name</th>
                  <th className="p-2.5">Runtime ID</th>
                  <th className="p-2.5">Status</th>
                  <th className="p-2.5">Host / OS</th>
                  <th className="p-2.5">Installed Tools</th>
                  <th className="p-2.5">Last Heartbeat</th>
                  <th className="p-2.5">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {agentRuntimes.map((ag) => {
                  const installedList = (ag.tools || []).filter((t) => t.installed).map((t) => t.binary);
                  return (
                    <tr key={ag.id} className="hover:bg-[#111a2e]">
                      <td className="p-2.5 font-sans font-medium text-white">{ag.name}</td>
                      <td className="p-2.5 text-slate-400">{ag.id}</td>
                      <td className="p-2.5">
                        <span
                          className={
                            ag.status === 'OPERATIONAL'
                              ? 'text-emerald-400'
                              : ag.status === 'OFFLINE'
                                ? 'text-rose-400'
                                : 'text-amber-300'
                          }
                        >
                          {ag.status}
                        </span>
                      </td>
                      <td className="p-2.5 text-slate-300">{ag.os_info || '—'}</td>
                      <td className="p-2.5 text-sky-300">
                        {installedList.length > 0 ? installedList.join(', ') : 'Awaiting agent heartbeat'}
                      </td>
                      <td className="p-2.5 text-slate-400">
                        {ag.last_heartbeat_at ? new Date(ag.last_heartbeat_at).toLocaleTimeString() : 'Never'}
                      </td>
                      <td className="p-2.5 flex items-center gap-1.5">
                        <button
                          onClick={() => rotateToken(ag.id, ag.name)}
                          className="px-2 py-1 bg-[#070b14] hover:bg-slate-800 border border-slate-700 rounded text-slate-200 flex items-center gap-1"
                          title="Issue new pairing token"
                        >
                          <RotateCw className="w-3 h-3" /> Token
                        </button>
                        <button
                          onClick={() => deleteAgent(ag.id)}
                          className="px-2 py-1 bg-rose-950/40 hover:bg-rose-900 border border-rose-500/40 rounded text-rose-300"
                          title="Remove agent"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
