import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getDb } from '@/lib/db';
import type { HostResourceTelemetry, RuntimeResourcePolicyRecord } from '@/lib/types';
import { getAwmProjectRoot } from './local-executor';

function readTrimmedFile(filePath: string): string | null {
  try {
    return fs.readFileSync(filePath, 'utf8').trim();
  } catch {
    return null;
  }
}

function readCgroupMemory(): { limitMb: number | null; currentMb: number | null } {
  const maxV2 = readTrimmedFile('/sys/fs/cgroup/memory.max');
  const curV2 = readTrimmedFile('/sys/fs/cgroup/memory.current');
  if (maxV2 !== null || curV2 !== null) {
    const maxBytes = maxV2 && maxV2 !== 'max' ? Number(maxV2) : NaN;
    const curBytes = curV2 ? Number(curV2) : NaN;
    return {
      limitMb: Number.isFinite(maxBytes) && maxBytes > 0 && maxBytes < 1e14 ? Math.round(maxBytes / (1024 * 1024)) : null,
      currentMb: Number.isFinite(curBytes) && curBytes >= 0 ? Math.round(curBytes / (1024 * 1024)) : null,
    };
  }

  const maxV1 = readTrimmedFile('/sys/fs/cgroup/memory/memory.limit_in_bytes');
  const curV1 = readTrimmedFile('/sys/fs/cgroup/memory/memory.usage_in_bytes');
  const maxBytes1 = maxV1 ? Number(maxV1) : NaN;
  const curBytes1 = curV1 ? Number(curV1) : NaN;
  return {
    limitMb: Number.isFinite(maxBytes1) && maxBytes1 > 0 && maxBytes1 < 1e14 ? Math.round(maxBytes1 / (1024 * 1024)) : null,
    currentMb: Number.isFinite(curBytes1) && curBytes1 >= 0 ? Math.round(curBytes1 / (1024 * 1024)) : null,
  };
}

function readCgroupCpuQuotaPercent(cpuCores: number): number | null {
  const cpuMax = readTrimmedFile('/sys/fs/cgroup/cpu.max');
  if (cpuMax) {
    const [quotaStr, periodStr] = cpuMax.split(/\s+/);
    if (quotaStr && quotaStr !== 'max' && periodStr) {
      const quota = Number(quotaStr);
      const period = Number(periodStr);
      if (Number.isFinite(quota) && Number.isFinite(period) && period > 0) {
        return Math.round((quota / period) * 100);
      }
    }
    return cpuCores * 100;
  }

  const cfsQuota = readTrimmedFile('/sys/fs/cgroup/cpu/cpu.cfs_quota_us');
  const cfsPeriod = readTrimmedFile('/sys/fs/cgroup/cpu/cpu.cfs_period_us');
  if (cfsQuota && cfsPeriod) {
    const q = Number(cfsQuota);
    const p = Number(cfsPeriod);
    if (Number.isFinite(q) && q > 0 && Number.isFinite(p) && p > 0) {
      return Math.round((q / p) * 100);
    }
  }
  return null;
}

function readCgroupPids(): { current: number | null; max: number | null } {
  const curStr = readTrimmedFile('/sys/fs/cgroup/pids.current');
  const maxStr = readTrimmedFile('/sys/fs/cgroup/pids.max');
  const cur = curStr ? Number(curStr) : NaN;
  const max = maxStr && maxStr !== 'max' ? Number(maxStr) : NaN;
  return {
    current: Number.isFinite(cur) ? cur : null,
    max: Number.isFinite(max) ? max : null,
  };
}

function readDiskStats(): { diskTotalGb: number; diskFreeGb: number; diskUsedPercent: number } {
  try {
    const rootDir = getAwmProjectRoot();
    const stat = fs.statfsSync(rootDir);
    const totalBytes = Number(stat.bsize) * Number(stat.blocks);
    const freeBytes = Number(stat.bsize) * Number(stat.bavail);
    const usedBytes = Math.max(0, totalBytes - freeBytes);
    const diskTotalGb = Math.round((totalBytes / (1024 ** 3)) * 10) / 10;
    const diskFreeGb = Math.round((freeBytes / (1024 ** 3)) * 10) / 10;
    const diskUsedPercent = totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 100) : 0;
    return { diskTotalGb, diskFreeGb, diskUsedPercent };
  } catch {
    return { diskTotalGb: 0, diskFreeGb: 0, diskUsedPercent: 0 };
  }
}

function countKaliProcesses(): number {
  try {
    const res = spawnSync('pgrep', ['-u', '10001', '-c'], { encoding: 'utf8', timeout: 1500 });
    if (res.status === 0 && res.stdout) {
      const cnt = Number(res.stdout.trim());
      if (Number.isFinite(cnt)) return cnt;
    }
  } catch {
    // ignore
  }
  return 0;
}

export function getHostResourceTelemetry(): HostResourceTelemetry {
  const cpuCores = os.cpus().length;
  const rawLoad = os.loadavg();
  const loadAvg: [number, number, number] = [
    Math.round(rawLoad[0] * 100) / 100,
    Math.round(rawLoad[1] * 100) / 100,
    Math.round(rawLoad[2] * 100) / 100,
  ];
  const hostTotalMemMb = Math.round(os.totalmem() / (1024 * 1024));
  const hostFreeMemMb = Math.round(os.freemem() / (1024 * 1024));

  const cgroupMem = readCgroupMemory();
  const effectiveMemLimitMb =
    cgroupMem.limitMb !== null && cgroupMem.limitMb < hostTotalMemMb ? cgroupMem.limitMb : hostTotalMemMb;

  let effectiveMemFreeMb = hostFreeMemMb;
  if (cgroupMem.limitMb !== null && cgroupMem.currentMb !== null) {
    const cgroupHeadroom = Math.max(0, cgroupMem.limitMb - cgroupMem.currentMb);
    effectiveMemFreeMb = Math.min(hostFreeMemMb, cgroupHeadroom);
    if (effectiveMemFreeMb === 0 && cgroupHeadroom > 0) effectiveMemFreeMb = cgroupHeadroom;
  }

  const cgroupCpuQuotaPercent = readCgroupCpuQuotaPercent(cpuCores);
  const pids = readCgroupPids();
  const disk = readDiskStats();
  const kaliProcessCount = countKaliProcesses();

  const warnings: string[] = [];
  let memoryPressure: 'normal' | 'elevated' | 'critical' = 'normal';

  if (effectiveMemFreeMb < 350) {
    memoryPressure = 'critical';
    warnings.push(
      `Low free memory headroom (${effectiveMemFreeMb} MB available out of ${effectiveMemLimitMb} MB ceiling). Heavy Java GUI tools (Burp/ZAP) or parallel Next.js builds may trigger OOM.`
    );
  } else if (effectiveMemFreeMb < 900) {
    memoryPressure = 'elevated';
    warnings.push(
      `Moderate memory headroom (${effectiveMemFreeMb} MB free of ${effectiveMemLimitMb} MB). Avoid launching multiple heavy browsers/suites simultaneously.`
    );
  }

  if (disk.diskFreeGb > 0 && disk.diskFreeGb < 2.0) {
    warnings.push(`Low disk space (${disk.diskFreeGb} GB remaining). Clear scan scratch or old archives.`);
  }

  if (pids.current !== null && pids.max !== null && pids.max > 0 && pids.current / pids.max > 0.8) {
    warnings.push(`Process count approaching container PID ceiling (${pids.current} / ${pids.max}).`);
  }

  return {
    cpuCores,
    loadAvg,
    hostTotalMemMb,
    hostFreeMemMb,
    cgroupMemLimitMb: cgroupMem.limitMb,
    cgroupMemCurrentMb: cgroupMem.currentMb,
    effectiveMemLimitMb,
    effectiveMemFreeMb,
    cgroupCpuQuotaPercent,
    pidsCurrent: pids.current,
    pidsMax: pids.max,
    diskTotalGb: disk.diskTotalGb,
    diskFreeGb: disk.diskFreeGb,
    diskUsedPercent: disk.diskUsedPercent,
    kaliProcessCount,
    memoryPressure,
    warnings,
  };
}

export function getRuntimeResourcePolicies(): RuntimeResourcePolicyRecord[] {
  const db = getDb();
  try {
    return db
      .prepare('SELECT * FROM runtime_resource_policies ORDER BY runtime_id ASC')
      .all() as RuntimeResourcePolicyRecord[];
  } catch {
    return [];
  }
}

export function getRuntimeResourcePolicy(runtimeId: string): RuntimeResourcePolicyRecord | null {
  const db = getDb();
  try {
    const row = db
      .prepare('SELECT * FROM runtime_resource_policies WHERE runtime_id = ?')
      .get(runtimeId) as RuntimeResourcePolicyRecord | undefined;
    return row || null;
  } catch {
    return null;
  }
}

export function updateRuntimeResourcePolicy(params: {
  runtimeId: string;
  maxRamMb: number | null;
  maxCpuPercent: number | null;
  maxDiskMb: number | null;
  desktopResolution: string;
  autoRecover: boolean;
  updatedBy: string;
}): RuntimeResourcePolicyRecord {
  const db = getDb();
  const host = getHostResourceTelemetry();

  const validateCap = (val: number | null, min: number, maxAllowed: number, label: string): number | null => {
    if (val === null || val === undefined || val === 0) return null;
    const n = Math.round(Number(val));
    if (!Number.isFinite(n) || n < min) {
      throw new Error(`${label} must be at least ${min} or unset (null) for full host capacity.`);
    }
    if (n > maxAllowed) {
      throw new Error(`${label} (${n}) exceeds detected host/container ceiling (${maxAllowed}).`);
    }
    return n;
  };

  const maxRamMb = validateCap(params.maxRamMb, 512, host.effectiveMemLimitMb, 'RAM policy (MB)');
  const maxCpuAllowed = host.cgroupCpuQuotaPercent ?? host.cpuCores * 100;
  const maxCpuPercent = validateCap(params.maxCpuPercent, 25, maxCpuAllowed, 'CPU policy (%)');
  const maxDiskMb = validateCap(params.maxDiskMb, 512, Math.max(2048, Math.round(host.diskTotalGb * 1024)), 'Disk policy (MB)');

  const resMatch = /^(\d{3,4})x(\d{3,4})$/.exec(params.desktopResolution.trim());
  if (!resMatch) {
    throw new Error('Desktop resolution must be formatted as WIDTHxHEIGHT (e.g. 1280x800 or 1600x900).');
  }
  const w = Math.max(800, Math.min(2560, Number(resMatch[1])));
  const h = Math.max(600, Math.min(1600, Number(resMatch[2])));
  const cleanResolution = `${w}x${h}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO runtime_resource_policies (
      runtime_id, max_ram_mb, max_cpu_percent, max_disk_mb, desktop_resolution, auto_recover, updated_by, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(runtime_id) DO UPDATE SET
      max_ram_mb = excluded.max_ram_mb,
      max_cpu_percent = excluded.max_cpu_percent,
      max_disk_mb = excluded.max_disk_mb,
      desktop_resolution = excluded.desktop_resolution,
      auto_recover = excluded.auto_recover,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at
  `).run(
    params.runtimeId,
    maxRamMb,
    maxCpuPercent,
    maxDiskMb,
    cleanResolution,
    params.autoRecover ? 1 : 0,
    params.updatedBy,
    now
  );

  return db
    .prepare('SELECT * FROM runtime_resource_policies WHERE runtime_id = ?')
    .get(params.runtimeId) as RuntimeResourcePolicyRecord;
}
