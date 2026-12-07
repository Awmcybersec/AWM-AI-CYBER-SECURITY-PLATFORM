import type { ToolCapabilityInfo } from '@/lib/types';
import { getDb } from '@/lib/db';

export interface CloudKaliHealth {
  configured: boolean;
  deployed: boolean;
  status: 'OPERATIONAL' | 'DEGRADED' | 'NOT DEPLOYED' | 'OFFLINE';
  endpointUrl: string | null;
  osInfo: string | null;
  cpuCores: number;
  memoryMb: number;
  tools: ToolCapabilityInfo[];
  message: string;
}

function getCloudKaliEnv(): { url: string | null; token: string | null } {
  const rawUrl = process.env.AWM_CLOUD_KALI_URL?.trim() || null;
  const rawToken = process.env.AWM_CLOUD_KALI_TOKEN?.trim() || null;
  if (!rawUrl || !rawToken) return { url: rawUrl, token: rawToken };
  return { url: rawUrl.replace(/\/+$/, ''), token: rawToken };
}

export async function checkCloudKaliHealth(): Promise<CloudKaliHealth> {
  const { url, token } = getCloudKaliEnv();
  const db = getDb();
  const now = new Date().toISOString();

  if (!url || !token) {
    const msg =
      'Cloud Kali runtime is NOT DEPLOYED. Configure AWM_CLOUD_KALI_URL and AWM_CLOUD_KALI_TOKEN on the server after deploying /deploy/kali-runtime/Dockerfile.';
    db.prepare(
      `UPDATE execution_runtimes
       SET status = 'NOT DEPLOYED', endpoint_url = ?, last_error = ?, installed_tools_json = '[]'
       WHERE id = 'runtime-cloud-kali'`
    ).run(url, msg);

    return {
      configured: false,
      deployed: false,
      status: 'NOT DEPLOYED',
      endpointUrl: url,
      osInfo: 'Kali Linux Rolling (Remote)',
      cpuCores: 0,
      memoryMb: 0,
      tools: [],
      message: msg,
    };
  }

  try {
    const res = await fetch(`${url}/health`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`Cloud Kali health check returned HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      osInfo?: string;
      cpuCores?: number;
      memoryMb?: number;
      tools?: ToolCapabilityInfo[];
    };

    const tools = Array.isArray(data.tools) ? data.tools : [];
    db.prepare(
      `UPDATE execution_runtimes
       SET status = 'OPERATIONAL', endpoint_url = ?, os_info = ?, cpu_cores = ?, memory_mb = ?,
           installed_tools_json = ?, last_heartbeat_at = ?, last_error = NULL
       WHERE id = 'runtime-cloud-kali'`
    ).run(
      url,
      data.osInfo || 'Kali Linux Rolling (Cloud)',
      data.cpuCores || 0,
      data.memoryMb || 0,
      JSON.stringify(tools),
      now
    );

    return {
      configured: true,
      deployed: true,
      status: 'OPERATIONAL',
      endpointUrl: url,
      osInfo: data.osInfo || 'Kali Linux Rolling (Cloud)',
      cpuCores: data.cpuCores || 0,
      memoryMb: data.memoryMb || 0,
      tools,
      message: `Connected to Cloud Kali runtime (${tools.filter((t) => t.installed).length} tools available).`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Cloud Kali endpoint unreachable';
    db.prepare(
      `UPDATE execution_runtimes
       SET status = 'OFFLINE', endpoint_url = ?, last_error = ?
       WHERE id = 'runtime-cloud-kali'`
    ).run(url, msg);

    return {
      configured: true,
      deployed: false,
      status: 'OFFLINE',
      endpointUrl: url,
      osInfo: 'Kali Linux Rolling (Remote)',
      cpuCores: 0,
      memoryMb: 0,
      tools: [],
      message: `Cloud Kali configured at ${url} but unreachable: ${msg}`,
    };
  }
}

export async function dispatchCloudKaliCommand(params: {
  execId: string;
  engagementId: string;
  commandLine: string;
  timeoutMs?: number;
}): Promise<{ pid: number | null; exitCode: number; stdout: string; stderr: string; durationMs: number }> {
  const { url, token } = getCloudKaliEnv();
  if (!url || !token) {
    throw new Error(
      'Cloud Kali Linux runtime is NOT DEPLOYED (AWM_CLOUD_KALI_URL / AWM_CLOUD_KALI_TOKEN not configured).'
    );
  }

  const res = await fetch(`${url}/exec`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      execId: params.execId,
      engagementId: params.engagementId,
      commandLine: params.commandLine,
      timeoutMs: params.timeoutMs ?? 60_000,
    }),
    signal: AbortSignal.timeout((params.timeoutMs ?? 60_000) + 5000),
  });

  const data = (await res.json().catch(() => ({}))) as {
    error?: string;
    pid?: number | null;
    exitCode?: number;
    stdout?: string;
    stderr?: string;
    durationMs?: number;
  };
  if (!res.ok) {
    throw new Error(data.error || `Cloud Kali execution failed (HTTP ${res.status})`);
  }

  return {
    pid: data.pid ?? null,
    exitCode: data.exitCode ?? 0,
    stdout: data.stdout ?? '',
    stderr: data.stderr ?? '',
    durationMs: data.durationMs ?? 0,
  };
}

export async function cancelCloudKaliCommand(execId: string): Promise<boolean> {
  const { url, token } = getCloudKaliEnv();
  if (!url || !token) return false;
  try {
    const res = await fetch(`${url}/exec/${encodeURIComponent(execId)}/cancel`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(4000),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function uploadCloudKaliWorkspaceFile(params: {
  engagementId: string;
  filename: string;
  contentBase64: string;
}): Promise<{ ok: boolean; path?: string; error?: string }> {
  const { url, token } = getCloudKaliEnv();
  if (!url || !token) {
    return { ok: false, error: 'Cloud Kali runtime is NOT DEPLOYED' };
  }
  const res = await fetch(`${url}/files`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(params),
    signal: AbortSignal.timeout(8000),
  });
  const data = (await res.json().catch(() => ({}))) as { ok?: boolean; path?: string; error?: string };
  if (!res.ok) return { ok: false, error: data.error || `HTTP ${res.status}` };
  return { ok: true, path: data.path };
}
