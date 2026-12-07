import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import type { ExecutionRuntimeRecord, TerminalExecutionRecord, ToolCapabilityInfo } from '@/lib/types';
import {
  cancelLocalTerminalExecution,
  getEngagementWorkspaceRoot,
  getLocalSystemInfo,
  probeLocalInstalledTools,
  runLocalBinaryAndWait,
  startLocalTerminalCommand,
  tokenizeCommandLine,
  validateCommandSafety,
} from './local-executor';
import {
  cancelKaliOneShotExecution,
  refreshManagedKaliRuntime,
  runKaliBinaryAndWait,
  startKaliOneShotCommand,
} from './kali-managed';
import { cancelCloudKaliCommand, checkCloudKaliHealth, dispatchCloudKaliCommand } from './cloud-kali';
import { sweepStaleAgents } from './agent-hub';

export interface HydratedRuntime extends Omit<ExecutionRuntimeRecord, 'installed_tools_json'> {
  tools: ToolCapabilityInfo[];
  system: {
    osInfo: string | null;
    cpuCores: number;
    memoryMb: number;
  };
}

export async function refreshLocalServerRuntime(): Promise<HydratedRuntime> {
  const db = getDb();
  const sys = getLocalSystemInfo();
  const tools = await probeLocalInstalledTools();
  const now = new Date().toISOString();
  const osInfo = `${sys.platform} ${sys.release} (${sys.arch}) · Node ${sys.nodeVersion}`;
  const workspaceRoot = getEngagementWorkspaceRoot('engagement-local-lab');

  db.prepare(`
    UPDATE execution_runtimes
    SET status = 'OPERATIONAL',
        os_info = ?,
        cpu_cores = ?,
        memory_mb = ?,
        workspace_root = ?,
        installed_tools_json = ?,
        last_heartbeat_at = ?,
        last_error = NULL
    WHERE id = 'runtime-local-server'
  `).run(osInfo, sys.cpuCores, sys.totalMemMb, workspaceRoot, JSON.stringify(tools), now);

  const row = db
    .prepare(
      `SELECT id, name, runtime_type, status, endpoint_url, os_info, cpu_cores, memory_mb,
              workspace_root, installed_tools_json, last_heartbeat_at, last_error, organization_id, created_by, created_at
       FROM execution_runtimes WHERE id = 'runtime-local-server'`
    )
    .get() as ExecutionRuntimeRecord;

  return {
    ...row,
    tools,
    system: { osInfo: row.os_info, cpuCores: row.cpu_cores, memoryMb: row.memory_mb },
  };
}

export async function listRuntimesWithStatus(options?: { probeLive?: boolean; organizationId?: string | null }): Promise<HydratedRuntime[]> {
  const db = getDb();
  sweepStaleAgents();

  if (options?.probeLive) {
    await Promise.all([refreshManagedKaliRuntime(), refreshLocalServerRuntime(), checkCloudKaliHealth()]);
  } else {
    const localRow = db
      .prepare("SELECT installed_tools_json FROM execution_runtimes WHERE id = 'runtime-local-server'")
      .get() as { installed_tools_json: string } | undefined;
    if (!localRow || localRow.installed_tools_json === '[]') {
      await refreshLocalServerRuntime();
    }

    const kaliRow = db
      .prepare("SELECT installed_tools_json, status FROM execution_runtimes WHERE id = 'runtime-awm-kali'")
      .get() as { installed_tools_json: string; status: string } | undefined;
    if (!kaliRow || kaliRow.installed_tools_json === '[]' || kaliRow.status === 'DEGRADED') {
      await refreshManagedKaliRuntime();
    }
  }

  const rows = db
    .prepare(
      `SELECT id, name, runtime_type, status, endpoint_url, os_info, cpu_cores, memory_mb,
              workspace_root, installed_tools_json, last_heartbeat_at, last_error, organization_id, created_by, created_at
       FROM execution_runtimes
       ORDER BY CASE runtime_type WHEN 'managed_kali' THEN 1 WHEN 'local_server' THEN 2 WHEN 'local_agent' THEN 3 ELSE 4 END, created_at ASC`
    )
    .all() as ExecutionRuntimeRecord[];

  const visibleRows = options?.organizationId
    ? rows.filter((r) => r.organization_id === 'platform' || r.organization_id === options.organizationId)
    : rows;

  return visibleRows.map((r) => {
    let tools: ToolCapabilityInfo[] = [];
    try {
      tools = JSON.parse(r.installed_tools_json || '[]') as ToolCapabilityInfo[];
    } catch {
      tools = [];
    }
    return {
      ...r,
      tools,
      system: { osInfo: r.os_info, cpuCores: r.cpu_cores, memoryMb: r.memory_mb },
    };
  });
}

export async function selectRuntimeForTool(params: {
  runtimeId?: string | null;
  requiredBinary?: string;
  organizationId?: string | null;
}): Promise<HydratedRuntime> {
  const runtimes = await listRuntimesWithStatus({ probeLive: false, organizationId: params.organizationId });

  if (params.runtimeId && params.runtimeId !== 'auto') {
    const chosen = runtimes.find((r) => r.id === params.runtimeId);
    if (!chosen) throw new Error(`Execution runtime "${params.runtimeId}" not found or isolated from your organization.`);
    if (chosen.status !== 'OPERATIONAL') {
      throw new Error(
        `Selected runtime "${chosen.name}" is ${chosen.status}${chosen.last_error ? `: ${chosen.last_error}` : '.'}`
      );
    }
    if (params.requiredBinary) {
      const tool = chosen.tools.find((t) => t.binary === params.requiredBinary);
      if (!tool?.installed) {
        throw new Error(
          `Tool "${params.requiredBinary}" is NOT INSTALLED on runtime "${chosen.name}". Install it via Runtime Manager or choose another runtime / Native AWM Engine.`
        );
      }
    }
    return chosen;
  }

  // Auto mode: prefer managed_kali -> local_agent -> cloud_kali -> local_server
  if (params.requiredBinary) {
    const withTool = runtimes.find(
      (r) => r.status === 'OPERATIONAL' && r.tools.some((t) => t.binary === params.requiredBinary && t.installed)
    );
    if (!withTool) {
      throw new Error(
        `No operational runtime currently has "${params.requiredBinary}" installed. Start AWM Managed Kali Linux or install the package in Runtime Manager.`
      );
    }
    return withTool;
  }

  const fallback =
    runtimes.find((r) => r.runtime_type === 'managed_kali' && r.status === 'OPERATIONAL') ||
    runtimes.find((r) => r.status === 'OPERATIONAL');
  if (!fallback) throw new Error('No operational execution runtime available.');
  return fallback;
}

export async function executeTerminalCommand(params: {
  sessionId: string;
  engagementId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  runtimeId: string;
  userEmail: string;
  commandLine: string;
  timeoutMs?: number;
}): Promise<TerminalExecutionRecord> {
  const db = getDb();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const runtime = await selectRuntimeForTool({
    runtimeId: params.runtimeId,
    organizationId: effOrgId,
  });
  const effDeptId = params.departmentId ?? null;

  if (runtime.runtime_type === 'managed_kali') {
    return startKaliOneShotCommand({
      sessionId: params.sessionId,
      engagementId: params.engagementId,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: runtime.id,
      userEmail: params.userEmail,
      commandLine: params.commandLine,
      timeoutMs: params.timeoutMs,
    });
  }

  if (runtime.runtime_type === 'local_server') {
    return startLocalTerminalCommand({
      sessionId: params.sessionId,
      engagementId: params.engagementId,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: runtime.id,
      userEmail: params.userEmail,
      commandLine: params.commandLine,
      timeoutMs: params.timeoutMs,
    });
  }

  const workspaceDir = getEngagementWorkspaceRoot(params.engagementId);
  const tokens = tokenizeCommandLine(params.commandLine.trim());
  const { binary, args } = validateCommandSafety(tokens, workspaceDir);
  const execId = crypto.randomUUID();
  const startedAt = new Date().toISOString();

  if (runtime.runtime_type === 'local_agent') {
    db.prepare(`
      INSERT INTO terminal_executions (
        id, session_id, engagement_id, organization_id, department_id, runtime_id, user_email, pid, cwd, command, args_json,
        status, exit_code, stdout_log, stderr_log, duration_ms, started_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 'queued', NULL, '', '', NULL, ?, NULL)
    `).run(
      execId,
      params.sessionId,
      params.engagementId,
      effOrgId,
      effDeptId,
      runtime.id,
      params.userEmail,
      runtime.workspace_root || '~/awm-workspace',
      binary,
      JSON.stringify(args),
      startedAt
    );
    return db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(execId) as TerminalExecutionRecord;
  }

  // Cloud Kali execution
  db.prepare(`
    INSERT INTO terminal_executions (
      id, session_id, engagement_id, organization_id, department_id, runtime_id, user_email, pid, cwd, command, args_json,
      status, exit_code, stdout_log, stderr_log, duration_ms, started_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, '/workspace', ?, ?, 'running', NULL, '', '', NULL, ?, NULL)
  `).run(
    execId,
    params.sessionId,
    params.engagementId,
    effOrgId,
    effDeptId,
    runtime.id,
    params.userEmail,
    binary,
    JSON.stringify(args),
    startedAt
  );

  try {
    const remoteRes = await dispatchCloudKaliCommand({
      execId,
      engagementId: params.engagementId,
      commandLine: params.commandLine,
      timeoutMs: params.timeoutMs,
    });
    const status = remoteRes.exitCode === 0 ? 'completed' : 'failed';
    db.prepare(`
      UPDATE terminal_executions
      SET pid = ?, status = ?, exit_code = ?, stdout_log = ?, stderr_log = ?, duration_ms = ?, completed_at = ?
      WHERE id = ?
    `).run(
      remoteRes.pid,
      status,
      remoteRes.exitCode,
      remoteRes.stdout,
      remoteRes.stderr,
      remoteRes.durationMs,
      new Date().toISOString(),
      execId
    );
  } catch (err) {
    db.prepare(`
      UPDATE terminal_executions
      SET status = 'failed', exit_code = -1, stderr_log = ?, completed_at = ?
      WHERE id = ?
    `).run(err instanceof Error ? err.message : 'Cloud Kali command error', new Date().toISOString(), execId);
  }

  return db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(execId) as TerminalExecutionRecord;
}

export async function runStructuredToolAndWait(params: {
  engagementId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  runtimeId: string;
  userEmail: string;
  binary: string;
  args: string[];
  timeoutMs?: number;
}): Promise<TerminalExecutionRecord> {
  const db = getDb();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const runtime = await selectRuntimeForTool({
    runtimeId: params.runtimeId,
    requiredBinary: params.binary,
    organizationId: effOrgId,
  });
  const effDeptId = params.departmentId ?? null;

  // Create or reuse system tool session for org+engagement+runtime
  let sess = db
    .prepare(
      `SELECT id FROM terminal_sessions
       WHERE engagement_id = ? AND organization_id = ? AND runtime_id = ? AND title = 'AWM Tool Execution Session' LIMIT 1`
    )
    .get(params.engagementId, effOrgId, runtime.id) as { id: string } | undefined;

  if (!sess) {
    const sid = crypto.randomUUID();
    db.prepare(`
      INSERT INTO terminal_sessions (id, engagement_id, organization_id, department_id, runtime_id, title, cwd, status, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, 'AWM Tool Execution Session', ?, 'active', ?, ?)
    `).run(
      sid,
      params.engagementId,
      effOrgId,
      effDeptId,
      runtime.id,
      runtime.workspace_root || '/workspace',
      params.userEmail,
      new Date().toISOString()
    );
    sess = { id: sid };
  }

  if (runtime.runtime_type === 'managed_kali') {
    return runKaliBinaryAndWait({
      sessionId: sess.id,
      engagementId: params.engagementId,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: runtime.id,
      userEmail: params.userEmail,
      binary: params.binary,
      args: params.args,
      timeoutMs: params.timeoutMs,
    });
  }

  if (runtime.runtime_type === 'local_server') {
    return runLocalBinaryAndWait({
      sessionId: sess.id,
      engagementId: params.engagementId,
      organizationId: effOrgId,
      departmentId: effDeptId,
      runtimeId: runtime.id,
      userEmail: params.userEmail,
      binary: params.binary,
      args: params.args,
      timeoutMs: params.timeoutMs,
    });
  }

  const cmdLine = [params.binary, ...params.args.map((a) => (/\s/.test(a) ? `"${a}"` : a))].join(' ');
  const execRec = await executeTerminalCommand({
    sessionId: sess.id,
    engagementId: params.engagementId,
    organizationId: effOrgId,
    departmentId: effDeptId,
    runtimeId: runtime.id,
    userEmail: params.userEmail,
    commandLine: cmdLine,
    timeoutMs: params.timeoutMs,
  });

  if (runtime.runtime_type === 'cloud_kali') {
    return execRec;
  }

  // Wait for paired local_agent execution to finish via polling SQLite
  const deadline = Date.now() + (params.timeoutMs ?? 60_000) + 5000;
  while (Date.now() < deadline) {
    const latest = db
      .prepare('SELECT * FROM terminal_executions WHERE id = ?')
      .get(execRec.id) as TerminalExecutionRecord;
    if (latest && latest.status !== 'queued' && latest.status !== 'running') {
      return latest;
    }
    await new Promise((r) => setTimeout(r, 200));
  }

  throw new Error(`Workstation agent "${runtime.name}" timed out before completing "${params.binary}".`);
}

export async function cancelRuntimeExecution(execId: string, cancelledBy: string): Promise<boolean> {
  const db = getDb();
  const row = db
    .prepare('SELECT id, runtime_id FROM terminal_executions WHERE id = ?')
    .get(execId) as { id: string; runtime_id: string } | undefined;
  if (!row) return false;

  const runtime = db
    .prepare('SELECT runtime_type FROM execution_runtimes WHERE id = ?')
    .get(row.runtime_id) as { runtime_type: string } | undefined;

  if (runtime?.runtime_type === 'managed_kali') {
    return cancelKaliOneShotExecution(execId, cancelledBy);
  }
  if (runtime?.runtime_type === 'local_server') {
    return cancelLocalTerminalExecution(execId, cancelledBy);
  }
  if (runtime?.runtime_type === 'cloud_kali') {
    await cancelCloudKaliCommand(execId);
  }

  const res = db
    .prepare(
      `UPDATE terminal_executions
       SET status = 'cancelled', stderr_log = stderr_log || ?, completed_at = COALESCE(completed_at, ?)
       WHERE id = ? AND status IN ('running', 'queued')`
    )
    .run(`\n[AWM Runtime] Cancelled by ${cancelledBy}`, new Date().toISOString(), execId);

  return Number(res.changes || 0) > 0;
}
