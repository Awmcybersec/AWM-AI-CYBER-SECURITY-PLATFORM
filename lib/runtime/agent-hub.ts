import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { hashToken } from '@/lib/auth';
import type { ExecutionRuntimeRecord, TerminalExecutionRecord, ToolCapabilityInfo } from '@/lib/types';

export function registerLocalAgentRuntime(params: {
  name: string;
  createdBy: string;
  organizationId?: string | null;
}): { runtime: ExecutionRuntimeRecord; pairingToken: string } {
  const db = getDb();
  const id = `agent-${crypto.randomBytes(6).toString('hex')}`;
  const pairingToken = `awm_agent_${crypto.randomBytes(24).toString('hex')}`;
  const tokenHash = hashToken(pairingToken);
  const now = new Date().toISOString();
  const orgId = params.organizationId || 'org-default-enterprise';

  db.prepare(`
    INSERT INTO execution_runtimes (
      id, name, runtime_type, status, endpoint_url, pairing_token_hash,
      os_info, cpu_cores, memory_mb, workspace_root, installed_tools_json,
      last_heartbeat_at, last_error, organization_id, created_by, created_at
    ) VALUES (?, ?, 'local_agent', 'OFFLINE', NULL, ?, 'Awaiting agent pairing...', 0, 0, NULL, '[]', NULL, 'Agent not paired yet', ?, ?, ?)
  `).run(id, params.name.trim(), tokenHash, orgId, params.createdBy, now);

  const runtime = db
    .prepare(
      `SELECT id, name, runtime_type, status, endpoint_url, os_info, cpu_cores, memory_mb,
              workspace_root, installed_tools_json, last_heartbeat_at, last_error, organization_id, created_by, created_at
       FROM execution_runtimes WHERE id = ?`
    )
    .get(id) as ExecutionRuntimeRecord;
  return { runtime, pairingToken };
}

export function rotateAgentPairingToken(runtimeId: string): { pairingToken: string } {
  const db = getDb();
  const row = db
    .prepare("SELECT id FROM execution_runtimes WHERE id = ? AND runtime_type = 'local_agent'")
    .get(runtimeId) as { id: string } | undefined;
  if (!row) throw new Error('Local workstation agent runtime not found');

  const pairingToken = `awm_agent_${crypto.randomBytes(24).toString('hex')}`;
  db.prepare('UPDATE execution_runtimes SET pairing_token_hash = ? WHERE id = ?').run(
    hashToken(pairingToken),
    runtimeId
  );
  return { pairingToken };
}

export function verifyAgentRuntimeToken(runtimeId: string, rawToken: string): ExecutionRuntimeRecord | null {
  if (!runtimeId || !rawToken) return null;
  const db = getDb();
  const tokenHash = hashToken(rawToken);
  const row = db
    .prepare(
      `SELECT id, name, runtime_type, status, endpoint_url, os_info, cpu_cores, memory_mb,
              workspace_root, installed_tools_json, last_heartbeat_at, last_error, created_by, created_at
       FROM execution_runtimes
       WHERE id = ? AND runtime_type = 'local_agent' AND pairing_token_hash = ?`
    )
    .get(runtimeId, tokenHash) as ExecutionRuntimeRecord | undefined;
  return row || null;
}

export function recordAgentHeartbeat(params: {
  runtimeId: string;
  osInfo: string;
  cpuCores: number;
  memoryMb: number;
  workspaceRoot: string;
  tools: ToolCapabilityInfo[];
}) {
  const db = getDb();
  const now = new Date().toISOString();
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
    WHERE id = ? AND runtime_type = 'local_agent'
  `).run(
    params.osInfo.slice(0, 200),
    Math.max(0, Math.round(params.cpuCores)),
    Math.max(0, Math.round(params.memoryMb)),
    params.workspaceRoot.slice(0, 300),
    JSON.stringify(params.tools || []),
    now,
    params.runtimeId
  );
}

export function claimNextAgentExecution(runtimeId: string): TerminalExecutionRecord | null {
  const db = getDb();
  const job = db
    .prepare(
      `SELECT * FROM terminal_executions
       WHERE runtime_id = ? AND status = 'queued'
       ORDER BY started_at ASC LIMIT 1`
    )
    .get(runtimeId) as TerminalExecutionRecord | undefined;

  if (!job) return null;

  db.prepare("UPDATE terminal_executions SET status = 'running' WHERE id = ? AND status = 'queued'").run(job.id);
  return db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(job.id) as TerminalExecutionRecord;
}

export function listActiveCancelledForAgent(runtimeId: string): string[] {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT id FROM terminal_executions
       WHERE runtime_id = ? AND status = 'cancelled'
         AND completed_at >= ?`
    )
    .all(runtimeId, new Date(Date.now() - 120_000).toISOString()) as Array<{ id: string }>;
  return rows.map((r) => r.id);
}

export function updateAgentExecutionProgress(params: {
  execId: string;
  runtimeId: string;
  pid?: number | null;
  stdoutAppend?: string;
  stderrAppend?: string;
  done?: boolean;
  exitCode?: number | null;
  status?: 'running' | 'completed' | 'failed' | 'cancelled';
  durationMs?: number | null;
}) {
  const db = getDb();
  const row = db
    .prepare('SELECT id, status, stdout_log, stderr_log FROM terminal_executions WHERE id = ? AND runtime_id = ?')
    .get(params.execId, params.runtimeId) as
    | { id: string; status: string; stdout_log: string; stderr_log: string }
    | undefined;
  if (!row) return false;

  const MAX_LEN = 256 * 1024;
  const nextStdout = (row.stdout_log + (params.stdoutAppend || '')).slice(0, MAX_LEN);
  const nextStderr = (row.stderr_log + (params.stderrAppend || '')).slice(0, MAX_LEN);

  if (params.done) {
    const finalStatus =
      row.status === 'cancelled'
        ? 'cancelled'
        : params.status || (params.exitCode === 0 ? 'completed' : 'failed');
    db.prepare(`
      UPDATE terminal_executions
      SET pid = COALESCE(?, pid),
          stdout_log = ?,
          stderr_log = ?,
          status = ?,
          exit_code = ?,
          duration_ms = COALESCE(?, duration_ms),
          completed_at = ?
      WHERE id = ?
    `).run(
      params.pid ?? null,
      nextStdout,
      nextStderr,
      finalStatus,
      params.exitCode ?? -1,
      params.durationMs ?? null,
      new Date().toISOString(),
      params.execId
    );
  } else {
    db.prepare(`
      UPDATE terminal_executions
      SET pid = COALESCE(?, pid),
          stdout_log = ?,
          stderr_log = ?
      WHERE id = ? AND status = 'running'
    `).run(params.pid ?? null, nextStdout, nextStderr, params.execId);
  }
  return true;
}

export function sweepStaleAgents() {
  const db = getDb();
  const staleCutoff = new Date(Date.now() - 45_000).toISOString();
  db.prepare(`
    UPDATE execution_runtimes
    SET status = 'OFFLINE',
        last_error = COALESCE(last_error, 'Agent heartbeat timed out (>45s)')
    WHERE runtime_type = 'local_agent'
      AND status = 'OPERATIONAL'
      AND (last_heartbeat_at IS NULL OR last_heartbeat_at < ?)
  `).run(staleCutoff);
}
