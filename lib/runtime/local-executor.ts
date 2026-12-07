import { ChildProcess, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getDb } from '@/lib/db';
import type { TerminalExecutionRecord, ToolCapabilityInfo } from '@/lib/types';

export interface LocalSystemInfo {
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

interface ToolProbeSpec {
  tool: string;
  binary: string;
  category: string;
  versionArgs: string[];
}

const TOOL_CATALOG: ToolProbeSpec[] = [
  { tool: 'Nmap', binary: 'nmap', category: 'Network Discovery', versionArgs: ['--version'] },
  { tool: 'Nuclei', binary: 'nuclei', category: 'Vulnerability Templates', versionArgs: ['-version'] },
  { tool: 'ffuf', binary: 'ffuf', category: 'Web Fuzzing', versionArgs: ['-V'] },
  { tool: 'Gobuster', binary: 'gobuster', category: 'Directory Discovery', versionArgs: ['version'] },
  { tool: 'Hashcat', binary: 'hashcat', category: 'Password Auditing', versionArgs: ['--version'] },
  { tool: 'John the Ripper', binary: 'john', category: 'Password Auditing', versionArgs: ['--version'] },
  { tool: 'Metasploit Console', binary: 'msfconsole', category: 'Exploitation Validation', versionArgs: ['--version'] },
  { tool: 'Metasploit RPC', binary: 'msfrpcd', category: 'Exploitation Validation', versionArgs: ['-h'] },
  { tool: 'mitmproxy (mitmdump)', binary: 'mitmdump', category: 'Intercepting Proxy', versionArgs: ['--version'] },
  { tool: 'OWASP ZAP', binary: 'zap.sh', category: 'DAST Scanner', versionArgs: ['-version'] },
  { tool: 'TShark', binary: 'tshark', category: 'Packet Analysis', versionArgs: ['--version'] },
  { tool: 'OpenSSL', binary: 'openssl', category: 'TLS & Crypto', versionArgs: ['version'] },
  { tool: 'Python 3', binary: 'python3', category: 'Scripting Runtime', versionArgs: ['--version'] },
  { tool: 'cURL', binary: 'curl', category: 'HTTP Diagnostics', versionArgs: ['--version'] },
  { tool: 'Git', binary: 'git', category: 'Source Inspection', versionArgs: ['--version'] },
  { tool: 'Node.js', binary: 'node', category: 'Native Runtime', versionArgs: ['--version'] },
];

const MAX_LOG_BYTES = 256 * 1024;
const DEFAULT_CMD_TIMEOUT_MS = 60_000;
const MAX_CMD_TIMEOUT_MS = 120_000;

interface ActiveLocalProcess {
  execId: string;
  child: ChildProcess;
  cancelled: boolean;
  timer: NodeJS.Timeout;
}

declare global {
  var __awmLocalProcesses: Map<string, ActiveLocalProcess> | undefined;
}

function getProcessMap(): Map<string, ActiveLocalProcess> {
  if (!globalThis.__awmLocalProcesses) {
    globalThis.__awmLocalProcesses = new Map<string, ActiveLocalProcess>();
  }
  return globalThis.__awmLocalProcesses;
}

export function getLocalSystemInfo(): LocalSystemInfo {
  return {
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    hostname: os.hostname(),
    cpuCores: os.cpus().length,
    totalMemMb: Math.round(os.totalmem() / (1024 * 1024)),
    freeMemMb: Math.round(os.freemem() / (1024 * 1024)),
    nodeVersion: process.version,
    uptimeSeconds: Math.round(os.uptime()),
  };
}

export function getAwmProjectRoot(): string {
  if (process.env.AWM_PROJECT_ROOT) {
    return path.resolve(process.env.AWM_PROJECT_ROOT);
  }
  const cwd = process.cwd();
  const standaloneSuffix = `${path.sep}.next${path.sep}standalone`;
  if (cwd.endsWith(standaloneSuffix)) {
    return path.resolve(cwd, '..', '..');
  }
  return cwd;
}

function execBinaryCapture(binary: string, args: string[], timeoutMs = 2500): Promise<{ code: number | null; out: string }> {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;

    try {
      const child = spawn(binary, args, {
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: buildSanitizedChildEnv(getAwmProjectRoot()),
      });

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          resolve({ code: null, out: (stdout || stderr).trim() });
        }
      }, timeoutMs);

      child.stdout?.on('data', (chunk: Buffer) => {
        if (stdout.length < 4096) stdout += chunk.toString('utf8');
      });
      child.stderr?.on('data', (chunk: Buffer) => {
        if (stderr.length < 4096) stderr += chunk.toString('utf8');
      });
      child.on('error', () => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          resolve({ code: -1, out: '' });
        }
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          resolve({ code, out: (stdout || stderr).trim() });
        }
      });
    } catch {
      resolve({ code: -1, out: '' });
    }
  });
}

export async function probeLocalInstalledTools(): Promise<ToolCapabilityInfo[]> {
  const results = await Promise.all(
    TOOL_CATALOG.map(async (spec): Promise<ToolCapabilityInfo> => {
      const whichRes = await execBinaryCapture('which', [spec.binary], 1500);
      if (whichRes.code !== 0 || !whichRes.out) {
        return {
          tool: spec.tool,
          binary: spec.binary,
          category: spec.category,
          installed: false,
          path: null,
          version: null,
          note: 'Not installed on local server container; pair Local Workstation Agent or deploy Cloud Kali runtime.',
        };
      }

      const binPath = whichRes.out.split(/\r?\n/)[0].trim();
      const verRes = await execBinaryCapture(binPath, spec.versionArgs, 2500);
      const firstLine = verRes.out.split(/\r?\n/).find((l) => l.trim().length > 0) || 'installed';

      return {
        tool: spec.tool,
        binary: spec.binary,
        category: spec.category,
        installed: true,
        path: binPath,
        version: firstLine.slice(0, 140),
      };
    })
  );

  return results;
}

export function getEngagementWorkspaceRoot(engagementId: string): string {
  const safeId = engagementId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64) || 'default';
  const baseRoot = path.resolve(getAwmProjectRoot(), 'data', 'workspaces');
  if (!fs.existsSync(baseRoot)) {
    fs.mkdirSync(baseRoot, { recursive: true });
  }
  const dir = path.resolve(baseRoot, safeId);
  if (!dir.startsWith(baseRoot + path.sep) && dir !== baseRoot) {
    throw new Error('Invalid workspace identifier');
  }
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  return dir;
}

export function resolveWorkspaceFilePath(engagementId: string, relativePath: string): string {
  const root = fs.realpathSync(getEngagementWorkspaceRoot(engagementId));
  const cleaned = String(relativePath || '').trim().replace(/^\/+/, '');
  if (!cleaned || cleaned.includes('\0')) {
    throw new Error('Invalid workspace file path');
  }
  const candidate = path.resolve(root, cleaned);
  if (candidate !== root && !candidate.startsWith(root + path.sep)) {
    throw new Error('Path traversal blocked: path escapes engagement workspace');
  }

  // Verify existing file/parent does not escape via symlink
  let checkTarget = candidate;
  while (!fs.existsSync(checkTarget) && checkTarget !== root) {
    checkTarget = path.dirname(checkTarget);
  }
  const realTarget = fs.realpathSync(checkTarget);
  if (realTarget !== root && !realTarget.startsWith(root + path.sep)) {
    throw new Error('Symlink traversal blocked outside engagement workspace');
  }

  return candidate;
}

export function listWorkspaceFiles(engagementId: string): Array<{ name: string; size: number; updatedAt: string; isDir: boolean }> {
  const root = getEngagementWorkspaceRoot(engagementId);
  const entries = fs.readdirSync(root, { withFileTypes: true });
  return entries.slice(0, 200).map((entry) => {
    const full = path.join(root, entry.name);
    const stat = fs.statSync(full);
    return {
      name: entry.name,
      size: stat.size,
      updatedAt: stat.mtime.toISOString(),
      isDir: entry.isDirectory(),
    };
  });
}

export function buildSanitizedChildEnv(workspaceDir: string): NodeJS.ProcessEnv {
  return {
    NODE_ENV: process.env.NODE_ENV || 'production',
    PATH: process.env.PATH || '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    HOME: workspaceDir,
    LANG: process.env.LANG || 'C.UTF-8',
    TERM: 'xterm-256color',
    AWM_WORKSPACE: workspaceDir,
    TMPDIR: '/tmp',
  };
}

export function tokenizeCommandLine(commandLine: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let escaped = false;

  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    if ([';', '&', '|', '`', '$', '(', ')', '<', '>'].includes(ch)) {
      throw new Error(
        `Shell metacharacter "${ch}" is blocked for OS process safety. Execute single direct commands with explicit arguments.`
      );
    }
    current += ch;
  }

  if (quote) {
    throw new Error('Unterminated quote in command line');
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

const BLOCKED_BINARIES = new Set([
  'rm',
  'rmdir',
  'mkfs',
  'dd',
  'fdisk',
  'parted',
  'shutdown',
  'reboot',
  'halt',
  'poweroff',
  'init',
  'killall',
  'pkill',
  'su',
  'sudo',
  'chmod',
  'chown',
  'iptables',
  'ufw',
  'mount',
  'umount',
]);

const SENSITIVE_ARG_PATTERNS = [
  /\.env(\.|$)/i,
  /awm-platform\.db/i,
  /GEMINI_API_KEY/i,
  /AWM_ADMIN_PASSCODE/i,
  /AWM_CLOUD_KALI_TOKEN/i,
  /\/proc\/\d+\/environ/i,
  /169\.254\.169\.254/,
  /metadata\.google\.internal/i,
];

export function validateCommandSafety(tokens: string[], workspaceRoot: string): { binary: string; args: string[] } {
  if (tokens.length === 0) {
    throw new Error('Command cannot be empty');
  }
  const binary = tokens[0];
  const baseBin = path.basename(binary);

  if (BLOCKED_BINARIES.has(baseBin)) {
    throw new Error(`Command "${baseBin}" is blocked by AWM runtime safety policy.`);
  }

  const args = tokens.slice(1);
  for (const arg of args) {
    for (const rx of SENSITIVE_ARG_PATTERNS) {
      if (rx.test(arg)) {
        throw new Error('Access to platform configuration, database, or cloud metadata artifacts is blocked.');
      }
    }
    // Block reading files outside workspace when explicit parent traversal or root app files are referenced
    if (arg.includes('..')) {
      const candidate = path.resolve(workspaceRoot, arg);
      if (!candidate.startsWith(workspaceRoot + path.sep) && candidate !== workspaceRoot) {
        throw new Error(`Path argument "${arg}" escapes engagement workspace boundary.`);
      }
    }
  }

  return { binary, args };
}

export async function startLocalTerminalCommand(params: {
  sessionId: string;
  engagementId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  runtimeId: string;
  userEmail: string;
  commandLine: string;
  timeoutMs?: number;
}): Promise<TerminalExecutionRecord> {
  const workspaceDir = getEngagementWorkspaceRoot(params.engagementId);
  const tokens = tokenizeCommandLine(params.commandLine.trim());
  const { binary, args } = validateCommandSafety(tokens, workspaceDir);

  // Resolve binary on PATH to ensure concrete executable verification
  const baseBin = path.basename(binary);
  const whichRes = await execBinaryCapture('which', [binary.includes('/') ? baseBin : binary], 1500);
  if (whichRes.code !== 0 || !whichRes.out) {
    throw new Error(
      `Executable "${binary}" is not installed on Local Server Runtime. Use "Installed Tools" inventory or switch to a paired Workstation Agent / Cloud Kali runtime.`
    );
  }
  const resolvedBin = whichRes.out.split(/\r?\n/)[0].trim();

  const db = getDb();
  const execId = crypto.randomUUID();
  const startedAt = new Date().toISOString();
  const timeoutMs = Math.min(MAX_CMD_TIMEOUT_MS, Math.max(2000, params.timeoutMs ?? DEFAULT_CMD_TIMEOUT_MS));
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  db.prepare(`
    INSERT INTO terminal_executions (
      id, session_id, engagement_id, organization_id, department_id, runtime_id, user_email, pid, cwd, command, args_json,
      status, exit_code, stdout_log, stderr_log, duration_ms, started_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 'running', NULL, '', '', NULL, ?, NULL)
  `).run(
    execId,
    params.sessionId,
    params.engagementId,
    effOrgId,
    effDeptId,
    params.runtimeId,
    params.userEmail,
    workspaceDir,
    resolvedBin,
    JSON.stringify(args),
    startedAt
  );

  const startMs = performance.now();
  const child = spawn(resolvedBin, args, {
    cwd: workspaceDir,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: buildSanitizedChildEnv(workspaceDir),
  });

  if (child.pid) {
    db.prepare('UPDATE terminal_executions SET pid = ? WHERE id = ?').run(child.pid, execId);
  }

  let stdoutBuf = '';
  let stderrBuf = '';
  let flushPending = false;

  const flushLogs = () => {
    flushPending = false;
    try {
      db.prepare('UPDATE terminal_executions SET stdout_log = ?, stderr_log = ? WHERE id = ?').run(
        stdoutBuf,
        stderrBuf,
        execId
      );
    } catch {
      // ignore if db closed
    }
  };

  const scheduleFlush = () => {
    if (!flushPending) {
      flushPending = true;
      setTimeout(flushLogs, 80);
    }
  };

  child.stdout?.on('data', (chunk: Buffer) => {
    if (stdoutBuf.length < MAX_LOG_BYTES) {
      stdoutBuf += chunk.toString('utf8').slice(0, MAX_LOG_BYTES - stdoutBuf.length);
      scheduleFlush();
    }
  });

  child.stderr?.on('data', (chunk: Buffer) => {
    if (stderrBuf.length < MAX_LOG_BYTES) {
      stderrBuf += chunk.toString('utf8').slice(0, MAX_LOG_BYTES - stderrBuf.length);
      scheduleFlush();
    }
  });

  const timer = setTimeout(() => {
    const proc = getProcessMap().get(execId);
    if (proc && !proc.cancelled) {
      stderrBuf += `\n[AWM Runtime] Execution exceeded ${Math.round(timeoutMs / 1000)}s limit; terminating PID ${child.pid ?? '?'}.`;
      try {
        child.kill('SIGTERM');
        setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
        }, 1500);
      } catch {
        // ignore
      }
    }
  }, timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();

  getProcessMap().set(execId, { execId, child, cancelled: false, timer });

  child.on('error', (err) => {
    clearTimeout(timer);
    getProcessMap().delete(execId);
    const completedAt = new Date().toISOString();
    const durationMs = Math.max(1, Math.round(performance.now() - startMs));
    stderrBuf += `\n${err.message}`;
    db.prepare(`
      UPDATE terminal_executions
      SET status = 'failed', exit_code = -1, stdout_log = ?, stderr_log = ?, duration_ms = ?, completed_at = ?
      WHERE id = ?
    `).run(stdoutBuf, stderrBuf, durationMs, completedAt, execId);
  });

  child.on('close', (code) => {
    clearTimeout(timer);
    const proc = getProcessMap().get(execId);
    const wasCancelled = Boolean(proc?.cancelled);
    getProcessMap().delete(execId);
    const completedAt = new Date().toISOString();
    const durationMs = Math.max(1, Math.round(performance.now() - startMs));
    const status = wasCancelled ? 'cancelled' : code === 0 ? 'completed' : 'failed';
    db.prepare(`
      UPDATE terminal_executions
      SET status = ?, exit_code = ?, stdout_log = ?, stderr_log = ?, duration_ms = ?, completed_at = ?
      WHERE id = ?
    `).run(status, code ?? -1, stdoutBuf, stderrBuf, durationMs, completedAt, execId);
  });

  return db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(execId) as TerminalExecutionRecord;
}

export async function runLocalBinaryAndWait(params: {
  sessionId: string;
  engagementId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  runtimeId: string;
  userEmail: string;
  binary: string;
  args: string[];
  timeoutMs?: number;
}): Promise<TerminalExecutionRecord> {
  const workspaceDir = getEngagementWorkspaceRoot(params.engagementId);
  const { binary, args } = validateCommandSafety([params.binary, ...params.args], workspaceDir);
  const cmdStr = [binary, ...args.map((a) => (/\s/.test(a) ? `"${a}"` : a))].join(' ');
  const rec = await startLocalTerminalCommand({
    sessionId: params.sessionId,
    engagementId: params.engagementId,
    organizationId: params.organizationId,
    departmentId: params.departmentId,
    runtimeId: params.runtimeId,
    userEmail: params.userEmail,
    commandLine: cmdStr,
    timeoutMs: params.timeoutMs,
  });

  const db = getDb();
  const deadline = Date.now() + (params.timeoutMs ?? DEFAULT_CMD_TIMEOUT_MS) + 2000;
  while (Date.now() < deadline) {
    const latest = db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(rec.id) as TerminalExecutionRecord;
    if (latest && latest.status !== 'running' && latest.status !== 'queued') {
      return latest;
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  return db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(rec.id) as TerminalExecutionRecord;
}

export function cancelLocalTerminalExecution(execId: string, cancelledBy: string): boolean {
  const proc = getProcessMap().get(execId);
  const db = getDb();
  if (proc) {
    proc.cancelled = true;
    clearTimeout(proc.timer);
    try {
      proc.child.kill('SIGTERM');
      setTimeout(() => {
        try {
          proc.child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }, 800);
    } catch {
      // ignore
    }
  }
  const res = db
    .prepare(
      `UPDATE terminal_executions
       SET status = 'cancelled', stderr_log = stderr_log || ?, completed_at = COALESCE(completed_at, ?)
       WHERE id = ? AND status IN ('running', 'queued')`
    )
    .run(`\n[AWM Runtime] Cancelled by ${cancelledBy}`, new Date().toISOString(), execId);
  return Boolean(proc) || Number(res.changes || 0) > 0;
}
