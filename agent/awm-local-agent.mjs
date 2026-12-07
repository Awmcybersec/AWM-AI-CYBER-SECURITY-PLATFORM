#!/usr/bin/env node
/**
 * AWM AI CYBER SECURITY PLATFORM — Local Workstation Agent
 * Connects a local Kali Linux / macOS / Linux / WSL security workstation
 * to the AWM Platform via outbound HTTPS/HTTP polling with Bearer pairing token.
 *
 * Built by AWM. Engineered by Eng. Abdulkadir Mohamud.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--') && i + 1 < argv.length) {
      out[a.slice(2)] = argv[++i];
    }
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const SERVER_URL = (args.server || process.env.AWM_SERVER_URL || '').replace(/\/+$/, '');
const RUNTIME_ID = args.runtime || process.env.AWM_RUNTIME_ID || '';
const AGENT_TOKEN = args.token || process.env.AWM_AGENT_TOKEN || '';
const WORKSPACE_ROOT = path.resolve(args.workspace || path.join(os.homedir(), 'awm-agent-workspace'));

if (!SERVER_URL || !RUNTIME_ID || !AGENT_TOKEN) {
  console.error('Usage: node awm-local-agent.mjs --server <URL> --runtime <RUNTIME_ID> --token <AGENT_TOKEN>');
  process.exit(1);
}

if (!fs.existsSync(WORKSPACE_ROOT)) {
  fs.mkdirSync(WORKSPACE_ROOT, { recursive: true });
}

const TOOL_CATALOG = [
  { tool: 'Nmap', binary: 'nmap', category: 'Network Discovery', versionArgs: ['--version'] },
  { tool: 'Nuclei', binary: 'nuclei', category: 'Vulnerability Templates', versionArgs: ['-version'] },
  { tool: 'ffuf', binary: 'ffuf', category: 'Web Fuzzing', versionArgs: ['-V'] },
  { tool: 'Gobuster', binary: 'gobuster', category: 'Directory Discovery', versionArgs: ['version'] },
  { tool: 'Hashcat', binary: 'hashcat', category: 'Password Auditing', versionArgs: ['--version'] },
  { tool: 'John the Ripper', binary: 'john', category: 'Password Auditing', versionArgs: ['--version'] },
  { tool: 'Metasploit Console', binary: 'msfconsole', category: 'Exploitation Validation', versionArgs: ['--version'] },
  { tool: 'mitmproxy (mitmdump)', binary: 'mitmdump', category: 'Intercepting Proxy', versionArgs: ['--version'] },
  { tool: 'OWASP ZAP', binary: 'zap.sh', category: 'DAST Scanner', versionArgs: ['-version'] },
  { tool: 'TShark', binary: 'tshark', category: 'Packet Analysis', versionArgs: ['--version'] },
  { tool: 'OpenSSL', binary: 'openssl', category: 'TLS & Crypto', versionArgs: ['version'] },
  { tool: 'Python 3', binary: 'python3', category: 'Scripting Runtime', versionArgs: ['--version'] },
  { tool: 'cURL', binary: 'curl', category: 'HTTP Diagnostics', versionArgs: ['--version'] },
  { tool: 'Git', binary: 'git', category: 'Source Inspection', versionArgs: ['--version'] },
];

function execCapture(bin, binArgs, timeoutMs = 2500) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    try {
      const child = spawn(bin, binArgs, { shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
      const t = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
        resolve({ code: -1, out: '' });
      }, timeoutMs);
      child.stdout?.on('data', (c) => { if (stdout.length < 4096) stdout += c.toString('utf8'); });
      child.stderr?.on('data', (c) => { if (stderr.length < 4096) stderr += c.toString('utf8'); });
      child.on('error', () => { clearTimeout(t); resolve({ code: -1, out: '' }); });
      child.on('close', (code) => { clearTimeout(t); resolve({ code: code ?? -1, out: (stdout || stderr).trim() }); });
    } catch {
      resolve({ code: -1, out: '' });
    }
  });
}

async function probeTools() {
  return Promise.all(
    TOOL_CATALOG.map(async (spec) => {
      const w = await execCapture('which', [spec.binary], 1500);
      if (w.code !== 0 || !w.out) {
        return { tool: spec.tool, binary: spec.binary, category: spec.category, installed: false, path: null, version: null };
      }
      const binPath = w.out.split(/\r?\n/)[0].trim();
      const v = await execCapture(binPath, spec.versionArgs, 2500);
      const line = v.out.split(/\r?\n/).find((l) => l.trim()) || 'installed';
      return { tool: spec.tool, binary: spec.binary, category: spec.category, installed: true, path: binPath, version: line.slice(0, 140) };
    })
  );
}

const activeChildren = new Map();

async function postAgent(payload) {
  const res = await fetch(`${SERVER_URL}/api/runtimes/agent`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${AGENT_TOKEN}`,
    },
    body: JSON.stringify({ runtimeId: RUNTIME_ID, ...payload }),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} from AWM server`);
  }
  return res.json();
}

function runClaimedJob(job) {
  const cmd = job.command;
  const cmdArgs = JSON.parse(job.args_json || '[]');
  const startMs = performance.now();
  const child = spawn(cmd, cmdArgs, {
    cwd: WORKSPACE_ROOT,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  activeChildren.set(job.id, child);

  postAgent({ action: 'chunk', execId: job.id, pid: child.pid || null }).catch(() => {});

  child.stdout?.on('data', (chunk) => {
    postAgent({ action: 'chunk', execId: job.id, stdoutAppend: chunk.toString('utf8') }).catch(() => {});
  });
  child.stderr?.on('data', (chunk) => {
    postAgent({ action: 'chunk', execId: job.id, stderrAppend: chunk.toString('utf8') }).catch(() => {});
  });
  child.on('error', (err) => {
    activeChildren.delete(job.id);
    postAgent({
      action: 'complete',
      execId: job.id,
      exitCode: -1,
      stderrAppend: `\n${err.message}`,
      durationMs: Math.round(performance.now() - startMs),
    }).catch(() => {});
  });
  child.on('close', (code) => {
    activeChildren.delete(job.id);
    postAgent({
      action: 'complete',
      execId: job.id,
      exitCode: code ?? -1,
      durationMs: Math.round(performance.now() - startMs),
    }).catch(() => {});
  });
}

async function main() {
  let tools = await probeTools();
  let lastToolProbe = Date.now();
  console.log(`[AWM Agent] Connected runtime=${RUNTIME_ID} server=${SERVER_URL} tools=${tools.filter((t) => t.installed).length}`);

  while (true) {
    try {
      if (Date.now() - lastToolProbe > 60_000) {
        tools = await probeTools();
        lastToolProbe = Date.now();
      }
      const res = await postAgent({
        action: 'poll',
        osInfo: `${os.type()} ${os.release()} (${os.arch()})`,
        cpuCores: os.cpus().length,
        memoryMb: Math.round(os.totalmem() / (1024 * 1024)),
        workspaceRoot: WORKSPACE_ROOT,
        tools,
      });

      if (Array.isArray(res.cancelledExecIds)) {
        for (const id of res.cancelledExecIds) {
          const child = activeChildren.get(id);
          if (child) {
            try { child.kill('SIGTERM'); } catch {}
          }
        }
      }
      if (res.job) {
        runClaimedJob(res.job);
      }
    } catch (err) {
      console.error('[AWM Agent] Poll error:', err instanceof Error ? err.message : err);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
}

main();
