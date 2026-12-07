import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const PORT = Number(process.env.AWM_KALI_PORT || 7443);
const AUTH_TOKEN = process.env.AWM_CLOUD_KALI_TOKEN || '';
const WORKSPACE_ROOT = path.resolve(process.env.AWM_WORKSPACE_ROOT || '/workspace');

if (!AUTH_TOKEN) {
  console.error('FATAL: AWM_CLOUD_KALI_TOKEN must be set before starting Cloud Kali agent.');
  process.exit(1);
}

if (!fs.existsSync(WORKSPACE_ROOT)) fs.mkdirSync(WORKSPACE_ROOT, { recursive: true });

const TOOL_CATALOG = [
  { tool: 'Nmap', binary: 'nmap', category: 'Network Discovery', versionArgs: ['--version'] },
  { tool: 'Nuclei', binary: 'nuclei', category: 'Vulnerability Templates', versionArgs: ['-version'] },
  { tool: 'ffuf', binary: 'ffuf', category: 'Web Fuzzing', versionArgs: ['-V'] },
  { tool: 'Gobuster', binary: 'gobuster', category: 'Directory Discovery', versionArgs: ['version'] },
  { tool: 'SQLMap', binary: 'sqlmap', category: 'SQL Security', versionArgs: ['--version'] },
  { tool: 'Nikto', binary: 'nikto', category: 'Web Scanner', versionArgs: ['-Version'] },
  { tool: 'WhatWeb', binary: 'whatweb', category: 'Web Fingerprinting', versionArgs: ['--version'] },
  { tool: 'SSLScan', binary: 'sslscan', category: 'TLS & Crypto', versionArgs: ['--version'] },
  { tool: 'DiG (DNS)', binary: 'dig', category: 'DNS Reconnaissance', versionArgs: ['-v'] },
  { tool: 'WHOIS', binary: 'whois', category: 'Domain Intelligence', versionArgs: ['--version'] },
  { tool: 'Hashcat', binary: 'hashcat', category: 'Password Auditing', versionArgs: ['--version'] },
  { tool: 'John the Ripper', binary: 'john', category: 'Password Auditing', versionArgs: ['--version'] },
  { tool: 'Metasploit Console', binary: 'msfconsole', category: 'Exploitation Validation', versionArgs: ['--version'] },
  { tool: 'TShark', binary: 'tshark', category: 'Packet Analysis', versionArgs: ['--version'] },
  { tool: 'OpenSSL', binary: 'openssl', category: 'TLS & Crypto', versionArgs: ['version'] },
  { tool: 'Python 3', binary: 'python3', category: 'Scripting Runtime', versionArgs: ['--version'] },
  { tool: 'cURL', binary: 'curl', category: 'HTTP Diagnostics', versionArgs: ['--version'] },
  { tool: 'Git', binary: 'git', category: 'Source Inspection', versionArgs: ['--version'] },
  { tool: 'jq', binary: 'jq', category: 'JSON Processor', versionArgs: ['--version'] },
  { tool: 'Netcat', binary: 'nc', category: 'Network Diagnostics', versionArgs: ['-h'] },
];

const runningChildren = new Map();

function checkAuth(req) {
  const hdr = req.headers.authorization || '';
  if (!hdr.startsWith('Bearer ')) return false;
  const supplied = Buffer.from(hdr.slice(7));
  const expected = Buffer.from(AUTH_TOKEN);
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => {
      raw += c.toString('utf8');
      if (raw.length > 2 * 1024 * 1024) reject(new Error('Body too large'));
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function tokenize(line) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) { tokens.push(cur); cur = ''; }
    } else if ([';', '&', '|', '`', '$', '(', ')', '<', '>'].includes(ch)) {
      throw new Error(`Disallowed shell metacharacter: ${ch}`);
    } else {
      cur += ch;
    }
  }
  if (quote) throw new Error('Unterminated quote');
  if (cur) tokens.push(cur);
  return tokens;
}

function execCapture(bin, args, cwd, timeoutMs = 60000, execId) {
  return new Promise((resolve) => {
    const start = performance.now();
    let stdout = '';
    let stderr = '';
    const child = spawn(bin, args, { cwd, shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
    if (execId) runningChildren.set(execId, child);
    const t = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
    }, timeoutMs);
    child.stdout?.on('data', (c) => { if (stdout.length < 262144) stdout += c.toString('utf8'); });
    child.stderr?.on('data', (c) => { if (stderr.length < 262144) stderr += c.toString('utf8'); });
    child.on('error', (err) => {
      clearTimeout(t);
      if (execId) runningChildren.delete(execId);
      resolve({ pid: child.pid || null, exitCode: -1, stdout, stderr: err.message, durationMs: Math.round(performance.now() - start) });
    });
    child.on('close', (code) => {
      clearTimeout(t);
      if (execId) runningChildren.delete(execId);
      resolve({ pid: child.pid || null, exitCode: code ?? -1, stdout, stderr, durationMs: Math.round(performance.now() - start) });
    });
  });
}

async function probeTools() {
  return Promise.all(
    TOOL_CATALOG.map(async (spec) => {
      const w = await execCapture('which', [spec.binary], WORKSPACE_ROOT, 2000);
      if (w.exitCode !== 0 || !w.stdout.trim()) {
        return { tool: spec.tool, binary: spec.binary, category: spec.category, installed: false, path: null, version: null };
      }
      const binPath = w.stdout.trim().split(/\r?\n/)[0];
      const v = await execCapture(binPath, spec.versionArgs, WORKSPACE_ROOT, 2500);
      const line = (v.stdout || v.stderr).split(/\r?\n/).find((l) => l.trim()) || 'installed';
      return { tool: spec.tool, binary: spec.binary, category: spec.category, installed: true, path: binPath, version: line.slice(0, 140) };
    })
  );
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ ok: true, service: 'awm-cloud-kali' }));
    return;
  }

  if (!checkAuth(req)) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unauthorized' }));
    return;
  }

  try {
    if (req.method === 'GET' && req.url === '/health') {
      const tools = await probeTools();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        osInfo: `${os.type()} ${os.release()} (${os.arch()})`,
        cpuCores: os.cpus().length,
        memoryMb: Math.round(os.totalmem() / (1024 * 1024)),
        tools,
      }));
      return;
    }

    if (req.method === 'POST' && req.url === '/exec') {
      const body = await readJsonBody(req);
      const tokens = tokenize(String(body.commandLine || '').trim());
      if (tokens.length === 0) throw new Error('Empty command');
      const engDir = path.resolve(WORKSPACE_ROOT, String(body.engagementId || 'default').replace(/[^a-zA-Z0-9_-]/g, '_'));
      if (!engDir.startsWith(WORKSPACE_ROOT + path.sep)) throw new Error('Invalid workspace');
      if (!fs.existsSync(engDir)) fs.mkdirSync(engDir, { recursive: true });
      const result = await execCapture(tokens[0], tokens.slice(1), engDir, Number(body.timeoutMs) || 60000, body.execId);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result));
      return;
    }

    const cancelMatch = /^\/exec\/([^/]+)\/cancel$/.exec(req.url || '');
    if (req.method === 'POST' && cancelMatch) {
      const child = runningChildren.get(decodeURIComponent(cancelMatch[1]));
      if (child) {
        try { child.kill('SIGTERM'); } catch {}
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ cancelled: Boolean(child) }));
      return;
    }

    if (req.method === 'POST' && req.url === '/files') {
      const body = await readJsonBody(req);
      const engDir = path.resolve(WORKSPACE_ROOT, String(body.engagementId || 'default').replace(/[^a-zA-Z0-9_-]/g, '_'));
      if (!fs.existsSync(engDir)) fs.mkdirSync(engDir, { recursive: true });
      const dest = path.resolve(engDir, String(body.filename || '').replace(/^\/+/, ''));
      if (!dest.startsWith(engDir + path.sep)) throw new Error('Path traversal blocked');
      fs.writeFileSync(dest, Buffer.from(String(body.contentBase64 || ''), 'base64'));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, path: dest }));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  } catch (err) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Bad request' }));
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`AWM Cloud Kali Runtime listening on :${PORT}`);
});
