#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import process from 'node:process';

function parseArgs(argv) {
  const args = { url: 'http://127.0.0.1:3000', token: '', interval: 60, once: false };
  for (let i = 0; i < argv.length; i++) {
    const cur = argv[i];
    if (cur === '--url' && argv[i + 1]) args.url = argv[++i];
    else if (cur === '--token' && argv[i + 1]) args.token = argv[++i];
    else if (cur === '--interval' && argv[i + 1]) args.interval = Math.max(15, Number(argv[++i]) || 60);
    else if (cur === '--once') args.once = true;
  }
  return args;
}

function collectPosixPosture() {
  const fimDigests = [];
  for (const filePath of ['/etc/passwd', '/etc/hosts']) {
    try {
      if (fs.existsSync(filePath)) {
        const buf = fs.readFileSync(filePath);
        fimDigests.push({
          path: filePath,
          sha256: crypto.createHash('sha256').update(buf).digest('hex'),
          bytes: buf.length,
        });
      }
    } catch {
      // skip unreadable files
    }
  }

  let listeningTcpSockets = null;
  try {
    if (fs.existsSync('/proc/net/tcp')) {
      const lines = fs.readFileSync('/proc/net/tcp', 'utf8').split(/\r?\n/).slice(1);
      listeningTcpSockets = lines.filter((line) => {
        const cols = line.trim().split(/\s+/);
        return cols.length >= 4 && cols[3] === '0A';
      }).length;
    }
  } catch {
    listeningTcpSockets = null;
  }

  let processCount = null;
  try {
    if (fs.existsSync('/proc')) {
      processCount = fs.readdirSync('/proc').filter((name) => /^\d+$/.test(name)).length;
    }
  } catch {
    processCount = null;
  }

  let sshPasswordAuth = null;
  try {
    if (fs.existsSync('/etc/ssh/sshd_config')) {
      const sshCfg = fs.readFileSync('/etc/ssh/sshd_config', 'utf8');
      const m = /^\s*PasswordAuthentication\s+(yes|no)/im.exec(sshCfg);
      if (m) sshPasswordAuth = m[1].toLowerCase() === 'yes';
    }
  } catch {
    sshPasswordAuth = null;
  }

  return {
    fimDigests,
    listeningTcpSockets,
    processCount,
    sshPasswordAuth,
  };
}

function collectTelemetry() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const memPct = totalMem > 0 ? Math.round(((totalMem - freeMem) / totalMem) * 100) : 0;
  const load1 = os.loadavg()[0] || 0;
  const cpus = os.cpus().length || 1;
  const cpuPct = Math.min(100, Math.round((load1 / cpus) * 100));
  const ifaces = os.networkInterfaces();
  const ips = [];
  for (const entries of Object.values(ifaces)) {
    for (const e of entries || []) {
      if (!e.internal) ips.push({ family: e.family, address: e.address });
    }
  }
  const posture = collectPosixPosture();

  return {
    hostname: os.hostname(),
    osVersion: `${os.type()} ${os.release()} (${os.arch()})`,
    eventCategory: 'agent_heartbeat_telemetry',
    telemetry: {
      telemetry_scope: 'userspace_host_metrics_and_posture (no kernel EDR driver)',
      platform: os.platform(),
      arch: os.arch(),
      uptime_sec: Math.round(os.uptime()),
      cpu_percent: cpuPct,
      memory_percent: memPct,
      load_avg_1m: Number(load1.toFixed(2)),
      network_interfaces: ips.slice(0, 10),
      fim_digests: posture.fimDigests,
      listening_tcp_sockets: posture.listeningTcpSockets,
      process_count: posture.processCount,
      ...(posture.sshPasswordAuth !== null ? { ssh_password_auth: posture.sshPasswordAuth } : {}),
    },
  };
}

async function sendHeartbeat(url, token) {
  const endpoint = `${url.replace(/\/+$/, '')}/api/cp/agent`;
  const payload = collectTelemetry();
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  console.log(`[awm-protection-agent] Heartbeat OK -> ${text}`);
}

async function main() {
  const { url, token, interval, once } = parseArgs(process.argv.slice(2));
  if (!token) {
    console.error('Usage: node agent/awm-protection-agent.mjs --url http://127.0.0.1:3000 --token <ENROLLMENT_TOKEN> [--interval 60] [--once]');
    process.exit(1);
  }
  await sendHeartbeat(url, token);
  if (once) return;
  setInterval(() => {
    sendHeartbeat(url, token).catch((err) => {
      console.error('[awm-protection-agent] Heartbeat error:', err.message);
    });
  }, interval * 1000);
}

main().catch((err) => {
  console.error('[awm-protection-agent] Fatal error:', err.message);
  process.exit(1);
});
