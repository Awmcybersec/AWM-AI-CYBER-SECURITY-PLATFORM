import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { getDb } from '@/lib/db';
import type { DesktopAppInfo, DesktopSessionRecord } from '@/lib/types';
import {
  buildKaliEnvArgs,
  ensureKaliEnvironment,
  installOrUpdateKaliPackage,
  isKaliAdminStopped,
  KALI_BASE_DIR,
  KALI_GID,
  KALI_HOME,
  KALI_ROOTFS,
  KALI_UID,
  KALI_USER,
  startManagedKaliRuntime,
} from './kali-managed';
import { getAwmProjectRoot } from './local-executor';
import { getRuntimeResourcePolicy } from './resources';

export const KALI_DISPLAY = ':1';
export const KALI_VNC_PORT = 5901;

const VNC_KEYS_DIR = path.join(KALI_BASE_DIR, 'keys');
const VNC_SESSION_CREDS_FILE = path.join(VNC_KEYS_DIR, '.vnc-session.json');
const CHROOT_VNC_PASSWD_FILE = path.join(KALI_ROOTFS, 'home', KALI_USER, '.vnc', 'passwd');

declare global {
  var __awmStopDesktopHook: ((actor: string) => Promise<void>) | undefined;
  var __awmKaliDesktopState:
    | {
        sessionId: string;
        vncPid: number | null;
        xfcePid: number | null;
        autocutselPid: number | null;
        resolution: string;
        dpi: number;
      }
    | undefined;
}

export interface DesktopStatusPayload {
  status: 'running' | 'stopped' | 'failed' | 'runtime_stopped' | 'rootfs_missing';
  display: string;
  vncPort: number;
  vncRunning: boolean;
  xfceRunning: boolean;
  resolution: string;
  dpi: number;
  pid: number | null;
  xfcePid: number | null;
  startedAt: string | null;
  lastActiveAt: string | null;
  recoveryNote: string | null;
  homeDir: string;
  workspaceDir: string;
  error?: string;
}

const DESKTOP_APP_CATALOG: Array<{
  id: string;
  name: string;
  binary: string;
  packageName: string | null;
  category: string;
  description: string;
  launchCommand: string;
  terminalOnly?: boolean;
}> = [
  {
    id: 'xfce4-terminal',
    name: 'Kali XFCE Terminal',
    binary: 'xfce4-terminal',
    packageName: 'xfce4-terminal',
    category: 'Shell & CLI',
    description: 'Full GUI terminal emulator inside /workspace',
    launchCommand: 'xfce4-terminal --working-directory=/workspace',
  },
  {
    id: 'firefox-esr',
    name: 'Firefox ESR',
    binary: 'firefox-esr',
    packageName: 'firefox-esr',
    category: 'Web Browser',
    description: 'Security testing browser inside Kali desktop',
    launchCommand: 'firefox-esr',
  },
  {
    id: 'thunar',
    name: 'Thunar File Manager',
    binary: 'thunar',
    packageName: 'xfce4',
    category: 'Files',
    description: 'Browse /home/awmkali and /workspace engagements',
    launchCommand: 'thunar /workspace',
  },
  {
    id: 'xfce4-settings',
    name: 'XFCE Settings Manager',
    binary: 'xfce4-settings-manager',
    packageName: 'xfce4-settings',
    category: 'System',
    description: 'Display, keyboard, mouse and appearance settings',
    launchCommand: 'xfce4-settings-manager',
  },
  {
    id: 'wireshark',
    name: 'Wireshark',
    binary: 'wireshark',
    packageName: 'wireshark',
    category: 'Packet Analysis',
    description: 'GUI PCAP and protocol dissector',
    launchCommand: 'wireshark',
  },
  {
    id: 'zaproxy',
    name: 'OWASP ZAP',
    binary: 'zaproxy',
    packageName: 'zaproxy',
    category: 'DAST Proxy',
    description: 'GUI web intercepting proxy and active scanner',
    launchCommand: 'zaproxy',
  },
  {
    id: 'burpsuite',
    name: 'Burp Suite Community',
    binary: 'burpsuite',
    packageName: 'burpsuite',
    category: 'Web Proxy',
    description: 'Interactive HTTP intercepting workbench',
    launchCommand: 'burpsuite',
  },
  {
    id: 'nmap',
    name: 'Nmap (Terminal)',
    binary: 'nmap',
    packageName: 'nmap',
    category: 'Network Discovery',
    description: 'Open Nmap interactive shell inside XFCE Terminal',
    launchCommand: 'xfce4-terminal --working-directory=/workspace -e "bash -lc \'nmap --version; exec bash\'"',
    terminalOnly: true,
  },
  {
    id: 'nuclei',
    name: 'Nuclei (Terminal)',
    binary: 'nuclei',
    packageName: 'nuclei',
    category: 'Vulnerability Templates',
    description: 'Open Nuclei shell inside XFCE Terminal',
    launchCommand: 'xfce4-terminal --working-directory=/workspace -e "bash -lc \'nuclei -version; exec bash\'"',
    terminalOnly: true,
  },
  {
    id: 'sqlmap',
    name: 'SQLMap (Terminal)',
    binary: 'sqlmap',
    packageName: 'sqlmap',
    category: 'SQL Security',
    description: 'Open SQLMap shell inside XFCE Terminal',
    launchCommand: 'xfce4-terminal --working-directory=/workspace -e "bash -lc \'sqlmap --version; exec bash\'"',
    terminalOnly: true,
  },
  {
    id: 'ffuf',
    name: 'ffuf (Terminal)',
    binary: 'ffuf',
    packageName: 'ffuf',
    category: 'Web Fuzzing',
    description: 'Open ffuf shell inside XFCE Terminal',
    launchCommand: 'xfce4-terminal --working-directory=/workspace -e "bash -lc \'ffuf -V; exec bash\'"',
    terminalOnly: true,
  },
  {
    id: 'nikto',
    name: 'Nikto (Terminal)',
    binary: 'nikto',
    packageName: 'nikto',
    category: 'Web Scanner',
    description: 'Open Nikto shell inside XFCE Terminal',
    launchCommand: 'xfce4-terminal --working-directory=/workspace -e "bash -lc \'nikto -Version; exec bash\'"',
    terminalOnly: true,
  },
];

function isPidAlive(pid: number | null | undefined): boolean {
  if (!pid || !Number.isFinite(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return fs.existsSync(`/proc/${pid}`);
  } catch {
    return false;
  }
}

function checkLocalTcpPort(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: '127.0.0.1', port });
    const timer = setTimeout(() => {
      sock.destroy();
      resolve(false);
    }, 900);
    sock.on('connect', () => {
      clearTimeout(timer);
      sock.destroy();
      resolve(true);
    });
    sock.on('error', () => {
      clearTimeout(timer);
      sock.destroy();
      resolve(false);
    });
  });
}

function execInChrootAsAwmKali(
  args: string[],
  options: { timeoutMs?: number; input?: string; extraEnv?: string[] } = {}
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(
    'chroot',
    [
      KALI_ROOTFS,
      '/usr/bin/setpriv',
      `--reuid=${KALI_UID}`,
      `--regid=${KALI_GID}`,
      '--init-groups',
      '/usr/bin/env',
      ...buildKaliEnvArgs(),
      ...(options.extraEnv || []),
      ...args,
    ],
    {
      encoding: 'utf8',
      input: options.input,
      timeout: options.timeoutMs ?? 4500,
    }
  );
  return {
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function findProcessInChroot(pattern: string): number | null {
  try {
    const res = spawnSync('pgrep', ['-u', String(KALI_UID), '-f', pattern], {
      encoding: 'utf8',
      timeout: 1500,
    });
    if (res.status === 0 && res.stdout) {
      const first = Number(res.stdout.trim().split(/\s+/)[0]);
      if (Number.isFinite(first) && first > 0) return first;
    }
  } catch {
    // ignore
  }
  return null;
}

function parseResolution(raw?: string): string {
  const fallback = getRuntimeResourcePolicy('runtime-awm-kali')?.desktop_resolution || '1280x800';
  const candidate = (raw || fallback).trim();
  const m = /^(\d{3,4})x(\d{3,4})$/.exec(candidate);
  if (!m) return '1280x800';
  const w = Math.max(800, Math.min(2560, Number(m[1])));
  const h = Math.max(600, Math.min(1600, Number(m[2])));
  return `${w}x${h}`;
}

function generateAndWriteVncPassword(): { password: string; rfbAuthPathInChroot: string } {
  if (!fs.existsSync(VNC_KEYS_DIR)) {
    fs.mkdirSync(VNC_KEYS_DIR, { recursive: true, mode: 0o700 });
  }
  // Standard VncAuth uses up to 8 ASCII chars; keep high-entropy URL-safe 8-char secret
  const password = crypto.randomBytes(12).toString('base64url').slice(0, 8);
  const vncDirHost = path.dirname(CHROOT_VNC_PASSWD_FILE);
  if (!fs.existsSync(vncDirHost)) {
    fs.mkdirSync(vncDirHost, { recursive: true, mode: 0o700 });
  }
  spawnSync('chown', ['-R', `${KALI_UID}:${KALI_GID}`, vncDirHost], { timeout: 1500 });

  const passwdTool = fs.existsSync(path.join(KALI_ROOTFS, 'usr/bin/tigervncpasswd'))
    ? '/usr/bin/tigervncpasswd'
    : '/usr/bin/vncpasswd';

  const res = execInChrootAsAwmKali(
    [
      '/bin/bash',
      '-c',
      `${passwdTool} -f > "${KALI_HOME}/.vnc/passwd" && chmod 600 "${KALI_HOME}/.vnc/passwd"`,
    ],
    { input: `${password}\n`, timeoutMs: 4000 }
  );
  if (res.status !== 0 || !fs.existsSync(CHROOT_VNC_PASSWD_FILE)) {
    throw new Error(`Failed to generate TigerVNC password inside Kali rootfs: ${res.stderr || res.stdout}`);
  }

  fs.writeFileSync(
    VNC_SESSION_CREDS_FILE,
    JSON.stringify({ password, port: KALI_VNC_PORT, display: KALI_DISPLAY, updatedAt: new Date().toISOString() }),
    { mode: 0o600 }
  );

  return { password, rfbAuthPathInChroot: `${KALI_HOME}/.vnc/passwd` };
}

export function getActiveDesktopVncCredentials(): { password: string; port: number; display: string } | null {
  try {
    if (!fs.existsSync(VNC_SESSION_CREDS_FILE)) return null;
    const raw = fs.readFileSync(VNC_SESSION_CREDS_FILE, 'utf8');
    const parsed = JSON.parse(raw) as { password?: string; port?: number; display?: string };
    if (!parsed.password) return null;
    return {
      password: parsed.password,
      port: parsed.port || KALI_VNC_PORT,
      display: parsed.display || KALI_DISPLAY,
    };
  } catch {
    return null;
  }
}

function logDesktopAudit(action: string, status: 'success' | 'failed' | 'info', output: string, actor: string) {
  try {
    const db = getDb();
    db.prepare(`
      INSERT INTO runtime_logs (id, runtime_id, action, status, output, created_by, created_at)
      VALUES (?, 'runtime-awm-kali', ?, ?, ?, ?, ?)
    `).run(crypto.randomUUID(), action, status, output.slice(0, 64000), actor, new Date().toISOString());
  } catch {
    // ignore
  }
}

function cleanupStaleX1Lock() {
  const lock1 = path.join(KALI_ROOTFS, 'tmp', '.X1-lock');
  const sock1 = path.join(KALI_ROOTFS, 'tmp', '.X11-unix', 'X1');
  try {
    if (fs.existsSync(lock1)) fs.rmSync(lock1, { force: true });
    if (fs.existsSync(sock1)) fs.rmSync(sock1, { force: true });
  } catch {
    // ignore
  }
}

export async function getDesktopStatus(): Promise<DesktopStatusPayload> {
  const envState = ensureKaliEnvironment();
  const hostHome = path.resolve(getAwmProjectRoot(), 'data', 'kali-home');
  const hostWs = path.resolve(getAwmProjectRoot(), 'data', 'workspaces');

  if (!envState.rootfsExists) {
    return {
      status: 'rootfs_missing',
      display: KALI_DISPLAY,
      vncPort: KALI_VNC_PORT,
      vncRunning: false,
      xfceRunning: false,
      resolution: parseResolution(),
      dpi: 96,
      pid: null,
      xfcePid: null,
      startedAt: null,
      lastActiveAt: null,
      recoveryNote: 'Kali rootfs not initialized yet',
      homeDir: hostHome,
      workspaceDir: hostWs,
      error: envState.error,
    };
  }

  if (isKaliAdminStopped()) {
    return {
      status: 'runtime_stopped',
      display: KALI_DISPLAY,
      vncPort: KALI_VNC_PORT,
      vncRunning: false,
      xfceRunning: false,
      resolution: parseResolution(),
      dpi: 96,
      pid: null,
      xfcePid: null,
      startedAt: null,
      lastActiveAt: null,
      recoveryNote: 'AWM Managed Kali runtime is currently stopped',
      homeDir: hostHome,
      workspaceDir: hostWs,
    };
  }

  const state = globalThis.__awmKaliDesktopState;
  const vncPid = isPidAlive(state?.vncPid) ? state!.vncPid : findProcessInChroot('Xtigervnc :1');
  const xfcePid = isPidAlive(state?.xfcePid) ? state!.xfcePid : findProcessInChroot('xfwm4|xfce4-session');
  const portOpen = await checkLocalTcpPort(KALI_VNC_PORT);
  const vncRunning = Boolean(vncPid && portOpen);
  const xfceRunning = Boolean(xfcePid || findProcessInChroot('xfce4-panel'));

  let activeResolution = state?.resolution || parseResolution();
  if (vncRunning) {
    const geom = execInChrootAsAwmKali(['/usr/bin/xdotool', 'getdisplaygeometry'], {
      extraEnv: [`DISPLAY=${KALI_DISPLAY}`],
      timeoutMs: 1800,
    });
    if (geom.status === 0 && geom.stdout.trim()) {
      const parts = geom.stdout.trim().split(/\s+/);
      if (parts.length === 2 && Number(parts[0]) > 0 && Number(parts[1]) > 0) {
        activeResolution = `${parts[0]}x${parts[1]}`;
      }
    }
  }

  const db = getDb();
  const dbRow = db
    .prepare("SELECT * FROM desktop_sessions WHERE runtime_id = 'runtime-awm-kali' ORDER BY started_at DESC LIMIT 1")
    .get() as DesktopSessionRecord | undefined;

  if (!vncRunning && dbRow?.status === 'running') {
    db.prepare(
      "UPDATE desktop_sessions SET status = 'stopped', stopped_at = COALESCE(stopped_at, ?), recovery_note = COALESCE(recovery_note, 'Process exited cleanly') WHERE id = ?"
    ).run(new Date().toISOString(), dbRow.id);
  }

  return {
    status: vncRunning ? 'running' : dbRow?.status === 'failed' ? 'failed' : 'stopped',
    display: KALI_DISPLAY,
    vncPort: KALI_VNC_PORT,
    vncRunning,
    xfceRunning,
    resolution: activeResolution,
    dpi: state?.dpi || dbRow?.dpi || 96,
    pid: vncPid,
    xfcePid,
    startedAt: dbRow?.started_at || null,
    lastActiveAt: dbRow?.last_active_at || null,
    recoveryNote: dbRow?.recovery_note || null,
    homeDir: hostHome,
    workspaceDir: hostWs,
  };
}

export function getActiveDesktopSessionRecord(): (DesktopSessionRecord & {
  organization_id: string;
  department_id: string | null;
}) | null {
  try {
    const db = getDb();
    const row = db
      .prepare(
        `SELECT * FROM desktop_sessions
         WHERE runtime_id = 'runtime-awm-kali' AND status = 'running'
         ORDER BY started_at DESC LIMIT 1`
      )
      .get() as
      | (DesktopSessionRecord & { organization_id?: string | null; department_id?: string | null })
      | undefined;
    if (!row) return null;
    return {
      ...row,
      organization_id: row.organization_id || 'org-legacy-unassigned',
      department_id: row.department_id ?? null,
    };
  } catch {
    return null;
  }
}

export async function startDesktop(params: {
  actor: string;
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  resolution?: string;
  dpi?: number;
}): Promise<DesktopStatusPayload> {
  if (isKaliAdminStopped()) {
    await startManagedKaliRuntime(params.actor);
  }
  const envState = ensureKaliEnvironment();
  if (!envState.ok) {
    throw new Error(envState.error || 'Kali chroot environment mounts are not ready');
  }

  const current = await getDesktopStatus();
  if (current.vncRunning && current.xfceRunning) {
    if (params.resolution && params.resolution !== current.resolution) {
      return resizeDesktop({ resolution: params.resolution, actor: params.actor });
    }
    return current;
  }

  if (!fs.existsSync(path.join(KALI_ROOTFS, 'usr/bin/Xtigervnc')) || !fs.existsSync(path.join(KALI_ROOTFS, 'usr/bin/startxfce4'))) {
    throw new Error('TigerVNC or XFCE4 binaries are missing in Kali rootfs. Re-run scripts/bootstrap-kali.sh.');
  }

  // Terminate any leftover partial processes before clean launch
  await stopDesktopProcessesOnly();
  cleanupStaleX1Lock();

  const resolution = parseResolution(params.resolution);
  const dpi = Math.max(72, Math.min(192, Math.round(params.dpi ?? 96)));
  const { rfbAuthPathInChroot } = generateAndWriteVncPassword();

  const vncLogDir = path.join(KALI_ROOTFS, 'home', KALI_USER, '.vnc');
  const vncOutFd = fs.openSync(path.join(vncLogDir, 'awm-xtigervnc.log'), 'a');
  const xfceOutFd = fs.openSync(path.join(vncLogDir, 'awm-xfce4.log'), 'a');

  const vncChild = spawn(
    'chroot',
    [
      KALI_ROOTFS,
      '/usr/bin/setpriv',
      `--reuid=${KALI_UID}`,
      `--regid=${KALI_GID}`,
      '--init-groups',
      '/usr/bin/env',
      ...buildKaliEnvArgs(),
      '/usr/bin/Xtigervnc',
      KALI_DISPLAY,
      '-rfbport',
      String(KALI_VNC_PORT),
      '-localhost',
      'yes',
      '-interface',
      '127.0.0.1',
      '-SecurityTypes',
      'VncAuth',
      '-rfbauth',
      rfbAuthPathInChroot,
      '-geometry',
      resolution,
      '-dpi',
      String(dpi),
      '-depth',
      '24',
      '-AcceptSetDesktopSize=1',
      '-AlwaysShared=1',
    ],
    {
      detached: true,
      stdio: ['ignore', vncOutFd, vncOutFd],
    }
  );
  vncChild.unref();
  fs.closeSync(vncOutFd);

  // Wait up to 6s for Xtigervnc RFB socket to bind on 127.0.0.1:5901
  let vncReady = false;
  for (let i = 0; i < 24; i++) {
    if (await checkLocalTcpPort(KALI_VNC_PORT)) {
      vncReady = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  if (!vncReady) {
    fs.closeSync(xfceOutFd);
    throw new Error('Xtigervnc failed to bind 127.0.0.1:5901 within timeout');
  }

  // Start real XFCE4 session inside DISPLAY=:1 with D-Bus session
  const xfceChild = spawn(
    'chroot',
    [
      KALI_ROOTFS,
      '/usr/bin/setpriv',
      `--reuid=${KALI_UID}`,
      `--regid=${KALI_GID}`,
      '--init-groups',
      '/usr/bin/env',
      ...buildKaliEnvArgs(),
      `DISPLAY=${KALI_DISPLAY}`,
      'XDG_SESSION_TYPE=x11',
      'XDG_CURRENT_DESKTOP=XFCE',
      '/usr/bin/dbus-run-session',
      '--',
      '/usr/bin/startxfce4',
    ],
    {
      detached: true,
      stdio: ['ignore', xfceOutFd, xfceOutFd],
    }
  );
  xfceChild.unref();
  fs.closeSync(xfceOutFd);

  // Start autocutsel for seamless X11 PRIMARY <-> CLIPBOARD synchronization
  const cutChild = spawn(
    'chroot',
    [
      KALI_ROOTFS,
      '/usr/bin/setpriv',
      `--reuid=${KALI_UID}`,
      `--regid=${KALI_GID}`,
      '--init-groups',
      '/usr/bin/env',
      ...buildKaliEnvArgs(),
      `DISPLAY=${KALI_DISPLAY}`,
      '/bin/bash',
      '-c',
      'autocutsel -fork && autocutsel -selection PRIMARY -fork',
    ],
    {
      detached: true,
      stdio: 'ignore',
    }
  );
  cutChild.unref();

  // Wait up to 5s for xfwm4/xfce4-panel to initialize
  for (let i = 0; i < 20; i++) {
    if (findProcessInChroot('xfwm4') || findProcessInChroot('xfce4-panel')) {
      break;
    }
    await new Promise((r) => setTimeout(r, 250));
  }

  const sessionId = `desktop-${crypto.randomUUID().slice(0, 12)}`;
  globalThis.__awmKaliDesktopState = {
    sessionId,
    vncPid: vncChild.pid ?? null,
    xfcePid: xfceChild.pid ?? null,
    autocutselPid: cutChild.pid ?? null,
    resolution,
    dpi,
  };

  const db = getDb();
  const now = new Date().toISOString();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const engagementId =
    params.engagementId?.trim() ||
    (effOrgId === 'org-default-enterprise'
      ? 'engagement-local-lab'
      : `tenant-${effOrgId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48)}`);
  db.prepare(
    "UPDATE desktop_sessions SET status = 'stopped', stopped_at = COALESCE(stopped_at, ?) WHERE runtime_id = 'runtime-awm-kali' AND status = 'running'"
  ).run(now);
  db.prepare(`
    INSERT INTO desktop_sessions (
      id, engagement_id, organization_id, department_id, runtime_id, display, vnc_port, pid, status, resolution, dpi, created_by, started_at, last_active_at, stopped_at, recovery_note
    ) VALUES (?, ?, ?, ?, 'runtime-awm-kali', ?, ?, ?, 'running', ?, ?, ?, ?, ?, NULL, NULL)
  `).run(
    sessionId,
    engagementId,
    effOrgId,
    effDeptId,
    KALI_DISPLAY,
    KALI_VNC_PORT,
    vncChild.pid ?? null,
    resolution,
    dpi,
    params.actor,
    now,
    now
  );

  logDesktopAudit(
    'KALI_DESKTOP_STARTED',
    'success',
    `Started Xtigervnc (${KALI_DISPLAY}, 127.0.0.1:${KALI_VNC_PORT}) & XFCE4 (${resolution})`,
    params.actor
  );

  return getDesktopStatus();
}

async function stopDesktopProcessesOnly() {
  const patterns = ['Xtigervnc :1', 'startxfce4', 'xfce4-session', 'xfwm4', 'xfce4-panel', 'xfdesktop', 'autocutsel'];
  for (const pat of patterns) {
    try {
      spawnSync('pkill', ['-u', String(KALI_UID), '-TERM', '-f', pat], { timeout: 1200 });
    } catch {
      // ignore
    }
  }
  await new Promise((r) => setTimeout(r, 400));
  for (const pat of ['Xtigervnc :1', 'xfce4-session']) {
    try {
      spawnSync('pkill', ['-u', String(KALI_UID), '-KILL', '-f', pat], { timeout: 1000 });
    } catch {
      // ignore
    }
  }
  globalThis.__awmKaliDesktopState = undefined;
  cleanupStaleX1Lock();
}

export async function stopDesktop(actor: string): Promise<DesktopStatusPayload> {
  await stopDesktopProcessesOnly();
  try {
    if (fs.existsSync(VNC_SESSION_CREDS_FILE)) {
      fs.rmSync(VNC_SESSION_CREDS_FILE, { force: true });
    }
  } catch {
    // ignore
  }
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(
    "UPDATE desktop_sessions SET status = 'stopped', stopped_at = COALESCE(stopped_at, ?), recovery_note = ? WHERE runtime_id = 'runtime-awm-kali' AND status = 'running'"
  ).run(now, `Stopped by ${actor}`,);
  logDesktopAudit('KALI_DESKTOP_STOPPED', 'info', `Desktop session stopped by ${actor}`, actor);
  return getDesktopStatus();
}

export async function restartDesktop(params: {
  actor: string;
  engagementId?: string;
  organizationId?: string | null;
  departmentId?: string | null;
  resolution?: string;
  dpi?: number;
}): Promise<DesktopStatusPayload> {
  const active = getActiveDesktopSessionRecord();
  await stopDesktop(params.actor);
  return startDesktop({
    ...params,
    organizationId: params.organizationId ?? active?.organization_id ?? undefined,
    departmentId: params.departmentId !== undefined ? params.departmentId : active?.department_id ?? undefined,
    engagementId: params.engagementId ?? active?.engagement_id ?? undefined,
  });
}

export async function resetDesktopWorkspace(
  actor: string,
  options?: { organizationId?: string | null; departmentId?: string | null }
): Promise<DesktopStatusPayload> {
  await stopDesktop(actor);
  const hostHome = path.resolve(getAwmProjectRoot(), 'data', 'kali-home');
  for (const rel of ['.config/xfce4', '.cache/sessions']) {
    const target = path.join(hostHome, rel);
    if (fs.existsSync(target)) {
      fs.rmSync(target, { recursive: true, force: true });
    }
  }
  logDesktopAudit(
    'KALI_DESKTOP_WORKSPACE_RESET',
    'info',
    'Reset XFCE4 panel/session cache while preserving /home/awmkali files and /workspace',
    actor
  );
  return startDesktop({
    actor,
    organizationId: options?.organizationId,
    departmentId: options?.departmentId,
  });
}

export async function resizeDesktop(params: { resolution: string; actor: string }): Promise<DesktopStatusPayload> {
  const status = await getDesktopStatus();
  if (!status.vncRunning) {
    throw new Error('Kali Desktop is not running. Start desktop before resizing.');
  }
  const cleanRes = parseResolution(params.resolution);
  // Attempt xrandr resize inside Xtigervnc session
  let res = execInChrootAsAwmKali(['/usr/bin/xrandr', '--output', 'VNC-0', '--mode', cleanRes], {
    extraEnv: [`DISPLAY=${KALI_DISPLAY}`],
    timeoutMs: 3000,
  });
  if (res.status !== 0) {
    res = execInChrootAsAwmKali(['/usr/bin/xrandr', '-s', cleanRes], {
      extraEnv: [`DISPLAY=${KALI_DISPLAY}`],
      timeoutMs: 3000,
    });
  }
  if (res.status !== 0) {
    // Fallback: Xtigervnc honors geometry cleanly on restart if mode wasn't registered in RandR
    return restartDesktop({ actor: params.actor, resolution: cleanRes, dpi: status.dpi });
  }
  if (globalThis.__awmKaliDesktopState) {
    globalThis.__awmKaliDesktopState.resolution = cleanRes;
  }
  const db = getDb();
  db.prepare(
    "UPDATE desktop_sessions SET resolution = ?, last_active_at = ? WHERE runtime_id = 'runtime-awm-kali' AND status = 'running'"
  ).run(cleanRes, new Date().toISOString());
  return getDesktopStatus();
}

export async function getDesktopClipboard(): Promise<string> {
  const st = await getDesktopStatus();
  if (!st.vncRunning) return '';
  const res = execInChrootAsAwmKali(['/usr/bin/xclip', '-o', '-selection', 'clipboard'], {
    extraEnv: [`DISPLAY=${KALI_DISPLAY}`],
    timeoutMs: 2000,
  });
  if (res.status === 0) return res.stdout;
  return '';
}

export async function setDesktopClipboard(text: string): Promise<{ ok: boolean; bytes: number }> {
  const st = await getDesktopStatus();
  if (!st.vncRunning) {
    throw new Error('Kali Desktop is not running.');
  }
  const bounded = String(text ?? '').slice(0, 65536);
  // Write both clipboard and primary X selections via backgrounded xclip owner so X11 clipboard stays alive
  const child = spawn(
    'chroot',
    [
      KALI_ROOTFS,
      '/usr/bin/setpriv',
      `--reuid=${KALI_UID}`,
      `--regid=${KALI_GID}`,
      '--init-groups',
      '/usr/bin/env',
      ...buildKaliEnvArgs(),
      `DISPLAY=${KALI_DISPLAY}`,
      '/bin/bash',
      '-c',
      'xclip -i -selection clipboard >/dev/null 2>&1',
    ],
    {
      detached: true,
      stdio: ['pipe', 'ignore', 'ignore'],
    }
  );
  child.stdin?.end(bounded, 'utf8');
  child.unref();
  await new Promise((r) => setTimeout(r, 120));
  return { ok: true, bytes: Buffer.byteLength(bounded, 'utf8') };
}

const ALLOWED_XDO_KEYS = new Set([
  'Return',
  'Tab',
  'Escape',
  'BackSpace',
  'Delete',
  'Home',
  'End',
  'Page_Up',
  'Page_Down',
  'Up',
  'Down',
  'Left',
  'Right',
  'F1',
  'F2',
  'F3',
  'F4',
  'F5',
  'F6',
  'F7',
  'F8',
  'F9',
  'F10',
  'F11',
  'F12',
  'Super_L',
  'ctrl+c',
  'ctrl+v',
  'ctrl+x',
  'ctrl+a',
  'ctrl+l',
  'ctrl+z',
  'ctrl+s',
  'ctrl+f',
  'ctrl+p',
  'ctrl+shift+c',
  'ctrl+shift+v',
  'ctrl+shift+z',
  'ctrl+alt+t',
  'alt+Tab',
  'alt+F4',
]);

export async function sendDesktopInput(params: {
  key?: string;
  text?: string;
}): Promise<{ ok: boolean }> {
  const st = await getDesktopStatus();
  if (!st.vncRunning) {
    throw new Error('Kali Desktop is not running.');
  }
  if (params.key) {
    const keySpec = params.key.trim();
    if (!ALLOWED_XDO_KEYS.has(keySpec)) {
      throw new Error(`Unsupported X11 key sequence "${keySpec}"`);
    }
    const res = execInChrootAsAwmKali(['/usr/bin/xdotool', 'key', '--clearmodifiers', keySpec], {
      extraEnv: [`DISPLAY=${KALI_DISPLAY}`],
      timeoutMs: 2500,
    });
    if (res.status !== 0) {
      throw new Error(`xdotool key failed: ${res.stderr}`);
    }
  }
  if (params.text) {
    const cleanText = params.text.slice(0, 2000);
    const res = execInChrootAsAwmKali(
      ['/usr/bin/xdotool', 'type', '--delay', '12', '--clearmodifiers', '--', cleanText],
      {
        extraEnv: [`DISPLAY=${KALI_DISPLAY}`],
        timeoutMs: 6000,
      }
    );
    if (res.status !== 0) {
      throw new Error(`xdotool type failed: ${res.stderr}`);
    }
  }
  return { ok: true };
}

export async function listDesktopApps(): Promise<DesktopAppInfo[]> {
  const envState = ensureKaliEnvironment();
  const runtimeAvailable = envState.rootfsExists && !isKaliAdminStopped();

  return DESKTOP_APP_CATALOG.map((app) => {
    if (!runtimeAvailable) {
      return {
        ...app,
        status: 'Runtime unavailable',
        path: null,
        installable: Boolean(app.packageName),
      };
    }
    const which = execInChrootAsAwmKali(['/usr/bin/which', app.binary], { timeoutMs: 1500 });
    const binPath = which.status === 0 && which.stdout.trim() ? which.stdout.trim().split(/\r?\n/)[0] : null;
    return {
      ...app,
      status: binPath ? 'Installed' : app.packageName ? 'Installation required' : 'Missing',
      path: binPath,
      installable: Boolean(app.packageName && !binPath),
    };
  });
}

export async function launchDesktopApp(params: {
  appId: string;
  engagementId?: string;
  actor: string;
}): Promise<{ ok: boolean; app: DesktopAppInfo; pid: number | null }> {
  const st = await getDesktopStatus();
  if (!st.vncRunning) {
    throw new Error('Start Kali Desktop before launching GUI applications.');
  }
  const apps = await listDesktopApps();
  const app = apps.find((a) => a.id === params.appId);
  if (!app) {
    throw new Error(`Unknown Kali desktop application "${params.appId}"`);
  }
  if (app.status !== 'Installed') {
    throw new Error(`${app.name} is not installed inside Kali Linux (${app.status}). Install "${app.packageName}" first.`);
  }

  const outFd = fs.openSync(path.join(KALI_ROOTFS, 'home', KALI_USER, '.vnc', 'awm-apps.log'), 'a');
  const child = spawn(
    'chroot',
    [
      KALI_ROOTFS,
      '/usr/bin/setpriv',
      `--reuid=${KALI_UID}`,
      `--regid=${KALI_GID}`,
      '--init-groups',
      '/usr/bin/env',
      ...buildKaliEnvArgs(params.engagementId),
      `DISPLAY=${KALI_DISPLAY}`,
      'NO_AT_BRIDGE=1',
      '/bin/bash',
      '-c',
      `nohup ${app.launchCommand} >/dev/null 2>&1 &`,
    ],
    {
      detached: true,
      stdio: ['ignore', outFd, outFd],
    }
  );
  child.unref();
  fs.closeSync(outFd);

  logDesktopAudit('KALI_DESKTOP_APP_LAUNCHED', 'info', `Launched ${app.name} (${app.launchCommand})`, params.actor);
  return { ok: true, app, pid: child.pid ?? null };
}

export async function installDesktopAppPackage(packageName: string, actor: string) {
  return installOrUpdateKaliPackage(packageName, actor);
}

// Register lifecycle stop hook so stopping AWM-Managed Kali stops XFCE + TigerVNC cleanly
globalThis.__awmStopDesktopHook = async (actor: string) => {
  await stopDesktop(actor);
};
