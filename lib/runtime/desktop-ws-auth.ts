import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

/**
 * Pure Node + node:sqlite WebSocket authentication & CSRF Origin guard.
 * Zero @/ aliases or next/server imports so both Next.js routes and
 * custom `node server.ts` (Node 22 TypeScript strip-types) share this cleanly.
 */

export function resolveAwmProjectRoot(): string {
  if (process.env.AWM_PROJECT_ROOT) return path.resolve(process.env.AWM_PROJECT_ROOT);
  const cwd = process.cwd();
  const standaloneSuffix = `${path.sep}.next${path.sep}standalone`;
  return cwd.endsWith(standaloneSuffix) ? path.resolve(cwd, '..', '..') : cwd;
}

export function resolveAwmDbPath(): string {
  const customPath = process.env.AWM_DB_PATH;
  if (customPath) {
    const dir = path.dirname(customPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    return customPath;
  }
  const dir = path.resolve(resolveAwmProjectRoot(), 'data');
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, 'awm-platform.db');
}

function openTicketsDb(): DatabaseSync {
  const db = new DatabaseSync(resolveAwmDbPath());
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS desktop_ws_tickets (
      ticket_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      user_email TEXT NOT NULL,
      user_role TEXT NOT NULL,
      vnc_port INTEGER NOT NULL,
      display TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      created_at TEXT NOT NULL,
      organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned',
      department_id TEXT
    );
  `);
  try {
    const cols = db.prepare('PRAGMA table_info(desktop_ws_tickets)').all() as Array<{ name: string }>;
    const colNames = new Set(cols.map((c) => c.name));
    if (!colNames.has('organization_id')) {
      db.exec("ALTER TABLE desktop_ws_tickets ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned'");
    }
    if (!colNames.has('department_id')) {
      db.exec('ALTER TABLE desktop_ws_tickets ADD COLUMN department_id TEXT');
    }
  } catch {
    // ignore
  }
  return db;
}

function hashTicket(rawTicket: string): string {
  return crypto.createHash('sha256').update(rawTicket).digest('hex');
}

export function issueDesktopWsTicket(params: {
  userId: string;
  userEmail: string;
  userRole: string;
  organizationId?: string | null;
  departmentId?: string | null;
  vncPort: number;
  display: string;
  ttlSeconds?: number;
}): { ticket: string; expiresAt: string } {
  const rawTicket = crypto.randomBytes(32).toString('hex');
  const ticketHash = hashTicket(rawTicket);
  const now = new Date();
  const ttlMs = Math.max(15, Math.min(180, params.ttlSeconds ?? 60)) * 1000;
  const expiresAt = new Date(now.getTime() + ttlMs).toISOString();
  const nowIso = now.toISOString();
  const orgId = params.organizationId || 'org-default-enterprise';
  const deptId = params.departmentId ?? null;

  const db = openTicketsDb();
  try {
    db.prepare('DELETE FROM desktop_ws_tickets WHERE expires_at <= ?').run(nowIso);
    db.prepare(`
      INSERT INTO desktop_ws_tickets (
        ticket_hash, user_id, user_email, user_role, organization_id, department_id, vnc_port, display, expires_at, consumed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
    `).run(
      ticketHash,
      params.userId,
      params.userEmail,
      params.userRole,
      orgId,
      deptId,
      params.vncPort,
      params.display,
      expiresAt,
      nowIso
    );
  } finally {
    db.close();
  }

  return { ticket: rawTicket, expiresAt };
}

export function consumeDesktopWsTicket(rawTicket: string): {
  ok: true;
  userId: string;
  userEmail: string;
  userRole: string;
  organizationId: string;
  departmentId: string | null;
  vncPort: number;
  display: string;
} | {
  ok: false;
  reason: string;
} {
  const cleaned = String(rawTicket || '').trim();
  if (!cleaned || cleaned.length < 32) {
    return { ok: false, reason: 'Missing or invalid WebSocket authentication ticket' };
  }

  const ticketHash = hashTicket(cleaned);
  const nowIso = new Date().toISOString();
  const db = openTicketsDb();

  try {
    const row = db
      .prepare(
        `SELECT user_id, user_email, user_role, organization_id, department_id, vnc_port, display, expires_at, consumed_at
         FROM desktop_ws_tickets WHERE ticket_hash = ?`
      )
      .get(ticketHash) as
      | {
          user_id: string;
          user_email: string;
          user_role: string;
          organization_id?: string | null;
          department_id?: string | null;
          vnc_port: number;
          display: string;
          expires_at: string;
          consumed_at: string | null;
        }
      | undefined;

    if (!row) {
      return { ok: false, reason: 'WebSocket ticket not found' };
    }
    if (row.consumed_at) {
      return { ok: false, reason: 'WebSocket ticket already consumed' };
    }
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      return { ok: false, reason: 'WebSocket ticket expired' };
    }
    if (row.user_role !== 'admin' && row.user_role !== 'lead_analyst') {
      return { ok: false, reason: 'Insufficient role for Kali GUI Desktop WebSocket' };
    }

    const ticketOrgId = row.organization_id || 'org-default-enterprise';
    try {
      const activeSess = db
        .prepare(
          `SELECT organization_id FROM desktop_sessions
           WHERE display = ? AND status = 'running'
           ORDER BY started_at DESC LIMIT 1`
        )
        .get(row.display) as { organization_id?: string | null } | undefined;
      if (activeSess?.organization_id && activeSess.organization_id !== 'org-legacy-unassigned' && activeSess.organization_id !== ticketOrgId) {
        return { ok: false, reason: 'Cross-organization tenant isolation rejected WebSocket desktop ticket.' };
      }
    } catch {
      // ignore if desktop_sessions table not initialized yet
    }

    const upd = db
      .prepare(
        'UPDATE desktop_ws_tickets SET consumed_at = ? WHERE ticket_hash = ? AND consumed_at IS NULL'
      )
      .run(nowIso, ticketHash);

    if (Number(upd.changes || 0) !== 1) {
      return { ok: false, reason: 'Concurrent WebSocket ticket consumption rejected' };
    }

    return {
      ok: true,
      userId: row.user_id,
      userEmail: row.user_email,
      userRole: row.user_role,
      organizationId: ticketOrgId,
      departmentId: row.department_id ?? null,
      vncPort: row.vnc_port,
      display: row.display,
    };
  } finally {
    db.close();
  }
}

export function touchActiveDesktopSession(display: string) {
  try {
    const db = openTicketsDb();
    try {
      db.prepare("UPDATE desktop_sessions SET last_active_at = ? WHERE display = ? AND status = 'running'")
        .run(new Date().toISOString(), display);
    } finally {
      db.close();
    }
  } catch {
    // ignore if desktop_sessions table not initialized yet
  }
}

export function getActiveDesktopVncPassword(): string | null {
  try {
    const raw = fs.readFileSync('/opt/awm-kali/keys/.vnc-session.json', 'utf8');
    const parsed = JSON.parse(raw) as { password?: string };
    return typeof parsed.password === 'string' && parsed.password.length > 0 ? parsed.password : null;
  } catch {
    return null;
  }
}

export function isAllowedWsOrigin(
  originHeader: string | undefined,
  hostHeader: string | undefined,
  forwardedHostHeader?: string | undefined
): boolean {
  if (!originHeader) {
    return true;
  }

  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(originHeader);
  } catch {
    return false;
  }

  if (!['http:', 'https:'].includes(parsedOrigin.protocol)) {
    return false;
  }

  const allowedHosts = new Set<string>();
  const addHostCandidate = (raw: string | undefined) => {
    if (!raw) return;
    for (const part of raw.split(',')) {
      const trimmed = part.trim().toLowerCase();
      if (trimmed) {
        allowedHosts.add(trimmed);
        allowedHosts.add(trimmed.split(':')[0]);
      }
    }
  };

  addHostCandidate(hostHeader);
  addHostCandidate(forwardedHostHeader);
  if (process.env.APP_URL) {
    try {
      const appUrl = new URL(process.env.APP_URL);
      allowedHosts.add(appUrl.host.toLowerCase());
      allowedHosts.add(appUrl.hostname.toLowerCase());
    } catch {
      // ignore invalid APP_URL
    }
  }

  const originHost = parsedOrigin.host.toLowerCase();
  const originHostname = parsedOrigin.hostname.toLowerCase();

  return allowedHosts.has(originHost) || allowedHosts.has(originHostname);
}
