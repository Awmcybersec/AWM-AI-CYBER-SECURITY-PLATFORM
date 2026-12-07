import crypto from 'node:crypto';
import fs from 'node:fs';
import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { getEngagementById, validateEngagementTarget } from '@/lib/intelligence/assets-and-paths';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  getKaliPtySessionSnapshot,
  resetKaliPtySession,
  resizeKaliPty,
  sendKaliPtySignal,
  startOrGetKaliPtySession,
  writeKaliPtyInput,
} from '@/lib/runtime/kali-managed';
import {
  getEngagementWorkspaceRoot,
  listWorkspaceFiles,
  resolveWorkspaceFilePath,
} from '@/lib/runtime/local-executor';
import { cancelRuntimeExecution, executeTerminalCommand } from '@/lib/runtime/manager';
import { toSafePublicError } from '@/lib/security/errors';
import {
  canAccessTenantResource,
  checkEngineResourceAccess,
  filterTenantRows,
  getEngineErrorStatus,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { TerminalExecutionRecord, TerminalSessionRecord, UserRecord } from '@/lib/types';

function resolveScopedTerminalEngagement(
  user: UserRecord,
  explicitEngId: string | null | undefined,
  createIfMissing = false
): { engagementId: string; errorResponse?: NextResponse } {
  const scope = getTenantScope(user);
  const cleaned = explicitEngId?.trim() || null;

  if (cleaned) {
    const access = checkEngineResourceAccess(user, { engagementId: cleaned });
    if (!access.allowed) {
      return {
        engagementId: cleaned,
        errorResponse: NextResponse.json(
          { error: access.reason || 'Cross-organization tenant isolation blocks access to this engagement.' },
          { status: 403 }
        ),
      };
    }
    return { engagementId: cleaned };
  }

  const existing = getEngagementById(null, scope.organizationId);
  if (existing) {
    return { engagementId: existing.id };
  }

  if (scope.organizationId === 'org-default-enterprise') {
    return { engagementId: 'engagement-local-lab' };
  }

  const safeOrg = scope.organizationId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48) || 'tenant';
  const tenantEngId = `eng-${safeOrg}`;
  if (createIfMissing) {
    const db = getDb();
    const exists = db.prepare('SELECT id FROM engagements WHERE id = ?').get(tenantEngId) as { id: string } | undefined;
    if (!exists) {
      const now = new Date().toISOString();
      db.prepare(`
        INSERT INTO engagements (
          id, organization_id, department_id, name, description, status, target_scope, exclusions,
          rules_of_engagement, assigned_users_json, default_runtime_id, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'active', '*', '169.254.169.254,metadata.google.internal', ?, ?, 'runtime-awm-kali', ?, ?, ?)
      `).run(
        tenantEngId,
        scope.organizationId,
        scope.departmentId,
        'Default Organization Workspace',
        'Tenant-isolated operational workspace engagement.',
        'Authorized testing only within approved organization assets.',
        JSON.stringify([user.email]),
        user.email,
        now,
        now
      );
    }
  }
  return { engagementId: tenantEngId };
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const action = searchParams.get('action') || '';
  const resolvedEng = resolveScopedTerminalEngagement(auth.ctx.user, searchParams.get('engagementId'), false);
  if (resolvedEng.errorResponse) return resolvedEng.errorResponse;
  const engagementId = resolvedEng.engagementId;
  const sessionId = searchParams.get('sessionId');
  const execId = searchParams.get('execId');

  try {
    if (action === 'files') {
      const files = listWorkspaceFiles(engagementId);
      return NextResponse.json({ engagementId, files });
    }

    if (action === 'read_file') {
      const rel = searchParams.get('path') || '';
      const resolved = resolveWorkspaceFilePath(engagementId, rel);
      if (!fs.existsSync(resolved)) {
        return NextResponse.json({ error: 'Workspace file not found' }, { status: 404 });
      }
      const stat = fs.statSync(resolved);
      if (stat.isDirectory()) {
        return NextResponse.json({ error: 'Cannot read directory as file' }, { status: 400 });
      }
      const content = fs.readFileSync(resolved, 'utf8').slice(0, 65536);
      return NextResponse.json({ path: rel, size: stat.size, content });
    }

    const db = getDb();
    if (sessionId) {
      const sessRow = db
        .prepare('SELECT * FROM terminal_sessions WHERE id = ?')
        .get(sessionId) as (TerminalSessionRecord & { organization_id?: string; department_id?: string | null }) | undefined;
      if (sessRow) {
        const access = canAccessTenantResource(auth.ctx.user, {
          organization_id: sessRow.organization_id || 'org-legacy-unassigned',
          department_id: sessRow.department_id ?? null,
        });
        if (!access.allowed) {
          return NextResponse.json({ error: access.reason }, { status: 403 });
        }
      }
    }

    if (action === 'pty_snapshot' && sessionId) {
      return NextResponse.json({ pty: getKaliPtySessionSnapshot(sessionId) });
    }

    if (execId) {
      const execution = db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(execId) as
        | (TerminalExecutionRecord & { organization_id?: string; department_id?: string | null })
        | undefined;
      if (!execution) {
        return NextResponse.json({ error: 'Execution not found' }, { status: 404 });
      }
      const access = canAccessTenantResource(auth.ctx.user, {
        organization_id: execution.organization_id || 'org-legacy-unassigned',
        department_id: execution.department_id ?? null,
      });
      if (!access.allowed) {
        return NextResponse.json({ error: access.reason }, { status: 403 });
      }
      return NextResponse.json({ execution });
    }

    const rawSessions = db
      .prepare('SELECT * FROM terminal_sessions WHERE engagement_id = ? AND organization_id = ? ORDER BY created_at DESC LIMIT 30')
      .all(engagementId, scope.organizationId) as Array<TerminalSessionRecord & { organization_id?: string; department_id?: string | null }>;
    const sessions = filterTenantRows(auth.ctx.user, rawSessions);

    const rawExecutions = sessionId
      ? (db
          .prepare('SELECT * FROM terminal_executions WHERE session_id = ? AND organization_id = ? ORDER BY started_at DESC LIMIT 60')
          .all(sessionId, scope.organizationId) as Array<TerminalExecutionRecord & { organization_id?: string; department_id?: string | null }>)
      : (db
          .prepare('SELECT * FROM terminal_executions WHERE engagement_id = ? AND organization_id = ? ORDER BY started_at DESC LIMIT 60')
          .all(engagementId, scope.organizationId) as Array<TerminalExecutionRecord & { organization_id?: string; department_id?: string | null }>);
    const executions = filterTenantRows(auth.ctx.user, rawExecutions);

    const pty = sessionId ? getKaliPtySessionSnapshot(sessionId) : null;

    return NextResponse.json({ sessions, executions, pty });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Terminal query failed', 'terminal_get_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}

export async function POST(req: NextRequest) {
  // Interactive OS terminal execution strictly requires lead_analyst or admin role
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const body = await req.json().catch(() => null);
  const action = String(body?.action || '');
  const resolvedEng = resolveScopedTerminalEngagement(auth.ctx.user, typeof body?.engagementId === 'string' ? body.engagementId : null, true);
  if (resolvedEng.errorResponse) return resolvedEng.errorResponse;
  const engagementId = resolvedEng.engagementId;

  const db = getDb();
  const verifySessionAccess = (sessionId: string): { ok: true; session?: TerminalSessionRecord } | { ok: false; res: NextResponse } => {
    const sess = db
      .prepare('SELECT * FROM terminal_sessions WHERE id = ?')
      .get(sessionId) as (TerminalSessionRecord & { organization_id?: string; department_id?: string | null }) | undefined;
    if (sess) {
      const access = canAccessTenantResource(auth.ctx.user, {
        organization_id: sess.organization_id || 'org-legacy-unassigned',
        department_id: sess.department_id ?? null,
      });
      if (!access.allowed) {
        return { ok: false, res: NextResponse.json({ error: access.reason }, { status: 403 }) };
      }
    }
    return { ok: true, session: sess };
  };

  try {
    if (action === 'create_session') {
      const runtimeId = String(body?.runtimeId || 'runtime-awm-kali');
      const rtAccess = checkEngineResourceAccess(auth.ctx.user, { runtimeId });
      if (!rtAccess.allowed) {
        return NextResponse.json({ error: rtAccess.reason }, { status: 403 });
      }
      const title = String(body?.title || 'Kali Security Console').slice(0, 80);
      const engCheck = validateEngagementTarget(engagementId, 'terminal-session', scope.organizationId);
      if (!engCheck.allowed) return NextResponse.json({ error: engCheck.reason }, { status: 400 });

      const id = crypto.randomUUID();
      const cwd = runtimeId === 'runtime-awm-kali' ? `/workspace/${engagementId}` : getEngagementWorkspaceRoot(engagementId);
      const createdAt = new Date().toISOString();

      db.prepare(`
        INSERT INTO terminal_sessions (id, engagement_id, organization_id, department_id, runtime_id, title, cwd, status, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
      `).run(id, engagementId, scope.organizationId, scope.departmentId, runtimeId, title, cwd, auth.ctx.user.email, createdAt);

      const session = db.prepare('SELECT * FROM terminal_sessions WHERE id = ?').get(id);
      let ptyState = null;
      if (runtimeId === 'runtime-awm-kali') {
        const ptyObj = startOrGetKaliPtySession({
          sessionId: id,
          engagementId,
          organizationId: scope.organizationId,
          departmentId: scope.departmentId,
          createdBy: auth.ctx.user.email,
          cols: Number(body?.cols) || 120,
          rows: Number(body?.rows) || 32,
        });
        ptyState = {
          exists: true,
          status: ptyObj.status,
          pid: ptyObj.pid,
          cwd: ptyObj.cwd,
          scrollback: ptyObj.scrollback,
          history: ptyObj.history,
          exitCode: ptyObj.exitCode,
        };
      }
      return NextResponse.json({ session, pty: ptyState }, { status: 201 });
    }

    if (action === 'pty_start') {
      const sessionId = String(body?.sessionId || '');
      if (!sessionId) return NextResponse.json({ error: 'sessionId required' }, { status: 400 });
      const sessCheck = verifySessionAccess(sessionId);
      if (!sessCheck.ok) return sessCheck.res;

      const targetEngId = sessCheck.session?.engagement_id || engagementId;
      const engCheck = validateEngagementTarget(targetEngId, 'terminal-pty', scope.organizationId);
      if (!engCheck.allowed) return NextResponse.json({ error: engCheck.reason }, { status: 400 });

      const ptyObj = startOrGetKaliPtySession({
        sessionId,
        engagementId: targetEngId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        createdBy: auth.ctx.user.email,
        cols: Number(body?.cols) || 120,
        rows: Number(body?.rows) || 32,
      });

      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_PTY_STARTED',
        resourceType: 'terminal_session',
        resourceId: sessionId,
        details: { engagementId: targetEngId, pid: ptyObj.pid },
        ipAddress: getClientIp(req),
      });

      return NextResponse.json({
        pty: getKaliPtySessionSnapshot(sessionId),
      });
    }

    if (action === 'pty_input') {
      const sessionId = String(body?.sessionId || '');
      const data = typeof body?.data === 'string' ? body.data : '';
      if (!sessionId) return NextResponse.json({ error: 'sessionId required' }, { status: 400 });
      const sessCheck = verifySessionAccess(sessionId);
      if (!sessCheck.ok) return sessCheck.res;
      const res = writeKaliPtyInput(sessionId, data, auth.ctx.user.email);
      return NextResponse.json(res);
    }

    if (action === 'pty_signal') {
      const sessionId = String(body?.sessionId || '');
      if (!sessionId) return NextResponse.json({ error: 'sessionId required' }, { status: 400 });
      const sessCheck = verifySessionAccess(sessionId);
      if (!sessCheck.ok) return sessCheck.res;
      const sig = body?.signal === 'SIGTERM' ? 'SIGTERM' : 'SIGINT';
      const sent = sendKaliPtySignal(sessionId, sig);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_PTY_SIGNAL',
        resourceType: 'terminal_session',
        resourceId: sessionId,
        details: { sig, sent },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ sent, sig });
    }

    if (action === 'pty_resize') {
      const sessionId = String(body?.sessionId || '');
      if (!sessionId) return NextResponse.json({ error: 'sessionId required' }, { status: 400 });
      const sessCheck = verifySessionAccess(sessionId);
      if (!sessCheck.ok) return sessCheck.res;
      const ok = resizeKaliPty(sessionId, Number(body?.cols) || 120, Number(body?.rows) || 32);
      return NextResponse.json({ ok });
    }

    if (action === 'pty_reset') {
      const sessionId = String(body?.sessionId || '');
      if (!sessionId) return NextResponse.json({ error: 'sessionId required' }, { status: 400 });
      const sessCheck = verifySessionAccess(sessionId);
      if (!sessCheck.ok) return sessCheck.res;
      const targetEngId = sessCheck.session?.engagement_id || engagementId;
      resetKaliPtySession(sessionId, targetEngId, auth.ctx.user.email, scope.organizationId, scope.departmentId);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'KALI_PTY_RESET',
        resourceType: 'terminal_session',
        resourceId: sessionId,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ pty: getKaliPtySessionSnapshot(sessionId) });
    }

    if (action === 'execute') {
      const sessionId = String(body?.sessionId || '');
      const runtimeId = String(body?.runtimeId || 'runtime-awm-kali');
      const commandLine = String(body?.commandLine || '').trim();
      const timeoutMs = body?.timeoutMs !== undefined ? Number(body.timeoutMs) : undefined;

      if (!sessionId || !commandLine) {
        return NextResponse.json({ error: 'sessionId and commandLine are required' }, { status: 400 });
      }
      const sessCheck = verifySessionAccess(sessionId);
      if (!sessCheck.ok) return sessCheck.res;

      const rtAccess = checkEngineResourceAccess(auth.ctx.user, { runtimeId });
      if (!rtAccess.allowed) {
        return NextResponse.json({ error: rtAccess.reason }, { status: 403 });
      }

      const targetEngId = sessCheck.session?.engagement_id || engagementId;
      const engCheck = validateEngagementTarget(targetEngId, commandLine, scope.organizationId);
      if (!engCheck.allowed) return NextResponse.json({ error: engCheck.reason }, { status: 400 });

      const execution = await executeTerminalCommand({
        sessionId,
        engagementId: targetEngId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        runtimeId,
        userEmail: auth.ctx.user.email,
        commandLine,
        timeoutMs,
      });

      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'TERMINAL_COMMAND_EXECUTED',
        resourceType: 'terminal_execution',
        resourceId: execution.id,
        details: { engagementId: targetEngId, runtimeId, command: execution.command, pid: execution.pid },
        ipAddress: getClientIp(req),
      });

      return NextResponse.json({ execution });
    }

    if (action === 'kill') {
      const execId = String(body?.execId || body?.executionId || '');
      if (!execId) return NextResponse.json({ error: 'execId required' }, { status: 400 });
      const execRow = db
        .prepare('SELECT id, organization_id, department_id FROM terminal_executions WHERE id = ?')
        .get(execId) as { id: string; organization_id?: string; department_id?: string | null } | undefined;
      if (!execRow) {
        return NextResponse.json({ error: 'Execution not found' }, { status: 404 });
      }
      const access = canAccessTenantResource(auth.ctx.user, {
        organization_id: execRow.organization_id || 'org-legacy-unassigned',
        department_id: execRow.department_id ?? null,
      });
      if (!access.allowed) {
        return NextResponse.json({ error: access.reason }, { status: 403 });
      }

      const cancelled = await cancelRuntimeExecution(execId, auth.ctx.user.email);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'TERMINAL_COMMAND_KILLED',
        resourceType: 'terminal_execution',
        resourceId: execId,
        details: { cancelled },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ cancelled });
    }

    if (action === 'write_file') {
      const rel = String(body?.path || '');
      const content = String(body?.content || '');
      const dest = resolveWorkspaceFilePath(engagementId, rel);
      fs.writeFileSync(dest, content.slice(0, 256 * 1024), 'utf8');
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        action: 'WORKSPACE_FILE_WRITTEN',
        resourceType: 'workspace_file',
        resourceId: rel,
        details: { engagementId },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ ok: true, path: rel });
    }

    return NextResponse.json({ error: 'Unknown terminal action' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Terminal execution failed', 'terminal_post_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
