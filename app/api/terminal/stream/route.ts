import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { getEngagementById } from '@/lib/intelligence/assets-and-paths';
import {
  getKaliPtySessionSnapshot,
  startOrGetKaliPtySession,
  subscribeKaliPtySession,
} from '@/lib/runtime/kali-managed';
import {
  canAccessTenantResource,
  checkEngineResourceAccess,
  getEngineErrorStatus,
  getTenantScope,
} from '@/lib/tenant/rbac';
import type { TerminalExecutionRecord, TerminalSessionRecord } from '@/lib/types';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const { searchParams } = new URL(req.url);
  const mode = searchParams.get('mode') || 'pty';
  const sessionId = searchParams.get('sessionId') || '';
  const execId = searchParams.get('execId') || '';
  const explicitEngId = searchParams.get('engagementId');

  const db = getDb();
  const encoder = new TextEncoder();

  if (mode === 'exec' && execId) {
    const initialExec = db
      .prepare('SELECT * FROM terminal_executions WHERE id = ?')
      .get(execId) as (TerminalExecutionRecord & { organization_id?: string; department_id?: string | null }) | undefined;
    if (!initialExec) {
      return NextResponse.json({ error: 'Execution not found' }, { status: 404 });
    }
    const access = canAccessTenantResource(auth.ctx.user, {
      organization_id: initialExec.organization_id || 'org-legacy-unassigned',
      department_id: initialExec.department_id ?? null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        let closed = false;
        let lastStdoutLen = 0;
        let lastStderrLen = 0;

        const sendEvent = (event: string, data: unknown) => {
          if (closed) return;
          controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
        };

        const timer = setInterval(() => {
          if (closed) return;
          try {
            const dbConn = getDb();
            const row = dbConn
              .prepare('SELECT * FROM terminal_executions WHERE id = ?')
              .get(execId) as TerminalExecutionRecord | undefined;
            if (!row) {
              sendEvent('error', { error: 'Execution not found' });
              closed = true;
              clearInterval(timer);
              controller.close();
              return;
            }
            if (row.stdout_log.length > lastStdoutLen) {
              sendEvent('stdout', { chunk: row.stdout_log.slice(lastStdoutLen) });
              lastStdoutLen = row.stdout_log.length;
            }
            if (row.stderr_log.length > lastStderrLen) {
              sendEvent('stderr', { chunk: row.stderr_log.slice(lastStderrLen) });
              lastStderrLen = row.stderr_log.length;
            }
            if (row.status !== 'running' && row.status !== 'queued') {
              sendEvent('done', { status: row.status, exitCode: row.exit_code, durationMs: row.duration_ms, pid: row.pid });
              closed = true;
              clearInterval(timer);
              controller.close();
            }
          } catch {
            // ignore transient db errors
          }
        }, 120);

        req.signal.addEventListener('abort', () => {
          closed = true;
          clearInterval(timer);
          try {
            controller.close();
          } catch {
            // ignore
          }
        });
      },
    });

    return new NextResponse(stream, {
      headers: {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      },
    });
  }

  if (!sessionId) {
    return NextResponse.json({ error: 'sessionId is required for PTY stream' }, { status: 400 });
  }

  if (explicitEngId) {
    const engAccess = checkEngineResourceAccess(auth.ctx.user, { engagementId: explicitEngId });
    if (!engAccess.allowed) {
      return NextResponse.json({ error: engAccess.reason }, { status: 403 });
    }
  }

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

  const engagementId =
    explicitEngId ||
    sessRow?.engagement_id ||
    getEngagementById(null, scope.organizationId)?.id ||
    (scope.organizationId === 'org-default-enterprise'
      ? 'engagement-local-lab'
      : `tenant-${scope.organizationId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48)}`);

  try {
    startOrGetKaliPtySession({
      sessionId,
      engagementId,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      createdBy: auth.ctx.user.email,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Unable to start Kali PTY session' },
      { status: getEngineErrorStatus(err) }
    );
  }

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      let closed = false;
      const sendEvent = (event: string, data: unknown) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
        } catch {
          closed = true;
        }
      };

      const snap = getKaliPtySessionSnapshot(sessionId);
      sendEvent('snapshot', {
        status: snap.status,
        pid: snap.pid,
        cwd: snap.cwd,
        scrollback: snap.scrollback,
        history: snap.history,
      });

      const unsubscribe = subscribeKaliPtySession(
        sessionId,
        (chunk) => sendEvent('data', { chunk }),
        (code) => sendEvent('exit', { code })
      );

      const keepalive = setInterval(() => {
        if (!closed) {
          sendEvent('ping', { ts: Date.now() });
        }
      }, 15_000);

      req.signal.addEventListener('abort', () => {
        closed = true;
        unsubscribe();
        clearInterval(keepalive);
        try {
          controller.close();
        } catch {
          // ignore
        }
      });
    },
  });

  return new NextResponse(stream, {
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    },
  });
}
