import fs from 'node:fs';
import path from 'node:path';
import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import {
  claimNextAgentExecution,
  listActiveCancelledForAgent,
  recordAgentHeartbeat,
  updateAgentExecutionProgress,
  verifyAgentRuntimeToken,
} from '@/lib/runtime/agent-hub';
import { toSafePublicError } from '@/lib/security/errors';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scriptPath = path.resolve(process.cwd(), 'agent', 'awm-local-agent.mjs');
  if (!fs.existsSync(scriptPath)) {
    return NextResponse.json({ error: 'Agent script not found' }, { status: 404 });
  }
  const content = fs.readFileSync(scriptPath, 'utf8');
  return new NextResponse(content, {
    status: 200,
    headers: {
      'Content-Type': 'application/javascript; charset=utf-8',
      'Content-Disposition': 'attachment; filename="awm-local-agent.mjs"',
      'Cache-Control': 'no-store',
    },
  });
}

export async function POST(req: NextRequest) {
  const authHeader = req.headers.get('authorization') || '';
  if (!authHeader.startsWith('Bearer ')) {
    return NextResponse.json({ error: 'Agent Bearer token required' }, { status: 401 });
  }
  const rawToken = authHeader.slice('Bearer '.length).trim();

  const body = await req.json().catch(() => null);
  const runtimeId = String(body?.runtimeId || '');
  const runtime = verifyAgentRuntimeToken(runtimeId, rawToken);
  if (!runtime) {
    return NextResponse.json({ error: 'Invalid agent runtime ID or pairing token' }, { status: 401 });
  }

  try {
    const action = String(body?.action || 'poll');
    if (action === 'poll') {
      recordAgentHeartbeat({
        runtimeId: runtime.id,
        osInfo: String(body?.osInfo || 'Workstation Agent'),
        cpuCores: Number(body?.cpuCores || 0),
        memoryMb: Number(body?.memoryMb || 0),
        workspaceRoot: String(body?.workspaceRoot || '~/awm-agent-workspace'),
        tools: Array.isArray(body?.tools) ? body.tools : [],
      });
      const job = claimNextAgentExecution(runtime.id);
      const cancelledExecIds = listActiveCancelledForAgent(runtime.id);
      return NextResponse.json({ ok: true, job, cancelledExecIds });
    }

    if (action === 'chunk') {
      updateAgentExecutionProgress({
        execId: String(body?.execId || ''),
        runtimeId: runtime.id,
        pid: body?.pid !== undefined ? Number(body.pid) : undefined,
        stdoutAppend: typeof body?.stdoutAppend === 'string' ? body.stdoutAppend : undefined,
        stderrAppend: typeof body?.stderrAppend === 'string' ? body.stderrAppend : undefined,
        done: false,
      });
      return NextResponse.json({ ok: true });
    }

    if (action === 'complete') {
      updateAgentExecutionProgress({
        execId: String(body?.execId || ''),
        runtimeId: runtime.id,
        pid: body?.pid !== undefined ? Number(body.pid) : undefined,
        stdoutAppend: typeof body?.stdoutAppend === 'string' ? body.stdoutAppend : undefined,
        stderrAppend: typeof body?.stderrAppend === 'string' ? body.stderrAppend : undefined,
        done: true,
        exitCode: body?.exitCode !== undefined ? Number(body.exitCode) : 0,
        durationMs: body?.durationMs !== undefined ? Number(body.durationMs) : undefined,
      });
      return NextResponse.json({ ok: true });
    }

    return NextResponse.json({ error: 'Unsupported agent action' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Agent callback failed', 'runtime_agent_error') },
      { status: 400 }
    );
  }
}
