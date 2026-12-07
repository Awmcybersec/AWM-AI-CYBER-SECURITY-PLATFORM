import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { ingestAgentHeartbeat } from '@/lib/cp/service';

const HeartbeatSchema = z.object({
  hostname: z.string().max(160).optional(),
  osVersion: z.string().max(160).optional(),
  eventCategory: z.string().max(80).optional(),
  telemetry: z.record(z.string(), z.unknown()).default({}),
});

export async function POST(req: NextRequest) {
  try {
    const authHeader = req.headers.get('authorization') || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const headerToken = req.headers.get('x-awm-agent-token')?.trim() || '';
    const rawToken = bearer || headerToken;

    if (!rawToken) {
      return NextResponse.json(
        { error: 'Missing Protection Agent Bearer token.' },
        { status: 401 }
      );
    }

    const body = await req.json();
    const parsed = HeartbeatSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Invalid agent telemetry payload', details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const clientIp =
      req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
      req.headers.get('x-real-ip') ||
      null;

    const result = ingestAgentHeartbeat({
      rawToken,
      clientIp,
      hostname: parsed.data.hostname,
      osVersion: parsed.data.osVersion,
      eventCategory: parsed.data.eventCategory,
      telemetry: parsed.data.telemetry,
    });

    return NextResponse.json(result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Agent heartbeat failed';
    const status = msg.startsWith('AGENT_UNAUTHORIZED') || msg.startsWith('AGENT_REVOKED') ? 401 : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
