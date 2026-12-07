import { NextRequest, NextResponse } from 'next/server';
import { getClientIp } from '@/lib/auth';
import { recordOastCallback } from '@/lib/engines/oast';

async function handleCallback(
  req: NextRequest,
  context: { params: Promise<{ token: string }> }
) {
  const { token } = await context.params;
  const headers: Record<string, string> = {};
  req.headers.forEach((v, k) => {
    headers[k] = v;
  });

  const body = req.method === 'GET' || req.method === 'HEAD' ? '' : await req.text().catch(() => '');
  const url = new URL(req.url);

  const result = recordOastCallback({
    token,
    protocol: 'http',
    sourceIp: getClientIp(req),
    method: req.method,
    path: url.pathname + url.search,
    headers,
    body,
  });

  if (!result.recorded) {
    return NextResponse.json({ error: 'Unknown OAST callback token' }, { status: 404 });
  }

  return NextResponse.json({ recorded: true, callbackId: result.callbackId });
}

export const GET = handleCallback;
export const POST = handleCallback;
export const PUT = handleCallback;
