import { NextRequest, NextResponse } from 'next/server';
import { getClientIp } from '@/lib/auth';
import { recordOastCallback } from '@/lib/engines/oast';

async function handleCallback(
  req: NextRequest,
  context: { params: Promise<{ token: string }> }
) {
  const noStoreHeaders = { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' };
  const { token } = await context.params;
  const contentLength = Number(req.headers.get('content-length') || 0);
  if (Number.isSafeInteger(contentLength) && contentLength > 64 * 1024) {
    return NextResponse.json(
      { error: 'OAST callback payload exceeds the 64KB limit.' },
      { status: 413, headers: noStoreHeaders }
    );
  }
  const headers: Record<string, string> = {};
  req.headers.forEach((v, k) => {
    headers[k] = v;
  });

  const body =
    req.method === 'GET' || req.method === 'HEAD'
      ? ''
      : await req.text().catch(() => '');
  if (Buffer.byteLength(body, 'utf8') > 64 * 1024) {
    return NextResponse.json(
      { error: 'OAST callback payload exceeds the 64KB limit.' },
      { status: 413, headers: noStoreHeaders }
    );
  }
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
    return NextResponse.json(
      { error: 'Unknown OAST callback token' },
      { status: 404, headers: noStoreHeaders }
    );
  }

  return NextResponse.json(
    { recorded: true, callbackId: result.callbackId },
    { headers: noStoreHeaders }
  );
}

export const GET = handleCallback;
export const POST = handleCallback;
export const PUT = handleCallback;
