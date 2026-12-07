import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { assessIotOtInventory, IotOtInventorySchema, listIotOtAssets } from '@/lib/engines/iot-ot';
import { toSafePublicError } from '@/lib/security/errors';
import { getEngineErrorStatus } from '@/lib/tenant/rbac';

const MAX_INVENTORY_BYTES = 2 * 1024 * 1024;

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  try {
    return NextResponse.json(
      { assets: listIotOtAssets(auth.ctx.user), mode: 'passive' },
      { headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Could not load IoT/OT inventory', 'iot_ot_inventory_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const contentLength = Number(req.headers.get('content-length') || 0);
  if (contentLength > MAX_INVENTORY_BYTES) {
    return NextResponse.json({ error: 'IoT/OT inventory payload exceeds the 2 MB limit.' }, { status: 413 });
  }

  try {
    const rawBody = await req.text();
    if (Buffer.byteLength(rawBody, 'utf8') > MAX_INVENTORY_BYTES) {
      return NextResponse.json({ error: 'IoT/OT inventory payload exceeds the 2 MB limit.' }, { status: 413 });
    }

    let body: unknown;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return NextResponse.json({ error: 'Request body must be valid JSON.' }, { status: 400 });
    }

    const parsed = IotOtInventorySchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || 'Invalid IoT/OT inventory payload.' },
        { status: 400 }
      );
    }

    const result = assessIotOtInventory(auth.ctx.user, parsed.data);
    return NextResponse.json(result, {
      status: 201,
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'IoT/OT inventory assessment failed', 'iot_ot_assessment_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
