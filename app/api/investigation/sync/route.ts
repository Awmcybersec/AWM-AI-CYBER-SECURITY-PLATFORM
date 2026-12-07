import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requireAuth } from '@/lib/auth';
import {
  exportOfflineCaseBundle,
  ingestOfflineSyncBundle,
} from '@/lib/investigation/service';

const SyncIngestSchema = z.object({
  bundleId: z.string().min(2).max(120),
  deviceId: z.string().min(2).max(120),
  caseId: z.string().min(2).max(120),
  items: z
    .array(
      z.object({
        eventId: z.string().min(2).max(160),
        recordType: z.enum(['note', 'timeline', 'evidence', 'finding']),
        originalTimestamp: z.string().min(4),
        localTimestamp: z.string().min(4),
        provenance: z.string().min(2).max(200),
        recordHash: z.string().min(8).max(128),
        payload: z.record(z.string(), z.unknown()),
      })
    )
    .min(1)
    .max(100),
});

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const caseId = req.nextUrl.searchParams.get('caseId');
  if (!caseId) {
    return NextResponse.json({ error: 'caseId query parameter is required.' }, { status: 400 });
  }

  try {
    const bundle = exportOfflineCaseBundle(auth.ctx.user, caseId);
    return NextResponse.json(bundle);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to export offline case bundle.';
    const status = msg.startsWith('FORBIDDEN:')
      ? 403
      : msg.startsWith('NOT_FOUND:')
        ? 404
        : 400;
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND|BAD_REQUEST):/, '') },
      { status }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = SyncIngestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Invalid offline sync bundle payload.', issues: parsed.error.issues },
      { status: 400 }
    );
  }

  try {
    const summary = ingestOfflineSyncBundle({
      actor: auth.ctx.user,
      bundleId: parsed.data.bundleId,
      deviceId: parsed.data.deviceId,
      caseId: parsed.data.caseId,
      items: parsed.data.items,
    });
    return NextResponse.json(summary);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Offline sync rejected.';
    const status = msg.startsWith('FORBIDDEN:')
      ? 403
      : msg.startsWith('NOT_FOUND:')
        ? 404
        : 400;
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND|BAD_REQUEST):/, '') },
      { status }
    );
  }
}
