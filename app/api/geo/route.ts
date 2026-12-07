import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requirePermission } from '@/lib/auth';
import {
  createGeoConsentSession,
  getGeoSessionLocations,
  importGeoArtifact,
  ingestGeoLocation,
  listGeoWorkspaceData,
  revokeGeoConsentSession,
} from '@/lib/geo/service';

const GeoActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('create_session'),
    caseId: z.string().nullable().optional(),
    subjectLabel: z.string().min(2).max(140),
    consentBasis: z.enum(['explicit_device_consent', 'government_legal_authorization']),
    legalAuthReference: z.string().max(160).optional(),
    devicePermissionVerified: z.boolean().optional(),
    expiresHours: z.number().min(1).max(720).optional(),
  }),
  z.object({
    action: z.literal('revoke_session'),
    sessionId: z.string().min(2),
  }),
  z.object({
    action: z.literal('ingest_location'),
    sessionId: z.string().min(2),
    latitude: z.number().min(-90).max(90),
    longitude: z.number().min(-180).max(180),
    accuracyMeters: z.number().min(1).max(50_000).optional(),
    altitudeMeters: z.number().nullable().optional(),
    sourceProvenance: z.string().min(2).max(120),
    isSyntheticFixture: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('import_artifact'),
    sessionId: z.string().min(2),
    filename: z.string().min(1).max(200),
    format: z.enum(['auto', 'geojson', 'kml', 'kmz', 'csv']).optional(),
    contentText: z.string().max(500_000).optional(),
    base64Data: z.string().max(1_000_000).optional(),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'view_module', 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const sessionId = req.nextUrl.searchParams.get('sessionId');
  if (sessionId) {
    try {
      const data = getGeoSessionLocations({ actor: auth.ctx.user, sessionId });
      return NextResponse.json(data);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to read geospatial session.';
      const lower = msg.toLowerCase();
      const status =
        lower.includes('revoked') ||
        lower.includes('denied') ||
        lower.includes('isolation') ||
        lower.includes('restricted') ||
        lower.includes('cross-organization')
          ? 403
          : 404;
      return NextResponse.json({ error: msg }, { status });
    }
  }

  return NextResponse.json(listGeoWorkspaceData(auth.ctx.user));
}

export async function POST(req: NextRequest) {
  const auth = requirePermission(req, 'use_module', 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = GeoActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid geospatial request payload.' }, { status: 400 });
  }

  try {
    const p = parsed.data;
    if (p.action === 'create_session') {
      const session = createGeoConsentSession({
        actor: auth.ctx.user,
        caseId: p.caseId,
        subjectLabel: p.subjectLabel,
        consentBasis: p.consentBasis,
        legalAuthReference: p.legalAuthReference,
        devicePermissionVerified: p.devicePermissionVerified,
        expiresHours: p.expiresHours,
      });
      return NextResponse.json({ session }, { status: 201 });
    }

    if (p.action === 'revoke_session') {
      const session = revokeGeoConsentSession({
        actor: auth.ctx.user,
        sessionId: p.sessionId,
      });
      return NextResponse.json({ session });
    }

    if (p.action === 'import_artifact') {
      const imported = await importGeoArtifact({
        actor: auth.ctx.user,
        sessionId: p.sessionId,
        filename: p.filename,
        format: p.format,
        contentText: p.contentText,
        base64Data: p.base64Data,
      });
      return NextResponse.json(imported, { status: 201 });
    }

    const location = ingestGeoLocation({
      actor: auth.ctx.user,
      sessionId: p.sessionId,
      latitude: p.latitude,
      longitude: p.longitude,
      accuracyMeters: p.accuracyMeters,
      altitudeMeters: p.altitudeMeters,
      sourceProvenance: p.sourceProvenance,
      isSyntheticFixture: p.isSyntheticFixture,
    });
    return NextResponse.json({ location }, { status: 201 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Geospatial operation failed.';
    const lower = msg.toLowerCase();
    const status =
      lower.includes('revoked') ||
      lower.includes('expired') ||
      lower.includes('denied') ||
      lower.includes('isolation') ||
      lower.includes('restricted') ||
      lower.includes('cross-organization') ||
      lower.includes('missing create_investigation')
        ? 403
        : lower.includes('not found')
          ? 404
          : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
