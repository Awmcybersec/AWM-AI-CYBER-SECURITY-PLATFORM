import crypto from 'node:crypto';
import JSZip from 'jszip';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import {
  canAccessTenantResource,
  hasPermission,
  logEvidenceAccess,
} from '@/lib/tenant/rbac';
import type {
  GeoConsentSessionRecord,
  GeoLocationRecord,
  UserRecord,
} from '@/lib/types';

export function haversineDistanceMeters(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number
): number {
  const R = 6371000;
  const toRad = (d: number) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

export function computeSpatialAnalytics(points: Array<{ latitude: number; longitude: number }>) {
  if (points.length === 0) {
    return {
      pointCount: 0,
      totalDistanceMeters: 0,
      boundingBox: null,
      centroid: null,
    };
  }
  let minLat = points[0].latitude;
  let maxLat = points[0].latitude;
  let minLng = points[0].longitude;
  let maxLng = points[0].longitude;
  let sumLat = 0;
  let sumLng = 0;
  let totalDistanceMeters = 0;

  for (let i = 0; i < points.length; i++) {
    const p = points[i];
    if (p.latitude < minLat) minLat = p.latitude;
    if (p.latitude > maxLat) maxLat = p.latitude;
    if (p.longitude < minLng) minLng = p.longitude;
    if (p.longitude > maxLng) maxLng = p.longitude;
    sumLat += p.latitude;
    sumLng += p.longitude;
    if (i > 0) {
      totalDistanceMeters += haversineDistanceMeters(
        points[i - 1].latitude,
        points[i - 1].longitude,
        p.latitude,
        p.longitude
      );
    }
  }

  return {
    pointCount: points.length,
    totalDistanceMeters: Math.round(totalDistanceMeters * 100) / 100,
    boundingBox: { minLat, maxLat, minLng, maxLng },
    centroid: {
      latitude: Number((sumLat / points.length).toFixed(6)),
      longitude: Number((sumLng / points.length).toFixed(6)),
    },
  };
}

export function createGeoConsentSession(params: {
  actor: UserRecord;
  caseId?: string | null;
  subjectLabel: string;
  consentBasis: GeoConsentSessionRecord['consent_basis'];
  legalAuthReference?: string | null;
  devicePermissionVerified?: boolean;
  expiresHours?: number;
}): GeoConsentSessionRecord {
  if (!hasPermission(params.actor, 'create_investigation')) {
    throw new Error('Missing create_investigation permission.');
  }

  if (params.consentBasis === 'explicit_device_consent' && !params.devicePermissionVerified) {
    throw new Error('Explicit device consent requires devicePermissionVerified = true.');
  }
  if (params.consentBasis === 'government_legal_authorization' && (!params.legalAuthReference?.trim() || !params.caseId?.trim())) {
    throw new Error('Government legal authorization basis requires both Case ID and Legal Authorization Reference.');
  }

  const db = getDb();
  const orgId = params.actor.organization_id || 'org-default-enterprise';
  let deptId = params.actor.department_id ?? null;

  if (params.caseId?.trim()) {
    const caseRow = db
      .prepare('SELECT id, organization_id, department_id, restricted, shared_departments_json FROM investigation_cases WHERE id = ?')
      .get(params.caseId.trim()) as
      | {
          id: string;
          organization_id: string;
          department_id: string | null;
          restricted: number;
          shared_departments_json: string | null;
        }
      | undefined;
    if (!caseRow) {
      throw new Error('Investigation case not found.');
    }
    const access = canAccessTenantResource(params.actor, caseRow);
    if (!access.allowed) {
      throw new Error(access.reason || 'Access denied.');
    }
    deptId = deptId ?? caseRow.department_id ?? null;
  }

  const id = `geosess-${crypto.randomUUID().slice(0, 12)}`;
  const consentToken = `awmgeo_${crypto.randomBytes(18).toString('hex')}`;
  const now = new Date();
  const ttlHours = Math.max(1, Math.min(720, params.expiresHours ?? 24));
  const expiresAt = new Date(now.getTime() + ttlHours * 3600_000).toISOString();

  db.prepare(`
    INSERT INTO geo_consent_sessions (
      id, organization_id, department_id, case_id, subject_label, consent_token,
      consent_basis, legal_auth_reference, device_permission_verified,
      status, expires_at, revoked_at, revoked_by, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, NULL, NULL, ?, ?)
  `).run(
    id,
    orgId,
    deptId,
    params.caseId?.trim() || null,
    params.subjectLabel.trim(),
    consentToken,
    params.consentBasis,
    params.legalAuthReference?.trim() || null,
    params.devicePermissionVerified ? 1 : 0,
    expiresAt,
    params.actor.email,
    now.toISOString()
  );

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: orgId,
    departmentId: deptId,
    action: 'GEO_CONSENT_SESSION_CREATED',
    resourceType: 'geo_consent_session',
    resourceId: id,
    details: { organizationId: orgId, basis: params.consentBasis },
  });

  return db.prepare('SELECT * FROM geo_consent_sessions WHERE id = ?').get(id) as GeoConsentSessionRecord;
}

export function revokeGeoConsentSession(params: {
  actor: UserRecord;
  sessionId: string;
}): GeoConsentSessionRecord {
  const db = getDb();
  const session = db.prepare('SELECT * FROM geo_consent_sessions WHERE id = ?').get(params.sessionId) as
    | GeoConsentSessionRecord
    | undefined;
  if (!session) throw new Error('Consent session not found.');

  const access = canAccessTenantResource(params.actor, session);
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  const now = new Date().toISOString();
  db.prepare(`
    UPDATE geo_consent_sessions
    SET status = 'revoked', revoked_at = ?, revoked_by = ?
    WHERE id = ?
  `).run(now, params.actor.email, session.id);

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: session.organization_id,
    departmentId: session.department_id,
    action: 'GEO_CONSENT_SESSION_REVOKED',
    resourceType: 'geo_consent_session',
    resourceId: session.id,
  });

  return db.prepare('SELECT * FROM geo_consent_sessions WHERE id = ?').get(session.id) as GeoConsentSessionRecord;
}

function assertActiveGeoSession(actor: UserRecord, sessionId: string): GeoConsentSessionRecord {
  const db = getDb();
  const session = db.prepare('SELECT * FROM geo_consent_sessions WHERE id = ?').get(sessionId) as
    | GeoConsentSessionRecord
    | undefined;
  if (!session) throw new Error('Geospatial session not found.');

  const access = canAccessTenantResource(actor, session);
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  if (session.status === 'revoked') {
    throw new Error('Consent revoked: geospatial submission and ingestion are strictly blocked.');
  }
  if (session.status === 'expired' || new Date(session.expires_at).getTime() <= Date.now()) {
    db.prepare("UPDATE geo_consent_sessions SET status = 'expired' WHERE id = ?").run(session.id);
    throw new Error('Consent session has expired; renew consent before submitting or importing coordinates.');
  }
  return session;
}

export function ingestGeoLocation(params: {
  actor: UserRecord;
  sessionId: string;
  latitude: number;
  longitude: number;
  accuracyMeters?: number;
  altitudeMeters?: number | null;
  sourceProvenance: string;
  isSyntheticFixture?: boolean;
}): GeoLocationRecord {
  const db = getDb();
  const session = assertActiveGeoSession(params.actor, params.sessionId);

  if (
    typeof params.latitude !== 'number' ||
    Number.isNaN(params.latitude) ||
    params.latitude < -90 ||
    params.latitude > 90 ||
    typeof params.longitude !== 'number' ||
    Number.isNaN(params.longitude) ||
    params.longitude < -180 ||
    params.longitude > 180
  ) {
    throw new Error('Invalid WGS84 coordinates. Latitude must be [-90..90] and longitude [-180..180].');
  }

  const id = `geoloc-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO geo_location_records (
      id, session_id, organization_id, latitude, longitude, accuracy_meters,
      altitude_meters, source_provenance, is_synthetic_fixture, recorded_at, ingested_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    session.id,
    session.organization_id,
    params.latitude,
    params.longitude,
    Math.max(1, params.accuracyMeters ?? 10),
    params.altitudeMeters ?? null,
    params.sourceProvenance.trim() || 'browser_geolocation_api',
    params.isSyntheticFixture ? 1 : 0,
    now,
    now
  );

  return db.prepare('SELECT * FROM geo_location_records WHERE id = ?').get(id) as GeoLocationRecord;
}

export interface ParsedGeoWaypoint {
  label: string;
  latitude: number;
  longitude: number;
  altitudeMeters: number | null;
  timestamp: string;
}

function parseKmlXmlText(kmlText: string): {
  waypoints: ParsedGeoWaypoint[];
  polylines: Array<Array<{ latitude: number; longitude: number }>>;
} {
  const waypoints: ParsedGeoWaypoint[] = [];
  const polylines: Array<Array<{ latitude: number; longitude: number }>> = [];
  const placemarks = kmlText.match(/<Placemark[\s\S]*?<\/Placemark>/gi) || [kmlText];

  for (let i = 0; i < placemarks.length; i++) {
    const pm = placemarks[i];
    const nameMatch = pm.match(/<name>([\s\S]*?)<\/name>/i);
    const label = nameMatch ? nameMatch[1].replace(/<!\[CDATA\[|\]\]>/g, '').trim() : `Placemark ${i + 1}`;
    const tsMatch = pm.match(/<when>([\s\S]*?)<\/when>/i);
    const timestamp = tsMatch ? tsMatch[1].trim() : new Date().toISOString();

    const coordBlocks = [...pm.matchAll(/<coordinates>([\s\S]*?)<\/coordinates>/gi)];
    for (const match of coordBlocks) {
      const tuples = match[1].trim().split(/\s+/).filter(Boolean);
      const line: Array<{ latitude: number; longitude: number }> = [];
      for (const tuple of tuples) {
        const parts = tuple.split(',').map((v) => Number(v.trim()));
        if (parts.length >= 2 && Number.isFinite(parts[0]) && Number.isFinite(parts[1])) {
          const lng = parts[0];
          const lat = parts[1];
          const alt = parts.length >= 3 && Number.isFinite(parts[2]) ? parts[2] : null;
          if (lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180) {
            line.push({ latitude: lat, longitude: lng });
            waypoints.push({ label, latitude: lat, longitude: lng, altitudeMeters: alt, timestamp });
          }
        }
      }
      if (line.length > 1) {
        polylines.push(line);
      }
    }
  }
  return { waypoints, polylines };
}

function parseGeoJsonText(jsonText: string): {
  waypoints: ParsedGeoWaypoint[];
  polylines: Array<Array<{ latitude: number; longitude: number }>>;
} {
  const root = JSON.parse(jsonText) as Record<string, unknown>;
  const features: Array<Record<string, unknown>> =
    root.type === 'FeatureCollection' && Array.isArray(root.features)
      ? (root.features as Array<Record<string, unknown>>)
      : root.type === 'Feature'
        ? [root]
        : [{ type: 'Feature', properties: {}, geometry: root }];

  const waypoints: ParsedGeoWaypoint[] = [];
  const polylines: Array<Array<{ latitude: number; longitude: number }>> = [];

  for (let i = 0; i < features.length; i++) {
    const f = features[i];
    const props = (f.properties && typeof f.properties === 'object' ? f.properties : {}) as Record<string, unknown>;
    const label = String(props.name ?? props.label ?? props.title ?? `Feature ${i + 1}`);
    const timestamp = String(props.timestamp ?? props.time ?? new Date().toISOString());
    const geom = (f.geometry && typeof f.geometry === 'object' ? f.geometry : {}) as {
      type?: string;
      coordinates?: unknown;
    };
    const pushCoord = (coord: unknown) => {
      if (!Array.isArray(coord) || coord.length < 2) return null;
      const lng = Number(coord[0]);
      const lat = Number(coord[1]);
      const alt = coord.length >= 3 && Number.isFinite(Number(coord[2])) ? Number(coord[2]) : null;
      if (Number.isFinite(lat) && Number.isFinite(lng) && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180) {
        waypoints.push({ label, latitude: lat, longitude: lng, altitudeMeters: alt, timestamp });
        return { latitude: lat, longitude: lng };
      }
      return null;
    };

    if (geom.type === 'Point') {
      pushCoord(geom.coordinates);
    } else if (geom.type === 'MultiPoint' && Array.isArray(geom.coordinates)) {
      for (const c of geom.coordinates) pushCoord(c);
    } else if (geom.type === 'LineString' && Array.isArray(geom.coordinates)) {
      const pts = geom.coordinates.map(pushCoord).filter(Boolean) as Array<{ latitude: number; longitude: number }>;
      if (pts.length > 1) polylines.push(pts);
    } else if (geom.type === 'Polygon' && Array.isArray(geom.coordinates) && Array.isArray(geom.coordinates[0])) {
      const pts = (geom.coordinates[0] as unknown[]).map(pushCoord).filter(Boolean) as Array<{
        latitude: number;
        longitude: number;
      }>;
      if (pts.length > 1) polylines.push(pts);
    }
  }
  return { waypoints, polylines };
}

export async function importGeoArtifact(params: {
  actor: UserRecord;
  sessionId: string;
  filename: string;
  format?: 'auto' | 'geojson' | 'kml' | 'kmz' | 'csv';
  contentText?: string;
  base64Data?: string;
}) {
  const db = getDb();
  const session = assertActiveGeoSession(params.actor, params.sessionId);

  const lowerName = params.filename.toLowerCase();
  const fmt: 'geojson' | 'kml' | 'kmz' | 'csv' =
    params.format && params.format !== 'auto'
      ? params.format
      : lowerName.endsWith('.kmz') || Boolean(params.base64Data && !params.contentText)
        ? 'kmz'
        : lowerName.endsWith('.kml') || (params.contentText || '').includes('<kml')
          ? 'kml'
          : lowerName.endsWith('.json') || lowerName.endsWith('.geojson') || (params.contentText || '').trim().startsWith('{')
            ? 'geojson'
            : 'csv';

  let extractedText = params.contentText || '';
  if (fmt === 'kmz') {
    if (!params.base64Data) {
      throw new Error('KMZ import requires base64Data archive payload.');
    }
    const zip = await JSZip.loadAsync(Buffer.from(params.base64Data, 'base64'));
    const kmlFile = Object.values(zip.files).find((f) => !f.dir && f.name.toLowerCase().endsWith('.kml'));
    if (!kmlFile) {
      throw new Error('KMZ archive does not contain a valid .kml entry.');
    }
    extractedText = await kmlFile.async('string');
  }

  if (!extractedText.trim()) {
    throw new Error('Geospatial import file is empty.');
  }

  let parsed: {
    waypoints: ParsedGeoWaypoint[];
    polylines: Array<Array<{ latitude: number; longitude: number }>>;
  };

  if (fmt === 'geojson') {
    parsed = parseGeoJsonText(extractedText);
  } else if (fmt === 'kml' || fmt === 'kmz') {
    parsed = parseKmlXmlText(extractedText);
  } else {
    const lines = extractedText.trim().split(/\r?\n/).filter(Boolean);
    const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
    const latIdx = headers.findIndex((h) => h === 'latitude' || h === 'lat');
    const lngIdx = headers.findIndex((h) => h === 'longitude' || h === 'lng' || h === 'lon');
    const lblIdx = headers.findIndex((h) => h === 'label' || h === 'name');
    const tsIdx = headers.findIndex((h) => h === 'timestamp' || h === 'time');
    const waypoints: ParsedGeoWaypoint[] = [];
    for (let i = 1; i < Math.min(lines.length, 300); i++) {
      const cols = lines[i].split(',').map((c) => c.trim());
      const lat = latIdx >= 0 ? Number(cols[latIdx]) : Number(cols[0]);
      const lng = lngIdx >= 0 ? Number(cols[lngIdx]) : Number(cols[1]);
      if (Number.isFinite(lat) && Number.isFinite(lng) && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180) {
        waypoints.push({
          label: lblIdx >= 0 && cols[lblIdx] ? cols[lblIdx] : `Waypoint ${i}`,
          latitude: lat,
          longitude: lng,
          altitudeMeters: null,
          timestamp: tsIdx >= 0 && cols[tsIdx] ? cols[tsIdx] : new Date().toISOString(),
        });
      }
    }
    parsed = {
      waypoints,
      polylines: waypoints.length > 1 ? [waypoints.map((w) => ({ latitude: w.latitude, longitude: w.longitude }))] : [],
    };
  }

  if (parsed.waypoints.length === 0) {
    throw new Error(`No valid WGS84 coordinates extracted from ${fmt.toUpperCase()} artifact.`);
  }

  const now = new Date().toISOString();
  const insertedIds: string[] = [];
  const stmt = db.prepare(`
    INSERT INTO geo_location_records (
      id, session_id, organization_id, latitude, longitude, accuracy_meters,
      altitude_meters, source_provenance, is_synthetic_fixture, recorded_at, ingested_at
    ) VALUES (?, ?, ?, ?, ?, 10, ?, ?, 0, ?, ?)
  `);

  for (const w of parsed.waypoints.slice(0, 200)) {
    const id = `geoloc-${crypto.randomUUID().slice(0, 12)}`;
    stmt.run(
      id,
      session.id,
      session.organization_id,
      w.latitude,
      w.longitude,
      w.altitudeMeters,
      `offline_${fmt}:${params.filename}:${w.label}`,
      w.timestamp,
      now
    );
    insertedIds.push(id);
  }

  const sha256Hash = crypto.createHash('sha256').update(extractedText, 'utf8').digest('hex');
  if (session.case_id) {
    const evidId = `evid-${crypto.randomUUID().slice(0, 12)}`;
    db.prepare(`
      INSERT INTO investigation_evidence (
        id, organization_id, department_id, case_id, parent_evidence_id,
        source, collector, collected_at, original_filename, mime_type,
        file_size, sha256_hash, storage_location, content_text, metadata_json,
        verification_status, integrity_last_checked_at, integrity_status, created_at
      ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'sqlite:investigation_evidence', ?, ?, 'unverified', ?, 'valid', ?)
    `).run(
      evidId,
      session.organization_id,
      session.department_id,
      session.case_id,
      `offline_geo_import:${fmt}`,
      params.actor.email,
      now,
      params.filename,
      fmt === 'geojson' ? 'application/geo+json' : 'application/vnd.google-earth.kml+xml',
      Buffer.byteLength(extractedText, 'utf8'),
      sha256Hash,
      extractedText.slice(0, 200_000),
      JSON.stringify({ geoSessionId: session.id, waypointCount: insertedIds.length, format: fmt }),
      now,
      now
    );

    logEvidenceAccess({
      organizationId: session.organization_id,
      departmentId: session.department_id,
      caseId: session.case_id,
      evidenceId: evidId,
      evidenceKind: 'geo_record',
      actorEmail: params.actor.email,
      action: 'COLLECT',
      reason: `Imported offline ${fmt.toUpperCase()} geospatial artifact "${params.filename}" (${insertedIds.length} points, SHA-256 ${sha256Hash})`,
    });
  }

  writeAuditLog({
    userId: params.actor.id,
    userEmail: params.actor.email,
    organizationId: session.organization_id,
    departmentId: session.department_id,
    action: 'GEO_ARTIFACT_IMPORTED',
    resourceType: 'geo_consent_session',
    resourceId: session.id,
    details: { format: fmt, filename: params.filename, importedCount: insertedIds.length },
  });

  const analytics = computeSpatialAnalytics(parsed.waypoints);
  return {
    session,
    format: fmt,
    importedCount: insertedIds.length,
    polylines: parsed.polylines,
    analytics,
    sha256: sha256Hash,
  };
}

export function getGeoSessionLocations(params: {
  actor: UserRecord;
  sessionId: string;
}): {
  session: GeoConsentSessionRecord;
  locations: GeoLocationRecord[];
  analytics: ReturnType<typeof computeSpatialAnalytics>;
} {
  const db = getDb();
  const session = db.prepare('SELECT * FROM geo_consent_sessions WHERE id = ?').get(params.sessionId) as
    | GeoConsentSessionRecord
    | undefined;
  if (!session) throw new Error('Geospatial session not found.');

  const access = canAccessTenantResource(params.actor, session);
  if (!access.allowed) throw new Error(access.reason || 'Access denied.');

  if (session.status === 'revoked') {
    throw new Error('Consent revoked: access to historical coordinate stream is blocked.');
  }

  const locations = db
    .prepare('SELECT * FROM geo_location_records WHERE session_id = ? ORDER BY recorded_at ASC LIMIT 200')
    .all(session.id) as GeoLocationRecord[];

  logEvidenceAccess({
    organizationId: session.organization_id,
    departmentId: session.department_id,
    caseId: session.case_id,
    evidenceId: session.id,
    evidenceKind: 'geo_record',
    actorEmail: params.actor.email,
    action: 'VIEW',
    reason: `Viewed consented geospatial telemetry stream for ${session.subject_label}`,
  });

  return {
    session,
    locations,
    analytics: computeSpatialAnalytics(locations),
  };
}

export function listGeoWorkspaceData(actor: UserRecord) {
  const db = getDb();
  const orgId = actor.organization_id || 'org-default-enterprise';
  const sessions = (
    db
      .prepare('SELECT * FROM geo_consent_sessions WHERE organization_id = ? ORDER BY created_at DESC')
      .all(orgId) as GeoConsentSessionRecord[]
  ).filter((s) => canAccessTenantResource(actor, s).allowed);

  const activeSessionIds = sessions.filter((s) => s.status === 'active').map((s) => s.id);
  const recentLocations: GeoLocationRecord[] =
    activeSessionIds.length > 0
      ? (db
          .prepare(
            `SELECT * FROM geo_location_records
             WHERE organization_id = ?
               AND session_id IN (${activeSessionIds.map(() => '?').join(',')})
             ORDER BY recorded_at ASC LIMIT 200`
          )
          .all(orgId, ...activeSessionIds) as GeoLocationRecord[])
      : [];

  return {
    sessions,
    recentLocations,
    spatialAnalytics: computeSpatialAnalytics(recentLocations),
    policyNotice:
      'Silent background tracking is strictly disabled. Coordinates and KML/KMZ/GeoJSON imports are only accepted and visible while consent or legal authorization status is active.',
  };
}
