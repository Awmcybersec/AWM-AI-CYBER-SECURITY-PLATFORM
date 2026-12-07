'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  RadioTower,
  MapPin,
  ShieldBan,
  CheckCircle2,
  XCircle,
  Navigation,
  Ban,
  RefreshCw,
  KeyRound,
  Upload,
  ZoomIn,
  ZoomOut,
  Maximize2,
  Download,
  FileCode2,
} from 'lucide-react';
import { apiFetch } from '../awm-api';
import type {
  GeoConsentSessionRecord,
  GeoLocationRecord,
  ProviderIntegrationRecord,
  TelecomCaseRecord,
} from '@/lib/types';

interface CdrCorrespondent {
  party: string;
  count: number;
  totalDurationSec: number;
  firstSeen: string;
  lastSeen: string;
}

interface CdrCellSite {
  cellId: string;
  count: number;
  latitude: number | null;
  longitude: number | null;
}

interface CdrAnalysisResult {
  detectedFormat: 'csv' | 'json';
  totalRecords: number;
  totalDurationSec: number;
  correspondents: CdrCorrespondent[];
  cellSites: CdrCellSite[];
  timeline: Array<{
    timestamp: string;
    caller: string;
    callee: string;
    durationSec: number;
    cellId: string;
    direction: string;
  }>;
  sha256: string;
}

interface SpatialAnalytics {
  pointCount: number;
  totalDistanceMeters: number;
  boundingBox: {
    minLat: number;
    maxLat: number;
    minLng: number;
    maxLng: number;
  } | null;
  centroid: { latitude: number; longitude: number } | null;
}

interface TelecomWorkspaceData {
  providerConfigured: boolean;
  statusBanner: string;
  providers: ProviderIntegrationRecord[];
  cases: TelecomCaseRecord[];
  prohibitedCapabilities: string[];
}

interface GeoWorkspaceData {
  sessions: GeoConsentSessionRecord[];
  recentLocations: GeoLocationRecord[];
  spatialAnalytics?: SpatialAnalytics;
  policyNotice: string;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function formatDistance(meters: number): string {
  if (meters >= 1000) return `${(meters / 1000).toFixed(2)} km`;
  return `${Math.round(meters)} m`;
}

export default function TelecomGeoWorkspace() {
  const [tab, setTab] = useState<'telecom' | 'geo'>('telecom');
  const [telecom, setTelecom] = useState<TelecomWorkspaceData | null>(null);
  const [geo, setGeo] = useState<GeoWorkspaceData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [rotateBusy, setRotateBusy] = useState(false);

  // Telecom governed request form
  const [phoneOrImsi, setPhoneOrImsi] = useState('');
  const [carrierName, setCarrierName] = useState('');
  const [requestType, setRequestType] = useState<
    'subscriber_metadata_import' | 'official_data_request' | 'cell_site_record_import'
  >('official_data_request');
  const [legalRef, setLegalRef] = useState('');
  const [purpose, setPurpose] = useState('');
  const [isSynthetic, setIsSynthetic] = useState(false);

  // Offline CDR / Cell-Site Import form
  const [cdrCaseId, setCdrCaseId] = useState('');
  const [cdrPhone, setCdrPhone] = useState('');
  const [cdrCarrier, setCdrCarrier] = useState('');
  const [cdrLegalRef, setCdrLegalRef] = useState('');
  const [cdrPurpose, setCdrPurpose] = useState('');
  const [cdrFilename, setCdrFilename] = useState('cdr-export.csv');
  const [cdrRawContent, setCdrRawContent] = useState('');
  const [cdrBusy, setCdrBusy] = useState(false);
  const [cdrAnalysis, setCdrAnalysis] = useState<CdrAnalysisResult | null>(null);

  // Telecom connector config
  const [provName, setProvName] = useState('');
  const [provEndpoint, setProvEndpoint] = useState('');
  const [provSecret, setProvSecret] = useState('');

  // Geo form
  const [subjectLabel, setSubjectLabel] = useState('');
  const [consentBasis, setConsentBasis] = useState<'explicit_device_consent' | 'government_legal_authorization'>(
    'explicit_device_consent'
  );
  const [geoLegalRef, setGeoLegalRef] = useState('');
  const [geoCaseId, setGeoCaseId] = useState('');
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [lat, setLat] = useState('37.7749');
  const [lng, setLng] = useState('-122.4194');

  // Offline Geo KML/KMZ/GeoJSON/CSV import
  const [geoArtifactBusy, setGeoArtifactBusy] = useState(false);
  const [geoPolylines, setGeoPolylines] = useState<Array<Array<{ latitude: number; longitude: number }>>>([]);
  const [geoImportSha, setGeoImportSha] = useState<string | null>(null);

  // Interactive Offline Vector Map state
  const [mapZoom, setMapZoom] = useState(1);
  const [fitToData, setFitToData] = useState(true);
  const [panOffset, setPanOffset] = useState({ x: 0, y: 0 });
  const [hoveredPoint, setHoveredPoint] = useState<GeoLocationRecord | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [tRes, gRes] = await Promise.all([
        apiFetch<TelecomWorkspaceData>('/api/telecom'),
        apiFetch<GeoWorkspaceData>('/api/geo'),
      ]);
      setTelecom(tRes);
      setGeo(gRes);
      if (gRes.sessions.length && !selectedSessionId) {
        setSelectedSessionId(gRes.sessions[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Telecom & Geospatial workspace');
    }
  }, [selectedSessionId]);

  useEffect(() => {
    let active = true;
    Promise.all([apiFetch<TelecomWorkspaceData>('/api/telecom'), apiFetch<GeoWorkspaceData>('/api/geo')])
      .then(([tRes, gRes]) => {
        if (!active) return;
        setTelecom(tRes);
        setGeo(gRes);
        if (gRes.sessions.length) setSelectedSessionId(gRes.sessions[0].id);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load workspace');
      });
    return () => {
      active = false;
    };
  }, []);

  const submitTelecomCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/telecom', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_case',
          phoneOrImsi,
          carrierName,
          requestType,
          legalAuthReference: legalRef,
          purpose,
          isSyntheticFixture: isSynthetic,
          importedRecords: isSynthetic
            ? [{ carrier: carrierName, event: 'Synthetic test schema check', timestamp: new Date().toISOString() }]
            : [],
        }),
      });
      setPhoneOrImsi('');
      setPurpose('');
      setNotice('Authorized telecom governance record created.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Telecom request rejected');
    }
  };

  const handleCdrFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setCdrFilename(file.name);
    const content = await file.text();
    setCdrRawContent(content);
  };

  const submitOfflineCdr = async (e: React.FormEvent) => {
    e.preventDefault();
    setCdrBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ telecomCase: TelecomCaseRecord; analysis: CdrAnalysisResult }>('/api/telecom', {
        method: 'POST',
        body: JSON.stringify({
          action: 'import_cdr',
          caseId: cdrCaseId.trim() || null,
          phoneOrImsi: cdrPhone,
          carrierName: cdrCarrier,
          legalAuthReference: cdrLegalRef,
          purpose: cdrPurpose,
          filename: cdrFilename || 'cdr-export.csv',
          rawContent: cdrRawContent,
          format: 'auto',
        }),
      });
      setCdrAnalysis(res.analysis);
      setNotice(
        `Offline CDR parsed (${res.analysis.totalRecords} records, ${res.analysis.cellSites.length} cell towers, SHA-256 ${res.analysis.sha256.slice(0, 12)}...).`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Offline CDR import failed');
    } finally {
      setCdrBusy(false);
    }
  };

  const configureConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/telecom', {
        method: 'POST',
        body: JSON.stringify({
          action: 'configure_provider',
          name: provName,
          endpointUrl: provEndpoint,
          authScheme: 'bearer_token',
          apiCredential: provSecret,
        }),
      });
      setProvSecret('');
      setNotice('Telecom connector saved. Secret encrypted server-side with AES-256-GCM.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Connector configuration failed');
    }
  };

  const rotateSecrets = async () => {
    setRotateBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        rotation: { rotatedCount: number; skippedCount: number; activeVersion: number; failedIds: string[] };
      }>('/api/telecom', {
        method: 'POST',
        body: JSON.stringify({ action: 'rotate_secrets' }),
      });
      setNotice(
        `Credential rotation complete: ${res.rotation.rotatedCount} rotated to AES-256-GCM key v${res.rotation.activeVersion} (${res.rotation.skippedCount} skipped).`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Credential rotation failed');
    } finally {
      setRotateBusy(false);
    }
  };

  const decideTelecom = async (telecomCaseId: string, decision: 'approved' | 'rejected') => {
    setError(null);
    try {
      await apiFetch('/api/telecom', {
        method: 'POST',
        body: JSON.stringify({ action: 'decide_approval', telecomCaseId, decision }),
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval decision failed');
    }
  };

  const createConsentSession = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ session: GeoConsentSessionRecord }>('/api/geo', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_session',
          caseId: consentBasis === 'government_legal_authorization' ? geoCaseId || null : geoCaseId || null,
          subjectLabel,
          consentBasis,
          devicePermissionVerified: consentBasis === 'explicit_device_consent',
          legalAuthReference: consentBasis === 'government_legal_authorization' ? geoLegalRef : undefined,
        }),
      });
      setSelectedSessionId(res.session.id);
      setSubjectLabel('');
      setNotice(`Consent session created: ${res.session.consent_token}`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Consent session failed');
    }
  };

  const revokeSession = async (sessionId: string) => {
    setError(null);
    try {
      await apiFetch('/api/geo', {
        method: 'POST',
        body: JSON.stringify({ action: 'revoke_session', sessionId }),
      });
      setNotice('Consent immediately revoked. Further coordinate writes and reads are blocked.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed');
    }
  };

  const submitCoordinate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSessionId) return;
    setError(null);
    try {
      await apiFetch('/api/geo', {
        method: 'POST',
        body: JSON.stringify({
          action: 'ingest_location',
          sessionId: selectedSessionId,
          latitude: Number(lat),
          longitude: Number(lng),
          accuracyMeters: 12,
          sourceProvenance: 'browser_geolocation_api',
          isSyntheticFixture: false,
        }),
      });
      setNotice('Location coordinate ingested under active consent.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Coordinate submission blocked');
    }
  };

  const handleGeoArtifactUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!selectedSessionId) {
      setError('Select or create an active Consent Session before importing KML/KMZ/GeoJSON/CSV artifacts.');
      return;
    }
    setGeoArtifactBusy(true);
    setError(null);
    setNotice(null);
    try {
      const lower = file.name.toLowerCase();
      const payload: Record<string, unknown> = {
        action: 'import_artifact',
        sessionId: selectedSessionId,
        filename: file.name,
        format: 'auto',
      };
      if (lower.endsWith('.kmz')) {
        const buffer = await file.arrayBuffer();
        payload.base64Data = arrayBufferToBase64(buffer);
      } else {
        payload.contentText = await file.text();
      }

      const res = await apiFetch<{
        format: string;
        importedCount: number;
        polylines: Array<Array<{ latitude: number; longitude: number }>>;
        analytics: SpatialAnalytics;
        sha256: string;
      }>('/api/geo', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setGeoPolylines(res.polylines || []);
      setGeoImportSha(res.sha256);
      setNotice(
        `Imported ${res.importedCount} coordinates from ${res.format.toUpperCase()} (${file.name}) · Distance ${formatDistance(
          res.analytics.totalDistanceMeters
        )}.`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Geospatial artifact import failed');
    } finally {
      setGeoArtifactBusy(false);
      e.target.value = '';
    }
  };

  const captureBrowserGps = () => {
    if (!navigator.geolocation) {
      setError('Browser geolocation API unavailable.');
      return;
    }
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        setLat(String(pos.coords.latitude.toFixed(6)));
        setLng(String(pos.coords.longitude.toFixed(6)));
      },
      (err) => setError(`Device GPS permission declined or unavailable: ${err.message}`)
    );
  };

  const activePoints = useMemo(() => (geo?.recentLocations || []).slice(0, 200), [geo]);

  // Compute SVG projection (either fitted to active data bounds or global WGS84)
  const mapBounds = useMemo(() => {
    if (!fitToData || activePoints.length === 0) {
      return { minLat: -75, maxLat: 75, minLng: -180, maxLng: 180 };
    }
    const lats = activePoints.map((p) => p.latitude);
    const lngs = activePoints.map((p) => p.longitude);
    const rawMinLat = Math.min(...lats);
    const rawMaxLat = Math.max(...lats);
    const rawMinLng = Math.min(...lngs);
    const rawMaxLng = Math.max(...lngs);
    const latPad = Math.max(0.02, (rawMaxLat - rawMinLat) * 0.2);
    const lngPad = Math.max(0.02, (rawMaxLng - rawMinLng) * 0.2);
    return {
      minLat: Math.max(-89, rawMinLat - latPad),
      maxLat: Math.min(89, rawMaxLat + latPad),
      minLng: Math.max(-180, rawMinLng - lngPad),
      maxLng: Math.min(180, rawMaxLng + lngPad),
    };
  }, [activePoints, fitToData]);

  const projectCoord = useCallback(
    (latitude: number, longitude: number) => {
      const w = 640;
      const h = 300;
      const lngSpan = Math.max(0.0001, mapBounds.maxLng - mapBounds.minLng);
      const latSpan = Math.max(0.0001, mapBounds.maxLat - mapBounds.minLat);
      const baseX = ((longitude - mapBounds.minLng) / lngSpan) * w;
      const baseY = ((mapBounds.maxLat - latitude) / latSpan) * h;
      const cx = w / 2;
      const cy = h / 2;
      return {
        x: (baseX - cx) * mapZoom + cx + panOffset.x,
        y: (baseY - cy) * mapZoom + cy + panOffset.y,
      };
    },
    [mapBounds, mapZoom, panOffset]
  );

  const exportGeoReport = () => {
    if (!geo) return;
    const lines = [
      '# AWM Geospatial Telemetry Report (Offline WGS84)',
      `Generated At: ${new Date().toISOString()}`,
      `Active Consented Points: ${activePoints.length}`,
      geo.spatialAnalytics
        ? `Total Haversine Distance: ${formatDistance(geo.spatialAnalytics.totalDistanceMeters)}`
        : '',
      geo.spatialAnalytics?.centroid
        ? `Centroid: ${geo.spatialAnalytics.centroid.latitude.toFixed(6)}, ${geo.spatialAnalytics.centroid.longitude.toFixed(6)}`
        : '',
      geoImportSha ? `Last Artifact SHA-256: ${geoImportSha}` : '',
      '',
      '## Coordinates',
      ...activePoints.map(
        (p) =>
          `- ${p.recorded_at} | (${p.latitude.toFixed(6)}, ${p.longitude.toFixed(6)}) | Source: ${p.source_provenance}`
      ),
    ].filter(Boolean);
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `awm-geo-report-${Date.now()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-white">
            Telecom Governance &amp; Offline-Capable Geospatial Operations
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Offline CDR/cell-site parsing, KML/KMZ/GeoJSON vector mapping, supervisor approval gates, explicit device consent sessions, and instant revocation enforcement.
          </p>
        </div>
        <button
          onClick={loadAll}
          className="px-3 py-1.5 bg-[#111a2e] border border-slate-700 rounded text-xs text-slate-200 flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        <button
          onClick={() => setTab('telecom')}
          className={`px-3.5 py-2 rounded-md text-xs font-medium flex items-center gap-2 border whitespace-nowrap ${
            tab === 'telecom'
              ? 'bg-sky-600/20 text-sky-300 border-sky-500/40'
              : 'bg-[#0c1322] text-slate-400 border-slate-800'
          }`}
        >
          <RadioTower className="w-3.5 h-3.5" />
          <span>Telecom &amp; Offline CDR Analysis</span>
        </button>
        <button
          onClick={() => setTab('geo')}
          className={`px-3.5 py-2 rounded-md text-xs font-medium flex items-center gap-2 border whitespace-nowrap ${
            tab === 'geo'
              ? 'bg-sky-600/20 text-sky-300 border-sky-500/40'
              : 'bg-[#0c1322] text-slate-400 border-slate-800'
          }`}
        >
          <MapPin className="w-3.5 h-3.5" />
          <span>Offline WGS84 Map &amp; Consent Geospatial</span>
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded-md bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
      )}
      {notice && (
        <div className="p-3.5 rounded-md bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      {tab === 'telecom' && telecom && (
        <div className="space-y-5">
          <div className="p-4 rounded-lg bg-amber-950/30 border border-amber-500/40 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-2.5 font-mono">
              <ShieldBan className="w-4 h-4 text-amber-400 shrink-0" />
              <span>{telecom.statusBanner}</span>
            </div>
            <span className="text-[11px] font-mono text-emerald-300 border border-emerald-500/30 bg-emerald-950/40 px-2.5 py-1 rounded">
              OFFLINE CDR ANALYSIS: OPERATIONAL (NO EXTERNAL CONNECTOR REQUIRED)
            </span>
          </div>

          {/* Offline CDR & Cell-Site Analyzer */}
          <form onSubmit={submitOfflineCdr} className="bg-[#0c1322] border border-sky-500/30 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Offline CDR &amp; Cell-Site Evidence Analyzer (CSV / JSON)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Parses authorized Call Detail Records locally, computes SHA-256 evidence hashes, correspondent frequency, call duration totals, and cell-site timelines.
                </p>
              </div>
              <label className="cursor-pointer px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded text-xs text-sky-300 inline-flex items-center gap-1.5">
                <Upload className="w-3.5 h-3.5" />
                <span>Load CSV / JSON File</span>
                <input type="file" accept=".csv,.json,.txt" onChange={handleCdrFileChange} className="hidden" />
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <input
                type="text"
                required
                value={cdrPhone}
                onChange={(e) => setCdrPhone(e.target.value)}
                placeholder="Subject Phone / IMSI (e.g. +1-555-0100)"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
              <input
                type="text"
                required
                value={cdrCarrier}
                onChange={(e) => setCdrCarrier(e.target.value)}
                placeholder="Issuing Carrier (e.g. Carrier Export)"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
              <input
                type="text"
                required
                value={cdrLegalRef}
                onChange={(e) => setCdrLegalRef(e.target.value)}
                placeholder="Legal Authorization Ref (e.g. SUBPOENA-2026-44)"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
              />
              <input
                type="text"
                required
                value={cdrPurpose}
                onChange={(e) => setCdrPurpose(e.target.value)}
                placeholder="Authorized Investigative Purpose"
                className="md:col-span-2 px-3 py-2 bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
              <input
                type="text"
                value={cdrCaseId}
                onChange={(e) => setCdrCaseId(e.target.value)}
                placeholder="Case ID (Optional — links timeline & evidence)"
                className="px-3 py-2 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
              />
            </div>

            <div>
              <label className="block text-[11px] text-slate-400 mb-1">
                CDR Payload ({cdrFilename}) — CSV headers supported: timestamp, caller, callee, duration, cell_id, lat, lng, direction
              </label>
              <textarea
                required
                rows={4}
                value={cdrRawContent}
                onChange={(e) => setCdrRawContent(e.target.value)}
                placeholder="timestamp,caller,callee,duration_sec,cell_id,latitude,longitude,direction&#10;2026-04-01T10:15:00Z,+1-555-0100,+1-555-0199,145,CELL-401,37.7749,-122.4194,outgoing"
                className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>

            <button
              type="submit"
              disabled={cdrBusy}
              className="px-4 py-2 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-xs font-medium rounded"
            >
              {cdrBusy ? 'Analyzing CDR Offline...' : 'Parse & Persist Offline CDR Evidence'}
            </button>

            {cdrAnalysis && (
              <div className="pt-4 border-t border-slate-800 space-y-3 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="p-3 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-[11px] text-slate-400">Records Parsed</div>
                    <div className="text-base font-semibold text-white">{cdrAnalysis.totalRecords}</div>
                  </div>
                  <div className="p-3 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-[11px] text-slate-400">Total Duration</div>
                    <div className="text-base font-semibold text-white">{cdrAnalysis.totalDurationSec}s</div>
                  </div>
                  <div className="p-3 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-[11px] text-slate-400">Unique Correspondents</div>
                    <div className="text-base font-semibold text-white">{cdrAnalysis.correspondents.length}</div>
                  </div>
                  <div className="p-3 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-[11px] text-slate-400">Cell Towers Seen</div>
                    <div className="text-base font-semibold text-white">{cdrAnalysis.cellSites.length}</div>
                  </div>
                </div>
                <div className="font-mono text-[11px] text-emerald-300">SHA-256 Digest: {cdrAnalysis.sha256}</div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1.5">
                    <div className="font-semibold text-slate-200">Top Correspondents</div>
                    {cdrAnalysis.correspondents.slice(0, 6).map((c) => (
                      <div key={c.party} className="flex justify-between font-mono text-[11px] text-slate-300">
                        <span>{c.party}</span>
                        <span>
                          {c.count} calls · {c.totalDurationSec}s
                        </span>
                      </div>
                    ))}
                  </div>
                  <div className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1.5">
                    <div className="font-semibold text-slate-200">Cell-Site Hits</div>
                    {cdrAnalysis.cellSites.slice(0, 6).map((cs) => (
                      <div key={cs.cellId} className="flex justify-between font-mono text-[11px] text-slate-300">
                        <span>{cs.cellId}</span>
                        <span>
                          {cs.count} hits
                          {cs.latitude !== null && cs.longitude !== null
                            ? ` (${cs.latitude.toFixed(3)}, ${cs.longitude.toFixed(3)})`
                            : ''}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </form>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <form
              onSubmit={submitTelecomCase}
              className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-lg p-5 space-y-3"
            >
              <h2 className="text-sm font-semibold text-white">Authorized Carrier Data Request / Import</h2>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Phone / IMSI Reference</label>
                  <input
                    type="text"
                    required
                    value={phoneOrImsi}
                    onChange={(e) => setPhoneOrImsi(e.target.value)}
                    placeholder="+1-555-0199"
                    className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Carrier Name</label>
                  <input
                    type="text"
                    required
                    value={carrierName}
                    onChange={(e) => setCarrierName(e.target.value)}
                    placeholder="Authorized Carrier Portal"
                    className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Workflow Type</label>
                <select
                  value={requestType}
                  onChange={(e) => setRequestType(e.target.value as typeof requestType)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                >
                  <option value="official_data_request">Official Carrier Data Request (Gated)</option>
                  <option value="subscriber_metadata_import">Authorized Subscriber Metadata Import</option>
                  <option value="cell_site_record_import">Authorized Cell-Site Record Import</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Legal Authorization Reference (Required)</label>
                <input
                  type="text"
                  required
                  value={legalRef}
                  onChange={(e) => setLegalRef(e.target.value)}
                  placeholder="WARRANT-2026-8821"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Investigative Purpose</label>
                <input
                  type="text"
                  required
                  value={purpose}
                  onChange={(e) => setPurpose(e.target.value)}
                  placeholder="Authorized fraud subscriber verification"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input type="checkbox" checked={isSynthetic} onChange={(e) => setIsSynthetic(e.target.checked)} />
                <span>Label as Synthetic Test Fixture (Schema Verification Only)</span>
              </label>
              <button
                type="submit"
                className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded"
              >
                Submit Telecom Governance Record
              </button>
            </form>

            <form
              onSubmit={configureConnector}
              className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-lg p-5 space-y-3"
            >
              <h2 className="text-sm font-semibold text-white">
                External Telecom Provider Connector (Optional Gateway)
              </h2>
              <p className="text-xs text-slate-400">
                Credentials are encrypted at rest with AES-256-GCM and never returned in plaintext API responses.
              </p>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Provider Name</label>
                <input
                  type="text"
                  required
                  value={provName}
                  onChange={(e) => setProvName(e.target.value)}
                  placeholder="National Carrier Compliance Gateway"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">HTTPS Gateway Endpoint</label>
                <input
                  type="url"
                  required
                  value={provEndpoint}
                  onChange={(e) => setProvEndpoint(e.target.value)}
                  placeholder="https://carrier-compliance.example.gov/api/v1"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Bearer Token / API Secret</label>
                <input
                  type="password"
                  value={provSecret}
                  onChange={(e) => setProvSecret(e.target.value)}
                  placeholder="Encrypted server-side"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="submit"
                  className="flex-1 py-2 px-4 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-white text-xs font-medium rounded"
                >
                  Save Encrypted Telecom Connector
                </button>
                <button
                  type="button"
                  disabled={rotateBusy}
                  onClick={rotateSecrets}
                  className="py-2 px-3 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-sky-300 text-xs font-medium rounded flex items-center gap-1.5"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>{rotateBusy ? 'Rotating...' : 'Rotate Credentials'}</span>
                </button>
              </div>

              <div className="pt-2 border-t border-slate-800">
                <div className="text-[11px] font-medium text-rose-300 mb-1">Permanently Disabled Capabilities:</div>
                <ul className="list-disc pl-4 text-[11px] text-slate-400 space-y-0.5">
                  {telecom.prohibitedCapabilities.map((cap, idx) => (
                    <li key={idx}>{cap}</li>
                  ))}
                </ul>
              </div>
            </form>
          </div>

          <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Telecom Requests &amp; Supervisor Approvals ({telecom.cases.length})
            </h3>
            {telecom.cases.map((tc) => (
              <div
                key={tc.id}
                className="p-3.5 bg-[#070b14] border border-slate-800 rounded text-xs flex flex-wrap items-center justify-between gap-3"
              >
                <div>
                  <div className="font-mono text-sky-400">
                    {tc.phone_number_or_imsi} · {tc.carrier_name} ({tc.request_type})
                  </div>
                  <div className="text-slate-300 mt-0.5">
                    Legal Ref: {tc.legal_auth_reference} · Status:{' '}
                    <span className="font-semibold">{tc.approval_status}</span>
                    {tc.is_synthetic_fixture ? ' · [SYNTHETIC FIXTURE]' : ''}
                  </div>
                  <div className="text-[11px] text-amber-300 mt-1">{tc.status_banner}</div>
                </div>
                {tc.approval_status === 'pending_supervisor_approval' && (
                  <div className="flex gap-2">
                    <button
                      onClick={() => decideTelecom(tc.id, 'approved')}
                      className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded flex items-center gap-1"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                    </button>
                    <button
                      onClick={() => decideTelecom(tc.id, 'rejected')}
                      className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded flex items-center gap-1"
                    >
                      <XCircle className="w-3.5 h-3.5" /> Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'geo' && geo && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-4">
            <form
              onSubmit={createConsentSession}
              className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-5 space-y-3"
            >
              <h2 className="text-sm font-semibold text-white">Create Consent-Gated Geospatial Session</h2>
              <p className="text-xs text-slate-400">{geo.policyNotice}</p>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Device / Subject Label</label>
                <input
                  type="text"
                  required
                  value={subjectLabel}
                  onChange={(e) => setSubjectLabel(e.target.value)}
                  placeholder="Field Response Asset 04"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Consent Basis</label>
                <select
                  value={consentBasis}
                  onChange={(e) => setConsentBasis(e.target.value as typeof consentBasis)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                >
                  <option value="explicit_device_consent">Explicit Device Consent</option>
                  <option value="government_legal_authorization">Government Legal Authorization</option>
                </select>
              </div>
              {consentBasis === 'government_legal_authorization' && (
                <div className="grid grid-cols-2 gap-2.5">
                  <input
                    type="text"
                    required
                    value={geoCaseId}
                    onChange={(e) => setGeoCaseId(e.target.value)}
                    placeholder="Case ID"
                    className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="text"
                    required
                    value={geoLegalRef}
                    onChange={(e) => setGeoLegalRef(e.target.value)}
                    placeholder="Legal Auth Ref"
                    className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
              )}
              <button
                type="submit"
                className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded"
              >
                Start Consented Session
              </button>
            </form>

            <form
              onSubmit={submitCoordinate}
              className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-5 space-y-3"
            >
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Submit Coordinate or Offline Geo Artifact</h2>
                <button
                  type="button"
                  onClick={captureBrowserGps}
                  className="text-xs text-sky-400 hover:text-sky-300 flex items-center gap-1"
                >
                  <Navigation className="w-3.5 h-3.5" /> Read Device GPS
                </button>
              </div>
              <select
                value={selectedSessionId}
                onChange={(e) => setSelectedSessionId(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
              >
                <option value="">Select Active Consent Session...</option>
                {geo.sessions.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.subject_label} ({s.status})
                  </option>
                ))}
              </select>
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  type="text"
                  value={lat}
                  onChange={(e) => setLat(e.target.value)}
                  className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
                />
                <input
                  type="text"
                  value={lng}
                  onChange={(e) => setLng(e.target.value)}
                  className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
                />
              </div>
              <button
                type="submit"
                className="w-full py-2 px-4 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium rounded"
              >
                Record Consented Coordinate
              </button>

              <div className="pt-3 border-t border-slate-800 space-y-2">
                <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                  <FileCode2 className="w-3.5 h-3.5 text-sky-400" />
                  <span>Import Offline KML, KMZ, GeoJSON, or CSV Track</span>
                </div>
                <label className="w-full cursor-pointer py-2 px-3 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 rounded text-xs text-sky-300 flex items-center justify-center gap-2">
                  <Upload className="w-3.5 h-3.5" />
                  <span>{geoArtifactBusy ? 'Parsing Geospatial Artifact...' : 'Upload .kml / .kmz / .geojson / .csv'}</span>
                  <input
                    type="file"
                    accept=".kml,.kmz,.geojson,.json,.csv"
                    disabled={geoArtifactBusy}
                    onChange={handleGeoArtifactUpload}
                    className="hidden"
                  />
                </label>
              </div>
            </form>
          </div>

          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">Interactive Offline WGS84 Vector Map</h3>
                <div className="text-[11px] font-mono text-slate-400">
                  Mode: Local Offline SVG Vector Projection (Zero External Map Tiles Required)
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <button
                  type="button"
                  onClick={() => setMapZoom((z) => Math.min(8, Number((z * 1.35).toFixed(2))))}
                  className="p-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-300 hover:text-white"
                  title="Zoom In"
                >
                  <ZoomIn className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setMapZoom((z) => Math.max(0.5, Number((z / 1.35).toFixed(2))))}
                  className="p-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-300 hover:text-white"
                  title="Zoom Out"
                >
                  <ZoomOut className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMapZoom(1);
                    setPanOffset({ x: 0, y: 0 });
                    setFitToData((v) => !v);
                  }}
                  className="px-2.5 py-1 bg-[#070b14] border border-slate-700 rounded text-slate-300 hover:text-white inline-flex items-center gap-1"
                >
                  <Maximize2 className="w-3 h-3" />
                  <span>{fitToData ? 'Global View' : 'Fit Data'}</span>
                </button>
                <button
                  type="button"
                  onClick={exportGeoReport}
                  className="px-2.5 py-1 bg-sky-600/20 border border-sky-500/40 rounded text-sky-300 hover:bg-sky-600/30 inline-flex items-center gap-1"
                >
                  <Download className="w-3 h-3" />
                  <span>Export MD</span>
                </button>
              </div>
            </div>

            {/* Spatial Analytics Row */}
            {geo.spatialAnalytics && (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                  <div className="text-[10px] text-slate-400">Active Points</div>
                  <div className="font-semibold text-white">{geo.spatialAnalytics.pointCount}</div>
                </div>
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                  <div className="text-[10px] text-slate-400">Haversine Path</div>
                  <div className="font-semibold text-white">
                    {formatDistance(geo.spatialAnalytics.totalDistanceMeters)}
                  </div>
                </div>
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                  <div className="text-[10px] text-slate-400">Centroid</div>
                  <div className="font-mono text-[11px] text-sky-300">
                    {geo.spatialAnalytics.centroid
                      ? `${geo.spatialAnalytics.centroid.latitude.toFixed(3)}, ${geo.spatialAnalytics.centroid.longitude.toFixed(3)}`
                      : 'N/A'}
                  </div>
                </div>
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                  <div className="text-[10px] text-slate-400">Zoom / Bounds</div>
                  <div className="font-mono text-[11px] text-slate-300">
                    {mapZoom}x · {fitToData ? 'Auto-Fit' : 'World'}
                  </div>
                </div>
              </div>
            )}

            <div className="bg-[#050912] border border-slate-800 rounded-md p-2.5 space-y-2">
              <svg viewBox="0 0 640 300" className="w-full h-64 bg-[#03060c] rounded border border-slate-800/80">
                {/* WGS84 Graticule */}
                {[0.25, 0.5, 0.75].map((f) => (
                  <g key={f}>
                    <line x1={0} y1={300 * f} x2={640} y2={300 * f} stroke="#111d33" strokeWidth="1" />
                    <line x1={640 * f} y1={0} x2={640 * f} y2={300} stroke="#111d33" strokeWidth="1" />
                  </g>
                ))}
                {/* Connected Track Route for Active Points */}
                {activePoints.length > 1 && (
                  <polyline
                    fill="none"
                    stroke="#0284c7"
                    strokeWidth="2"
                    strokeDasharray="4 3"
                    points={activePoints
                      .map((pt) => {
                        const p = projectCoord(pt.latitude, pt.longitude);
                        return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
                      })
                      .join(' ')}
                  />
                )}
                {/* Explicit KML/GeoJSON Polylines */}
                {geoPolylines.map((line, idx) => (
                  <polyline
                    key={idx}
                    fill="none"
                    stroke="#34d399"
                    strokeWidth="2"
                    points={line
                      .map((pt) => {
                        const p = projectCoord(pt.latitude, pt.longitude);
                        return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
                      })
                      .join(' ')}
                  />
                ))}
                {/* Waypoints */}
                {activePoints.map((pt, idx) => {
                  const { x, y } = projectCoord(pt.latitude, pt.longitude);
                  const isHovered = hoveredPoint?.id === pt.id;
                  return (
                    <g
                      key={pt.id}
                      onMouseEnter={() => setHoveredPoint(pt)}
                      onClick={() => setHoveredPoint(pt)}
                      className="cursor-pointer"
                    >
                      <circle
                        cx={x}
                        cy={y}
                        r={isHovered ? 6 : 4}
                        fill={idx === activePoints.length - 1 ? '#34d399' : '#38bdf8'}
                        stroke="#070b14"
                        strokeWidth="1.5"
                      />
                    </g>
                  );
                })}
              </svg>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                <span>
                  {hoveredPoint
                    ? `Waypoint: (${hoveredPoint.latitude.toFixed(5)}, ${hoveredPoint.longitude.toFixed(5)}) · ${hoveredPoint.source_provenance} · ${hoveredPoint.recorded_at}`
                    : `Bounds: Lat [${mapBounds.minLat.toFixed(2)}..${mapBounds.maxLat.toFixed(2)}], Lng [${mapBounds.minLng.toFixed(2)}..${mapBounds.maxLng.toFixed(2)}] — hover or click any waypoint`}
                </span>
                <div className="flex gap-1">
                  <button
                    type="button"
                    onClick={() => setPanOffset((p) => ({ ...p, x: p.x + 30 }))}
                    className="px-1.5 py-0.5 bg-[#0c1322] border border-slate-800 rounded"
                  >
                    Left
                  </button>
                  <button
                    type="button"
                    onClick={() => setPanOffset((p) => ({ ...p, x: p.x - 30 }))}
                    className="px-1.5 py-0.5 bg-[#0c1322] border border-slate-800 rounded"
                  >
                    Right
                  </button>
                  <button
                    type="button"
                    onClick={() => setPanOffset((p) => ({ ...p, y: p.y + 20 }))}
                    className="px-1.5 py-0.5 bg-[#0c1322] border border-slate-800 rounded"
                  >
                    Up
                  </button>
                  <button
                    type="button"
                    onClick={() => setPanOffset((p) => ({ ...p, y: p.y - 20 }))}
                    className="px-1.5 py-0.5 bg-[#0c1322] border border-slate-800 rounded"
                  >
                    Down
                  </button>
                </div>
              </div>
            </div>

            <div className="space-y-2">
              {geo.sessions.map((s) => (
                <div
                  key={s.id}
                  className="p-3 bg-[#070b14] border border-slate-800 rounded text-xs flex items-center justify-between gap-2"
                >
                  <div>
                    <div className="font-medium text-white">{s.subject_label}</div>
                    <div className="font-mono text-[11px] text-slate-400">
                      Basis: {s.consent_basis} · Status:{' '}
                      <span className={s.status === 'active' ? 'text-emerald-400' : 'text-rose-400'}>{s.status}</span>
                    </div>
                  </div>
                  {s.status === 'active' && (
                    <button
                      onClick={() => revokeSession(s.id)}
                      className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded flex items-center gap-1"
                    >
                      <Ban className="w-3.5 h-3.5" /> Revoke Consent
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
