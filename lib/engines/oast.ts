import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { redactSensitiveData, redactSensitiveText, redactSensitiveUrl } from '@/lib/security/redaction';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  registerScanAbortController,
  recordEvidence,
  updateEngineHealth,
  unregisterScanAbortController,
} from '@/lib/platform/jobs';

export function createOastToken(params: {
  label: string;
  scanId?: string | null;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  createdBy: string;
}): { token: string; httpCallbackPath: string; createdAt: string } {
  const db = getDb();
  const token = `awm-${crypto.randomBytes(6).toString('hex')}`;
  const now = new Date().toISOString();
  const organizationId = params.organizationId || 'org-default-enterprise';

  db.prepare(`
    INSERT INTO oast_tokens (token, scan_id, asset_id, organization_id, department_id, label, created_by, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    token,
    params.scanId ?? null,
    params.assetId ?? null,
    organizationId,
    params.departmentId ?? null,
    params.label,
    params.createdBy,
    now
  );

  return {
    token,
    httpCallbackPath: `/api/oast/cb/${token}`,
    createdAt: now,
  };
}

export function recordOastCallback(params: {
  token: string;
  protocol: 'http' | 'dns';
  sourceIp: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
}): { recorded: boolean; callbackId?: string } {
  const db = getDb();
  const tokenRow = db
    .prepare('SELECT token, scan_id, asset_id, organization_id, department_id FROM oast_tokens WHERE token = ?')
    .get(params.token) as
    | {
        token: string;
        scan_id: string | null;
        asset_id: string | null;
        organization_id?: string | null;
        department_id?: string | null;
      }
    | undefined;

  if (!tokenRow) return { recorded: false };

  const callbackId = crypto.randomUUID();
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO oast_callbacks (
      id, token, protocol, scan_id, asset_id, organization_id, department_id, source_ip, method, path, headers_json, body, recorded_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    callbackId,
    params.token,
    params.protocol,
    tokenRow.scan_id,
    tokenRow.asset_id,
    tokenRow.organization_id || 'org-default-enterprise',
    tokenRow.department_id ?? null,
    params.sourceIp,
    params.method,
    redactSensitiveUrl(params.path, { includePersonalData: true }),
    JSON.stringify(redactSensitiveData(params.headers, { includePersonalData: true })),
    redactSensitiveText(params.body, { includePersonalData: true }).slice(0, 8192),
    now
  );

  return { recorded: true, callbackId };
}

export async function runOastSelfTest(params: {
  baseOrigin: string;
  startedBy: string;
  organizationId?: string | null;
  departmentId?: string | null;
}) {
  const organizationId = params.organizationId || 'org-default-enterprise';
  const departmentId = params.departmentId ?? null;
  const scanId = createScanJob({
    engineId: 'oast',
    engineName: 'AWM OAST Engine (Callback Self-Test)',
    mode: 'active',
    targetSummary: `${params.baseOrigin}/api/oast/cb/[token]`,
    config: { protocol: 'http' },
    organizationId,
    departmentId,
    startedBy: params.startedBy,
  });

  const issued = createOastToken({
    label: 'OAST HTTP Callback Verification',
    scanId,
    organizationId,
    departmentId,
    createdBy: params.startedBy,
  });

  const callbackUrl = `${params.baseOrigin}${issued.httpCallbackPath}`;
  const controller = registerScanAbortController(scanId);
  let interactions: unknown[] = [];
  try {
    const res = await fetch(callbackUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-AWM-OAST-Test': 'self-verify' },
      body: JSON.stringify({ probe: 'awm-oast-verification', timestamp: new Date().toISOString() }),
      signal: controller.signal,
    });

    const db = getDb();
    interactions = db
      .prepare('SELECT * FROM oast_callbacks WHERE token = ? AND organization_id = ? ORDER BY recorded_at DESC')
      .all(issued.token, organizationId);

    recordEvidence({
      scanId,
      engineId: 'oast',
      organizationId,
      departmentId,
      evidenceType: 'oast_callback_verification',
      title: `OAST HTTP Callback Self-Test (${interactions.length} recorded)`,
      content: { token: issued.token, callbackUrl, httpStatus: res.status, interactions },
      rawExcerpt: `Issued ${issued.token} -> POST ${callbackUrl} returned ${res.status}, recorded ${interactions.length} correlated interaction(s).`,
    });

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'oast',
      status: interactions.length > 0 ? 'OPERATIONAL' : 'DEGRADED',
      lastTestStatus: `HTTP callback verified (${interactions.length} correlated interaction)`,
    });
  } catch (error) {
    failScanJob(scanId, error instanceof Error ? error.message : 'OAST callback self-test failed');
    throw error;
  } finally {
    unregisterScanAbortController(scanId);
  }

  return { scanId, token: issued.token, callbackUrl, verified: interactions.length > 0, interactions };
}
