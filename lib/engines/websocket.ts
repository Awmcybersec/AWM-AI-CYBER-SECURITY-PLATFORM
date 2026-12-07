import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  unregisterScanAbortController,
  updateEngineHealth,
} from '@/lib/platform/jobs';
import { validateExecutionScope, validateResolvedAddressSafety } from '@/lib/security/scope';

interface HandshakeAttemptResult {
  connected: boolean;
  statusCode: number | null;
  headers: Record<string, string>;
  acceptValid: boolean;
  error?: string;
}

function attemptWsUpgrade(
  targetUrl: string,
  customHeaders: Record<string, string>,
  signal?: AbortSignal
): Promise<HandshakeAttemptResult> {
  return new Promise((resolve) => {
    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      resolve({ connected: false, statusCode: null, headers: {}, acceptValid: false, error: 'Invalid WebSocket URL' });
      return;
    }

    const isTls = parsed.protocol === 'wss:' || parsed.protocol === 'https:';
    const port = parsed.port ? parseInt(parsed.port, 10) : isTls ? 443 : 80;
    const key = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto
      .createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');

    const client = isTls ? https : http;
    const req = client.request({
      hostname: parsed.hostname,
      port,
      path: `${parsed.pathname}${parsed.search}`,
      method: 'GET',
      timeout: 4000,
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': key,
        ...customHeaders,
      },
    });

    let settled = false;
    const done = (res: HandshakeAttemptResult) => {
      if (settled) return;
      settled = true;
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve(res);
    };
    const onAbort = () => {
      req.destroy();
      done({ connected: false, statusCode: null, headers: {}, acceptValid: false, error: 'Cancelled' });
    };
    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }

    req.on('upgrade', (res, socket) => {
      const hdrs: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        hdrs[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v || '');
      }
      const acceptValid = hdrs['sec-websocket-accept'] === expectedAccept;
      socket.destroy();
      done({
        connected: true,
        statusCode: res.statusCode || 101,
        headers: hdrs,
        acceptValid,
      });
    });

    req.on('response', (res) => {
      const hdrs: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        hdrs[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v || '');
      }
      res.resume();
      done({
        connected: false,
        statusCode: res.statusCode || null,
        headers: hdrs,
        acceptValid: false,
      });
    });

    req.on('timeout', () => {
      req.destroy();
      done({ connected: false, statusCode: null, headers: {}, acceptValid: false, error: 'Handshake timeout' });
    });

    req.on('error', (err) => {
      done({ connected: false, statusCode: null, headers: {}, acceptValid: false, error: err.message });
    });

    req.end();
  });
}

export async function runWebSocketSecurityAssessment(params: {
  wsUrl: string;
  authHeader?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  baselineHandshake: HandshakeAttemptResult;
  untrustedOriginHandshake: HandshakeAttemptResult;
  unauthenticatedHandshake: HandshakeAttemptResult;
  cswshVulnerable: boolean;
}> {
  if (!/^wss?:\/\//i.test(params.wsUrl)) {
    throw new Error('WebSocket URL must use ws:// or wss://.');
  }
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  const scope = validateExecutionScope({
    target: params.wsUrl,
    engineId: 'websocket',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'WebSocket assessment requires authorized scope and Human Approval');
  }

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'websocket',
    engineName: 'AWM WebSocket Security Studio',
    mode: 'active',
    targetSummary: params.wsUrl,
    config: { checks: ['rfc6455_handshake', 'origin_cswsh', 'unauthenticated_upgrade'] },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);

  try {
    const dnsSafety = await validateResolvedAddressSafety(params.wsUrl, {
      allowLocalFixture: scope.isLocalFixture,
    });
    if (!dnsSafety.safe) {
      throw new Error(dnsSafety.error || 'WebSocket host blocked by address policy');
    }

    const parsed = new URL(params.wsUrl);
    const sameOrigin = `${parsed.protocol === 'wss:' ? 'https:' : 'http:'}//${parsed.host}`;

    const authHdrs: Record<string, string> = params.authHeader ? { Authorization: params.authHeader } : {};

    const baselineHandshake = await attemptWsUpgrade(
      params.wsUrl,
      {
        Origin: sameOrigin,
        ...authHdrs,
      },
      controller.signal
    );

    const untrustedOriginHandshake = await attemptWsUpgrade(
      params.wsUrl,
      {
        Origin: 'https://untrusted-origin-check.invalid',
        ...authHdrs,
      },
      controller.signal
    );

    const unauthenticatedHandshake = await attemptWsUpgrade(
      params.wsUrl,
      {
        Origin: sameOrigin,
      },
      controller.signal
    );

    const cswshVulnerable = untrustedOriginHandshake.connected;

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'websocket',
      evidenceType: 'websocket_handshake_audit',
      title: `WebSocket Upgrade & Origin Audit for ${params.wsUrl}`,
      content: { baselineHandshake, untrustedOriginHandshake, unauthenticatedHandshake },
      rawExcerpt: `Baseline Upgrade: ${baselineHandshake.connected} (HTTP ${baselineHandshake.statusCode ?? 'N/A'})\nUntrusted Origin Upgrade: ${untrustedOriginHandshake.connected}\nUnauthenticated Upgrade: ${unauthenticatedHandshake.connected}`,
    });

    if (cswshVulnerable) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'websocket',
        title: 'Cross-Site WebSocket Hijacking (Missing Origin Validation)',
        category: 'WebSocket Security',
        severity: 'high',
        confidence: 'confirmed',
        affectedComponent: params.wsUrl,
        detectionMethod: 'RFC 6455 Upgrade Handshake with Cross-Origin Header',
        evidenceId: evId,
        verificationInstructions: `Send WebSocket Upgrade to ${params.wsUrl} with Origin: https://untrusted-origin-check.invalid and observe 101 Switching Protocols.`,
        remediationGuidance: 'Validate the Origin header on WebSocket upgrade requests against an explicit allowlist and require per-session CSRF tokens.',
      });
    }

    if (params.authHeader && unauthenticatedHandshake.connected) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'websocket',
        title: 'Unauthenticated WebSocket Handshake Accepted',
        category: 'WebSocket Authentication',
        severity: 'high',
        confidence: 'confirmed',
        affectedComponent: params.wsUrl,
        detectionMethod: 'Unauthenticated RFC 6455 Upgrade Check',
        evidenceId: evId,
        verificationInstructions: `Send WebSocket Upgrade to ${params.wsUrl} without Authorization headers.`,
        remediationGuidance: 'Authenticate WebSocket connections prior to completing the HTTP 101 Upgrade.',
      });
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'websocket',
      status: 'OPERATIONAL',
      lastTestStatus: `WebSocket handshake tested (${baselineHandshake.connected ? '101 Upgraded' : `HTTP ${baselineHandshake.statusCode ?? 'N/A'}`})`,
    });

    return {
      scanId,
      baselineHandshake,
      untrustedOriginHandshake,
      unauthenticatedHandshake,
      cswshVulnerable,
    };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'WebSocket audit failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
