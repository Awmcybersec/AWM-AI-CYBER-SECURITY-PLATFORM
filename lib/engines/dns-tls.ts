import dns from 'node:dns/promises';
import tls from 'node:tls';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  unregisterScanAbortController,
  updateEngineHealth,
  updateScanProgress,
} from '@/lib/platform/jobs';
import { validateExecutionScope, validateResolvedAddressSafety } from '@/lib/security/scope';

export interface TlsInspectionResult {
  connected: boolean;
  protocol: string | null;
  cipherName: string | null;
  authorized: boolean;
  authorizationError: string | null;
  subject: Record<string, unknown> | null;
  issuer: Record<string, unknown> | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  subjectAltNames: string[];
  fingerprint256: string | null;
  error?: string;
}

function inspectTlsEndpoint(host: string, port: number): Promise<TlsInspectionResult> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const cipher = socket.getCipher();
          const protocol = socket.getProtocol();
          const validTo = cert?.valid_to || null;
          const daysRemaining = validTo
            ? Math.floor((new Date(validTo).getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : null;
          const altNames = cert?.subjectaltname
            ? cert.subjectaltname.split(',').map((s) => s.trim())
            : [];

          resolve({
            connected: true,
            protocol,
            cipherName: cipher?.name || null,
            authorized: socket.authorized,
            authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
            subject: (cert?.subject as unknown as Record<string, unknown>) || null,
            issuer: (cert?.issuer as unknown as Record<string, unknown>) || null,
            validFrom: cert?.valid_from || null,
            validTo,
            daysRemaining,
            subjectAltNames: altNames,
            fingerprint256: cert?.fingerprint256 || null,
          });
        } catch (err) {
          resolve({
            connected: false,
            protocol: null,
            cipherName: null,
            authorized: false,
            authorizationError: null,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            subjectAltNames: [],
            fingerprint256: null,
            error: err instanceof Error ? err.message : 'TLS inspection failed',
          });
        } finally {
          socket.end();
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        connected: false,
        protocol: null,
        cipherName: null,
        authorized: false,
        authorizationError: null,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        subjectAltNames: [],
        fingerprint256: null,
        error: 'TLS connection timed out',
      });
    });

    socket.on('error', (err) => {
      resolve({
        connected: false,
        protocol: null,
        cipherName: null,
        authorized: false,
        authorizationError: null,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        subjectAltNames: [],
        fingerprint256: null,
        error: err.message,
      });
    });
  });
}

export async function runDnsTlsAnalysis(params: {
  targetHost: string;
  port?: number;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  host: string;
  port: number;
  tls: TlsInspectionResult;
  dnsSecurity: {
    spfPresent: boolean;
    dmarcPresent: boolean;
    caaPresent: boolean;
    txtRecords: string[];
    dmarcRecords: string[];
    caaRecords: unknown[];
  };
  hstsHeader: string | null;
}> {
  const cleanHost = params.targetHost.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].trim();
  const port = params.port ?? 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('DNS/TLS port must be an integer between 1 and 65535.');
  }

  const scope = validateExecutionScope({
    target: cleanHost,
    engineId: 'dns_tls',
    requiresActiveApproval: false,
    assetId: params.assetId,
    organizationId: params.organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Host not in authorized asset scope');
  }

  const effOrgId =
    params.organizationId ||
    (scope.asset as { organization_id?: string | null } | undefined)?.organization_id ||
    'org-default-enterprise';
  const effDeptId =
    params.departmentId !== undefined
      ? params.departmentId
      : (scope.asset as { department_id?: string | null } | undefined)?.department_id ?? null;

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'dns_tls',
    engineName: 'AWM DNS & TLS Analyzer',
    mode: 'passive',
    targetSummary: `${cleanHost}:${port}`,
    config: { port },
    startedBy: params.startedBy,
  });

  const controller = registerScanAbortController(scanId);

  try {
    const dnsSafety = await validateResolvedAddressSafety(cleanHost, {
      allowLocalFixture: scope.isLocalFixture,
    });
    if (!dnsSafety.safe) {
      throw new Error(dnsSafety.error || 'Target host blocked by network address policy');
    }

    const tlsResult = await inspectTlsEndpoint(cleanHost, port);
    updateScanProgress(scanId, 45);

    const safeTxt = async (name: string) => {
      try {
        const res = await dns.resolveTxt(name);
        return res.map((chunks) => chunks.join(''));
      } catch {
        return [];
      }
    };

    const [txtRecords, dmarcRecords, caaRecords] = await Promise.all([
      safeTxt(cleanHost),
      safeTxt(`_dmarc.${cleanHost}`),
      dns.resolveCaa(cleanHost).catch(() => []),
    ]);

    const spfPresent = txtRecords.some((t) => /v=spf1/i.test(t));
    const dmarcPresent = dmarcRecords.some((t) => /v=DMARC1/i.test(t));
    const caaPresent = Array.isArray(caaRecords) && caaRecords.length > 0;

    let hstsHeader: string | null = null;
    if (tlsResult.connected) {
      try {
        const res = await fetch(`https://${cleanHost}${port === 443 ? '' : `:${port}`}`, {
          method: 'HEAD',
          signal: AbortSignal.timeout(4000),
        });
        hstsHeader = res.headers.get('strict-transport-security');
      } catch {
        hstsHeader = null;
      }
    }

    updateScanProgress(scanId, 85);

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'dns_tls',
      evidenceType: 'tls_dns_report',
      title: `TLS & DNS Security Assessment for ${cleanHost}:${port}`,
      content: { tls: tlsResult, dnsSecurity: { spfPresent, dmarcPresent, caaPresent, txtRecords, dmarcRecords, caaRecords }, hstsHeader },
      rawExcerpt: `Host: ${cleanHost}:${port}\nTLS Connected: ${tlsResult.connected} (${tlsResult.protocol || 'N/A'} / ${tlsResult.cipherName || 'N/A'})\nAuthorized: ${tlsResult.authorized}\nDays Remaining: ${tlsResult.daysRemaining ?? 'N/A'}\nSPF: ${spfPresent} | DMARC: ${dmarcPresent} | CAA: ${caaPresent}`,
    });

    if (tlsResult.connected) {
      if (!tlsResult.authorized) {
        recordFinding({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'dns_tls',
          title: `TLS Certificate Trust / Chain Validation Failure (${tlsResult.authorizationError || 'Untrusted'})`,
          category: 'TLS Configuration',
          severity: 'high',
          confidence: 'confirmed',
          affectedComponent: `${cleanHost}:${port}`,
          detectionMethod: 'Node TLS Handshake Verification',
          evidenceId: evId,
          verificationInstructions: `Connect via TLS to ${cleanHost}:${port} and verify certificate chain & hostname SANs.`,
          remediationGuidance: 'Install a valid CA-signed certificate matching the target hostname with full intermediate chain.',
        });
      }
      if (tlsResult.daysRemaining !== null && tlsResult.daysRemaining < 14) {
        recordFinding({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'dns_tls',
          title: `TLS Certificate Expiring or Expired (${tlsResult.daysRemaining} days remaining)`,
          category: 'TLS Configuration',
          severity: tlsResult.daysRemaining <= 0 ? 'critical' : 'medium',
          confidence: 'confirmed',
          affectedComponent: `${cleanHost}:${port}`,
          detectionMethod: 'X.509 Certificate Validity Inspection',
          evidenceId: evId,
          verificationInstructions: `Inspect validTo (${tlsResult.validTo}) on peer certificate.`,
          remediationGuidance: 'Renew TLS certificate immediately and automate ACME rotation.',
        });
      }
      if (!hstsHeader) {
        recordFinding({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'dns_tls',
          title: `Missing Strict-Transport-Security (HSTS) Header on ${cleanHost}`,
          category: 'TLS Configuration',
          severity: 'medium',
          confidence: 'confirmed',
          affectedComponent: `https://${cleanHost}:${port}`,
          detectionMethod: 'HTTPS Header Inspection',
          evidenceId: evId,
          verificationInstructions: `Send HTTPS HEAD request to https://${cleanHost}:${port} and inspect Strict-Transport-Security header.`,
          remediationGuidance: 'Return Strict-Transport-Security: max-age=31536000; includeSubDomains.',
        });
      }
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'dns_tls',
      status: 'OPERATIONAL',
      lastTestStatus: `Inspected DNS & TLS for ${cleanHost}:${port} (connected=${tlsResult.connected})`,
    });

    return {
      scanId,
      host: cleanHost,
      port,
      tls: tlsResult,
      dnsSecurity: {
        spfPresent,
        dmarcPresent,
        caaPresent,
        txtRecords,
        dmarcRecords,
        caaRecords,
      },
      hstsHeader,
    };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'DNS/TLS analysis failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
