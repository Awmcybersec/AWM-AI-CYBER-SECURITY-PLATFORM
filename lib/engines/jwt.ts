import {
  completeScanJob,
  createScanJob,
  failScanJob,
  isScanCancelled,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  updateEngineHealth,
  unregisterScanAbortController,
} from '@/lib/platform/jobs';
import { redactSensitiveRecord } from '@/lib/security/redaction';
import type { Severity } from '@/lib/types';

function decodeBase64Url(segment: string): string {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
}

export interface JwtIssue {
  title: string;
  severity: Severity;
  detail: string;
  remediation: string;
}

export function analyzeJwtToken(params: {
  token: string;
  targetLabel?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): {
  scanId: string;
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signaturePresent: boolean;
  issues: JwtIssue[];
  expiryStatus: string;
} {
  const raw = params.token.trim().replace(/^Bearer\s+/i, '');
  const parts = raw.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid JWT structure: expected 3 dot-separated segments (header.payload.signature).');
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(decodeBase64Url(parts[0]));
    payload = JSON.parse(decodeBase64Url(parts[1]));
  } catch {
    throw new Error('Failed to Base64URL-decode JWT header or payload JSON.');
  }

  const scanId = createScanJob({
    assetId: params.assetId ?? null,
    organizationId: params.organizationId ?? null,
    departmentId: params.departmentId ?? null,
    engineId: 'jwt',
    engineName: 'AWM JWT Security Analyzer',
    mode: 'static',
    targetSummary: params.targetLabel || 'Supplied JWT Token',
    config: { alg: header.alg },
    startedBy: params.startedBy,
  });

  try {
    const controller = registerScanAbortController(scanId);
    if (controller.signal.aborted || isScanCancelled(scanId)) {
      throw new Error('JWT analysis cancelled or timed out.');
    }
    const issues: JwtIssue[] = [];
    const alg = String(header.alg || '');
    const signaturePresent = parts[2].trim().length > 0;

    if (!alg || alg.toLowerCase() === 'none') {
      issues.push({
        title: 'JWT Uses Unsecured "none" Signature Algorithm',
        severity: 'critical',
        detail: `Header specifies alg="${alg || 'empty'}", allowing signatureless token acceptance if misconfigured.`,
        remediation: 'Reject alg=none strictly on the server and enforce an explicit allowlisted signing algorithm (e.g., EdDSA or RS256).',
      });
    }

    if (!signaturePresent) {
      issues.push({
        title: 'JWT Missing Signature Segment',
        severity: 'critical',
        detail: 'The third JWT segment (signature) is empty.',
        remediation: 'Require valid cryptographic signatures on all JWT tokens.',
      });
    }

    if (typeof header.kid === 'string' && (/(\.\.|\/|SELECT|UNION)/i.test(header.kid))) {
      issues.push({
        title: 'Suspicious JWT "kid" Header Value (Path/SQL Injection Pattern)',
        severity: 'high',
        detail: `kid header contains potentially unsafe characters: ${header.kid}`,
        remediation: 'Validate kid against an allowlist of known key identifiers; never pass kid to file paths or SQL queries.',
      });
    }

    if (header.jwk || header.jku || header.x5u) {
      issues.push({
        title: 'Inline/Remote Key Header Present (jwk/jku/x5u)',
        severity: 'high',
        detail: 'Token embeds or references external JWK/X.509 key material; verify server ignores untrusted key headers.',
        remediation: 'Never trust caller-supplied jwk/jku/x5u headers; verify signatures solely using server-pinned JWKS.',
      });
    }

    let expiryStatus = 'No exp claim';
    if (typeof payload.exp === 'number') {
      const expMs = payload.exp * 1000;
      const nowMs = Date.now();
      if (expMs <= nowMs) {
        expiryStatus = `Expired (${new Date(expMs).toISOString()})`;
        issues.push({
          title: 'JWT Token Is Expired',
          severity: 'info',
          detail: `Token expired at ${new Date(expMs).toISOString()}. Verify server rejects expired tokens.`,
          remediation: 'Ensure backend strictly checks exp claim with minimal clock skew.',
        });
      } else {
        const hours = Math.round((expMs - nowMs) / (1000 * 60 * 60));
        expiryStatus = `Valid (~${hours}h remaining)`;
        if (hours > 24 * 30) {
          issues.push({
            title: `Excessively Long JWT Lifetime (~${Math.round(hours / 24)} days)`,
            severity: 'medium',
            detail: 'Long-lived bearer JWTs increase blast radius if compromised.',
            remediation: 'Shorten access token TTL (e.g., 15–60 minutes) and use rotatable refresh tokens.',
          });
        }
      }
    } else {
      issues.push({
        title: 'JWT Missing Expiration ("exp") Claim',
        severity: 'high',
        detail: 'Token has no exp claim and may remain valid indefinitely.',
        remediation: 'Always embed and enforce an exp claim on issued JWTs.',
      });
    }

    if (!payload.iss || !payload.aud) {
      issues.push({
        title: 'JWT Missing Issuer ("iss") or Audience ("aud") Claims',
        severity: 'low',
        detail: `Missing: ${!payload.iss ? 'iss ' : ''}${!payload.aud ? 'aud' : ''}`.trim(),
        remediation: 'Include and validate iss and aud claims to prevent cross-service token replay.',
      });
    }

    const sensitiveKeys = Object.keys(payload).filter((k) =>
      /password|secret|ssn|credit|private|api[_-]?key|token|credential/i.test(k)
    );
    if (sensitiveKeys.length > 0) {
      issues.push({
        title: `Sensitive Data Embedded in Unencrypted JWT Payload (${sensitiveKeys.join(', ')})`,
        severity: 'high',
        detail: 'JWT payloads are Base64URL-encoded, not encrypted; any holder can decode them.',
        remediation: 'Remove sensitive fields from JWT claims or use JWE encryption when required.',
      });
    }

    const safeHeader = redactSensitiveRecord(header);
    const evId = recordEvidence({
      scanId,
      assetId: params.assetId ?? null,
      organizationId: params.organizationId ?? null,
      departmentId: params.departmentId ?? null,
      engineId: 'jwt',
      evidenceType: 'jwt_inspection',
      title: `JWT Structural & Security Audit (${alg || 'unknown alg'})`,
      content: {
        header: safeHeader,
        payloadKeys: Object.keys(payload),
        signaturePresent,
        expiryStatus,
        issues,
      },
      rawExcerpt: `Header: ${JSON.stringify(safeHeader)}\nClaims: ${JSON.stringify(Object.keys(payload))}\nIssues: ${issues.length}`,
    });

    for (const issue of issues) {
      if (issue.severity !== 'info') {
        recordFinding({
          scanId,
          assetId: params.assetId ?? null,
          organizationId: params.organizationId ?? null,
          departmentId: params.departmentId ?? null,
          engineId: 'jwt',
          title: issue.title,
          category: 'JWT Security',
          severity: issue.severity,
          confidence: 'confirmed',
          affectedComponent: params.targetLabel || 'JWT Token',
          detectionMethod: 'Deterministic JWT Header/Claim Inspection',
          evidenceId: evId,
          verificationInstructions: 'Decode JWT header and payload segments and inspect algorithm/claim policy.',
          remediationGuidance: issue.remediation,
        });
      }
    }

    unregisterScanAbortController(scanId);
    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'jwt',
      status: 'OPERATIONAL',
      lastTestStatus: `Inspected JWT (alg=${alg}, ${issues.length} findings)`,
    });

    return {
      scanId,
      header: redactSensitiveRecord(header),
      payload: redactSensitiveRecord(payload),
      signaturePresent,
      issues,
      expiryStatus,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'JWT analysis failed');
    unregisterScanAbortController(scanId);
    throw err;
  }
}
