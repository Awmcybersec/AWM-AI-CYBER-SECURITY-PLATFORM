import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { executeAndRecordHttp, type ExecutedHttpExchange } from './http-client';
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
import { compileSafeRegex, safeRegexTest } from '@/lib/security/regex';
import { validateExecutionScope } from '@/lib/security/scope';
import { encodeProxyQueueValue, readProxyQueueField } from './proxy-queue';
import { canAccessTenantResource } from '@/lib/tenant/rbac';
import type { UserRecord } from '@/lib/types';

export async function runRepeaterRequest(params: {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
}): Promise<ExecutedHttpExchange> {
  const organizationId = params.organizationId || 'org-default-enterprise';
  const scope = validateExecutionScope({
    target: params.url,
    engineId: 'web_studio',
    requiresActiveApproval: false,
    assetId: params.assetId,
    organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Target not in authorized scope');
  }

  const exchange = await executeAndRecordHttp({
    url: params.url,
    method: params.method,
    headers: params.headers,
    body: params.body,
    assetId: scope.asset?.id,
    organizationId,
    departmentId: params.departmentId ?? scope.asset?.department_id ?? null,
    source: 'repeater',
    allowLocalFixture: scope.isLocalFixture,
  });

  updateEngineHealth({
    engineId: 'web_studio',
    status: 'OPERATIONAL',
    lastTestStatus: `Repeater ${exchange.method} ${exchange.statusCode} (${exchange.durationMs}ms)`,
  });

  return exchange;
}

export async function runIntruderAttack(params: {
  urlTemplate: string;
  method: string;
  headers: Record<string, string>;
  bodyTemplate: string;
  payloads: string[];
  concurrency?: number;
  delayMs?: number;
  matchRegex?: string;
  assetId?: string | null;
  approvalId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  results: Array<{
    payload: string;
    url: string;
    statusCode: number;
    sizeBytes: number;
    durationMs: number;
    matched: boolean;
    error?: string;
  }>;
}> {
  const organizationId = params.organizationId || 'org-default-enterprise';
  const probeUrl = params.urlTemplate.replace(/§[^§]*§/g, params.payloads[0] || 'test');
  const scope = validateExecutionScope({
    target: probeUrl,
    engineId: 'web_studio',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Active Intruder execution requires authorized asset and approval');
  }

  const departmentId = params.departmentId ?? scope.asset?.department_id ?? null;
  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId,
    departmentId,
    engineId: 'web_studio',
    engineName: 'AWM Web Security Studio (Intruder)',
    mode: 'active',
    targetSummary: params.urlTemplate,
    config: { payloadCount: params.payloads.length, method: params.method },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  const results: Array<{
    payload: string;
    url: string;
    statusCode: number;
    sizeBytes: number;
    durationMs: number;
    matched: boolean;
    error?: string;
  }> = [];

  const concurrency = Math.max(1, Math.min(8, params.concurrency ?? 3));
  const delayMs = Math.max(0, Math.min(2000, params.delayMs ?? 30));
  const matchPattern = params.matchRegex ? compileSafeRegex(params.matchRegex, 'i') : null;

  try {
    let idx = 0;
    const total = params.payloads.length;

    const worker = async () => {
      while (idx < total && !controller.signal.aborted) {
        const currentIdx = idx++;
        const payload = params.payloads[currentIdx];
        const encoded = encodeURIComponent(payload);
        const targetUrl = params.urlTemplate.replace(/§[^§]*§/g, encoded);
        const body = params.bodyTemplate.replace(/§[^§]*§/g, payload);

        try {
          const ex = await executeAndRecordHttp({
            url: targetUrl,
            method: params.method,
            headers: params.headers,
            body,
            assetId: scope.asset?.id,
            scanId,
            organizationId,
            departmentId,
            source: 'intruder',
            signal: controller.signal,
            allowLocalFixture: scope.isLocalFixture,
          });
          const matched = matchPattern ? safeRegexTest(matchPattern, ex.responseBody) : false;
          results.push({
            payload,
            url: targetUrl,
            statusCode: ex.statusCode,
            sizeBytes: ex.sizeBytes,
            durationMs: ex.durationMs,
            matched,
          });
        } catch (err) {
          results.push({
            payload,
            url: targetUrl,
            statusCode: 0,
            sizeBytes: 0,
            durationMs: 0,
            matched: false,
            error: err instanceof Error ? err.message : 'Request failed',
          });
        }

        updateScanProgress(scanId, ((currentIdx + 1) / total) * 95);
        if (delayMs > 0 && !controller.signal.aborted) {
          await new Promise((r) => setTimeout(r, delayMs));
        }
      }
    };

    await Promise.all(Array.from({ length: concurrency }, () => worker()));

    if (controller.signal.aborted) {
      throw new Error('Cancelled');
    }

    const evId = recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      organizationId,
      departmentId,
      engineId: 'web_studio',
      evidenceType: 'intruder_matrix',
      title: `Intruder execution summary (${results.length} payloads)`,
      content: results.slice(0, 100),
      rawExcerpt: results
        .slice(0, 20)
        .map((r) => `[${r.statusCode}] payload="${r.payload}" len=${r.sizeBytes} ${r.durationMs}ms match=${r.matched}`)
        .join('\n'),
    });

    const matchedHits = results.filter((r) => r.matched);
    if (matchedHits.length > 0) {
      recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId,
        departmentId,
        engineId: 'web_studio',
        title: `Intruder Pattern Match on ${params.urlTemplate}`,
        category: 'Web Fuzzing / Input Behavior',
        severity: 'medium',
        confidence: 'firm',
        affectedComponent: params.urlTemplate,
        detectionMethod: `AWM Intruder regex matcher (${params.matchRegex})`,
        evidenceId: evId,
        verificationInstructions: `Replay request with payload "${matchedHits[0].payload}" in AWM Repeater and inspect response.`,
        remediationGuidance: 'Validate and constrain user-supplied inputs server-side.',
      });
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'web_studio',
      status: 'OPERATIONAL',
      lastTestStatus: `Intruder completed (${results.length} payloads)`,
    });
    return { scanId, results };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'Intruder failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}

export async function runWebVulnerabilityScan(params: {
  targetUrl: string;
  assetId?: string | null;
  approvalId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{ scanId: string; findingsCreated: number }> {
  const organizationId = params.organizationId || 'org-default-enterprise';
  const scope = validateExecutionScope({
    target: params.targetUrl,
    engineId: 'web_studio',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Web scanner requires authorized asset and Human Approval');
  }

  const departmentId = params.departmentId ?? scope.asset?.department_id ?? null;
  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId,
    departmentId,
    engineId: 'web_studio',
    engineName: 'AWM Web Vulnerability Scanner',
    mode: 'active',
    targetSummary: params.targetUrl,
    config: { checks: ['headers', 'cookies', 'cors', 'xss_indicator', 'traversal_indicator', 'disclosure'] },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  let findingsCreated = 0;

  try {
    // 1. Baseline fetch
    const base = await executeAndRecordHttp({
      url: params.targetUrl,
      method: 'GET',
      assetId: scope.asset?.id,
      scanId,
      organizationId,
      departmentId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    updateScanProgress(scanId, 25);

    const headersLower: Record<string, string> = {};
    for (const [k, v] of Object.entries(base.responseHeaders)) {
      headersLower[k.toLowerCase()] = v;
    }

    // Security header checks
    const missingHeaders: string[] = [];
    if (!headersLower['content-security-policy']) missingHeaders.push('Content-Security-Policy');
    if (!headersLower['x-content-type-options']) missingHeaders.push('X-Content-Type-Options');
    if (!headersLower['x-frame-options'] && !headersLower['content-security-policy']?.includes('frame-ancestors')) {
      missingHeaders.push('X-Frame-Options');
    }
    if (!headersLower['referrer-policy']) missingHeaders.push('Referrer-Policy');

    if (missingHeaders.length > 0) {
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        engineId: 'web_studio',
        evidenceType: 'http_headers',
        title: `Missing security headers on ${params.targetUrl}`,
        content: { missingHeaders, observedHeaders: base.responseHeaders },
        rawExcerpt: `Missing: ${missingHeaders.join(', ')}\nStatus: ${base.statusCode}`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        engineId: 'web_studio',
        title: `Missing Web Security Headers (${missingHeaders.join(', ')})`,
        category: 'Web Security Misconfiguration',
        severity: 'medium',
        confidence: 'confirmed',
        affectedComponent: params.targetUrl,
        detectionMethod: 'HTTP Response Header Inspection',
        evidenceId: evId,
        verificationInstructions: `Send GET ${params.targetUrl} in AWM Repeater and verify response headers omit ${missingHeaders.join(', ')}.`,
        remediationGuidance:
          'Configure strict Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY (or frame-ancestors), and Referrer-Policy headers.',
      });
      if (!res.deduplicated) findingsCreated++;
    }

    // Technology / banner disclosure
    if (headersLower['x-powered-by'] || headersLower['server']) {
      const banner = headersLower['x-powered-by'] || headersLower['server'];
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        engineId: 'web_studio',
        evidenceType: 'banner_disclosure',
        title: `Server technology header exposed: ${banner}`,
        content: { header: headersLower['x-powered-by'] ? 'X-Powered-By' : 'Server', value: banner },
        rawExcerpt: `${headersLower['x-powered-by'] ? 'X-Powered-By' : 'Server'}: ${banner}`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        engineId: 'web_studio',
        title: 'Server Technology Banner Disclosure',
        category: 'Information Disclosure',
        severity: 'low',
        confidence: 'confirmed',
        affectedComponent: params.targetUrl,
        detectionMethod: 'Response Banner Inspection',
        evidenceId: evId,
        verificationInstructions: `Inspect response headers from GET ${params.targetUrl}.`,
        remediationGuidance: 'Disable X-Powered-By and minimize verbose Server version banners in production.',
      });
      if (!res.deduplicated) findingsCreated++;
    }

    // Cookie security check
    const setCookie = headersLower['set-cookie'];
    if (setCookie) {
      const issues: string[] = [];
      if (!/httponly/i.test(setCookie)) issues.push('Missing HttpOnly');
      if (!/samesite=/i.test(setCookie)) issues.push('Missing SameSite');
      if (params.targetUrl.startsWith('https://') && !/secure/i.test(setCookie)) {
        issues.push('Missing Secure');
      }
      if (issues.length > 0) {
        const evId = recordEvidence({
          scanId,
          assetId: scope.asset?.id,
          engineId: 'web_studio',
          evidenceType: 'cookie_audit',
          title: `Insecure Set-Cookie attributes (${issues.join(', ')})`,
          content: { setCookie, issues },
          rawExcerpt: `Set-Cookie: ${setCookie}\nWeaknesses: ${issues.join(', ')}`,
        });
        const res = recordFinding({
          scanId,
          assetId: scope.asset?.id,
          engineId: 'web_studio',
          title: `Insecure Session Cookie Flags (${issues.join(', ')})`,
          category: 'Session Management',
          severity: 'medium',
          confidence: 'confirmed',
          affectedComponent: params.targetUrl,
          detectionMethod: 'Set-Cookie Attribute Analyzer',
          evidenceId: evId,
          verificationInstructions: `Capture GET ${params.targetUrl} and examine Set-Cookie flags.`,
          remediationGuidance: 'Mark session cookies with HttpOnly, Secure, and SameSite=Lax or Strict.',
        });
        if (!res.deduplicated) findingsCreated++;
      }
    }

    // CORS misconfiguration check
    const acao = headersLower['access-control-allow-origin'];
    const acac = headersLower['access-control-allow-credentials'];
    if (acao === '*' && acac === 'true') {
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        engineId: 'web_studio',
        evidenceType: 'cors_headers',
        title: 'Wildcard CORS combined with Allow-Credentials',
        content: { acao, acac },
        rawExcerpt: `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        engineId: 'web_studio',
        title: 'Permissive CORS Policy with Credentials Enabled',
        category: 'Access Control',
        severity: 'high',
        confidence: 'confirmed',
        affectedComponent: params.targetUrl,
        detectionMethod: 'CORS Response Header Analysis',
        evidenceId: evId,
        verificationInstructions: `Send cross-origin request to ${params.targetUrl} and inspect ACAO/ACAC headers.`,
        remediationGuidance: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
      });
      if (!res.deduplicated) findingsCreated++;
    }

    updateScanProgress(scanId, 55);

    // 2. Reflected XSS indicator probe (safe canary tag without dangerous script payload execution)
    const parsed = new URL(params.targetUrl);
    const searchUrl = new URL(parsed.pathname.endsWith('/site') ? `${parsed.origin}/api/fixtures/site/search` : params.targetUrl);
    const canary = 'awm_xss_probe_9f3c"<>';
    searchUrl.searchParams.set('q', canary);

    const xssRes = await executeAndRecordHttp({
      url: searchUrl.toString(),
      method: 'GET',
      assetId: scope.asset?.id,
      scanId,
      organizationId,
      departmentId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });

    if (xssRes.contentType.includes('text/html') && xssRes.responseBody.includes(canary)) {
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        organizationId,
        departmentId,
        engineId: 'web_studio',
        evidenceType: 'reflected_xss_probe',
        title: 'Unencoded HTML reflection of query parameter q',
        content: { url: searchUrl.toString(), canary, snippet: xssRes.responseBody.slice(0, 400) },
        rawExcerpt: `GET ${searchUrl.toString()}\nReflected unencoded marker: ${canary}`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId,
        departmentId,
        engineId: 'web_studio',
        title: 'Reflected Cross-Site Scripting (XSS) Indicator in Parameter "q"',
        category: 'Cross-Site Scripting',
        severity: 'high',
        confidence: 'firm',
        affectedComponent: searchUrl.origin + searchUrl.pathname,
        detectionMethod: 'Unencoded HTML Canary Reflection Probe',
        evidenceId: evId,
        verificationInstructions: `Send GET ${searchUrl.toString()} in AWM Repeater and verify "<>" characters reflect unescaped in text/html.`,
        remediationGuidance: 'Apply context-aware HTML output encoding and enforce a strict Content-Security-Policy.',
      });
      if (!res.deduplicated) findingsCreated++;
    }

    updateScanProgress(scanId, 80);

    // 3. Safe Path Traversal indicator probe
    const travUrl = new URL(searchUrl.origin + searchUrl.pathname);
    travUrl.searchParams.set('file', '../../../../etc/passwd');
    const travRes = await executeAndRecordHttp({
      url: travUrl.toString(),
      method: 'GET',
      assetId: scope.asset?.id,
      scanId,
      organizationId,
      departmentId,
      signal: controller.signal,
      allowLocalFixture: scope.isLocalFixture,
    });
    if (travRes.responseBody.includes('root:x:0:0:')) {
      const evId = recordEvidence({
        scanId,
        assetId: scope.asset?.id,
        organizationId,
        departmentId,
        engineId: 'web_studio',
        evidenceType: 'path_traversal_probe',
        title: 'Path traversal indicator pattern matched',
        content: { url: travUrl.toString(), body: travRes.responseBody.slice(0, 400) },
        rawExcerpt: `GET ${travUrl.toString()}\nMatched indicator: root:x:0:0:`,
      });
      const res = recordFinding({
        scanId,
        assetId: scope.asset?.id,
        organizationId,
        departmentId,
        engineId: 'web_studio',
        title: 'Path Traversal Indicator in Parameter "file"',
        category: 'Path Traversal',
        severity: 'critical',
        confidence: 'confirmed',
        affectedComponent: travUrl.origin + travUrl.pathname,
        detectionMethod: 'Controlled Relative Path Probe',
        evidenceId: evId,
        verificationInstructions: `Replay GET ${travUrl.toString()} and inspect returned file-system pattern indicator.`,
        remediationGuidance: 'Canonicalize paths with path.resolve and enforce strict base-directory containment checks.',
      });
      if (!res.deduplicated) findingsCreated++;
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'web_studio',
      status: 'OPERATIONAL',
      lastTestStatus: `Web Vulnerability Scan completed (${findingsCreated} new findings)`,
    });
    return { scanId, findingsCreated };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'Web scan failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}

export function enqueueProxyIntercept(params: {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
}) {
  const organizationId = params.organizationId || 'org-default-enterprise';
  const scope = validateExecutionScope({
    target: params.url,
    engineId: 'web_studio',
    requiresActiveApproval: false,
    assetId: params.assetId,
    organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Intercept target outside authorized scope');
  }
  const departmentId = params.departmentId ?? scope.asset?.department_id ?? null;
  const db = getDb();
  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO proxy_queue (id, asset_id, organization_id, department_id, method, url, headers_json, body, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
  `).run(
    id,
    scope.asset?.id ?? null,
    organizationId,
    departmentId,
    params.method.toUpperCase(),
    encodeProxyQueueValue(params.url),
    encodeProxyQueueValue(JSON.stringify(params.headers)),
    encodeProxyQueueValue(params.body),
    new Date().toISOString()
  );
  return id;
}

export async function resolveProxyIntercept(params: {
  queueId: string;
  action: 'forward' | 'drop';
  modifiedMethod?: string;
  modifiedUrl?: string;
  modifiedHeaders?: Record<string, string>;
  modifiedBody?: string;
  actor?: UserRecord;
}) {
  const db = getDb();
  const item = db.prepare('SELECT * FROM proxy_queue WHERE id = ?').get(params.queueId) as
    | {
        id: string;
        asset_id: string | null;
        organization_id?: string | null;
        department_id?: string | null;
        method: string;
        url: string;
        headers_json: string;
        body: string;
        status: string;
      }
    | undefined;

  if (!item) throw new Error('Intercept queue item not found');
  if (params.actor) {
    const access = canAccessTenantResource(params.actor, {
      organization_id: item.organization_id || 'org-legacy-unassigned',
      department_id: item.department_id ?? null,
    });
    if (!access.allowed) {
      throw new Error(access.reason || 'Cross-organization tenant isolation blocks access to intercept item.');
    }
  }
  if (item.status !== 'pending') throw new Error('Intercept item already resolved');

  const now = new Date().toISOString();
  if (params.action === 'drop') {
    db.prepare("UPDATE proxy_queue SET status = 'dropped', resolved_at = ? WHERE id = ?").run(
      now,
      params.queueId
    );
    return { status: 'dropped', exchange: null };
  }

  const storedUrl = readProxyQueueField(params.queueId, 'url', item.url);
  const storedHeaders = readProxyQueueField(params.queueId, 'headers_json', item.headers_json);
  const storedBody = readProxyQueueField(params.queueId, 'body', item.body);
  const targetUrl = params.modifiedUrl || storedUrl;
  const organizationId = item.organization_id || params.actor?.organization_id || 'org-default-enterprise';
  const departmentId = item.department_id ?? params.actor?.department_id ?? null;
  const scope = validateExecutionScope({
    target: targetUrl,
    engineId: 'web_studio',
    requiresActiveApproval: false,
    assetId: item.asset_id,
    organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Modified URL outside authorized scope');
  }

  const headers = params.modifiedHeaders || JSON.parse(storedHeaders);
  const method = params.modifiedMethod || item.method;
  const body = params.modifiedBody !== undefined ? params.modifiedBody : storedBody;

  const exchange = await executeAndRecordHttp({
    url: targetUrl,
    method,
    headers,
    body,
    assetId: item.asset_id,
    organizationId,
    departmentId,
    isIntercepted: true,
    interceptAction: 'forwarded',
    allowLocalFixture: scope.isLocalFixture,
  });

  db.prepare(`
    UPDATE proxy_queue
    SET status = 'forwarded', method = ?, url = ?, headers_json = ?, body = ?,
        response_status = ?, response_headers_json = ?, response_body = ?, resolved_at = ?
    WHERE id = ?
  `).run(
    method,
    encodeProxyQueueValue(targetUrl),
    encodeProxyQueueValue(JSON.stringify(headers)),
    encodeProxyQueueValue(body),
    exchange.statusCode,
    encodeProxyQueueValue(JSON.stringify(exchange.responseHeaders)),
    encodeProxyQueueValue(exchange.responseBody.slice(0, 32768)),
    now,
    params.queueId
  );

  return { status: 'forwarded', exchange };
}
