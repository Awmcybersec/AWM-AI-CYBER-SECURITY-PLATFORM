import { getDb } from '@/lib/db';
import { executeAndRecordHttp } from './http-client';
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
import { validateExecutionScope } from '@/lib/security/scope';

function extractLinksAndForms(baseUrl: string, html: string): {
  links: string[];
  forms: Array<{ action: string; method: string; inputs: string[] }>;
  apiCalls: string[];
} {
  const links = new Set<string>();
  const apiCalls = new Set<string>();
  const forms: Array<{ action: string; method: string; inputs: string[] }> = [];

  const base = new URL(baseUrl);
  const hrefRegex = /(?:href|src)=["']([^"'#]+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = hrefRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], base);
      if (resolved.origin === base.origin) {
        links.add(resolved.toString());
      }
    } catch {
      // ignore invalid relative URLs
    }
  }

  const fetchRegex = /fetch\(\s*["'`]([^"'`]+)["'`]/gi;
  while ((m = fetchRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], base);
      if (resolved.origin === base.origin) {
        apiCalls.add(resolved.toString());
      }
    } catch {
      // ignore
    }
  }

  const formRegex = /<form([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((m = formRegex.exec(html)) !== null) {
    const attrs = m[1];
    const body = m[2];
    const actionMatch = /action=["']([^"']+)["']/i.exec(attrs);
    const methodMatch = /method=["']([^"']+)["']/i.exec(attrs);
    const inputRegex = /name=["']([^"']+)["']/gi;
    const inputs: string[] = [];
    let im: RegExpExecArray | null;
    while ((im = inputRegex.exec(body)) !== null) {
      inputs.push(im[1]);
    }
    try {
      const actionUrl = new URL(actionMatch?.[1] || baseUrl, base).toString();
      forms.push({
        action: actionUrl,
        method: (methodMatch?.[1] || 'GET').toUpperCase(),
        inputs,
      });
    } catch {
      // ignore
    }
  }

  return {
    links: Array.from(links),
    forms,
    apiCalls: Array.from(apiCalls),
  };
}

export async function runDastAssessment(params: {
  targetUrl: string;
  mode: 'passive' | 'active';
  maxDepth?: number;
  maxPages?: number;
  openApiJson?: string;
  assetId?: string | null;
  approvalId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  discoveredEndpoints: string[];
  discoveredForms: Array<{ action: string; method: string; inputs: string[] }>;
  alertsCreated: number;
  mode: 'passive' | 'active';
}> {
  if (typeof params.targetUrl !== 'string' || params.targetUrl.trim().length === 0) {
    throw new Error('DAST targetUrl is required.');
  }
  if (Buffer.byteLength(params.openApiJson || '', 'utf8') > 1024 * 1024) {
    throw new Error('DAST OpenAPI document exceeds the 1MB limit.');
  }
  const scope = validateExecutionScope({
    target: params.targetUrl,
    engineId: 'dast',
    requiresActiveApproval: params.mode === 'active',
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: params.organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'DAST authorization failed');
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
    engineId: 'dast',
    engineName: `AWM DAST Studio (${params.mode === 'passive' ? 'Spider + Passive' : 'Spider + Active'})`,
    mode: params.mode,
    targetSummary: params.targetUrl,
    config: { mode: params.mode, maxDepth: params.maxDepth ?? 2, maxPages: params.maxPages ?? 15 },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  const visited = new Set<string>();
  const discovered = new Set<string>();
  const discoveredForms: Array<{ action: string; method: string; inputs: string[] }> = [];
  const queue: Array<{ url: string; depth: number }> = [{ url: params.targetUrl, depth: 0 }];
  const maxDepth = Math.min(3, Math.max(1, params.maxDepth ?? 2));
  const maxPages = Math.min(25, Math.max(1, params.maxPages ?? 12));
  let alertsCreated = 0;

  try {
    // Optional OpenAPI import seeding
    if (params.openApiJson) {
      try {
        const spec = JSON.parse(params.openApiJson);
        const base = new URL(params.targetUrl);
        for (const pathKey of Object.keys(spec?.paths || {})) {
          const full = new URL(pathKey.replace(/\{[^}]+\}/g, '1'), base).toString();
          discovered.add(full);
          queue.push({ url: full, depth: 1 });
        }
      } catch {
        // ignore invalid optional OpenAPI snippet
      }
    }

    if (params.mode === 'passive') {
      // Passive mode: inspects already captured tenant-scoped HTTP history first + single read-only crawl if history empty
      const db = getDb();
      const targetHost = new URL(params.targetUrl).host;
      const historyRows = db
        .prepare('SELECT * FROM http_history WHERE organization_id = ? AND host = ? ORDER BY created_at DESC LIMIT 30')
        .all(effOrgId, targetHost) as Array<{
        url: string;
        status_code: number;
        response_headers_json: string;
        response_body: string;
        department_id?: string | null;
      }>;
      const existingHistory = effDeptId
        ? historyRows.filter((h) => !h.department_id || h.department_id === effDeptId)
        : historyRows;

      if (existingHistory.length === 0) {
        const initial = await executeAndRecordHttp({
          url: params.targetUrl,
          method: 'GET',
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          scanId,
          signal: controller.signal,
          allowLocalFixture: scope.isLocalFixture,
        });
        discovered.add(initial.url);
        existingHistory.push({
          url: initial.url,
          status_code: initial.statusCode,
          response_headers_json: JSON.stringify(initial.responseHeaders),
          response_body: initial.responseBody,
        });
      }

      for (const item of existingHistory) {
        discovered.add(item.url);
        const hdrs = JSON.parse(item.response_headers_json || '{}') as Record<string, string>;
        const lower: Record<string, string> = {};
        for (const [k, v] of Object.entries(hdrs)) lower[k.toLowerCase()] = v;

        if (!lower['strict-transport-security'] && !lower['content-security-policy']) {
          const evId = recordEvidence({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'dast',
            evidenceType: 'dast_passive_alert',
            title: `Passive Alert: Missing CSP/HSTS on ${item.url}`,
            content: { url: item.url, headers: hdrs },
            rawExcerpt: `Passive traffic analysis of ${item.url} (Status ${item.status_code}): CSP and HSTS absent.`,
          });
          const res = recordFinding({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'dast',
            title: 'DAST Passive: Missing Content-Security-Policy Header',
            category: 'Web Security Misconfiguration',
            severity: 'medium',
            confidence: 'confirmed',
            affectedComponent: item.url,
            detectionMethod: 'AWM DAST Passive Traffic Analyzer (Zero Attack Requests)',
            evidenceId: evId,
            verificationInstructions: `Inspect captured HTTP History response headers for ${item.url}.`,
            remediationGuidance: 'Add Content-Security-Policy and Strict-Transport-Security headers.',
          });
          if (!res.deduplicated) alertsCreated++;
        }

        if (/passwordHash|internalSecretToken|stackTrace/i.test(item.response_body)) {
          const evId = recordEvidence({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'dast',
            evidenceType: 'dast_passive_disclosure',
            title: `Passive Alert: Sensitive JSON property exposed on ${item.url}`,
            content: { url: item.url, excerpt: item.response_body.slice(0, 400) },
            rawExcerpt: item.response_body.slice(0, 400),
          });
          const res = recordFinding({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'dast',
            title: 'DAST Passive: Sensitive Field Exposure in Response Body',
            category: 'Information Disclosure',
            severity: 'high',
            confidence: 'firm',
            affectedComponent: item.url,
            detectionMethod: 'AWM DAST Passive Body Inspection',
            evidenceId: evId,
            verificationInstructions: `Inspect captured HTTP response for ${item.url}.`,
            remediationGuidance: 'Filter internal credential hashes and secret fields from API DTOs.',
          });
          if (!res.deduplicated) alertsCreated++;
        }
      }
    } else {
      // Active mode: Spider + Controlled Active Probe (approval already verified)
      while (queue.length > 0 && visited.size < maxPages && !controller.signal.aborted) {
        const next = queue.shift()!;
        if (visited.has(next.url) || next.depth > maxDepth) continue;
        visited.add(next.url);
        discovered.add(next.url);

        try {
          const ex = await executeAndRecordHttp({
            url: next.url,
            method: 'GET',
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            scanId,
            signal: controller.signal,
            allowLocalFixture: scope.isLocalFixture,
          });

          if (ex.contentType.includes('text/html')) {
            const parsed = extractLinksAndForms(next.url, ex.responseBody);
            for (const link of parsed.links) {
              discovered.add(link);
              if (!visited.has(link) && next.depth + 1 <= maxDepth) {
                queue.push({ url: link, depth: next.depth + 1 });
              }
            }
            for (const api of parsed.apiCalls) {
              discovered.add(api);
              if (!visited.has(api) && next.depth + 1 <= maxDepth) {
                queue.push({ url: api, depth: next.depth + 1 });
              }
            }
            for (const form of parsed.forms) {
              discovered.add(form.action);
              discoveredForms.push(form);
              if (form.inputs.includes('q')) {
                const probe = new URL(form.action);
                if (probe.origin !== new URL(params.targetUrl).origin) continue;
                probe.searchParams.set('q', 'awm_dast_canary<>');
                const probeRes = await executeAndRecordHttp({
                  url: probe.toString(),
                  method: 'GET',
                  assetId: scope.asset?.id,
                  organizationId: effOrgId,
                  departmentId: effDeptId,
                  scanId,
                  signal: controller.signal,
                  allowLocalFixture: scope.isLocalFixture,
                });
                if (probeRes.responseBody.includes('awm_dast_canary<>')) {
                  const evId = recordEvidence({
                    scanId,
                    assetId: scope.asset?.id,
                    organizationId: effOrgId,
                    departmentId: effDeptId,
                    engineId: 'dast',
                    evidenceType: 'dast_active_xss',
                    title: `DAST Active Reflected Input on ${form.action}`,
                    content: { form, probeUrl: probe.toString() },
                    rawExcerpt: `GET ${probe.toString()} -> unescaped reflection detected`,
                  });
                  const res = recordFinding({
                    scanId,
                    assetId: scope.asset?.id,
                    organizationId: effOrgId,
                    departmentId: effDeptId,
                    engineId: 'dast',
                    title: 'DAST Active: Unescaped Form Input Reflection (XSS Indicator)',
                    category: 'Cross-Site Scripting',
                    severity: 'high',
                    confidence: 'firm',
                    affectedComponent: form.action,
                    detectionMethod: 'AWM DAST Form Spider + Active Reflection Probe',
                    evidenceId: evId,
                    verificationInstructions: `Submit parameter "q" to ${form.action} and verify HTML encoding.`,
                    remediationGuidance: 'Encode dynamic HTML outputs and add Content-Security-Policy.',
                  });
                  if (!res.deduplicated) alertsCreated++;
                }
              }
            }
          }

          if (ex.contentType.includes('application/json') && /passwordHash|internalSecretToken/i.test(ex.responseBody)) {
            const evId = recordEvidence({
              scanId,
              assetId: scope.asset?.id,
              organizationId: effOrgId,
              departmentId: effDeptId,
              engineId: 'dast',
              evidenceType: 'dast_api_exposure',
              title: `Sensitive JSON properties discovered during DAST crawl at ${next.url}`,
              content: { url: next.url, sample: ex.responseBody.slice(0, 500) },
              rawExcerpt: ex.responseBody.slice(0, 500),
            });
            const res = recordFinding({
              scanId,
              assetId: scope.asset?.id,
              organizationId: effOrgId,
              departmentId: effDeptId,
              engineId: 'dast',
              title: 'DAST: Sensitive Fields Exposed by Discovered API Endpoint',
              category: 'API Data Exposure',
              severity: 'high',
              confidence: 'confirmed',
              affectedComponent: next.url,
              detectionMethod: 'AWM DAST JS/Endpoint Spider + Content Inspection',
              evidenceId: evId,
              verificationInstructions: `Replay GET ${next.url} and inspect JSON keys.`,
              remediationGuidance: 'Strip password hashes and internal tokens from public API responses.',
            });
            if (!res.deduplicated) alertsCreated++;
          }
        } catch {
          // continue crawling remaining endpoints
        }

        updateScanProgress(scanId, (visited.size / maxPages) * 90);
      }
    }

    recordEvidence({
      scanId,
      assetId: scope.asset?.id,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'dast',
      evidenceType: 'dast_coverage',
      title: `DAST Discovery Coverage (${discovered.size} endpoints)`,
      content: { discovered: Array.from(discovered), mode: params.mode },
      rawExcerpt: Array.from(discovered).join('\n'),
    });

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'dast',
      status: 'OPERATIONAL',
      lastTestStatus: `DAST (${params.mode}) discovered ${discovered.size} endpoints, ${alertsCreated} alerts`,
    });

    return {
      scanId,
      discoveredEndpoints: Array.from(discovered),
      discoveredForms,
      alertsCreated,
      mode: params.mode,
    };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'DAST scan failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
