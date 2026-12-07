import yaml from 'yaml';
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

export async function runApiSecurityAssessment(params: {
  baseUrl: string;
  openApiSpecText?: string;
  graphqlEndpoint?: string;
  bolaTemplateUrl?: string;
  tokenA?: string;
  tokenB?: string;
  assetId?: string | null;
  approvalId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  parsedEndpoints: Array<{ method: string; path: string }>;
  graphqlIntrospectionEnabled: boolean;
  findingsCreated: number;
}> {
  if (!params.baseUrl || !/^https?:\/\//i.test(params.baseUrl)) {
    throw new Error('API Security baseUrl must be an absolute HTTP or HTTPS URL.');
  }
  if (Buffer.byteLength(params.openApiSpecText || '', 'utf8') > 1024 * 1024) {
    throw new Error('API Security OpenAPI document exceeds the 1MB limit.');
  }
  const scope = validateExecutionScope({
    target: params.baseUrl,
    engineId: 'api_security',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: params.organizationId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'API Security Studio requires authorized scope and Human Approval');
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
    engineId: 'api_security',
    engineName: 'AWM API Security Studio',
    mode: 'active',
    targetSummary: params.baseUrl,
    config: { hasOpenApi: Boolean(params.openApiSpecText), hasGraphql: Boolean(params.graphqlEndpoint) },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  let findingsCreated = 0;
  const parsedEndpoints: Array<{ method: string; path: string }> = [];
  let graphqlIntrospectionEnabled = false;

  try {
    // 1. Parse OpenAPI spec if provided or discover from /openapi.json
    let specObj: Record<string, unknown> | null = null;
    if (params.openApiSpecText?.trim()) {
      try {
        specObj = params.openApiSpecText.trim().startsWith('{')
          ? JSON.parse(params.openApiSpecText)
          : yaml.parse(params.openApiSpecText);
      } catch {
        // invalid spec
      }
    } else {
      try {
        const specUrl = `${params.baseUrl.replace(/\/$/, '')}/openapi.json`;
        const specRes = await executeAndRecordHttp({
          url: specUrl,
          method: 'GET',
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          scanId,
          signal: controller.signal,
          allowLocalFixture: scope.isLocalFixture,
        });
        if (specRes.statusCode === 200 && specRes.responseBody.includes('openapi')) {
          specObj = JSON.parse(specRes.responseBody);
        }
      } catch {
        // ignore if absent
      }
    }

    if (specObj && typeof specObj === 'object' && 'paths' in specObj) {
      const paths = specObj.paths as Record<string, Record<string, unknown>>;
      for (const [p, methods] of Object.entries(paths || {})) {
        for (const m of Object.keys(methods || {})) {
          if (['get', 'post', 'put', 'patch', 'delete'].includes(m.toLowerCase())) {
            parsedEndpoints.push({ method: m.toUpperCase(), path: p });
          }
        }
      }
    }
    updateScanProgress(scanId, 30);

    // 2. Test unauthenticated endpoint access & sensitive data exposure + rate-limit headers
    const base = params.baseUrl.replace(/\/$/, '');
    const endpointsToProbe =
      parsedEndpoints.length > 0
        ? parsedEndpoints.slice(0, 8).map((e) => ({
            method: e.method,
            url: `${base}${e.path.replace(/\{id\}/g, '101')}`,
          }))
        : [{ method: 'GET', url: `${base}/users` }];

    for (const ep of endpointsToProbe) {
      if (controller.signal.aborted) throw new Error('Cancelled');
      if (ep.method !== 'GET') continue;
      try {
        const ex = await executeAndRecordHttp({
          url: ep.url,
          method: 'GET',
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          scanId,
          signal: controller.signal,
          allowLocalFixture: scope.isLocalFixture,
        });

        const hdrsLower: Record<string, string> = {};
        for (const [k, v] of Object.entries(ex.responseHeaders)) {
          hdrsLower[k.toLowerCase()] = v;
        }

        if (!hdrsLower['x-ratelimit-limit'] && !hdrsLower['ratelimit-limit']) {
          const evId = recordEvidence({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'api_security',
            evidenceType: 'api_ratelimit_audit',
            title: `Rate-limit headers absent on ${ep.url}`,
            content: { url: ep.url, headers: ex.responseHeaders },
            rawExcerpt: `GET ${ep.url} (${ex.statusCode}) returned no X-RateLimit-Limit / RateLimit-Limit header.`,
          });
          const res = recordFinding({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'api_security',
            title: `Missing Rate-Limiting Telemetry / Enforcement Headers on ${new URL(ep.url).pathname}`,
            category: 'API Rate Limiting',
            severity: 'low',
            confidence: 'firm',
            affectedComponent: ep.url,
            detectionMethod: 'API Response Header Audit',
            evidenceId: evId,
            verificationInstructions: `Send GET ${ep.url} and inspect response headers for rate-limit policy headers.`,
            remediationGuidance: 'Implement API rate limiting and return standard RateLimit headers.',
          });
          if (!res.deduplicated) findingsCreated++;
        }

        if (
          ex.statusCode === 200 &&
          /(passwordHash|internalSecretToken|internalApiKeyHint|privateKey)/i.test(ex.responseBody)
        ) {
          const evId = recordEvidence({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'api_security',
            evidenceType: 'api_sensitive_data',
            title: `Sensitive fields exposed unauthenticated on ${ep.url}`,
            content: { url: ep.url, sample: ex.responseBody.slice(0, 600) },
            rawExcerpt: ex.responseBody.slice(0, 400),
          });
          const res = recordFinding({
            scanId,
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            engineId: 'api_security',
            title: `Unauthenticated API Sensitive Data Exposure (${new URL(ep.url).pathname})`,
            category: 'Excessive Data Exposure',
            severity: 'high',
            confidence: 'confirmed',
            affectedComponent: ep.url,
            detectionMethod: 'API Schema & JSON Key Inspection',
            evidenceId: evId,
            verificationInstructions: `Replay GET ${ep.url} without credentials and inspect returned JSON fields.`,
            remediationGuidance: 'Enforce authentication and strict response DTO serialization omitting credential/secret fields.',
          });
          if (!res.deduplicated) findingsCreated++;
        }
      } catch {
        // continue
      }
    }
    updateScanProgress(scanId, 65);

    // 3. GraphQL Introspection Check
    const gqlUrl = params.graphqlEndpoint || `${base}/graphql`;
    try {
      const gqlEx = await executeAndRecordHttp({
        url: gqlUrl,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: '{ __schema { queryType { name } types { name kind } } }' }),
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        scanId,
        signal: controller.signal,
        allowLocalFixture: scope.isLocalFixture,
      });
      if (gqlEx.statusCode === 200 && gqlEx.responseBody.includes('__schema')) {
        graphqlIntrospectionEnabled = true;
        const evId = recordEvidence({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'api_security',
          evidenceType: 'graphql_introspection',
          title: `GraphQL introspection enabled at ${gqlUrl}`,
          content: { url: gqlUrl, response: gqlEx.responseBody.slice(0, 600) },
          rawExcerpt: `POST ${gqlUrl} returned full __schema types.`,
        });
        const res = recordFinding({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'api_security',
          title: 'GraphQL Introspection Enabled in Target Endpoint',
          category: 'API Information Disclosure',
          severity: 'medium',
          confidence: 'confirmed',
          affectedComponent: gqlUrl,
          detectionMethod: 'GraphQL __schema Introspection Query',
          evidenceId: evId,
          verificationInstructions: `Send POST ${gqlUrl} with { __schema { queryType { name } } }.`,
          remediationGuidance: 'Disable GraphQL introspection in production environments.',
        });
        if (!res.deduplicated) findingsCreated++;
      }
    } catch {
      // no graphql
    }

    // 4. Optional BOLA / IDOR Boundary Check
    if (params.bolaTemplateUrl) {
      const urlB = params.bolaTemplateUrl.replace('{id}', '102');
      const headersB: Record<string, string> = params.tokenA
        ? { Authorization: `Bearer ${params.tokenA}` }
        : {};
      const bolaEx = await executeAndRecordHttp({
        url: urlB,
        method: 'GET',
        headers: headersB,
        assetId: scope.asset?.id,
        organizationId: effOrgId,
        departmentId: effDeptId,
        scanId,
        signal: controller.signal,
        allowLocalFixture: scope.isLocalFixture,
      });
      if (bolaEx.statusCode === 200) {
        const evId = recordEvidence({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'api_security',
          evidenceType: 'api_bola_check',
          title: `Object ID 102 accessible at ${urlB} (HTTP 200)`,
          content: { url: urlB, statusCode: bolaEx.statusCode, bodyExcerpt: bolaEx.responseBody.slice(0, 400) },
          rawExcerpt: `GET ${urlB} returned HTTP 200 without ownership rejection.`,
        });
        const res = recordFinding({
          scanId,
          assetId: scope.asset?.id,
          organizationId: effOrgId,
          departmentId: effDeptId,
          engineId: 'api_security',
          title: 'Potential Broken Object Level Authorization (BOLA / IDOR)',
          category: 'Broken Access Control',
          severity: 'high',
          confidence: 'firm',
          affectedComponent: urlB,
          detectionMethod: 'Cross-Object Authorization Probe',
          evidenceId: evId,
          verificationInstructions: `Request ${urlB} using User A's credentials and verify object ownership enforcement.`,
          remediationGuidance: 'Enforce server-side object ownership checks against the authenticated principal.',
        });
        if (!res.deduplicated) findingsCreated++;
      }
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'api_security',
      status: 'OPERATIONAL',
      lastTestStatus: `Audited API (${parsedEndpoints.length} OpenAPI ops, GraphQL introspection=${graphqlIntrospectionEnabled})`,
    });

    return { scanId, parsedEndpoints, graphqlIntrospectionEnabled, findingsCreated };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'API security scan failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
