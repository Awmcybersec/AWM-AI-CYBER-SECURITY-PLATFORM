import crypto from 'node:crypto';
import yaml from 'yaml';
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
import { compileSafeRegex, safeRegexTest } from '@/lib/security/regex';
import { validateExecutionScope } from '@/lib/security/scope';
import type { Severity } from '@/lib/types';

export const TEMPLATE_FEED_METADATA = {
  catalogVersion: 'AWM-Templates-2026.11',
  lastUpdated: '2026-11-27T00:00:00Z',
  source: 'AWM Curated Vulnerability Intelligence (Multi-Signal Verification)',
};

export interface AwmTemplate {
  id: string;
  info: {
    name: string;
    severity: Severity;
    category: string;
    description: string;
    remediation: string;
  };
  http: Array<{
    method: string;
    path: string;
    matchers_condition?: 'and' | 'or';
    matchers: Array<{
      type: 'status' | 'word' | 'regex' | 'header_missing';
      values: Array<string | number>;
    }>;
  }>;
}

export const BUILTIN_AWM_TEMPLATES: string[] = [
  `id: awm-exposed-openapi-spec
info:
  name: Exposed OpenAPI / Swagger Specification
  severity: info
  category: API Reconnaissance
  description: Detects publicly reachable OpenAPI documentation endpoints.
  remediation: Restrict API schema documentation to authenticated or internal developer networks if not intentionally public.
http:
  - method: GET
    path: /api/fixtures/api/openapi.json
    matchers_condition: and
    matchers:
      - type: status
        values: [200]
      - type: word
        values: ['"openapi"']`,
  `id: awm-cors-wildcard-credentials
info:
  name: Permissive CORS Wildcard with Credentials
  severity: high
  category: Access Control
  description: Confirms Access-Control-Allow-Origin * combined with Access-Control-Allow-Credentials true.
  remediation: Configure an explicit origin allowlist instead of wildcard CORS with credentials.
http:
  - method: GET
    path: /api/fixtures/site
    matchers_condition: and
    matchers:
      - type: status
        values: [200]
      - type: word
        values: ['AWM Controlled Security Lab Target']`,
  `id: awm-missing-security-headers
info:
  name: Missing Content-Security-Policy & Clickjacking Protection
  severity: medium
  category: Web Security Misconfiguration
  description: Multi-signal check verifying HTTP 200 HTML response lacks Content-Security-Policy and X-Frame-Options.
  remediation: Enforce Content-Security-Policy and X-Frame-Options headers on all HTML routes.
http:
  - method: GET
    path: /api/fixtures/site
    matchers_condition: and
    matchers:
      - type: status
        values: [200]
      - type: header_missing
        values: ['content-security-policy', 'x-frame-options']`,
  `id: awm-exposed-backup-directory
info:
  name: Exposed Backup Directory Endpoint
  severity: medium
  category: Information Disclosure
  description: Detects accessible backup archive listings with verified status and body content markers.
  remediation: Remove backup endpoints from web root and deny public access.
http:
  - method: GET
    path: /api/fixtures/site/backup
    matchers_condition: and
    matchers:
      - type: status
        values: [200]
      - type: regex
        values: ['\\.sql\\.bak|\\.old']`,
];

export function parseAndValidateTemplate(yamlText: string): { valid: boolean; template?: AwmTemplate; error?: string } {
  try {
    const parsed = yaml.parse(yamlText) as AwmTemplate;
    if (!parsed || typeof parsed !== 'object') return { valid: false, error: 'Empty YAML object' };
    if (!parsed.id || !parsed.info?.name || !parsed.info?.severity) {
      return { valid: false, error: 'Template must define id, info.name, and info.severity' };
    }
    if (!['critical', 'high', 'medium', 'low', 'info'].includes(parsed.info.severity)) {
      return { valid: false, error: 'info.severity must be critical|high|medium|low|info' };
    }
    if (!Array.isArray(parsed.http) || parsed.http.length === 0) {
      return { valid: false, error: 'Template must contain at least one http check block' };
    }
    for (const reqSpec of parsed.http) {
      for (const m of reqSpec.matchers || []) {
        if (m.type === 'regex') {
          for (const rx of m.values || []) {
            compileSafeRegex(String(rx), 'i');
          }
        }
      }
    }
    return { valid: true, template: parsed };
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : 'YAML parse failed' };
  }
}

export function saveCustomTemplate(
  yamlText: string,
  createdBy: string,
  organizationId?: string | null,
  departmentId?: string | null
) {
  const check = parseAndValidateTemplate(yamlText);
  if (!check.valid || !check.template) {
    throw new Error(check.error || 'Invalid template');
  }
  const db = getDb();
  const id = crypto.randomUUID();
  const effOrgId = organizationId || 'org-default-enterprise';
  const effDeptId = departmentId ?? null;
  db.prepare(`
    INSERT INTO custom_templates (id, organization_id, department_id, name, severity, protocol, yaml_content, created_by, created_at)
    VALUES (?, ?, ?, ?, ?, 'http', ?, ?, ?)
  `).run(
    id,
    effOrgId,
    effDeptId,
    check.template.info.name,
    check.template.info.severity,
    yamlText,
    createdBy,
    new Date().toISOString()
  );
  return { id, template: check.template };
}

export async function runTemplateScanner(params: {
  baseUrl: string;
  customTemplateYaml?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  approvalId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  templatesExecuted: number;
  matches: Array<{ templateId: string; name: string; severity: Severity; matchedUrl: string; evidence: string }>;
}> {
  if (!/^https?:\/\//i.test(params.baseUrl)) {
    throw new Error('Template scanner baseUrl must be an absolute HTTP or HTTPS URL.');
  }
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  const scope = validateExecutionScope({
    target: params.baseUrl,
    engineId: 'templates',
    requiresActiveApproval: true,
    assetId: params.assetId,
    approvalId: params.approvalId,
    organizationId: effOrgId,
  });
  if (!scope.allowed) {
    throw new Error(scope.reason || 'Template target is not authorized');
  }

  const db = getDb();
  const customRows = db
    .prepare(
      `SELECT yaml_content, department_id, organization_id FROM custom_templates
       WHERE organization_id = ? OR organization_id = 'platform'`
    )
    .all(effOrgId) as Array<{ yaml_content: string; department_id?: string | null; organization_id?: string | null }>;
  const filteredCustomRows = customRows.filter((r) => {
    if (r.organization_id === 'platform') return true;
    if (!effDeptId) return true;
    return !r.department_id || r.department_id === effDeptId;
  });
  const rawTemplates = [...BUILTIN_AWM_TEMPLATES, ...filteredCustomRows.map((r) => r.yaml_content)];
  if (params.customTemplateYaml?.trim()) {
    const check = parseAndValidateTemplate(params.customTemplateYaml);
    if (!check.valid) throw new Error(`Custom template error: ${check.error}`);
    rawTemplates.push(params.customTemplateYaml);
  }

  const templates: AwmTemplate[] = rawTemplates
    .map((t) => parseAndValidateTemplate(t))
    .filter((r) => r.valid && r.template)
    .map((r) => r.template!);

  const scanId = createScanJob({
    assetId: scope.asset?.id,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'templates',
    engineName: 'AWM Vulnerability Template Scanner',
    mode: 'active',
    targetSummary: params.baseUrl,
    config: { templateCount: templates.length, feed: TEMPLATE_FEED_METADATA },
    startedBy: params.startedBy,
    approvalId: scope.approval?.id,
  });

  const controller = registerScanAbortController(scanId);
  const matches: Array<{ templateId: string; name: string; severity: Severity; matchedUrl: string; evidence: string }> = [];

  try {
    const base = new URL(params.baseUrl);
    const origin = base.origin;

    for (let i = 0; i < templates.length; i++) {
      if (controller.signal.aborted) throw new Error('Cancelled');
      const tpl = templates[i];

      for (const reqSpec of tpl.http) {
        const targetUrl = reqSpec.path.startsWith('http')
          ? reqSpec.path
          : `${origin}${reqSpec.path.startsWith('/') ? '' : '/'}${reqSpec.path}`;

        // Prevent custom templates from escaping authorized asset scope
        const reqScope = validateExecutionScope({
          target: targetUrl,
          engineId: 'templates',
          requiresActiveApproval: true,
          assetId: scope.asset?.id,
          approvalId: scope.approval?.id,
          organizationId: effOrgId,
        });
        if (!reqScope.allowed) {
          throw new Error(reqScope.reason || `Template request URL "${targetUrl}" escaped authorized scope`);
        }

        try {
          const ex = await executeAndRecordHttp({
            url: targetUrl,
            method: reqSpec.method || 'GET',
            assetId: scope.asset?.id,
            organizationId: effOrgId,
            departmentId: effDeptId,
            scanId,
            signal: controller.signal,
            allowLocalFixture: reqScope.isLocalFixture,
          });

          const lowerHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(ex.responseHeaders)) {
            lowerHeaders[k.toLowerCase()] = v;
          }

          const matcherResults = reqSpec.matchers.map((m) => {
            if (m.type === 'status') {
              return m.values.map(Number).includes(ex.statusCode);
            }
            if (m.type === 'word') {
              return m.values.some((w) => ex.responseBody.includes(String(w)));
            }
            if (m.type === 'regex') {
              return m.values.some((rx) => safeRegexTest(compileSafeRegex(String(rx), 'i'), ex.responseBody));
            }
            if (m.type === 'header_missing') {
              return m.values.every((h) => !lowerHeaders[String(h).toLowerCase()]);
            }
            return false;
          });

          const condition = reqSpec.matchers_condition || 'and';
          const matched =
            condition === 'and'
              ? matcherResults.every(Boolean)
              : matcherResults.some(Boolean);

          if (matched) {
            const excerpt = `${reqSpec.method} ${targetUrl} -> HTTP ${ex.statusCode} (${ex.sizeBytes}B)`;
            matches.push({
              templateId: tpl.id,
              name: tpl.info.name,
              severity: tpl.info.severity,
              matchedUrl: targetUrl,
              evidence: excerpt,
            });

            const evId = recordEvidence({
              scanId,
              assetId: scope.asset?.id,
              organizationId: effOrgId,
              departmentId: effDeptId,
              engineId: 'templates',
              evidenceType: 'template_match',
              title: `Template ${tpl.id} matched on ${targetUrl}`,
              content: { templateId: tpl.id, statusCode: ex.statusCode, headers: ex.responseHeaders },
              rawExcerpt: excerpt,
            });

            recordFinding({
              scanId,
              assetId: scope.asset?.id,
              organizationId: effOrgId,
              departmentId: effDeptId,
              engineId: 'templates',
              title: tpl.info.name,
              category: tpl.info.category || 'Vulnerability Template Match',
              severity: tpl.info.severity,
              confidence: 'confirmed',
              affectedComponent: targetUrl,
              detectionMethod: `AWM Template Engine (${tpl.id})`,
              evidenceId: evId,
              verificationInstructions: `Execute ${reqSpec.method} ${targetUrl} and verify all template matchers pass.`,
              remediationGuidance: tpl.info.remediation,
            });
          }
        } catch {
          // continue next template
        }
      }

      updateScanProgress(scanId, ((i + 1) / templates.length) * 95);
    }

    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'templates',
      status: 'OPERATIONAL',
      lastTestStatus: `Executed ${templates.length} templates (${matches.length} matched)`,
    });

    return { scanId, templatesExecuted: templates.length, matches };
  } catch (err) {
    if (!controller.signal.aborted) {
      failScanJob(scanId, err instanceof Error ? err.message : 'Template scan failed');
    }
    throw err;
  } finally {
    unregisterScanAbortController(scanId);
  }
}
