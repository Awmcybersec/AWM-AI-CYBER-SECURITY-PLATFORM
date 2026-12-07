'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import yaml from 'yaml';
import { CheckCircle2, FileCode2, Play, Save, Search, Send, ShieldAlert, Webhook } from 'lucide-react';
import { apiFetch, severityLabelClass } from '../awm-api';
import HttpMessageViewer from '../studio/HttpMessageViewer';
import {
  StudioFindingsPane,
  StudioMode,
  StudioWorkspaceHeader,
  useEngineTelemetry,
} from '../studio/StudioChrome';
import type { ExecutionRuntimeRecord } from '@/lib/types';

interface ParsedCatalogTemplate {
  id: string;
  name: string;
  severity: string;
  category: string;
  source: 'builtin' | 'custom';
  yamlText: string;
}

const DEFAULT_CUSTOM_YAML = `id: awm-custom-robots-check
info:
  name: Robots.txt Administrative Path Disclosure
  severity: info
  category: Reconnaissance
  description: Checks if robots.txt exposes admin or backup paths.
  remediation: Avoid relying on robots.txt for access control.
http:
  - method: GET
    path: /api/fixtures/site/robots.txt
    matchers_condition: and
    matchers:
      - type: status
        values: [200]
      - type: word
        values: ['Disallow:']`;

const TEMPLATES_LEARNING_GUIDE = {
  whatIsTested:
    'Multi-signal HTTP conditions (status codes + body words/regex + missing security headers) defined in declarative YAML templates.',
  whyItMatters:
    'Structured templates allow repeatable verification across regression tests and custom organizational security policies.',
  engineMechanism:
    'Parses built-in and SQLite-stored custom YAML templates, validates safe regexes and scope containment, and evaluates multi-matcher HTTP rules.',
  interpretingResults:
    'Every matched template records exact HTTP evidence rather than relying on version-banner heuristics alone.',
  remediationFocus:
    'Address exposed OpenAPI/backup paths, enforce missing security headers, and restrict wildcard CORS configurations.',
};

export function TemplatesStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [baseUrl, setBaseUrl] = useState('http://127.0.0.1:3000/api/fixtures/site');
  const [customYaml, setCustomYaml] = useState(DEFAULT_CUSTOM_YAML);
  const [feedInfo, setFeedInfo] = useState<{ catalogVersion: string; lastUpdated: string; source: string } | null>(null);
  const [catalog, setCatalog] = useState<ParsedCatalogTemplate[]>([]);
  const [catalogQuery, setCatalogQuery] = useState('');
  const [sevFilter, setSevFilter] = useState('all');
  const [matches, setMatches] = useState<
    Array<{ templateId: string; name: string; severity: string; matchedUrl: string; evidence: string }>
  >([]);
  const [templatesExecuted, setTemplatesExecuted] = useState<number | null>(null);
  const [validationState, setValidationState] = useState<{ ok: boolean; msg: string } | null>(null);
  const [runtimeId, setRuntimeId] = useState('native_awm');
  const [runtimes, setRuntimes] = useState<ExecutionRuntimeRecord[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('templates', busy);

  const loadCatalog = useCallback(async () => {
    try {
      const res = await apiFetch<{
        feedMetadata: { catalogVersion: string; lastUpdated: string; source: string };
        builtinTemplates: string[];
        customTemplates: Array<{ id: string; name: string; severity: string; yaml_content: string }>;
      }>('/api/engines/templates');
      setFeedInfo(res.feedMetadata);
      const parsed: ParsedCatalogTemplate[] = [];
      for (const raw of res.builtinTemplates || []) {
        try {
          const doc = yaml.parse(raw) as { id?: string; info?: { name?: string; severity?: string; category?: string } };
          parsed.push({
            id: doc?.id || 'builtin',
            name: doc?.info?.name || 'Built-in Template',
            severity: doc?.info?.severity || 'info',
            category: doc?.info?.category || 'General',
            source: 'builtin',
            yamlText: raw,
          });
        } catch {
          // ignore malformed
        }
      }
      for (const c of res.customTemplates || []) {
        parsed.push({
          id: c.id,
          name: c.name,
          severity: c.severity,
          category: 'Custom',
          source: 'custom',
          yamlText: c.yaml_content,
        });
      }
      setCatalog(parsed);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    let active = true;
    apiFetch<{
      builtinTemplates: string[];
      customTemplates: Array<{ id: string; name: string; severity: string; yaml_content: string }>;
    }>('/api/engines/templates')
      .then((res) => {
        if (!active) return;
        const parsed: ParsedCatalogTemplate[] = [];
        for (const raw of res.builtinTemplates || []) {
          try {
            const doc = yaml.parse(raw) as { id?: string; info?: { name?: string; severity?: string; category?: string } };
            parsed.push({
              id: doc?.id || 'builtin',
              name: doc?.info?.name || 'Built-in Template',
              severity: doc?.info?.severity || 'info',
              category: doc?.info?.category || 'General',
              source: 'builtin',
              yamlText: raw,
            });
          } catch {
            // ignore malformed
          }
        }
        for (const c of res.customTemplates || []) {
          parsed.push({
            id: c.id,
            name: c.name,
            severity: c.severity,
            category: 'Custom',
            source: 'custom',
            yamlText: c.yaml_content,
          });
        }
        setCatalog(parsed);
      })
      .catch(() => {});
    apiFetch<{ runtimes: ExecutionRuntimeRecord[] }>('/api/runtimes')
      .then((res) => {
        if (active) setRuntimes(res.runtimes || []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const filteredCatalog = useMemo(() => {
    return catalog.filter((t) => {
      const q = catalogQuery.trim().toLowerCase();
      const matchText = !q || t.name.toLowerCase().includes(q) || t.id.toLowerCase().includes(q) || t.category.toLowerCase().includes(q);
      const matchSev = sevFilter === 'all' || t.severity === sevFilter;
      return matchText && matchSev;
    });
  }, [catalog, catalogQuery, sevFilter]);

  const validateYaml = async () => {
    setError(null);
    try {
      const res = await apiFetch<{ valid: boolean; error?: string }>('/api/engines/templates', {
        method: 'POST',
        body: JSON.stringify({ action: 'validate', yamlContent: customYaml }),
      });
      setValidationState({
        ok: res.valid,
        msg: res.valid ? 'YAML Template Schema Validated' : `Schema Error: ${res.error}`,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Validation failed');
    }
  };

  const saveTemplate = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/engines/templates', {
        method: 'POST',
        body: JSON.stringify({ action: 'save', yamlContent: customYaml }),
      });
      setValidationState({ ok: true, msg: 'Custom template persisted to AWM Template Library' });
      await loadCatalog();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save custom template');
    } finally {
      setBusy(false);
    }
  };

  const runScan = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ matches: typeof matches; templatesExecuted: number }>('/api/engines/templates', {
        method: 'POST',
        body: JSON.stringify({ baseUrl, customTemplateYaml: customYaml, runtimeId }),
      });
      setMatches(res.matches);
      setTemplatesExecuted(res.templatesExecuted);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Template scan failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="templates"
        title="AWM Vulnerability Template Scanner"
        subtitle={
          feedInfo
            ? `${feedInfo.catalogVersion} · Updated ${new Date(feedInfo.lastUpdated).toLocaleDateString()} · Multi-signal YAML verification`
            : 'Multi-signal YAML template engine with custom rule validation & persistence.'
        }
        mode={mode}
        onModeChange={setMode}
        targetInput={baseUrl}
        requiresApproval={true}
        telemetry={telemetry}
        learningGuide={TEMPLATES_LEARNING_GUIDE}
      />

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-4">
            <label className="block text-[11px] text-slate-400 mb-1">Authorized Target Base URL</label>
            <input
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Engine / Runtime</label>
            <select
              value={runtimeId}
              onChange={(e) => setRuntimeId(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option value="native_awm">Native AWM YAML</option>
              {runtimes.map((rt) => (
                <option key={rt.id} value={rt.id}>
                  Nuclei ({rt.name})
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-2">
            <button
              onClick={validateYaml}
              className="w-full py-2 px-3 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 text-xs font-medium rounded"
            >
              Validate YAML
            </button>
          </div>
          <div className="md:col-span-2">
            <button
              onClick={saveTemplate}
              disabled={busy}
              className="w-full py-2 px-3 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-sky-300 text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Save className="w-3.5 h-3.5" /> Save Custom
            </button>
          </div>
          <div className="md:col-span-2">
            <button
              onClick={runScan}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> {busy ? 'Running...' : 'Execute All'}
            </button>
          </div>
        </div>

        {validationState && (
          <div
            className={`px-3 py-1.5 rounded border text-xs flex items-center gap-1.5 ${
              validationState.ok
                ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-300'
                : 'bg-rose-950/40 border-rose-500/40 text-rose-300'
            }`}
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>{validationState.msg}</span>
          </div>
        )}

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* 3-Pane Template Workbench: Catalog | YAML Editor | Match Evidence */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden flex flex-col">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-white">Template Catalog ({filteredCatalog.length})</span>
              <select
                value={sevFilter}
                onChange={(e) => setSevFilter(e.target.value)}
                className="px-1.5 py-0.5 text-[11px] bg-[#070b14] border border-slate-700 rounded text-slate-300"
              >
                <option value="all">All</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-2" />
              <input
                value={catalogQuery}
                onChange={(e) => setCatalogQuery(e.target.value)}
                placeholder="Search templates..."
                className="w-full pl-7 pr-2 py-1 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>
          </div>
          <div className="p-2 space-y-1.5 max-h-80 overflow-y-auto">
            {filteredCatalog.map((tpl) => (
              <button
                key={`${tpl.source}-${tpl.id}`}
                onClick={() => setCustomYaml(tpl.yamlText)}
                className="w-full p-2 text-left bg-[#070b14] hover:bg-[#111a2e] border border-slate-800/80 rounded space-y-1"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-slate-200 truncate">{tpl.name}</span>
                  <span className={`px-1.5 py-0.5 rounded border font-mono text-[10px] uppercase ${severityLabelClass(tpl.severity)}`}>
                    {tpl.severity}
                  </span>
                </div>
                <div className="font-mono text-[10px] text-slate-500 flex justify-between">
                  <span>{tpl.id}</span>
                  <span>{tpl.source.toUpperCase()}</span>
                </div>
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2">
          <div className="text-xs font-semibold text-white flex items-center gap-1.5">
            <FileCode2 className="w-3.5 h-3.5 text-sky-400" /> YAML Rule Editor
          </div>
          <textarea
            rows={15}
            value={customYaml}
            onChange={(e) => setCustomYaml(e.target.value)}
            className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
          />
        </div>

        <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2">
          <div className="text-xs font-semibold text-white flex items-center justify-between">
            <span>Execution Matches ({matches.length})</span>
            {templatesExecuted !== null && (
              <span className="font-mono text-[11px] text-slate-400">{templatesExecuted} executed</span>
            )}
          </div>
          <div className="space-y-2 max-h-80 overflow-y-auto">
            {matches.length === 0 ? (
              <p className="text-xs text-slate-500 py-8 text-center">
                Execute templates to inspect verified multi-signal matches.
              </p>
            ) : (
              matches.map((m, i) => (
                <div key={`${m.templateId}-${i}`} className="p-2.5 bg-[#070b14] border border-slate-800 rounded text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-white">{m.name}</span>
                    <span className={`px-1.5 py-0.5 rounded border font-mono text-[10px] uppercase ${severityLabelClass(m.severity)}`}>
                      {m.severity}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-sky-400 break-all">{m.matchedUrl}</div>
                  <div className="font-mono text-[11px] text-slate-400">{m.evidence}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} title="Template Engine Findings" />
    </div>
  );
}

const API_LEARNING_GUIDE = {
  whatIsTested:
    'REST OpenAPI endpoint inventories, GraphQL __schema introspection exposure, rate-limit headers, sensitive DTO keys, and BOLA/IDOR authorization boundaries.',
  whyItMatters:
    'Broken Object Level Authorization (BOLA) and exposed internal schema fields are the top causes of API data breaches.',
  engineMechanism:
    'Ingests OpenAPI JSON/YAML, runs GraphQL introspection checks, inspects JSON keys, and compares cross-object access with optional test tokens.',
  interpretingResults:
    'Review the Endpoint Tree and inspect REST responses for passwordHash/token leaks or HTTP 200 responses on unauthorized object IDs.',
  remediationFocus:
    'Enforce object-level ownership checks per authenticated user, disable GraphQL introspection in production, and serialize safe response DTOs.',
};

export function ApiSecurityStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [baseUrl, setBaseUrl] = useState('http://127.0.0.1:3000/api/fixtures/api');
  const [bolaTemplateUrl, setBolaTemplateUrl] = useState('http://127.0.0.1:3000/api/fixtures/api/users/{id}');
  const [graphqlEndpoint, setGraphqlEndpoint] = useState('http://127.0.0.1:3000/api/fixtures/api/graphql');
  const [tokenA, setTokenA] = useState('');
  const [openApiSpecText, setOpenApiSpecText] = useState('');
  const [result, setResult] = useState<{
    scanId: string;
    parsedEndpoints: Array<{ method: string; path: string }>;
    graphqlIntrospectionEnabled: boolean;
    findingsCreated: number;
  } | null>(null);

  // Interactive REST probe via Repeater endpoint
  const [restMethod, setRestMethod] = useState('GET');
  const [restUrl, setRestUrl] = useState('http://127.0.0.1:3000/api/fixtures/api/users');
  const [restBody, setRestBody] = useState('');
  const [restResponse, setRestResponse] = useState<{
    statusCode?: number;
    sizeBytes?: number;
    durationMs?: number;
    contentType?: string;
    responseHeaders?: Record<string, string>;
    responseBody?: string;
  } | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const telemetry = useEngineTelemetry('api_security', busy);

  const runAudit = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<NonNullable<typeof result>>('/api/engines/api-security', {
        method: 'POST',
        body: JSON.stringify({
          baseUrl,
          bolaTemplateUrl,
          graphqlEndpoint,
          tokenA: tokenA.trim() || undefined,
          openApiSpecText: openApiSpecText.trim() || undefined,
        }),
      });
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API security audit failed');
    } finally {
      setBusy(false);
    }
  };

  const sendRestProbe = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ exchange: NonNullable<typeof restResponse> }>('/api/engines/web', {
        method: 'POST',
        body: JSON.stringify({
          action: 'repeater',
          url: restUrl,
          method: restMethod,
          headers: tokenA.trim() ? { Authorization: `Bearer ${tokenA.trim()}` } : {},
          body: restBody,
        }),
      });
      setRestResponse(res.exchange);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'REST test request failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="api_security"
        title="AWM API Security Studio (REST, GraphQL & BOLA)"
        subtitle="OpenAPI ingestion, endpoint explorer, interactive REST tester, GraphQL introspection detection, and BOLA/IDOR authorization checks."
        mode={mode}
        onModeChange={setMode}
        targetInput={baseUrl}
        requiresApproval={true}
        telemetry={telemetry}
        learningGuide={API_LEARNING_GUIDE}
      />

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-4">
            <label className="block text-[11px] text-slate-400 mb-1">API Base URL</label>
            <input
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-4">
            <label className="block text-[11px] text-slate-400 mb-1">BOLA / IDOR Template ({'{id}'})</label>
            <input
              value={bolaTemplateUrl}
              onChange={(e) => setBolaTemplateUrl(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Test Bearer Token (optional)</label>
            <input
              type="password"
              value={tokenA}
              onChange={(e) => setTokenA(e.target.value)}
              placeholder="Optional token"
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <button
              onClick={runAudit}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Webhook className="w-3.5 h-3.5" /> {busy ? 'Auditing...' : 'Audit API'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">GraphQL Endpoint</label>
            <input
              value={graphqlEndpoint}
              onChange={(e) => setGraphqlEndpoint(e.target.value)}
              className="w-full px-2.5 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Optional OpenAPI JSON / YAML Override</label>
            <input
              value={openApiSpecText}
              onChange={(e) => setOpenApiSpecText(e.target.value)}
              placeholder="Leave blank to auto-fetch /openapi.json"
              className="w-full px-2.5 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
        </div>

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* Split Endpoint Tree + REST Tester */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-white">OpenAPI Endpoints &amp; GraphQL</span>
            {result && (
              <span className="font-mono text-[11px] text-emerald-400">{result.findingsCreated} findings</span>
            )}
          </div>
          {result && (
            <div
              className={`p-2 rounded border font-mono text-[11px] flex items-center gap-1.5 ${
                result.graphqlIntrospectionEnabled
                  ? 'bg-amber-950/30 border-amber-500/40 text-amber-300'
                  : 'bg-[#070b14] border-slate-800 text-slate-400'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
              <span>GraphQL Introspection: {result.graphqlIntrospectionEnabled ? 'ENABLED' : 'Disabled / Not Detected'}</span>
            </div>
          )}

          <div className="space-y-1 max-h-64 overflow-y-auto font-mono text-[11px]">
            {!result?.parsedEndpoints.length ? (
              <p className="text-slate-500 py-6 text-center">
                Run Audit API to parse OpenAPI paths and populate endpoints.
              </p>
            ) : (
              result.parsedEndpoints.map((ep, i) => (
                <button
                  key={`${ep.method}-${ep.path}-${i}`}
                  onClick={() => {
                    setRestMethod(ep.method);
                    setRestUrl(`${baseUrl.replace(/\/$/, '')}${ep.path.replace(/\{id\}/g, '101')}`);
                  }}
                  className="w-full px-2.5 py-1.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-800 rounded flex items-center gap-2 text-left"
                >
                  <span className="text-sky-400 font-semibold w-12 shrink-0">{ep.method}</span>
                  <span className="text-slate-200 truncate">{ep.path}</span>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-8 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
          <div className="text-xs font-semibold text-white">Interactive REST Request Tester</div>
          <div className="flex items-center gap-2">
            <select
              value={restMethod}
              onChange={(e) => setRestMethod(e.target.value)}
              className="px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            >
              <option>GET</option>
              <option>POST</option>
              <option>PUT</option>
              <option>DELETE</option>
            </select>
            <input
              value={restUrl}
              onChange={(e) => setRestUrl(e.target.value)}
              className="flex-1 px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
            <button
              onClick={sendRestProbe}
              disabled={busy}
              className="px-3 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center gap-1"
            >
              <Send className="w-3.5 h-3.5" /> Test
            </button>
          </div>
          {restMethod !== 'GET' && (
            <textarea
              rows={3}
              value={restBody}
              onChange={(e) => setRestBody(e.target.value)}
              placeholder='{"query": "..."}'
              className="w-full p-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          )}
          <HttpMessageViewer
            title="REST API Response"
            kind="response"
            maxHeightClass="max-h-60"
            payload={
              restResponse
                ? {
                    statusCode: restResponse.statusCode,
                    headers: restResponse.responseHeaders,
                    body: restResponse.responseBody,
                    contentType: restResponse.contentType,
                    durationMs: restResponse.durationMs,
                    sizeBytes: restResponse.sizeBytes,
                  }
                : null
            }
          />
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} title="API Security Findings" />
    </div>
  );
}
