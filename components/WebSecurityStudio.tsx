'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowRightLeft,
  Cable,
  ChevronRight,
  Download,
  FolderTree,
  Globe,
  Lock,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch, getAuthToken } from './awm-api';
import HttpMessageViewer from './studio/HttpMessageViewer';
import {
  StudioFindingsPane,
  StudioMode,
  StudioWorkspaceHeader,
  useEngineTelemetry,
} from './studio/StudioChrome';

type WebTab =
  | 'dashboard'
  | 'sitemap'
  | 'proxy'
  | 'intercept'
  | 'history'
  | 'repeater'
  | 'intruder'
  | 'decoder'
  | 'comparer'
  | 'scanner'
  | 'websocket'
  | 'findings';

interface HttpHistoryRow {
  id: string;
  method: string;
  url: string;
  host: string;
  path: string;
  status_code: number;
  content_type: string;
  request_headers_json: string;
  request_body: string;
  response_headers_json: string;
  response_body: string;
  duration_ms: number;
  size_bytes: number;
  is_intercepted?: number;
  intercept_action?: string | null;
  source?: string;
  created_at: string;
}

interface ProxyQueueRow {
  id: string;
  method: string;
  url: string;
  headers_json: string;
  body: string;
  status: string;
  response_status: number | null;
  response_headers_json?: string | null;
  response_body: string | null;
  created_at: string;
}

interface ProxyListenerStatus {
  running: boolean;
  host: string;
  port: number | null;
  interceptEnabled: boolean;
  mitmEnabled: boolean;
  requestsProxied: number;
  connectTunnels: number;
  blockedRequests: number;
  ca: {
    subject: string;
    fingerprintSha256: string;
    createdAt: string;
    hasPrivateKey: boolean;
  };
}

interface RepeaterTabItem {
  id: string;
  label: string;
  method: string;
  url: string;
  headersText: string;
  body: string;
  result: {
    statusCode?: number;
    sizeBytes?: number;
    durationMs?: number;
    contentType?: string;
    responseHeaders?: Record<string, string>;
    responseBody?: string;
  } | null;
}

interface IntruderRow {
  payload: string;
  url: string;
  statusCode: number;
  sizeBytes: number;
  durationMs: number;
  matched: boolean;
  error?: string;
}

interface EventConsoleEntry {
  ts: string;
  level: 'info' | 'warn' | 'error';
  message: string;
}

const WEB_LEARNING_GUIDE = {
  whatIsTested:
    'HTTP/HTTPS requests, response headers, cookies, CORS rules, reflected XSS indicators, path traversal probes, parameters, and WebSocket handshakes.',
  whyItMatters:
    'Web entry points expose session tokens, business logic, and injection sinks directly to untrusted network traffic.',
  engineMechanism:
    'AWM executes real Node HTTP/HTTPS/CONNECT proxy tunnels and SSRF-validated HTTP requests, recording every byte in SQLite http_history.',
  interpretingResults:
    'Inspect status differentials, content lengths, Set-Cookie flags, and unescaped canary reflections across HTTP History and Findings.',
  remediationFocus:
    'Enforce strict CSP/HSTS/HttpOnly/SameSite headers, allowlisted CORS, context-aware HTML output encoding, and path canonicalization.',
};

const PAYLOAD_PRESETS: Record<string, string> = {
  paths: 'admin\nbackup\nrobots.txt\nhealth\nconfig\n.env\nnonexistent',
  xss: 'awm_canary_1\n"<>awm\n<svg/onload=awm>\n\'"><awm>',
  sqli: "1\n1'\n1 AND 1=1\n1 AND 1=2\n1 OR 1=1",
};

export default function WebSecurityStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [tab, setTab] = useState<WebTab>('repeater');

  const [history, setHistory] = useState<HttpHistoryRow[]>([]);
  const [proxyQueue, setProxyQueue] = useState<ProxyQueueRow[]>([]);
  const [siteMap, setSiteMap] = useState<Record<string, Array<{ path: string; methods: string[]; lastStatus: number }>>>({});
  const [proxyStatus, setProxyStatus] = useState<ProxyListenerStatus | null>(null);

  // History filters & selection
  const [historyFilter, setHistoryFilter] = useState('');
  const [methodFilter, setMethodFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [contentTypeFilter, setContentTypeFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [selectedHistory, setSelectedHistory] = useState<HttpHistoryRow | null>(null);

  // Site map host selection
  const [selectedHost, setSelectedHost] = useState<string | null>(null);
  const [selectedSitePath, setSelectedSitePath] = useState<string | null>(null);

  // Multi-tab Repeater
  const [repeaterTabs, setRepeaterTabs] = useState<RepeaterTabItem[]>([
    {
      id: 'rep-1',
      label: '1',
      method: 'GET',
      url: 'http://127.0.0.1:3000/api/fixtures/site',
      headersText: '{\n  "X-AWM-Test": "repeater"\n}',
      body: '',
      result: null,
    },
  ]);
  const [activeRepId, setActiveRepId] = useState('rep-1');

  // Proxy & Intercept editing
  const [proxyPortInput, setProxyPortInput] = useState('8888');
  const [proxyEnqueueUrl, setProxyEnqueueUrl] = useState('http://127.0.0.1:3000/api/fixtures/site/search?q=intercept');
  const [proxyEnqueueMethod, setProxyEnqueueMethod] = useState('GET');
  const [proxyEnqueueBody, setProxyEnqueueBody] = useState('');
  const [selectedQueueId, setSelectedQueueId] = useState<string | null>(null);
  const [interceptDrafts, setInterceptDrafts] = useState<
    Record<string, { method: string; url: string; headers: string; body: string }>
  >({});

  // Intruder
  const [intMethod, setIntMethod] = useState('GET');
  const [intUrl, setIntUrl] = useState('http://127.0.0.1:3000/api/fixtures/site/§path§');
  const [intHeaders, setIntHeaders] = useState('{}');
  const [intBody, setIntBody] = useState('');
  const [intPayloads, setIntPayloads] = useState(PAYLOAD_PRESETS.paths);
  const [intRegex, setIntRegex] = useState('lab-backup|Disallowed|lab-admin');
  const [intConcurrency, setIntConcurrency] = useState(3);
  const [intDelayMs, setIntDelayMs] = useState(30);
  const [intResults, setIntResults] = useState<IntruderRow[]>([]);
  const [selectedIntruderRow, setSelectedIntruderRow] = useState<IntruderRow | null>(null);

  // Decoder
  const [decInput, setDecInput] = useState('{"awm":"security_test"}');
  const [decOutput, setDecOutput] = useState('');
  const [decSteps, setDecSteps] = useState<string[]>([]);

  // Comparer
  const [compA, setCompA] = useState('HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"count": 2, "status": "ok"}');
  const [compB, setCompB] = useState('HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"count": 0, "status": "empty"}');

  // Scanner
  const [scanUrl, setScanUrl] = useState('http://127.0.0.1:3000/api/fixtures/site');
  const [scanSummary, setScanSummary] = useState<{ scanId: string; findingsCreated: number } | null>(null);

  // WebSocket inline studio tab
  const [wsUrl, setWsUrl] = useState('ws://127.0.0.1:3000/ws');
  const [wsAuthHeader, setWsAuthHeader] = useState('');
  const [wsResult, setWsResult] = useState<Record<string, unknown> | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [events, setEvents] = useState<EventConsoleEntry[]>([]);

  const telemetry = useEngineTelemetry('web_studio', busy);

  const logEvent = useCallback((level: 'info' | 'warn' | 'error', message: string) => {
    setEvents((prev) => [{ ts: new Date().toLocaleTimeString(), level, message }, ...prev].slice(0, 40));
  }, []);

  const loadTraffic = useCallback(async () => {
    try {
      const qs = new URLSearchParams();
      if (historyFilter.trim()) qs.set('q', historyFilter.trim());
      if (methodFilter) qs.set('method', methodFilter);
      if (statusFilter.trim()) qs.set('status', statusFilter.trim());
      if (contentTypeFilter.trim()) qs.set('contentType', contentTypeFilter.trim());
      if (sourceFilter) qs.set('source', sourceFilter);

      const [res, pStatus] = await Promise.all([
        apiFetch<{
          history: HttpHistoryRow[];
          proxyQueue: ProxyQueueRow[];
          siteMap: Record<string, Array<{ path: string; methods: string[]; lastStatus: number }>>;
        }>(`/api/engines/web?${qs.toString()}`),
        apiFetch<ProxyListenerStatus>('/api/engines/web/proxy').catch(() => null),
      ]);
      setHistory(res.history);
      setProxyQueue(res.proxyQueue);
      setSiteMap(res.siteMap);
      if (pStatus) setProxyStatus(pStatus);
      setSelectedHistory((prev) => (prev ? res.history.find((h) => h.id === prev.id) || res.history[0] || null : res.history[0] || null));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Web Studio traffic');
    }
  }, [historyFilter, methodFilter, statusFilter, contentTypeFilter, sourceFilter]);

  useEffect(() => {
    let active = true;
    const qs = new URLSearchParams();
    if (historyFilter.trim()) qs.set('q', historyFilter.trim());
    if (methodFilter) qs.set('method', methodFilter);
    if (statusFilter.trim()) qs.set('status', statusFilter.trim());
    if (contentTypeFilter.trim()) qs.set('contentType', contentTypeFilter.trim());
    if (sourceFilter) qs.set('source', sourceFilter);

    Promise.all([
      apiFetch<{
        history: HttpHistoryRow[];
        proxyQueue: ProxyQueueRow[];
        siteMap: Record<string, Array<{ path: string; methods: string[]; lastStatus: number }>>;
      }>(`/api/engines/web?${qs.toString()}`),
      apiFetch<ProxyListenerStatus>('/api/engines/web/proxy').catch(() => null),
    ])
      .then(([res, pStatus]) => {
        if (!active) return;
        setHistory(res.history);
        setProxyQueue(res.proxyQueue);
        setSiteMap(res.siteMap);
        if (pStatus) setProxyStatus(pStatus);
        setSelectedHistory((prev) => (prev ? res.history.find((h) => h.id === prev.id) || res.history[0] || null : res.history[0] || null));
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load Web Studio traffic');
      });
    return () => {
      active = false;
    };
  }, [historyFilter, methodFilter, statusFilter, contentTypeFilter, sourceFilter]);

  const pendingQueue = useMemo(() => proxyQueue.filter((q) => q.status === 'pending'), [proxyQueue]);
  const activeQueueItem = useMemo(
    () => pendingQueue.find((q) => q.id === selectedQueueId) || pendingQueue[0] || null,
    [pendingQueue, selectedQueueId]
  );

  const activeInterceptDraft = useMemo(() => {
    if (!activeQueueItem) return { method: 'GET', url: '', headers: '{}', body: '' };
    return (
      interceptDrafts[activeQueueItem.id] || {
        method: activeQueueItem.method,
        url: activeQueueItem.url,
        headers: activeQueueItem.headers_json || '{}',
        body: activeQueueItem.body || '',
      }
    );
  }, [activeQueueItem, interceptDrafts]);

  const editIntMethod = activeInterceptDraft.method;
  const editIntUrl = activeInterceptDraft.url;
  const editIntHeaders = activeInterceptDraft.headers;
  const editIntBody = activeInterceptDraft.body;

  const updateActiveInterceptDraft = (patch: Partial<{ method: string; url: string; headers: string; body: string }>) => {
    if (!activeQueueItem) return;
    setInterceptDrafts((prev) => ({
      ...prev,
      [activeQueueItem.id]: {
        ...(prev[activeQueueItem.id] || {
          method: activeQueueItem.method,
          url: activeQueueItem.url,
          headers: activeQueueItem.headers_json || '{}',
          body: activeQueueItem.body || '',
        }),
        ...patch,
      },
    }));
  };
  const setEditIntMethod = (method: string) => updateActiveInterceptDraft({ method });
  const setEditIntUrl = (url: string) => updateActiveInterceptDraft({ url });
  const setEditIntHeaders = (headers: string) => updateActiveInterceptDraft({ headers });
  const setEditIntBody = (body: string) => updateActiveInterceptDraft({ body });

  const activeRep = useMemo(
    () => repeaterTabs.find((t) => t.id === activeRepId) || repeaterTabs[0],
    [repeaterTabs, activeRepId]
  );

  const updateActiveRep = (patch: Partial<RepeaterTabItem>) => {
    setRepeaterTabs((prev) => prev.map((t) => (t.id === activeRep.id ? { ...t, ...patch } : t)));
  };

  const sendToRepeater = (item: { method: string; url: string; headers?: string; body?: string; label?: string }) => {
    const newId = `rep-${Date.now()}`;
    const nextNum = repeaterTabs.length + 1;
    let formattedHeaders = '{}';
    try {
      formattedHeaders = item.headers ? JSON.stringify(JSON.parse(item.headers), null, 2) : '{}';
    } catch {
      formattedHeaders = item.headers || '{}';
    }
    setRepeaterTabs((prev) => [
      ...prev,
      {
        id: newId,
        label: item.label || String(nextNum),
        method: item.method || 'GET',
        url: item.url,
        headersText: formattedHeaders,
        body: item.body || '',
        result: null,
      },
    ]);
    setActiveRepId(newId);
    setTab('repeater');
    logEvent('info', `Loaded ${item.method} ${item.url} into Repeater Tab ${nextNum}`);
  };

  const sendToIntruder = (item: { method: string; url: string; headers?: string; body?: string }) => {
    setIntMethod(item.method || 'GET');
    setIntUrl(item.url);
    setIntHeaders(item.headers || '{}');
    setIntBody(item.body || '');
    setTab('intruder');
    logEvent('info', `Loaded ${item.url} into Intruder`);
  };

  const controlProxy = async (payload: Record<string, unknown>) => {
    setBusy(true);
    setError(null);
    try {
      const status = await apiFetch<ProxyListenerStatus>('/api/engines/web/proxy', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setProxyStatus(status);
      logEvent('info', `Proxy action "${String(payload.action)}" applied (running=${status.running}, port=${status.port ?? 'N/A'})`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Proxy control failed';
      setError(msg);
      logEvent('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const downloadRootCa = async () => {
    setError(null);
    try {
      const token = getAuthToken();
      const res = await fetch('/api/engines/web/proxy?download=ca', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} while downloading CA certificate`);
      const pem = await res.text();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([pem], { type: 'application/x-x509-ca-cert' }));
      a.download = 'awm-proxy-root-ca.crt';
      a.click();
      logEvent('info', 'Downloaded AWM Proxy Root CA (.crt)');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'CA download failed';
      setError(msg);
      logEvent('error', msg);
    }
  };

  const sendRepeater = async () => {
    setBusy(true);
    setError(null);
    try {
      const headers = activeRep.headersText.trim() ? JSON.parse(activeRep.headersText) : {};
      const res = await apiFetch<{ exchange: NonNullable<RepeaterTabItem['result']> }>('/api/engines/web', {
        method: 'POST',
        body: JSON.stringify({
          action: 'repeater',
          url: activeRep.url,
          method: activeRep.method,
          headers,
          body: activeRep.body,
        }),
      });
      updateActiveRep({ result: res.exchange });
      logEvent('info', `Repeater ${activeRep.method} ${activeRep.url} -> HTTP ${res.exchange.statusCode} (${res.exchange.durationMs}ms)`);
      await Promise.all([loadTraffic(), telemetry.refresh()]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Repeater request failed';
      setError(msg);
      logEvent('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const enqueueIntercept = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ queueId: string }>('/api/engines/web', {
        method: 'POST',
        body: JSON.stringify({
          action: 'proxy_enqueue',
          url: proxyEnqueueUrl,
          method: proxyEnqueueMethod,
          headers: {},
          body: proxyEnqueueBody,
        }),
      });
      setSelectedQueueId(res.queueId);
      setTab('intercept');
      logEvent('info', `Held ${proxyEnqueueMethod} ${proxyEnqueueUrl} in Intercept Queue`);
      await loadTraffic();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Intercept enqueue failed';
      setError(msg);
      logEvent('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const resolveIntercept = async (queueId: string, resolveAction: 'forward' | 'drop') => {
    setBusy(true);
    setError(null);
    try {
      const parsedHeaders = editIntHeaders.trim() ? JSON.parse(editIntHeaders) : {};
      const res = await apiFetch<{ status: string; exchange?: { statusCode?: number } | null }>('/api/engines/web', {
        method: 'POST',
        body: JSON.stringify({
          action: 'proxy_resolve',
          queueId,
          resolveAction,
          modifiedMethod: editIntMethod,
          modifiedUrl: editIntUrl,
          modifiedHeaders: parsedHeaders,
          modifiedBody: editIntBody,
        }),
      });
      logEvent(
        'info',
        resolveAction === 'forward'
          ? `Forwarded intercepted request -> HTTP ${res.exchange?.statusCode ?? 'N/A'}`
          : 'Dropped intercepted request'
      );
      await loadTraffic();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to resolve intercept item';
      setError(msg);
      logEvent('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const runIntruder = async () => {
    setBusy(true);
    setError(null);
    try {
      const headers = intHeaders.trim() ? JSON.parse(intHeaders) : {};
      const payloads = intPayloads.split(/\r?\n/).filter(Boolean);
      const res = await apiFetch<{ scanId: string; results: IntruderRow[] }>('/api/engines/web', {
        method: 'POST',
        body: JSON.stringify({
          action: 'intruder',
          urlTemplate: intUrl,
          method: intMethod,
          headers,
          bodyTemplate: intBody,
          payloads,
          concurrency: intConcurrency,
          delayMs: intDelayMs,
          matchRegex: intRegex,
        }),
      });
      setIntResults(res.results);
      setSelectedIntruderRow(res.results[0] || null);
      logEvent('info', `Intruder attack completed (${res.results.length} payloads, scan ${res.scanId.slice(0, 8)})`);
      await Promise.all([loadTraffic(), telemetry.refresh()]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Intruder execution failed';
      setError(msg);
      logEvent('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const runScanner = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ scanId: string; findingsCreated: number }>('/api/engines/web', {
        method: 'POST',
        body: JSON.stringify({ action: 'scan', targetUrl: scanUrl }),
      });
      setScanSummary(res);
      logEvent('info', `Web Vulnerability Scan completed (${res.findingsCreated} new findings)`);
      await Promise.all([loadTraffic(), telemetry.refresh()]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Web Vulnerability Scanner failed';
      setError(msg);
      logEvent('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const runWebSocketTest = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/engines/websocket', {
        method: 'POST',
        body: JSON.stringify({ wsUrl, authHeader: wsAuthHeader || undefined }),
      });
      setWsResult(res);
      logEvent('info', `WebSocket handshake & CSWSH audit completed for ${wsUrl}`);
      await telemetry.refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'WebSocket audit failed';
      setError(msg);
      logEvent('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const clearHistory = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ deletedHistory: number }>('/api/engines/web', {
        method: 'POST',
        body: JSON.stringify({ action: 'clear_history' }),
      });
      setSelectedHistory(null);
      logEvent('warn', `Cleared ${res.deletedHistory} HTTP history records`);
      await loadTraffic();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to clear HTTP history');
    } finally {
      setBusy(false);
    }
  };

  const exportHistoryJson = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(history, null, 2)], { type: 'application/json' }));
    a.download = 'awm-http-history.json';
    a.click();
    logEvent('info', `Exported ${history.length} HTTP history records`);
  };

  const transformDecoder = (op: string) => {
    try {
      let out = '';
      if (op === 'b64e') out = btoa(unescape(encodeURIComponent(decInput)));
      if (op === 'b64d') out = decodeURIComponent(escape(atob(decInput.trim())));
      if (op === 'urle') out = encodeURIComponent(decInput);
      if (op === 'urld') out = decodeURIComponent(decInput);
      if (op === 'hexe') {
        out = Array.from(new TextEncoder().encode(decInput))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
      if (op === 'hexd') {
        const clean = decInput.replace(/\s+/g, '');
        const bytes = new Uint8Array(clean.match(/.{1,2}/g)?.map((h) => parseInt(h, 16)) || []);
        out = new TextDecoder().decode(bytes);
      }
      if (op === 'json') out = JSON.stringify(JSON.parse(decInput), null, 2);
      if (op === 'html') {
        out = decInput
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
      }
      setDecOutput(out);
      setDecSteps((prev) => [`${op.toUpperCase()} (${decInput.length} -> ${out.length} chars)`, ...prev].slice(0, 10));
    } catch (err) {
      setDecOutput(`Transform error: ${err instanceof Error ? err.message : 'Invalid input'}`);
    }
  };

  const activeTargetForScope =
    tab === 'repeater'
      ? activeRep.url
      : tab === 'intruder'
        ? intUrl
        : tab === 'scanner'
          ? scanUrl
          : tab === 'proxy'
            ? proxyEnqueueUrl
            : scanUrl;

  const requiresApprovalForTab = tab === 'intruder' || tab === 'scanner' || tab === 'websocket';

  const statusCounts = useMemo(() => {
    const counts = { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0 };
    for (const h of history) {
      if (h.status_code >= 200 && h.status_code < 300) counts.s2xx++;
      else if (h.status_code >= 300 && h.status_code < 400) counts.s3xx++;
      else if (h.status_code >= 400 && h.status_code < 500) counts.s4xx++;
      else if (h.status_code >= 500) counts.s5xx++;
    }
    return counts;
  }, [history]);

  const hostsList = useMemo(() => Object.keys(siteMap), [siteMap]);
  const activeHost = selectedHost && siteMap[selectedHost] ? selectedHost : hostsList[0] || null;
  const hostHistory = useMemo(
    () =>
      activeHost
        ? history.filter((h) => h.host === activeHost && (!selectedSitePath || h.path === selectedSitePath))
        : [],
    [history, activeHost, selectedSitePath]
  );

  const selectedIntruderHistory = useMemo(() => {
    if (!selectedIntruderRow) return null;
    return history.find((h) => h.url === selectedIntruderRow.url) || null;
  }, [selectedIntruderRow, history]);

  const compLinesA = compA.split('\n');
  const compLinesB = compB.split('\n');
  const maxCompLines = Math.max(compLinesA.length, compLinesB.length);
  const diffLineCount = useMemo(
    () => Array.from({ length: maxCompLines }).filter((_, i) => (compLinesA[i] ?? '') !== (compLinesB[i] ?? '')).length,
    [compLinesA, compLinesB, maxCompLines]
  );

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="web_studio"
        title="AWM Web Security Studio"
        subtitle="Integrated intercepting proxy, site map, multi-tab repeater, intruder fuzzer, decoder, comparer, WebSocket handshake check & web vulnerability scanner."
        mode={mode}
        onModeChange={setMode}
        targetInput={activeTargetForScope}
        requiresApproval={requiresApprovalForTab}
        telemetry={telemetry}
        learningGuide={WEB_LEARNING_GUIDE}
        rightToolbar={
          <div className="flex items-center gap-2 text-xs font-mono">
            <span
              className={`px-2 py-1 rounded border flex items-center gap-1.5 ${
                proxyStatus?.running
                  ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-300'
                  : 'border-slate-700 bg-[#070b14] text-slate-400'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  proxyStatus?.running ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'
                }`}
              />
              {proxyStatus?.running ? `Proxy :${proxyStatus.port}` : 'Proxy Stopped'}
            </span>
            {pendingQueue.length > 0 && (
              <button
                onClick={() => setTab('intercept')}
                className="px-2 py-1 rounded border border-amber-500/50 bg-amber-950/40 text-amber-300"
              >
                Intercept ({pendingQueue.length})
              </button>
            )}
            <button
              onClick={loadTraffic}
              className="px-2 py-1 rounded border border-slate-700 bg-[#070b14] hover:bg-[#111a2e] text-slate-300 flex items-center gap-1"
              title="Refresh captured traffic"
            >
              <RefreshCw className="w-3 h-3" />
              <span>Sync</span>
            </button>
          </div>
        }
      />

      {/* Burp-style 12-Module Tab Strip */}
      <div className="bg-[#090f1d] border border-slate-800/90 rounded-lg px-2 py-1.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1">
          {(
            [
              ['dashboard', 'Dashboard'],
              ['sitemap', `Site Map (${hostsList.length})`],
              ['proxy', 'Proxy'],
              ['intercept', `Intercept${pendingQueue.length ? ` (${pendingQueue.length})` : ''}`],
              ['history', `HTTP History (${history.length})`],
              ['repeater', 'Repeater'],
              ['intruder', 'Intruder'],
              ['decoder', 'Decoder'],
              ['comparer', 'Comparer'],
              ['scanner', 'Vuln Scanner'],
              ['websocket', 'WebSocket'],
              ['findings', `Findings (${telemetry.findings.length})`],
            ] as Array<[WebTab, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                tab === id
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-[#111a2e]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1.5 text-[11px] font-mono">
          <button
            onClick={exportHistoryJson}
            className="px-2 py-1 text-slate-300 hover:text-white bg-[#0c1322] border border-slate-800 rounded flex items-center gap-1"
          >
            <Download className="w-3 h-3" /> Export Traffic
          </button>
          <button
            onClick={clearHistory}
            disabled={busy}
            className="px-2 py-1 text-rose-300 hover:text-white bg-[#0c1322] hover:bg-rose-900/50 border border-slate-800 rounded flex items-center gap-1"
          >
            <Trash2 className="w-3 h-3" /> Clear History
          </button>
        </div>
      </div>

      {error && (
        <div className="px-4 py-2.5 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300 flex items-center justify-between gap-2">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-rose-400 hover:text-white">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* 1. DASHBOARD */}
      {tab === 'dashboard' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="text-xs font-semibold text-white">Live Studio Telemetry</div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono tabular-nums">
              <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">CAPTURED EXCHANGES</div>
                <div className="text-lg font-semibold text-white mt-0.5">{history.length}</div>
              </div>
              <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">MAPPED HOSTS</div>
                <div className="text-lg font-semibold text-sky-400 mt-0.5">{hostsList.length}</div>
              </div>
              <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">WEB FINDINGS</div>
                <div className="text-lg font-semibold text-amber-300 mt-0.5">{telemetry.findings.length}</div>
              </div>
              <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-500 text-[10px]">PROXY PROXIED</div>
                <div className="text-lg font-semibold text-emerald-400 mt-0.5">
                  {proxyStatus?.requestsProxied ?? 0}
                </div>
              </div>
            </div>
            <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 flex justify-between">
              <span className="text-emerald-400">2xx: {statusCounts.s2xx}</span>
              <span className="text-sky-400">3xx: {statusCounts.s3xx}</span>
              <span className="text-amber-300">4xx: {statusCounts.s4xx}</span>
              <span className="text-rose-400">5xx: {statusCounts.s5xx}</span>
            </div>
          </div>

          <div className="lg:col-span-8 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-white">Recent Web Studio Scan Jobs</span>
              <button
                onClick={() => setTab('scanner')}
                className="text-xs text-sky-400 hover:underline flex items-center gap-1"
              >
                Open Scanner <ChevronRight className="w-3 h-3" />
              </button>
            </div>
            {telemetry.scans.length === 0 ? (
              <p className="text-xs text-slate-500 py-6 text-center">
                No active Web Studio scans recorded yet. Send requests in Repeater or execute Intruder / Vuln Scanner.
              </p>
            ) : (
              <div className="border border-slate-800 rounded overflow-hidden">
                <table className="w-full text-xs text-left font-mono">
                  <thead className="bg-[#070b14] text-slate-400">
                    <tr>
                      <th className="p-2">Engine</th>
                      <th className="p-2">Target</th>
                      <th className="p-2">Status</th>
                      <th className="p-2">Progress</th>
                      <th className="p-2">Started</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {telemetry.scans.slice(0, 6).map((s) => (
                      <tr key={s.id}>
                        <td className="p-2 text-slate-200">{s.engine_name}</td>
                        <td className="p-2 text-sky-400 truncate max-w-[220px]">{s.target_summary}</td>
                        <td className="p-2 text-slate-300">{s.status}</td>
                        <td className="p-2 tabular-nums text-slate-400">{Math.round(s.progress)}%</td>
                        <td className="p-2 text-slate-500">{new Date(s.created_at).toLocaleTimeString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 2. TARGET / SITE MAP (Split Tree + Captured Endpoint Inspector) */}
      {tab === 'sitemap' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 min-h-[480px]">
          <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden flex flex-col">
            <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 text-xs font-semibold text-white flex items-center gap-2">
              <FolderTree className="w-3.5 h-3.5 text-sky-400" />
              <span>Target Tree ({hostsList.length} hosts)</span>
            </div>
            <div className="p-2 space-y-2 overflow-y-auto max-h-[460px] font-mono text-xs">
              {hostsList.length === 0 ? (
                <p className="text-slate-500 p-4 text-center">
                  No captured hosts yet. Execute a Repeater or DAST request to populate the Site Map.
                </p>
              ) : (
                hostsList.map((host) => (
                  <div key={host} className="border border-slate-800/80 rounded bg-[#070b14]">
                    <button
                      onClick={() => {
                        setSelectedHost(host);
                        setSelectedSitePath(null);
                      }}
                      className={`w-full px-2.5 py-2 text-left flex items-center justify-between ${
                        activeHost === host ? 'text-sky-300 bg-[#111a2e]' : 'text-slate-200'
                      }`}
                    >
                      <span className="flex items-center gap-1.5 truncate">
                        <Globe className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                        <span className="truncate">{host}</span>
                      </span>
                      <span className="text-[10px] text-slate-500 tabular-nums">{siteMap[host].length}</span>
                    </button>
                    {activeHost === host && (
                      <div className="border-t border-slate-800/80 divide-y divide-slate-800/50">
                        {siteMap[host].map((ep) => (
                          <button
                            key={ep.path}
                            onClick={() => setSelectedSitePath(ep.path)}
                            className={`w-full px-3 py-1.5 text-left flex items-center justify-between text-[11px] hover:bg-[#111a2e] ${
                              selectedSitePath === ep.path ? 'bg-sky-950/40 text-sky-300' : 'text-slate-400'
                            }`}
                          >
                            <span className="truncate">{ep.path}</span>
                            <span className="text-slate-500 shrink-0 ml-2">
                              {ep.methods.join(',')} · {ep.lastStatus}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="lg:col-span-8 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-white">
                Captured Traffic for {activeHost || '—'}
                {selectedSitePath ? selectedSitePath : ''}
              </span>
              {hostHistory[0] && (
                <div className="flex gap-1.5">
                  <button
                    onClick={() =>
                      sendToRepeater({
                        method: hostHistory[0].method,
                        url: hostHistory[0].url,
                        headers: hostHistory[0].request_headers_json,
                        body: hostHistory[0].request_body,
                      })
                    }
                    className="px-2 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded text-[11px]"
                  >
                    Send to Repeater
                  </button>
                  <button
                    onClick={() =>
                      sendToIntruder({
                        method: hostHistory[0].method,
                        url: hostHistory[0].url,
                        headers: hostHistory[0].request_headers_json,
                        body: hostHistory[0].request_body,
                      })
                    }
                    className="px-2 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded text-[11px]"
                  >
                    Send to Intruder
                  </button>
                </div>
              )}
            </div>

            {hostHistory[0] ? (
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
                <HttpMessageViewer
                  title="Captured Request"
                  kind="request"
                  payload={{
                    method: hostHistory[0].method,
                    url: hostHistory[0].url,
                    headers: hostHistory[0].request_headers_json,
                    body: hostHistory[0].request_body,
                  }}
                />
                <HttpMessageViewer
                  title="Captured Response"
                  kind="response"
                  payload={{
                    statusCode: hostHistory[0].status_code,
                    headers: hostHistory[0].response_headers_json,
                    body: hostHistory[0].response_body,
                    contentType: hostHistory[0].content_type,
                    durationMs: hostHistory[0].duration_ms,
                    sizeBytes: hostHistory[0].size_bytes,
                  }}
                />
              </div>
            ) : (
              <div className="p-10 text-center text-xs text-slate-500">
                Select a host or endpoint path from the Target Tree to inspect captured HTTP request/response data.
              </div>
            )}
          </div>
        </div>
      )}

      {/* 3. PROXY LISTENER & CA SETTINGS */}
      {tab === 'proxy' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Radio className={`w-4 h-4 ${proxyStatus?.running ? 'text-emerald-400' : 'text-slate-500'}`} />
                <span className="text-sm font-semibold text-white">Node HTTP / CONNECT Proxy Listener</span>
              </div>
              <span className="font-mono text-xs text-slate-300">
                {proxyStatus?.running ? `LISTENING ${proxyStatus.host}:${proxyStatus.port}` : 'STOPPED'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                value={proxyPortInput}
                onChange={(e) => setProxyPortInput(e.target.value)}
                aria-label="Proxy Port"
                className="w-24 px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700 rounded text-slate-200"
              />
              {!proxyStatus?.running ? (
                <button
                  onClick={() => controlProxy({ action: 'start', port: Number(proxyPortInput) || 8888 })}
                  disabled={busy}
                  className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium rounded"
                >
                  Start Proxy Listener
                </button>
              ) : (
                <button
                  onClick={() => controlProxy({ action: 'stop' })}
                  disabled={busy}
                  className="px-3 py-1.5 bg-rose-700 hover:bg-rose-600 text-white text-xs font-medium rounded"
                >
                  Stop Listener
                </button>
              )}
              <button
                onClick={() => controlProxy({ action: 'toggle_intercept', enabled: !proxyStatus?.interceptEnabled })}
                disabled={busy}
                className={`px-3 py-1.5 text-xs font-medium rounded border ${
                  proxyStatus?.interceptEnabled
                    ? 'bg-amber-950/60 border-amber-500/50 text-amber-300'
                    : 'bg-[#070b14] border-slate-700 text-slate-300'
                }`}
              >
                Intercept Hold: {proxyStatus?.interceptEnabled ? 'ON' : 'OFF'}
              </button>
              <button
                onClick={() => controlProxy({ action: 'toggle_mitm', enabled: !proxyStatus?.mitmEnabled })}
                disabled={busy}
                className={`px-3 py-1.5 text-xs font-medium rounded border flex items-center gap-1 ${
                  proxyStatus?.mitmEnabled
                    ? 'bg-sky-950/60 border-sky-500/50 text-sky-300'
                    : 'bg-[#070b14] border-slate-700 text-slate-300'
                }`}
              >
                <Lock className="w-3 h-3" />
                TLS MITM: {proxyStatus?.mitmEnabled ? 'ON' : 'OFF'}
              </button>
            </div>

            {proxyStatus && (
              <div className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-2 text-xs font-mono">
                <div className="text-slate-300">CA Subject: {proxyStatus.ca.subject}</div>
                <div className="text-sky-300 break-all text-[11px]">SHA-256: {proxyStatus.ca.fingerprintSha256}</div>
                <div className="text-slate-400 text-[11px]">
                  HTTP Proxied: {proxyStatus.requestsProxied} · CONNECT Tunnels: {proxyStatus.connectTunnels} · SSRF Blocked:{' '}
                  {proxyStatus.blockedRequests}
                </div>
                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    onClick={downloadRootCa}
                    className="px-2.5 py-1.5 bg-[#0c1322] hover:bg-slate-800 border border-slate-700 text-slate-200 rounded flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" /> Download Root CA (.crt)
                  </button>
                  <button
                    onClick={() => controlProxy({ action: 'regenerate_ca' })}
                    disabled={busy}
                    className="px-2.5 py-1.5 bg-[#0c1322] hover:bg-slate-800 border border-slate-700 text-slate-300 rounded flex items-center gap-1.5"
                  >
                    <RefreshCw className="w-3.5 h-3.5" /> Regenerate CA (Admin)
                  </button>
                </div>
              </div>
            )}

            <div className="p-3 bg-[#070b14] border border-slate-800 rounded text-[11px] space-y-1.5">
              <div className="font-semibold text-slate-200">Browser / CLI Proxy Setup & Deployment Boundary</div>
              <p className="text-slate-400">
                When running locally on this host, configure your browser or curl to use{' '}
                <code className="text-sky-300">127.0.0.1:{proxyStatus?.port || proxyPortInput}</code> and trust{' '}
                <code className="text-sky-300">awm-proxy-root-ca.crt</code>. In single-port hosted cloud containers, external browsers cannot reach port{' '}
                {proxyStatus?.port || 8888} directly — use the Intercept Enqueue queue or Repeater below.
              </p>
              <pre className="p-2 bg-[#0c1322] border border-slate-800 rounded font-mono text-slate-300 overflow-x-auto">
                {`curl -x http://127.0.0.1:${proxyStatus?.port || 8888} --cacert awm-proxy-root-ca.crt http://127.0.0.1:3000/api/fixtures/site`}
              </pre>
            </div>
          </div>

          <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="text-sm font-semibold text-white">Enqueue Request for Manual Intercept</div>
            <p className="text-xs text-slate-400">
              Queue an authorized request in the Intercept buffer so you can inspect and modify method, URL, headers, or body before forwarding.
            </p>
            <div className="grid grid-cols-4 gap-2">
              <select
                value={proxyEnqueueMethod}
                onChange={(e) => setProxyEnqueueMethod(e.target.value)}
                className="px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              >
                <option>GET</option>
                <option>POST</option>
                <option>PUT</option>
                <option>DELETE</option>
              </select>
              <input
                value={proxyEnqueueUrl}
                onChange={(e) => setProxyEnqueueUrl(e.target.value)}
                className="col-span-3 px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>
            <textarea
              rows={4}
              value={proxyEnqueueBody}
              onChange={(e) => setProxyEnqueueBody(e.target.value)}
              placeholder="Optional request body..."
              className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
            <button
              onClick={enqueueIntercept}
              disabled={busy}
              className="w-full py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded"
            >
              Hold in Intercept Queue
            </button>
          </div>
        </div>
      )}

      {/* 4. INTERCEPT QUEUE (Live Request Editor + Forward/Drop) */}
      {tab === 'intercept' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2">
            <div className="text-xs font-semibold text-white">
              Pending Intercepts ({pendingQueue.length}) · History ({proxyQueue.length})
            </div>
            <div className="space-y-1.5 max-h-[420px] overflow-y-auto">
              {proxyQueue.length === 0 ? (
                <p className="text-xs text-slate-500 py-6 text-center">No requests in intercept queue.</p>
              ) : (
                proxyQueue.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => setSelectedQueueId(item.id)}
                    className={`w-full p-2.5 text-left rounded border text-xs font-mono ${
                      activeQueueItem?.id === item.id
                        ? 'bg-[#111a2e] border-sky-500/50'
                        : 'bg-[#070b14] border-slate-800'
                    }`}
                  >
                    <div className="flex justify-between">
                      <span className="text-sky-400">{item.method}</span>
                      <span
                        className={
                          item.status === 'pending'
                            ? 'text-amber-300'
                            : item.status === 'forwarded'
                              ? 'text-emerald-400'
                              : 'text-rose-400'
                        }
                      >
                        {item.status.toUpperCase()} {item.response_status ? `(${item.response_status})` : ''}
                      </span>
                    </div>
                    <div className="text-slate-300 truncate mt-1">{item.url}</div>
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="lg:col-span-8 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
            {activeQueueItem ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-white">
                    Intercept Editor — Modify Before Forwarding
                  </span>
                  <div className="flex gap-2">
                    <button
                      onClick={() => resolveIntercept(activeQueueItem.id, 'forward')}
                      disabled={busy}
                      className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium rounded flex items-center gap-1"
                    >
                      <Send className="w-3 h-3" /> Forward Request
                    </button>
                    <button
                      onClick={() => resolveIntercept(activeQueueItem.id, 'drop')}
                      disabled={busy}
                      className="px-3 py-1.5 bg-rose-700 hover:bg-rose-600 text-white text-xs font-medium rounded flex items-center gap-1"
                    >
                      <Trash2 className="w-3 h-3" /> Drop
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-5 gap-2">
                  <select
                    value={editIntMethod}
                    onChange={(e) => setEditIntMethod(e.target.value)}
                    className="px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  >
                    <option>GET</option>
                    <option>POST</option>
                    <option>PUT</option>
                    <option>PATCH</option>
                    <option>DELETE</option>
                  </select>
                  <input
                    value={editIntUrl}
                    onChange={(e) => setEditIntUrl(e.target.value)}
                    className="col-span-4 px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Headers (JSON)</label>
                    <textarea
                      rows={7}
                      value={editIntHeaders}
                      onChange={(e) => setEditIntHeaders(e.target.value)}
                      className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Request Body</label>
                    <textarea
                      rows={7}
                      value={editIntBody}
                      onChange={(e) => setEditIntBody(e.target.value)}
                      className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    />
                  </div>
                </div>
              </>
            ) : (
              <div className="py-12 text-center text-xs text-slate-500">
                No pending intercept request selected. Queue a request from the Proxy tab or enable Intercept Hold while local proxy traffic arrives.
              </div>
            )}
          </div>
        </div>
      )}

      {/* 5. HTTP HISTORY (Dense Burp Table + Split Req/Res Inspector + Context Actions) */}
      {tab === 'history' && (
        <div className="space-y-3">
          <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 flex flex-wrap items-center gap-2 text-xs">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
              <input
                value={historyFilter}
                onChange={(e) => setHistoryFilter(e.target.value)}
                placeholder="Search URL, request body, or response body..."
                className="w-full pl-8 pr-3 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>
            <select
              value={methodFilter}
              onChange={(e) => setMethodFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
            >
              <option value="">All Methods</option>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
              <option value="HEAD">HEAD</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
            >
              <option value="">All Status</option>
              <option value="2xx">2xx</option>
              <option value="3xx">3xx</option>
              <option value="4xx">4xx</option>
              <option value="5xx">5xx</option>
            </select>
            <input
              value={contentTypeFilter}
              onChange={(e) => setContentTypeFilter(e.target.value)}
              placeholder="Content-Type (json/html)"
              className="w-40 px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
            />
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200 font-mono"
            >
              <option value="">All Sources</option>
              <option value="proxy_listener">proxy_listener</option>
              <option value="repeater">repeater</option>
              <option value="intruder">intruder</option>
              <option value="scanner">scanner</option>
            </select>
          </div>

          <div className="bg-[#0c1322] border border-slate-800 rounded-lg overflow-hidden max-h-64 overflow-y-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="bg-[#090f1d] text-slate-400 sticky top-0 text-[11px]">
                <tr>
                  <th className="p-2">#</th>
                  <th className="p-2">Source</th>
                  <th className="p-2">Method</th>
                  <th className="p-2">Host</th>
                  <th className="p-2">Path / Query</th>
                  <th className="p-2">Status</th>
                  <th className="p-2">MIME</th>
                  <th className="p-2">Length</th>
                  <th className="p-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {history.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="p-6 text-center text-slate-500">
                      No captured HTTP traffic matches the current filters.
                    </td>
                  </tr>
                ) : (
                  history.map((h, idx) => (
                    <tr
                      key={h.id}
                      onClick={() => setSelectedHistory(h)}
                      className={`cursor-pointer hover:bg-[#111a2e] ${
                        selectedHistory?.id === h.id ? 'bg-[#111a2e]' : ''
                      }`}
                    >
                      <td className="p-2 text-slate-500 tabular-nums">{history.length - idx}</td>
                      <td className="p-2 text-cyan-400">{h.source || 'engine'}</td>
                      <td className="p-2 text-sky-400">{h.method}</td>
                      <td className="p-2 text-slate-300">{h.host}</td>
                      <td className="p-2 text-slate-200 truncate max-w-[260px]">{h.path}</td>
                      <td
                        className={`p-2 tabular-nums ${
                          h.status_code >= 500
                            ? 'text-rose-400'
                            : h.status_code >= 400
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                        }`}
                      >
                        {h.status_code}
                      </td>
                      <td className="p-2 text-slate-400 truncate max-w-[120px]">
                        {h.content_type?.split(';')[0] || '—'}
                      </td>
                      <td className="p-2 text-slate-400 tabular-nums">{h.size_bytes}B</td>
                      <td className="p-2 text-slate-400 tabular-nums">{h.duration_ms}ms</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {selectedHistory && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-xs">
                <span className="font-mono text-sky-300 truncate">
                  {selectedHistory.method} {selectedHistory.url}
                </span>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    onClick={() =>
                      sendToRepeater({
                        method: selectedHistory.method,
                        url: selectedHistory.url,
                        headers: selectedHistory.request_headers_json,
                        body: selectedHistory.request_body,
                      })
                    }
                    className="px-2.5 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded text-[11px]"
                  >
                    Send to Repeater
                  </button>
                  <button
                    onClick={() =>
                      sendToIntruder({
                        method: selectedHistory.method,
                        url: selectedHistory.url,
                        headers: selectedHistory.request_headers_json,
                        body: selectedHistory.request_body,
                      })
                    }
                    className="px-2.5 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded text-[11px]"
                  >
                    Send to Intruder
                  </button>
                  <button
                    onClick={() => {
                      setCompA(selectedHistory.response_body);
                      setTab('comparer');
                    }}
                    className="px-2.5 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded text-[11px]"
                  >
                    Comparer (Left)
                  </button>
                  <button
                    onClick={() => {
                      setCompB(selectedHistory.response_body);
                      setTab('comparer');
                    }}
                    className="px-2.5 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded text-[11px]"
                  >
                    Comparer (Right)
                  </button>
                  <button
                    onClick={() => {
                      setDecInput(selectedHistory.response_body || selectedHistory.url);
                      setTab('decoder');
                    }}
                    className="px-2.5 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded text-[11px]"
                  >
                    Send to Decoder
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                <HttpMessageViewer
                  title="Request"
                  kind="request"
                  payload={{
                    method: selectedHistory.method,
                    url: selectedHistory.url,
                    headers: selectedHistory.request_headers_json,
                    body: selectedHistory.request_body,
                  }}
                />
                <HttpMessageViewer
                  title="Response"
                  kind="response"
                  payload={{
                    statusCode: selectedHistory.status_code,
                    headers: selectedHistory.response_headers_json,
                    body: selectedHistory.response_body,
                    contentType: selectedHistory.content_type,
                    durationMs: selectedHistory.duration_ms,
                    sizeBytes: selectedHistory.size_bytes,
                  }}
                />
              </div>
            </div>
          )}
        </div>
      )}

      {/* 6. REPEATER (Multi-Tab Request Editor + Side-by-Side Inspector) */}
      {tab === 'repeater' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-1 border-b border-slate-800 pb-2">
            {repeaterTabs.map((t) => (
              <div
                key={t.id}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-mono border cursor-pointer ${
                  activeRep.id === t.id
                    ? 'bg-sky-600/20 border-sky-500/50 text-sky-300'
                    : 'bg-[#0c1322] border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
                onClick={() => setActiveRepId(t.id)}
              >
                <span>Tab {t.label}</span>
                {repeaterTabs.length > 1 && (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      const next = repeaterTabs.filter((x) => x.id !== t.id);
                      setRepeaterTabs(next);
                      if (activeRepId === t.id) setActiveRepId(next[0].id);
                    }}
                    className="hover:text-rose-400"
                    aria-label="Close Repeater tab"
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>
            ))}
            <button
              onClick={() =>
                sendToRepeater({
                  method: activeRep.method,
                  url: activeRep.url,
                  headers: activeRep.headersText,
                  body: activeRep.body,
                })
              }
              className="px-2 py-1 text-xs text-slate-400 hover:text-white bg-[#0c1322] border border-slate-800 rounded flex items-center gap-1"
            >
              <Plus className="w-3 h-3" /> New Tab
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
              <div className="flex items-center gap-2">
                <select
                  value={activeRep.method}
                  onChange={(e) => updateActiveRep({ method: e.target.value })}
                  className="px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                >
                  <option>GET</option>
                  <option>POST</option>
                  <option>PUT</option>
                  <option>PATCH</option>
                  <option>DELETE</option>
                  <option>HEAD</option>
                  <option>OPTIONS</option>
                </select>
                <input
                  value={activeRep.url}
                  onChange={(e) => updateActiveRep({ url: e.target.value })}
                  className="flex-1 px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <button
                  onClick={sendRepeater}
                  disabled={busy}
                  className="px-3.5 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Send className="w-3.5 h-3.5" /> {busy ? 'Sending...' : 'Send'}
                </button>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Request Headers (JSON)</label>
                <textarea
                  rows={5}
                  value={activeRep.headersText}
                  onChange={(e) => updateActiveRep({ headersText: e.target.value })}
                  className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Request Body</label>
                <textarea
                  rows={6}
                  value={activeRep.body}
                  onChange={(e) => updateActiveRep({ body: e.target.value })}
                  className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
            </div>

            <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-white">Live Response</span>
                {activeRep.result && (
                  <div className="flex gap-1.5">
                    <button
                      onClick={() => {
                        setCompB(activeRep.result?.responseBody || '');
                        setTab('comparer');
                      }}
                      className="px-2 py-0.5 bg-[#070b14] border border-slate-700 rounded text-[11px] text-sky-300"
                    >
                      Compare
                    </button>
                    <button
                      onClick={() => {
                        setDecInput(activeRep.result?.responseBody || '');
                        setTab('decoder');
                      }}
                      className="px-2 py-0.5 bg-[#070b14] border border-slate-700 rounded text-[11px] text-slate-300"
                    >
                      Decoder
                    </button>
                  </div>
                )}
              </div>
              <HttpMessageViewer
                title="Response Inspector"
                kind="response"
                payload={
                  activeRep.result
                    ? {
                        statusCode: activeRep.result.statusCode,
                        headers: activeRep.result.responseHeaders,
                        body: activeRep.result.responseBody,
                        contentType: activeRep.result.contentType,
                        durationMs: activeRep.result.durationMs,
                        sizeBytes: activeRep.result.sizeBytes,
                      }
                    : null
                }
                emptyMessage="Click Send to execute an HTTP request through the AWM server engine and inspect headers, params, body, and rendered preview."
              />
            </div>
          </div>
        </div>
      )}

      {/* 7. INTRUDER (Payload Positions + Concurrency/Throttle + Results Matrix) */}
      {tab === 'intruder' && (
        <div className="space-y-3">
          <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
              <div className="md:col-span-2">
                <label className="block text-[11px] text-slate-400 mb-1">Method</label>
                <select
                  value={intMethod}
                  onChange={(e) => setIntMethod(e.target.value)}
                  className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                >
                  <option>GET</option>
                  <option>POST</option>
                  <option>PUT</option>
                </select>
              </div>
              <div className="md:col-span-6">
                <label className="block text-[11px] text-slate-400 mb-1">Target URL Template (§marker§)</label>
                <input
                  value={intUrl}
                  onChange={(e) => setIntUrl(e.target.value)}
                  className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div className="md:col-span-2">
                <label className="block text-[11px] text-slate-400 mb-1">Match Regex</label>
                <input
                  value={intRegex}
                  onChange={(e) => setIntRegex(e.target.value)}
                  className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div className="md:col-span-2">
                <button
                  onClick={runIntruder}
                  disabled={busy}
                  className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
                >
                  <Play className="w-3.5 h-3.5" /> {busy ? 'Attacking...' : 'Start Attack'}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Concurrency (1–8)</label>
                <input
                  type="number"
                  min={1}
                  max={8}
                  value={intConcurrency}
                  onChange={(e) => setIntConcurrency(Number(e.target.value) || 3)}
                  className="w-full px-2.5 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Delay (ms)</label>
                <input
                  type="number"
                  min={0}
                  max={2000}
                  value={intDelayMs}
                  onChange={(e) => setIntDelayMs(Number(e.target.value) || 0)}
                  className="w-full px-2.5 py-1.5 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div className="md:col-span-2 flex items-end gap-2">
                <button
                  onClick={() => setIntPayloads(PAYLOAD_PRESETS.paths)}
                  className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-[11px] text-slate-300"
                >
                  Preset: Paths
                </button>
                <button
                  onClick={() => setIntPayloads(PAYLOAD_PRESETS.xss)}
                  className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-[11px] text-slate-300"
                >
                  Preset: XSS Canaries
                </button>
                <button
                  onClick={() => setIntPayloads(PAYLOAD_PRESETS.sqli)}
                  className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-[11px] text-slate-300"
                >
                  Preset: SQLi
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
              <div className="lg:col-span-4 space-y-2">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Payloads (one per line)</label>
                  <textarea
                    rows={7}
                    value={intPayloads}
                    onChange={(e) => setIntPayloads(e.target.value)}
                    className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Body Template (optional §marker§)</label>
                  <textarea
                    rows={3}
                    value={intBody}
                    onChange={(e) => setIntBody(e.target.value)}
                    className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
              </div>

              <div className="lg:col-span-8 space-y-3">
                <div className="border border-slate-800 rounded overflow-x-auto max-h-60 overflow-y-auto">
                  <table className="w-full text-xs text-left font-mono">
                    <thead className="bg-[#070b14] text-slate-400 sticky top-0">
                      <tr>
                        <th className="p-2">Payload</th>
                        <th className="p-2">Status</th>
                        <th className="p-2">Length</th>
                        <th className="p-2">Duration</th>
                        <th className="p-2">Regex Match</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {intResults.map((r, i) => (
                        <tr
                          key={`${r.payload}-${i}`}
                          onClick={() => setSelectedIntruderRow(r)}
                          className={`cursor-pointer hover:bg-[#111a2e] ${
                            selectedIntruderRow === r ? 'bg-[#111a2e]' : ''
                          }`}
                        >
                          <td className="p-2 text-slate-200">{r.payload}</td>
                          <td className="p-2 tabular-nums text-sky-400">{r.statusCode}</td>
                          <td className="p-2 tabular-nums text-slate-400">{r.sizeBytes}B</td>
                          <td className="p-2 tabular-nums text-slate-400">{r.durationMs}ms</td>
                          <td className={`p-2 ${r.matched ? 'text-amber-300 font-semibold' : 'text-slate-500'}`}>
                            {r.matched ? 'MATCHED' : r.error || '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {selectedIntruderHistory && (
                  <HttpMessageViewer
                    title={`Exchange for "${selectedIntruderRow?.payload}"`}
                    kind="response"
                    maxHeightClass="max-h-48"
                    payload={{
                      statusCode: selectedIntruderHistory.status_code,
                      headers: selectedIntruderHistory.response_headers_json,
                      body: selectedIntruderHistory.response_body,
                      contentType: selectedIntruderHistory.content_type,
                      durationMs: selectedIntruderHistory.duration_ms,
                      sizeBytes: selectedIntruderHistory.size_bytes,
                    }}
                  />
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 8. DECODER */}
      {tab === 'decoder' && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex flex-wrap gap-1.5">
            {[
              ['b64e', 'Base64 Encode'],
              ['b64d', 'Base64 Decode'],
              ['urle', 'URL Encode'],
              ['urld', 'URL Decode'],
              ['hexe', 'Hex Encode'],
              ['hexd', 'Hex Decode'],
              ['html', 'HTML Encode'],
              ['json', 'Format JSON'],
            ].map(([op, label]) => (
              <button
                key={op}
                onClick={() => transformDecoder(op)}
                className="px-2.5 py-1.5 bg-[#070b14] hover:bg-sky-600 text-xs font-medium text-slate-200 rounded border border-slate-700"
              >
                {label}
              </button>
            ))}
            {decOutput && (
              <button
                onClick={() => setDecInput(decOutput)}
                className="px-2.5 py-1.5 bg-[#111a2e] text-xs font-medium text-sky-300 rounded border border-sky-500/40"
              >
                Promote Output to Input
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <textarea
              rows={9}
              value={decInput}
              onChange={(e) => setDecInput(e.target.value)}
              className="p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              placeholder="Paste text, token, URL, or JSON payload..."
            />
            <textarea
              rows={9}
              readOnly
              value={decOutput}
              className="p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-sky-300"
              placeholder="Transformed output..."
            />
          </div>
          {decSteps.length > 0 && (
            <div className="text-[11px] font-mono text-slate-400">
              Recent Transforms: {decSteps.join(' · ')}
            </div>
          )}
        </div>
      )}

      {/* 9. COMPARER */}
      {tab === 'comparer' && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Item A (Left)</span>
                {history.length > 0 && (
                  <select
                    onChange={(e) => {
                      const row = history.find((h) => h.id === e.target.value);
                      if (row) setCompA(`HTTP/1.1 ${row.status_code}\n${row.response_headers_json}\n\n${row.response_body}`);
                    }}
                    defaultValue=""
                    className="px-2 py-0.5 text-[11px] font-mono bg-[#070b14] border border-slate-700 rounded text-slate-300"
                  >
                    <option value="">Load from HTTP History...</option>
                    {history.slice(0, 20).map((h) => (
                      <option key={h.id} value={h.id}>
                        {h.method} {h.path} ({h.status_code})
                      </option>
                    ))}
                  </select>
                )}
              </div>
              <textarea
                rows={7}
                value={compA}
                onChange={(e) => setCompA(e.target.value)}
                className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Item B (Right)</span>
                {history.length > 0 && (
                  <select
                    onChange={(e) => {
                      const row = history.find((h) => h.id === e.target.value);
                      if (row) setCompB(`HTTP/1.1 ${row.status_code}\n${row.response_headers_json}\n\n${row.response_body}`);
                    }}
                    defaultValue=""
                    className="px-2 py-0.5 text-[11px] font-mono bg-[#070b14] border border-slate-700 rounded text-slate-300"
                  >
                    <option value="">Load from HTTP History...</option>
                    {history.slice(0, 20).map((h) => (
                      <option key={h.id} value={h.id}>
                        {h.method} {h.path} ({h.status_code})
                      </option>
                    ))}
                  </select>
                )}
              </div>
              <textarea
                rows={7}
                value={compB}
                onChange={(e) => setCompB(e.target.value)}
                className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>
          </div>

          <div className="border border-slate-800 rounded overflow-hidden">
            <div className="px-3 py-2 bg-[#070b14] text-xs font-medium text-slate-300 flex items-center justify-between">
              <span className="flex items-center gap-2">
                <ArrowRightLeft className="w-3.5 h-3.5 text-sky-400" /> Differential View
              </span>
              <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                {diffLineCount} modified line(s) · {compA.length}B vs {compB.length}B
              </span>
            </div>
            <div className="divide-y divide-slate-800/60 font-mono text-[11px] max-h-64 overflow-y-auto">
              {Array.from({ length: maxCompLines }).map((_, i) => {
                const a = compLinesA[i] ?? '';
                const b = compLinesB[i] ?? '';
                const diff = a !== b;
                return (
                  <div key={i} className={`grid grid-cols-2 gap-2 px-3 py-1 ${diff ? 'bg-amber-950/30' : ''}`}>
                    <div className={`break-all ${diff ? 'text-amber-300' : 'text-slate-400'}`}>{a || ' '}</div>
                    <div className={`break-all ${diff ? 'text-sky-300' : 'text-slate-400'}`}>{b || ' '}</div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* 10. WEB VULNERABILITY SCANNER */}
      {tab === 'scanner' && (
        <div className="space-y-3">
          <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex flex-col md:flex-row gap-3 items-end">
              <div className="flex-1">
                <label className="block text-[11px] text-slate-400 mb-1">
                  Authorized Target URL (Requires Human Approval)
                </label>
                <input
                  value={scanUrl}
                  onChange={(e) => setScanUrl(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <button
                onClick={runScanner}
                disabled={busy}
                className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center gap-2 whitespace-nowrap"
              >
                <ShieldAlert className="w-4 h-4" />
                <span>{busy ? 'Scanning Target...' : 'Run Web Vulnerability Scan'}</span>
              </button>
            </div>
            {scanSummary && (
              <div className="p-3 bg-[#070b14] border border-emerald-500/40 rounded text-xs font-mono text-emerald-300 flex items-center justify-between">
                <span>
                  Scan {scanSummary.scanId} completed · {scanSummary.findingsCreated} new finding(s) persisted
                </span>
                <button onClick={() => setTab('findings')} className="text-sky-400 hover:underline">
                  Inspect Findings
                </button>
              </div>
            )}
          </div>
          <StudioFindingsPane telemetry={telemetry} title="Web Security Studio Findings" />
        </div>
      )}

      {/* 11. WEBSOCKET INLINE TAB */}
      {tab === 'websocket' && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-6">
              <label className="block text-[11px] text-slate-400 mb-1">Authorized WebSocket URL (ws:// or wss://)</label>
              <input
                value={wsUrl}
                onChange={(e) => setWsUrl(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>
            <div className="md:col-span-4">
              <label className="block text-[11px] text-slate-400 mb-1">Optional Authorization Header</label>
              <input
                value={wsAuthHeader}
                onChange={(e) => setWsAuthHeader(e.target.value)}
                placeholder="Bearer <test-token>"
                className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>
            <div className="md:col-span-2">
              <button
                onClick={runWebSocketTest}
                disabled={busy}
                className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
              >
                <Cable className="w-3.5 h-3.5" /> {busy ? 'Testing...' : 'Audit WS'}
              </button>
            </div>
          </div>
          {wsResult && (
            <pre className="p-3 bg-[#070b14] border border-slate-800 rounded font-mono text-[11px] text-slate-300 overflow-x-auto">
              {JSON.stringify(wsResult, null, 2)}
            </pre>
          )}
        </div>
      )}

      {/* 12. FINDINGS TAB */}
      {tab === 'findings' && <StudioFindingsPane telemetry={telemetry} title="All Web Studio Findings" />}

      {/* Compact Event & Connection Console */}
      <div className="bg-[#090f1d] border border-slate-800/80 rounded-lg px-3 py-2 text-[11px] font-mono">
        <div className="flex items-center justify-between text-slate-400 mb-1">
          <span className="flex items-center gap-1.5">
            <Terminal className="w-3 h-3 text-sky-400" /> Web Studio Event Log
          </span>
          <span>{events.length} event(s)</span>
        </div>
        {events.length === 0 ? (
          <div className="text-slate-500">Ready. Execute Repeater, Proxy, Intruder, or Scanner operations to observe real studio events.</div>
        ) : (
          <div className="max-h-20 overflow-y-auto space-y-0.5">
            {events.slice(0, 6).map((ev, i) => (
              <div key={i} className="flex gap-2">
                <span className="text-slate-500 shrink-0">{ev.ts}</span>
                <span
                  className={
                    ev.level === 'error'
                      ? 'text-rose-400'
                      : ev.level === 'warn'
                        ? 'text-amber-300'
                        : 'text-slate-300'
                  }
                >
                  {ev.message}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
