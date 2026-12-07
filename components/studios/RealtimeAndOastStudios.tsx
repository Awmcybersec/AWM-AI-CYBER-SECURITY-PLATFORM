'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Cable,
  CheckCircle2,
  Copy,
  Play,
  Plus,
  Radio,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { apiFetch } from '../awm-api';
import {
  StudioFindingsPane,
  StudioWorkspaceHeader,
  useEngineTelemetry,
  type LearningGuideContent,
  type StudioMode,
} from '../studio/StudioChrome';

/* -------------------------------------------------------------------------- */
/* 1. WEBSOCKET SECURITY STUDIO (RFC 6455 HANDSHAKE & CSWSH INSPECTOR)        */
/* -------------------------------------------------------------------------- */

interface HandshakeAttemptResult {
  connected: boolean;
  statusCode: number | null;
  headers: Record<string, string>;
  acceptValid: boolean;
  error?: string;
}

const WS_LEARNING: LearningGuideContent = {
  whatIsTested:
    'RFC 6455 HTTP Upgrade handshakes across three deterministic probes: Same-Origin baseline, Untrusted Cross-Origin (Cross-Site WebSocket Hijacking / CSWSH), and Unauthenticated upgrade.',
  whyItMatters:
    'If a WebSocket server accepts upgrades from untrusted Origin headers while honoring cookies or ambient auth, attackers can hijack live bidirectional sessions from malicious web pages.',
  engineMechanism:
    'Generates a cryptographic Sec-WebSocket-Key, computes expected SHA-1 Sec-WebSocket-Accept per RFC 6455, and sends real HTTP Upgrade requests under authorized scope.',
  interpretingResults:
    'A secure server returns 101 Switching Protocols ONLY for Same-Origin authenticated upgrades and rejects untrusted Origin or missing auth with 401/403.',
  remediationFocus:
    'Enforce strict Origin header allowlists on upgrade requests, require per-session CSRF tokens, and authenticate connections before HTTP 101.',
};

function HandshakeCard({ title, data }: { title: string; data: HandshakeAttemptResult }) {
  return (
    <div className="bg-[#070b14] border border-slate-800 rounded p-3 space-y-2">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-white">{title}</span>
        <span
          className={`inline-flex items-center gap-1 font-mono text-[11px] px-1.5 py-0.5 rounded border ${
            data.connected
              ? 'border-emerald-500/40 text-emerald-300 bg-emerald-950/30'
              : 'border-slate-700 text-slate-300 bg-slate-900/50'
          }`}
        >
          {data.connected ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}
          <span>{data.connected ? `UPGRADED (${data.statusCode ?? 101})` : `REJECTED (${data.statusCode ?? 'N/A'})`}</span>
        </span>
      </div>

      <div className="text-[11px] font-mono text-slate-400">
        RFC 6455 Accept Valid:{' '}
        <span className={data.acceptValid ? 'text-emerald-400' : 'text-slate-300'}>
          {String(data.acceptValid)}
        </span>
        {data.error && <span className="text-rose-400 ml-2">· {data.error}</span>}
      </div>

      <div className="bg-[#0c1322] border border-slate-800/80 rounded p-2 max-h-36 overflow-auto font-mono text-[10px] text-slate-300 space-y-0.5">
        {Object.keys(data.headers).length === 0 ? (
          <div className="text-slate-500">No response headers captured</div>
        ) : (
          Object.entries(data.headers).map(([k, v]) => (
            <div key={k} className="break-all">
              <span className="text-sky-400">{k}:</span> {v}
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export function WebSocketStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [wsUrl, setWsUrl] = useState('ws://127.0.0.1:3000/api/health');
  const [authHeader, setAuthHeader] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    scanId: string;
    baselineHandshake: HandshakeAttemptResult;
    untrustedOriginHandshake: HandshakeAttemptResult;
    unauthenticatedHandshake: HandshakeAttemptResult;
    cswshVulnerable: boolean;
  } | null>(null);

  const telemetry = useEngineTelemetry('websocket', running);

  const runScan = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<NonNullable<typeof result>>('/api/engines/websocket', {
        method: 'POST',
        body: JSON.stringify({
          wsUrl: wsUrl.trim(),
          authHeader: authHeader.trim() || undefined,
        }),
      });
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'WebSocket assessment failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="websocket"
        title="WebSocket Security Studio (RFC 6455 & CSWSH)"
        subtitle="Authorized WebSocket upgrade handshake verification, Sec-WebSocket-Accept & Origin CSWSH audit"
        mode={mode}
        onModeChange={setMode}
        targetInput={wsUrl}
        requiresApproval={true}
        telemetry={telemetry}
        learningGuide={WS_LEARNING}
        capabilityBadge="RFC 6455 HANDSHAKE + CSWSH · FRAME FUZZING: NOT IMPLEMENTED"
        rightToolbar={
          <button
            onClick={runScan}
            disabled={running || !wsUrl.trim()}
            className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{running ? 'Probing Handshake...' : 'Run WebSocket Audit'}</span>
          </button>
        }
      />

      <div className="px-3 py-2 bg-[#090f1d] border border-amber-500/30 rounded text-[11px] font-mono text-amber-300 flex items-center gap-2">
        <AlertCircle className="w-3.5 h-3.5 shrink-0" />
        <span>
          Scope Disclosure: RFC 6455 Upgrade handshake, Origin CSWSH validation, and unauthenticated upgrade testing are operational. Post-upgrade binary WebSocket frame fuzzing is NOT IMPLEMENTED.
        </span>
      </div>

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      <div className="bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
          <div className="md:col-span-7">
            <label className="block text-[11px] font-mono text-slate-400 mb-1">WebSocket Target URL (ws:// or wss://)</label>
            <div className="flex items-center gap-2">
              <Cable className="w-4 h-4 text-sky-400 shrink-0" />
              <input
                value={wsUrl}
                onChange={(e) => setWsUrl(e.target.value)}
                placeholder="wss://target.example/ws"
                className="w-full px-3 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700 rounded text-slate-100"
              />
            </div>
          </div>
          <div className="md:col-span-5">
            <label className="block text-[11px] font-mono text-slate-400 mb-1">Optional Authorization Header</label>
            <input
              value={authHeader}
              onChange={(e) => setAuthHeader(e.target.value)}
              placeholder="Bearer <token> or Basic <creds>"
              className="w-full px-3 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700 rounded text-slate-100"
            />
          </div>
        </div>

        {result && (
          <div className="space-y-3 pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-white">3-Way Upgrade Handshake Matrix</span>
              <span
                className={`font-mono text-xs px-2 py-0.5 rounded border ${
                  result.cswshVulnerable
                    ? 'border-rose-500/40 text-rose-300 bg-rose-950/30'
                    : 'border-emerald-500/40 text-emerald-300 bg-emerald-950/30'
                }`}
              >
                {result.cswshVulnerable ? 'CSWSH VULNERABLE (Untrusted Origin Accepted)' : 'Origin Check / Rejection Observed'}
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
              <HandshakeCard title="1. Baseline Same-Origin Probe" data={result.baselineHandshake} />
              <HandshakeCard title="2. Untrusted Origin (CSWSH)" data={result.untrustedOriginHandshake} />
              <HandshakeCard title="3. Unauthenticated Upgrade Probe" data={result.unauthenticatedHandshake} />
            </div>
          </div>
        )}
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 2. OAST STUDIO (OUT-OF-BAND CALLBACK CORRELATOR & INTERACTION INSPECTOR)   */
/* -------------------------------------------------------------------------- */

interface OastTokenRow {
  token: string;
  scan_id: string | null;
  asset_id: string | null;
  label: string;
  created_by: string;
  created_at: string;
}

interface OastCallbackRow {
  id: string;
  token: string;
  protocol: string;
  source_ip: string;
  method: string;
  path: string;
  headers_json: string;
  body: string;
  recorded_at: string;
}

const OAST_LEARNING: LearningGuideContent = {
  whatIsTested:
    'Out-of-Band Application Security Testing (OAST) correlation tokens for blind SSRF, blind XXE, and asynchronous RCE/webhook callbacks.',
  whyItMatters:
    'Blind server-side vulnerabilities produce zero reflection in HTTP responses; an out-of-band callback listener proves target egress and execution.',
  engineMechanism:
    'Issues cryptographic `awm-*` tokens bound to `/api/oast/cb/[token]` and persists incoming HTTP callback methods, source IPs, headers, and payloads in SQLite.',
  interpretingResults:
    'Generate a token, inject its callback URL into target headers/SSRF inputs, and monitor correlated interactions in the live interaction log.',
  remediationFocus:
    'Block egress from backend workers to arbitrary URLs/metadata IPs, disable external XML entities, and strictly allowlist webhook domains.',
};

export function OastStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [label, setLabel] = useState('Blind SSRF / Webhook Correlation Probe');
  const [tokens, setTokens] = useState<OastTokenRow[]>([]);
  const [callbacks, setCallbacks] = useState<OastCallbackRow[]>([]);
  const [selectedCallback, setSelectedCallback] = useState<OastCallbackRow | null>(null);
  const [copiedToken, setCopiedToken] = useState<string | null>(null);
  const [origin, setOrigin] = useState<string>('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selfTestStatus, setSelfTestStatus] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('oast', busy);

  const loadOastData = useCallback(async () => {
    try {
      const res = await apiFetch<{ tokens: OastTokenRow[]; callbacks: OastCallbackRow[] }>('/api/engines/oast');
      setTokens(res.tokens || []);
      setCallbacks(res.callbacks || []);
      if (!selectedCallback && res.callbacks?.[0]) {
        setSelectedCallback(res.callbacks[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load OAST tokens/callbacks');
    }
  }, [selectedCallback]);

  useEffect(() => {
    let active = true;
    apiFetch<{ tokens: OastTokenRow[]; callbacks: OastCallbackRow[] }>('/api/engines/oast')
      .then((res) => {
        if (!active) return;
        if (typeof window !== 'undefined') setOrigin(window.location.origin);
        setTokens(res.tokens || []);
        setCallbacks(res.callbacks || []);
        if (res.callbacks?.[0]) {
          setSelectedCallback((prev) => prev || res.callbacks[0]);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load OAST tokens/callbacks');
      });
    return () => {
      active = false;
    };
  }, []);

  const generateToken = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/engines/oast', {
        method: 'POST',
        body: JSON.stringify({ label: label.trim() || 'OAST Correlation Token' }),
      });
      await loadOastData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to issue OAST token');
    } finally {
      setBusy(false);
    }
  };

  const runSelfTest = async () => {
    setBusy(true);
    setError(null);
    setSelfTestStatus(null);
    try {
      const res = await apiFetch<{ verified: boolean; token: string; callbackUrl: string }>(
        '/api/engines/oast',
        {
          method: 'POST',
          body: JSON.stringify({ action: 'self_test' }),
        }
      );
      setSelfTestStatus(
        res.verified
          ? `LIVE HTTP VERIFIED · ${res.token} recorded at ${res.callbackUrl}`
          : 'Self-test completed with 0 recorded interactions'
      );
      await Promise.all([loadOastData(), telemetry.refresh()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OAST self-test failed');
    } finally {
      setBusy(false);
    }
  };

  const copyCallbackUrl = async (token: string) => {
    const url = `${origin || ''}/api/oast/cb/${token}`;
    await navigator.clipboard?.writeText(url).catch(() => {});
    setCopiedToken(token);
    setTimeout(() => setCopiedToken(null), 1500);
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="oast"
        title="Out-of-Band Application Security Testing (OAST)"
        subtitle="Cryptographic correlation token issuer & live HTTP callback listener (/api/oast/cb/[token])"
        mode={mode}
        onModeChange={setMode}
        targetInput={tokens[0]?.token ? `/api/oast/cb/${tokens[0].token}` : label}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={OAST_LEARNING}
        capabilityBadge="HTTP LISTENER: OPERATIONAL · UDP/53 DNS: NOT CONFIGURED"
        rightToolbar={
          <div className="flex items-center gap-2">
            <button
              onClick={() => void loadOastData()}
              className="px-2.5 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5 text-sky-400" />
              <span>Poll Callbacks</span>
            </button>
            <button
              onClick={runSelfTest}
              disabled={busy}
              className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
            >
              <Radio className="w-3.5 h-3.5" />
              <span>{busy ? 'Testing...' : 'Verify HTTP Callback Live'}</span>
            </button>
          </div>
        }
      />

      <div className="px-3 py-2 bg-[#090f1d] border border-amber-500/30 rounded text-[11px] font-mono text-amber-300 flex items-center gap-2">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        <span>
          Listener Boundary: HTTP callback ingestion (`/api/oast/cb/[token]`) is operational and verified. Authoritative UDP:53 DNS OAST listener is NOT CONFIGURED (unprivileged container port/domain constraint).
        </span>
      </div>

      {selfTestStatus && (
        <div className="px-3 py-2 bg-emerald-950/30 border border-emerald-500/40 rounded text-xs font-mono text-emerald-300">
          {selfTestStatus}
        </div>
      )}
      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      {/* Token Generator Bar */}
      <div className="bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 flex flex-col sm:flex-row gap-2">
        <input
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          placeholder="Token engagement label (e.g. Jira Webhook SSRF)"
          className="flex-1 px-3 py-1.5 text-xs bg-[#070b14] border border-slate-700 rounded text-slate-100"
        />
        <button
          onClick={generateToken}
          disabled={busy}
          className="px-3 py-1.5 text-xs font-medium bg-cyan-700 hover:bg-cyan-600 text-white rounded flex items-center gap-1.5 shrink-0"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Generate OAST Token</span>
        </button>
      </div>

      {/* Split Workspace: Issued Tokens (Left) + Live Interactions & Inspector (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col overflow-hidden">
          <div className="px-3 py-2.5 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Issued Correlation Tokens ({tokens.length})</span>
            <span className="font-mono text-[10px] text-slate-400">HTTP /api/oast/cb/:token</span>
          </div>
          <div className="flex-1 overflow-auto divide-y divide-slate-800/70 max-h-[360px]">
            {tokens.length === 0 ? (
              <div className="p-6 text-xs text-slate-500 text-center">No tokens issued yet.</div>
            ) : (
              tokens.map((t) => {
                const cbUrl = `${origin || ''}/api/oast/cb/${t.token}`;
                const hits = callbacks.filter((c) => c.token === t.token).length;
                return (
                  <div key={t.token} className="p-3 space-y-1.5 hover:bg-[#111a2e]/40">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-sky-300">{t.token}</span>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10px] text-slate-400 tabular-nums">{hits} hit(s)</span>
                        <button
                          onClick={() => void copyCallbackUrl(t.token)}
                          className="px-2 py-0.5 text-[10px] font-mono bg-[#070b14] border border-slate-700 rounded text-slate-200 hover:text-white flex items-center gap-1"
                        >
                          <Copy className="w-2.5 h-2.5" />
                          <span>{copiedToken === t.token ? 'Copied' : 'Copy URL'}</span>
                        </button>
                      </div>
                    </div>
                    <div className="text-[11px] text-slate-300 truncate">{t.label}</div>
                    <div className="font-mono text-[10px] text-slate-400 bg-[#070b14] px-2 py-1 rounded border border-slate-800 truncate">
                      {cbUrl}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col overflow-hidden">
          <div className="px-3 py-2.5 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Recorded Callback Interactions ({callbacks.length})</span>
            <span className="font-mono text-[10px] text-slate-400">SQLite Persisted Telemetry</span>
          </div>

          <div className="grid grid-rows-2 flex-1 divide-y divide-slate-800">
            <div className="overflow-auto max-h-[190px]">
              {callbacks.length === 0 ? (
                <div className="p-8 text-xs text-slate-500 text-center">
                  No HTTP callbacks received yet. Click &quot;Verify HTTP Callback Live&quot; or probe a token URL.
                </div>
              ) : (
                <table className="w-full text-xs text-left">
                  <thead className="bg-[#070b14] text-slate-400 font-mono text-[11px] sticky top-0">
                    <tr>
                      <th className="p-2">Token</th>
                      <th className="p-2">Proto / Method</th>
                      <th className="p-2">Source IP</th>
                      <th className="p-2">Recorded</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {callbacks.map((cb) => (
                      <tr
                        key={cb.id}
                        onClick={() => setSelectedCallback(cb)}
                        className={`cursor-pointer hover:bg-[#111a2e] ${
                          selectedCallback?.id === cb.id ? 'bg-[#111a2e]' : ''
                        }`}
                      >
                        <td className="p-2 font-mono text-sky-300">{cb.token}</td>
                        <td className="p-2 font-mono text-emerald-300">
                          {cb.protocol.toUpperCase()} {cb.method}
                        </td>
                        <td className="p-2 font-mono text-slate-300">{cb.source_ip}</td>
                        <td className="p-2 font-mono text-slate-400">
                          {new Date(cb.recorded_at).toLocaleTimeString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div className="p-3 bg-[#070b14] overflow-auto max-h-[190px] space-y-2 text-xs">
              {selectedCallback ? (
                <>
                  <div className="font-mono text-[11px] text-sky-400">
                    {selectedCallback.method} {selectedCallback.path} · From {selectedCallback.source_ip}
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    <pre className="p-2 bg-[#0c1322] border border-slate-800 rounded font-mono text-[10px] text-slate-300 overflow-auto max-h-28">
                      {selectedCallback.headers_json}
                    </pre>
                    <pre className="p-2 bg-[#0c1322] border border-slate-800 rounded font-mono text-[10px] text-slate-200 overflow-auto max-h-28">
                      {selectedCallback.body || '(empty body)'}
                    </pre>
                  </div>
                </>
              ) : (
                <div className="text-slate-500 text-xs">Select a recorded interaction to inspect headers &amp; body.</div>
              )}
            </div>
          </div>
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}
