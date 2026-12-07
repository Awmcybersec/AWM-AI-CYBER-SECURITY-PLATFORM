'use client';

import React, { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, KeyRound, Lock, Play, ShieldAlert } from 'lucide-react';
import { apiFetch, severityLabelClass } from '../awm-api';
import {
  StudioFindingsPane,
  StudioMode,
  StudioWorkspaceHeader,
  useEngineTelemetry,
} from '../studio/StudioChrome';

const AUTH_LEARNING_GUIDE = {
  whatIsTested:
    'Server-side authentication and RBAC enforcement by comparing unauthenticated, low-privilege, and optional high-privilege requests against privileged endpoints.',
  whyItMatters:
    'Broken Function-Level Authorization lets regular users invoke admin configuration or export routes directly.',
  engineMechanism:
    'Executes isolated GET probes against the target endpoint without credentials, with a low-privilege token, and with an optional high-privilege baseline.',
  interpretingResults:
    'A secure privileged route returns HTTP 401/403 for unauthenticated and low-privilege callers while permitting only authorized admin tokens.',
  remediationFocus:
    'Apply centralized server-side role checks (requireAuth) at the top of every privileged API handler.',
};

export function AuthAccessStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [protectedAdminUrl, setProtectedAdminUrl] = useState('http://127.0.0.1:3000/api/fixtures/api/admin/config');
  const [lowPrivilegeToken, setLowPrivilegeToken] = useState('lab-user-token');
  const [highPrivilegeToken, setHighPrivilegeToken] = useState('');
  const [result, setResult] = useState<{
    scanId: string;
    unauthStatus: number;
    lowPrivStatus: number;
    highPrivStatus: number | null;
    privilegeBypassDetected: boolean;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('auth_access', busy);

  const runTest = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<NonNullable<typeof result>>('/api/engines/auth-access', {
        method: 'POST',
        body: JSON.stringify({
          protectedAdminUrl,
          lowPrivilegeToken,
          highPrivilegeToken: highPrivilegeToken.trim() || undefined,
        }),
      });
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authorization boundary test failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="auth_access"
        title="AWM Authentication & Access Control Studio"
        subtitle="Role-based authorization boundary comparison across Unauthenticated, Low-Privilege, and High-Privilege execution contexts."
        mode={mode}
        onModeChange={setMode}
        targetInput={protectedAdminUrl}
        requiresApproval={true}
        telemetry={telemetry}
        learningGuide={AUTH_LEARNING_GUIDE}
      />

      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
          <div className="md:col-span-5">
            <label className="block text-[11px] text-slate-400 mb-1">Privileged Endpoint URL</label>
            <input
              value={protectedAdminUrl}
              onChange={(e) => setProtectedAdminUrl(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">Low-Privilege Test Token</label>
            <input
              type="password"
              value={lowPrivilegeToken}
              onChange={(e) => setLowPrivilegeToken(e.target.value)}
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">High-Privilege Token (opt)</label>
            <input
              type="password"
              value={highPrivilegeToken}
              onChange={(e) => setHighPrivilegeToken(e.target.value)}
              placeholder="Optional baseline"
              className="w-full px-2.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="md:col-span-2">
            <button
              onClick={runTest}
              disabled={busy}
              className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> {busy ? 'Testing...' : 'Test Boundary'}
            </button>
          </div>
        </div>

        {error && (
          <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
        )}
      </div>

      {result && (
        <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-sky-400" /> RBAC Access Control Comparison Matrix
            </span>
            <span className={`font-mono ${result.privilegeBypassDetected ? 'text-rose-400 font-semibold' : 'text-emerald-400'}`}>
              {result.privilegeBypassDetected ? 'PRIVILEGE BYPASS DETECTED' : 'BOUNDARY ENFORCED'}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 font-mono text-xs">
            <div className="p-3 bg-[#070b14] border border-slate-800 rounded">
              <div className="text-[11px] text-slate-400">Unauthenticated Request</div>
              <div
                className={`text-lg font-semibold mt-1 tabular-nums ${
                  result.unauthStatus >= 200 && result.unauthStatus < 300 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                HTTP {result.unauthStatus}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                {result.unauthStatus >= 200 && result.unauthStatus < 300 ? 'Allows anonymous access' : 'Blocked anonymously'}
              </div>
            </div>

            <div className="p-3 bg-[#070b14] border border-slate-800 rounded">
              <div className="text-[11px] text-slate-400">Low-Privilege Principal</div>
              <div
                className={`text-lg font-semibold mt-1 tabular-nums ${
                  result.lowPrivStatus >= 200 && result.lowPrivStatus < 300 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                HTTP {result.lowPrivStatus}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                {result.privilegeBypassDetected ? 'Vertical privilege escalation risk' : 'Properly rejected'}
              </div>
            </div>

            <div className="p-3 bg-[#070b14] border border-slate-800 rounded">
              <div className="text-[11px] text-slate-400">High-Privilege Baseline</div>
              <div className="text-lg font-semibold mt-1 tabular-nums text-sky-400">
                {result.highPrivStatus !== null ? `HTTP ${result.highPrivStatus}` : 'Not Supplied'}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">Admin control reference</div>
            </div>
          </div>
        </div>
      )}

      <StudioFindingsPane telemetry={telemetry} title="Authorization & Access Findings" />
    </div>
  );
}

const JWT_LEARNING_GUIDE = {
  whatIsTested:
    'JWT header algorithm (alg=none, kid injection, jwk/jku/x5u references), signature segment presence, expiration (exp) lifetime, iss/aud claims, and sensitive payload keys.',
  whyItMatters:
    'JWT payloads are Base64URL-encoded (readable by anyone) and vulnerable to signature bypass if servers accept alg=none or untrusted key headers.',
  engineMechanism:
    'Performs deterministic structural decoding and policy verification on the token without modifying or forging cryptographic signatures.',
  interpretingResults:
    'Inspect decoded Header and Claims JSON side by side against flagged issues and signature presence.',
  remediationFocus:
    'Pin strong asymmetric algorithms (EdDSA/RS256), enforce short TTL exp claims, validate iss/aud, and never store secrets inside JWT payloads.',
};

function decodeB64UrlSafe(segment: string): string {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return decodeURIComponent(escape(atob(padded + '='.repeat(padLen))));
}

export function JwtAnalyzerStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  // Synthetic demo unsigned JWT for deterministic testing (never a live credential)
  const [token, setToken] = useState(
    'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJsYWJfMTAxIiwicm9sZSI6InVzZXIiLCJwYXNzd29yZEhhc2giOiJzeW50aGV0aWMifQ.'
  );
  const [targetLabel, setTargetLabel] = useState('Submitted JWT Token');
  const [result, setResult] = useState<{
    scanId: string;
    header: Record<string, unknown>;
    payload: Record<string, unknown>;
    signaturePresent: boolean;
    expiryStatus: string;
    issues: Array<{ title: string; severity: string; detail: string; remediation: string }>;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const telemetry = useEngineTelemetry('jwt', busy);

  const liveDecoded = useMemo(() => {
    const raw = token.trim().replace(/^Bearer\s+/i, '');
    const parts = raw.split('.');
    if (parts.length !== 3) return { valid: false, header: null, payload: null, sigPresent: false };
    try {
      const header = JSON.parse(decodeB64UrlSafe(parts[0])) as Record<string, unknown>;
      const payload = JSON.parse(decodeB64UrlSafe(parts[1])) as Record<string, unknown>;
      return { valid: true, header, payload, sigPresent: parts[2].trim().length > 0 };
    } catch {
      return { valid: false, header: null, payload: null, sigPresent: false };
    }
  }, [token]);

  const analyze = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<NonNullable<typeof result>>('/api/engines/jwt', {
        method: 'POST',
        body: JSON.stringify({ token, targetLabel }),
      });
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JWT analysis failed');
    } finally {
      setBusy(false);
    }
  };

  const displayHeader = result?.header || liveDecoded.header;
  const displayPayload = result?.payload || liveDecoded.payload;
  const sigPresent = result ? result.signaturePresent : liveDecoded.sigPresent;

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="jwt"
        title="AWM JWT Security Analyzer"
        subtitle="Deterministic JWT header, claim, algorithm, and expiry inspection with automatic finding persistence. Never forges tokens."
        mode={mode}
        onModeChange={setMode}
        targetInput={targetLabel}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={JWT_LEARNING_GUIDE}
        capabilityBadge="INSPECTION ONLY · NO SIGNATURE FORGERY"
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Encoded Token Editor */}
        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-white flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 text-sky-400" /> Encoded Token Input
            </span>
            <span className={`font-mono text-[11px] ${sigPresent ? 'text-emerald-400' : 'text-rose-400'}`}>
              {liveDecoded.valid ? (sigPresent ? 'Signature Present' : 'Unsigned / Empty Sig') : 'Invalid 3-Part JWT'}
            </span>
          </div>

          <input
            value={targetLabel}
            onChange={(e) => setTargetLabel(e.target.value)}
            placeholder="Token context label..."
            className="w-full px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
          />

          <textarea
            rows={8}
            value={token}
            onChange={(e) => setToken(e.target.value)}
            className="w-full p-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded text-sky-300 break-all"
          />

          <button
            onClick={analyze}
            disabled={busy}
            className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center justify-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> {busy ? 'Auditing Token...' : 'Run JWT Security Audit'}
          </button>

          {error && (
            <div className="p-2.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">{error}</div>
          )}
        </div>

        {/* Right: Decoded Header/Claims + Security Issues */}
        <div className="lg:col-span-7 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-1.5">
              <div className="text-xs font-semibold text-rose-300">Decoded Header (JOSE)</div>
              <pre className="p-2.5 bg-[#070b14] border border-slate-800 rounded font-mono text-[11px] text-slate-200 overflow-x-auto max-h-40">
                {displayHeader ? JSON.stringify(displayHeader, null, 2) : 'Invalid Base64URL header'}
              </pre>
            </div>
            <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-cyan-300">Decoded Claims (Payload)</span>
                {result && <span className="font-mono text-[10px] text-slate-400">{result.expiryStatus}</span>}
              </div>
              <pre className="p-2.5 bg-[#070b14] border border-slate-800 rounded font-mono text-[11px] text-slate-200 overflow-x-auto max-h-40">
                {displayPayload ? JSON.stringify(displayPayload, null, 2) : 'Invalid Base64URL payload'}
              </pre>
            </div>
          </div>

          <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2">
            <div className="text-xs font-semibold text-white">JWT Audit Issues ({result?.issues.length ?? 0})</div>
            {!result ? (
              <p className="text-xs text-slate-500 py-4 text-center">
                Click &ldquo;Run JWT Security Audit&rdquo; to evaluate algorithm policy, exp lifetime, and sensitive claims.
              </p>
            ) : result.issues.length === 0 ? (
              <div className="p-3 bg-emerald-950/30 border border-emerald-500/30 rounded text-xs text-emerald-300 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4" /> No structural JWT policy weaknesses detected.
              </div>
            ) : (
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {result.issues.map((issue, idx) => (
                  <div key={idx} className="p-2.5 bg-[#070b14] border border-slate-800 rounded text-xs space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-white flex items-center gap-1.5">
                        {issue.severity === 'critical' ? (
                          <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                        ) : (
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                        )}
                        {issue.title}
                      </span>
                      <span className={`px-1.5 py-0.5 rounded border font-mono text-[10px] uppercase ${severityLabelClass(issue.severity)}`}>
                        {issue.severity}
                      </span>
                    </div>
                    <div className="text-slate-400 text-[11px]">{issue.detail}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} title="Persisted JWT Security Findings" />
    </div>
  );
}
