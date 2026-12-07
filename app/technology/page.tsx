import React from 'react';
import Link from 'next/link';
import { ArrowRight } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';

const SECURITY_CONTROLS = [
  {
    code: '01. Fail-Closed Secret Management',
    summary:
      'Platform authentication and secret encryption refuse to boot or mint tokens without an explicit server-side AWM_SECRET_KEY. Legacy hardcoded passcode bypasses are disabled.',
    detail:
      'Telecom carrier credentials are encrypted at rest using AES-256-GCM with versioned key derivation (AWM_SECRET_KEY_V1, V2, ...) and online key rotation.',
  },
  {
    code: '02. Session & Credential Hardening',
    summary:
      'Operator passwords are salted and derived with PBKDF2-SHA512. Active sessions store only SHA-256 token hashes inside SQLite and remain strictly in browser memory.',
    detail:
      'Logging out, revoking access, or suspending an account immediately invalidates server-side session hashes with zero reliance on localStorage or sessionStorage.',
  },
  {
    code: '03. Tenant & Department Query Scoping',
    summary:
      'Every asset, engagement, scan, finding, IOC, evidence record, intelligence run, and runtime action enforces server-side organization and department authorization checks.',
    detail:
      'Cross-organization and cross-department queries return HTTP 403. Legacy unassigned rows are quarantined from tenant visibility.',
  },
  {
    code: '04. Tamper-Evident Audit & Chain of Custody',
    summary:
      'Privileged operations append SHA-256 hash-chained records to audit_logs and dedicated evidence_access_logs for sensitive government forensics reviews.',
    detail:
      'Administrators can execute live SQLite PRAGMA integrity checks and full audit-chain verification directly from the governance console.',
  },
  {
    code: '05. Honest Status & Boundary Enforcement',
    summary:
      'Unconfigured integrations, missing rootfs binaries, or prohibited operations report honest statuses (BLOCKED, NOT CONFIGURED, FAILED) and enforce HTTP 403 policy gates.',
    detail:
      'SSRF cloud metadata endpoints, unconsented GPS telemetry writes, private personal surveillance queries, and live carrier impersonation remain strictly blocked.',
  },
  {
    code: '06. Independent System A vs System B AI',
    summary:
      'All 21 security scanners and 15 SIEM/SOC engines run deterministically offline without external AI API keys. AI outputs are explicitly labeled as hypotheses requiring human sign-off.',
    detail:
      'Supports Gemini server-side integration or offline deterministic fallback without ever exposing provider secrets to client bundles.',
  },
];

export default function TechnologyPage() {
  return (
    <PublicSiteLayout>
      <section className="max-w-7xl mx-auto px-6 py-16 space-y-12">
        <div className="max-w-3xl space-y-4">
          <div className="text-xs font-medium text-sky-400">
            Cryptographic &amp; Architectural Controls
          </div>
          <h1 className="text-3xl md:text-5xl font-bold tracking-tight text-white text-balance">
            Security engineering enforced in code, database schemas, and audit logs
          </h1>
          <p className="text-sm md:text-base text-slate-300 leading-relaxed">
            Below is the verified security architecture implemented across AWM. Formal sovereign or
            regulatory accreditations remain the responsibility of each deploying organization.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {SECURITY_CONTROLS.map((ctrl) => (
            <div
              key={ctrl.code}
              className="p-7 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-3"
            >
              <h2 className="text-base font-semibold text-white">{ctrl.code}</h2>
              <p className="text-sm text-slate-300 leading-relaxed">{ctrl.summary}</p>
              <p className="text-xs text-slate-400 leading-relaxed pt-2 border-t border-slate-800/70">
                {ctrl.detail}
              </p>
            </div>
          ))}
        </div>

        <div className="p-7 bg-[#0c1322] border border-slate-800 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="text-sm font-semibold text-white">
              Need deployment architecture documentation or security review?
            </div>
            <div className="text-xs text-slate-400">
              Submit an inquiry directly to the platform engineering queue.
            </div>
          </div>
          <Link
            href="/contact"
            className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <span>Contact AWM Engineering</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      </section>
    </PublicSiteLayout>
  );
}
