import React from 'react';
import Link from 'next/link';
import { ArrowRight, ShieldCheck, Lock, FileCheck2, Scale } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';

const GOVERNANCE_SECTIONS = [
  {
    icon: Lock,
    title: 'Multi-Tenant & Department Isolation',
    summary:
      'Every workspace table carries explicit organization_id and optional department_id boundaries enforced server-side on every read, write, scan, evidence upload, and intelligence query.',
    points: [
      'Cross-organization and cross-department access attempts are denied with HTTP 403.',
      'Government departments require explicit shared_departments grants for restricted cases.',
      'Sessions use SHA-256 hashed bearer tokens stored server-side and kept strictly in browser memory.',
    ],
  },
  {
    icon: ShieldCheck,
    title: 'AES-256-GCM Encryption & Fail-Closed Secrets',
    summary:
      'Connector credentials are encrypted at rest with AES-256-GCM and versioned master keys (AWM_SECRET_KEY / AWM_SECRET_KEY_V1..Vn) supporting zero-downtime key rotation.',
    points: [
      'Server refuses to mint or verify authentication tokens without an explicit AWM_SECRET_KEY.',
      'Operator passwords use scrypt/PBKDF2 salted hashing with immediate session revocation on password reset.',
      'IP and account-scoped rate limits protect login, registration, email verification, and password recovery.',
    ],
  },
  {
    icon: FileCheck2,
    title: 'SHA-256 Evidence Custody & Audit Hash Chain',
    summary:
      'System A (Human Investigation Mode) logs cryptographic SHA-256 hashes at ingestion and re-computes file digests on demand to surface tampering (HASH_MISMATCH).',
    points: [
      'Immutable evidence_access_logs track COLLECT, VIEW, DOWNLOAD, TRANSFER, ANALYZE, VERIFY, EXPORT, SHARE, and HASH_MISMATCH.',
      'Derived artifact lineage links cleaned or decoded evidence back to its verified parent file.',
      'Every manual report includes an embedded SHA-256 integrity digest and methodology limitations.',
    ],
  },
  {
    icon: Scale,
    title: 'Human Authorization Gates & Legal Accountability',
    summary:
      'Sensitive intelligence modules and offline synchronization are governed by formal warrant/directive records with strict dual-control anti-self-approval enforcement.',
    points: [
      'Self-approval of authorizations or high-risk telecom workflows is rejected with HTTP 403.',
      'Revoking or expiring a case authorization immediately blocks sensitive collection and sync (rejected_revoked).',
      'AI outputs (System B) remain strictly optional and labeled as hypotheses requiring human sign-off.',
    ],
  },
];

export default function SecurityGovernancePage() {
  return (
    <PublicSiteLayout>
      <section className="max-w-7xl mx-auto px-6 py-16 space-y-12">
        <div className="max-w-3xl space-y-4">
          <div className="text-xs font-medium text-sky-400">Security &amp; Governance</div>
          <h1 className="text-3xl md:text-5xl font-bold tracking-tight text-white text-balance">
            Accountability, isolation, and cryptographic custody built into every workflow
          </h1>
          <p className="text-sm md:text-base text-slate-300 leading-relaxed">
            AWM enforces strict separation between deterministic offline investigative operations (System A) and
            optional AI-assisted reasoning (System B). All capabilities report factual runtime status without
            simulated outcomes or unverified accreditation claims.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {GOVERNANCE_SECTIONS.map((sec) => {
            const Icon = sec.icon;
            return (
              <div key={sec.title} className="p-7 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-sky-600/15 border border-sky-500/30 rounded text-sky-400">
                    <Icon className="w-5 h-5" />
                  </div>
                  <h2 className="text-base font-semibold text-white">{sec.title}</h2>
                </div>
                <p className="text-sm text-slate-300 leading-relaxed">{sec.summary}</p>
                <ul className="space-y-2 pt-3 border-t border-slate-800/70 text-xs text-slate-400">
                  {sec.points.map((pt) => (
                    <li key={pt} className="leading-relaxed">
                      • {pt}
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>

        <div className="p-6 bg-[#0c1322] border border-amber-500/30 rounded-lg space-y-2">
          <div className="text-xs font-semibold text-amber-300">Honest Operational &amp; Regulatory Boundary</div>
          <p className="text-xs text-slate-300 leading-relaxed">
            AWM implements cryptographic custody, tenant isolation, RBAC, and authorization controls directly in code.
            Formal external compliance certifications (such as ISO 27001, SOC 2, or national sovereign accreditation)
            depend on each deploying organization&apos;s hosting infrastructure, key custody, and institutional audit
            process and are not claimed automatically by this software distribution.
          </p>
        </div>

        <div className="p-7 bg-[#0c1322] border border-slate-800 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="text-sm font-semibold text-white">
              Ready to evaluate AWM in your isolated environment?
            </div>
            <div className="text-xs text-slate-400">
              Request an enterprise or government institutional account with supervisor governance enabled.
            </div>
          </div>
          <div className="flex flex-wrap gap-3">
            <Link
              href="/register"
              className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md transition-colors whitespace-nowrap"
            >
              <span>Request Account</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
            <Link
              href="/technology"
              className="inline-flex items-center gap-2 px-5 py-2.5 border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium rounded-md transition-colors whitespace-nowrap"
            >
              <span>Technical Controls</span>
            </Link>
          </div>
        </div>
      </section>
    </PublicSiteLayout>
  );
}
