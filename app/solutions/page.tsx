import React from 'react';
import Link from 'next/link';
import { ArrowRight } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { SiteVisualFrame } from '@/components/public/SiteMedia';

const DEPLOYMENT_PROFILES = [
  {
    name: 'Personal Security Research',
    eligibility: 'Independent security researchers & authorized testers',
    workflow: 'Email verification -> Immediate personal tenant isolation',
    controls: [
      'Isolated single-operator workspace under personal organization scope',
      'Full access to System A native scanners, SAST, SCA, and lawful public OSINT',
      'Strict scope and SSRF metadata guardrails enforced on every probe',
    ],
    ctaHref: '/register?category=personal',
    ctaLabel: 'Register Personal Workspace',
  },
  {
    name: 'Enterprise Security Operations',
    eligibility: 'Corporate security engineering, AppSec & internal SOC teams',
    workflow: 'Email verification -> Admin organization verification -> Invitation onboarding',
    controls: [
      'Multi-tenant organization isolation across engagements, findings, evidence & SIEM telemetry',
      'Custom RBAC roles, permission presets, and single-use cryptographic team invitations',
      'Human approval gates for active probes, remediation retesting, and SOC containment',
    ],
    ctaHref: '/register?category=enterprise',
    ctaLabel: 'Apply for Enterprise Tenant',
  },
  {
    name: 'Government & Sovereign Institutions',
    eligibility: 'National CERTs, cyber defense directorates & digital forensics agencies',
    workflow: 'Email verification -> Zero-privilege pending state -> Super Admin verification',
    controls: [
      '18+ department templates (Cyber Crime, National CERT, Forensics, Critical Infrastructure)',
      'Mandatory legal authorization references on restricted cases and telecom requests',
      'Department-level segregation with supervisor-audited cross-department case sharing',
    ],
    ctaHref: '/register?category=government',
    ctaLabel: 'Submit Government Application',
  },
];

export default function SolutionsPage() {
  return (
    <PublicSiteLayout>
      <section className="max-w-7xl mx-auto px-6 py-16 space-y-14">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-center space-y-5">
            <div className="text-xs font-medium text-sky-400">
              Multi-Tenant Governance &amp; Deployment Models
            </div>
            <h1 className="text-3xl md:text-5xl font-bold tracking-tight text-white text-balance">
              Tailored isolation for personal, enterprise, and government operations
            </h1>
            <p className="text-sm md:text-base text-slate-300 leading-relaxed">
              AWM enforces separation of duties and strict tenant scoping at the data layer.
              Organizations operate independently across local, on-premises, private cloud, and
              restricted-network topologies.
            </p>
            <div className="text-xs text-slate-400 leading-relaxed">
              Deployment Modes: On-Premises · Private Cloud · Hybrid Agent · Restricted Network
            </div>
          </div>

          <div className="lg:col-span-6 min-h-[300px] lg:min-h-[380px]">
            <SiteVisualFrame variant="solutions" priority className="w-full h-full min-h-[300px]" />
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {DEPLOYMENT_PROFILES.map((profile) => (
            <div
              key={profile.name}
              className="p-7 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col justify-between space-y-6"
            >
              <div className="space-y-4">
                <div>
                  <div className="text-xs text-slate-400">{profile.eligibility}</div>
                  <h2 className="text-xl font-semibold text-white mt-1">{profile.name}</h2>
                </div>
                <div className="p-3 bg-[#070b14] border border-slate-800 rounded text-xs font-mono text-sky-300">
                  {profile.workflow}
                </div>
                <ul className="space-y-2 text-xs text-slate-300 leading-relaxed">
                  {profile.controls.map((c) => (
                    <li key={c} className="py-1 border-b border-slate-800/60 last:border-b-0">
                      {c}
                    </li>
                  ))}
                </ul>
              </div>

              <Link
                href={profile.ctaHref}
                className="inline-flex items-center justify-center gap-2 py-2.5 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md transition-colors whitespace-nowrap"
              >
                <span>{profile.ctaLabel}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          ))}
        </div>
      </section>
    </PublicSiteLayout>
  );
}
