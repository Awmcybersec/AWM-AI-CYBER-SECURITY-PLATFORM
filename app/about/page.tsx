import React from 'react';
import Link from 'next/link';
import { ArrowRight } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { AwmBrandLogo } from '@/components/public/SiteMedia';

const PRINCIPLES = [
  {
    title: '01. Real Engines Over Decorative Dashboards',
    body: 'Every scanner, parser, correlation rule, and forensic collector inside AWM runs real deterministic logic and records genuine evidence artifacts rather than placeholder simulations.',
  },
  {
    title: '02. Honest Telemetry & Explicit Limitations',
    body: 'When an optional AI key is unset, a Kali rootfs is absent, or a probe is blocked by scope policy, AWM surfaces exact BLOCKED or NOT CONFIGURED states instead of fabricating success.',
  },
  {
    title: '03. Human-Governed Autonomy',
    body: 'High-impact active tests, exploit validation probes, SOC containment steps, telecom carrier queries, and institution approvals require explicit human authorization recorded in hash-chained audit logs.',
  },
  {
    title: '04. Multi-Tenant & Sovereign Readiness',
    body: 'Built as one cohesive platform capable of supporting personal researchers, enterprise teams, and compartmentalized government agencies on self-hosted infrastructure.',
  },
];

export default function AboutPage() {
  return (
    <PublicSiteLayout>
      <section className="max-w-5xl mx-auto px-6 py-16 space-y-12">
        <div className="flex flex-col sm:flex-row sm:items-center gap-6 pb-8 border-b border-slate-800/80">
          <AwmBrandLogo size={72} />
          <div className="space-y-2">
            <div className="text-xs font-medium text-sky-400">About the Platform</div>
            <h1 className="text-3xl md:text-4xl font-bold tracking-tight text-white text-balance">
              AWM AI CYBER SECURITY PLATFORM
            </h1>
            <p className="text-sm text-slate-300">
              Built by AWM. Engineered by Eng. Abdulkadir Mohamud.
            </p>
          </div>
        </div>

        <div className="space-y-4 text-sm md:text-base text-slate-300 leading-relaxed max-w-3xl">
          <p>
            AWM was engineered to solve a persistent gap in modern security tooling: teams are forced
            to stitch together disconnected vulnerability scanners, noisy SIEM pipelines, opaque AI
            wrappers, and fragile access controls that lack real evidence traceability.
          </p>
          <p>
            Guided by the engineering discipline{' '}
            <span className="font-mono text-sky-300">
              Audit -&gt; Fix -&gt; Verify -&gt; Extend -&gt; Test
            </span>
            , AWM brings 21 native assessment engines, 15 SIEM/SOC operational components, and
            compartmentalized multi-tenant governance together inside a unified runtime.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {PRINCIPLES.map((p) => (
            <div
              key={p.title}
              className="p-6 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-2.5"
            >
              <h2 className="text-base font-semibold text-white">{p.title}</h2>
              <p className="text-xs text-slate-300 leading-relaxed">{p.body}</p>
            </div>
          ))}
        </div>

        <div className="pt-4 flex flex-wrap items-center gap-4">
          <Link
            href="/register"
            className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <span>Request Platform Account</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
          <Link
            href="/contact"
            className="px-5 py-2.5 border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            Contact Engineering Team
          </Link>
        </div>
      </section>
    </PublicSiteLayout>
  );
}
