import React from 'react';
import Link from 'next/link';
import { ArrowRight } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { SiteVisualFrame } from '@/components/public/SiteMedia';

const ENGINE_GROUPS = [
  {
    title: 'Web, API & Active Exploitation Validation',
    items: [
      'Web Security Studio (HTTP Intercepting Proxy, Repeater, Intruder, SiteMap)',
      'DAST Engine (Passive Inspection, Active Probes, OpenAPI Ingestion)',
      'API Security Engine (OpenAPI Schema, GraphQL Introspection, BOLA Checks)',
      'SQL Security Studio (Non-Destructive Error, Time & Boolean Indicators)',
      'Fuzzing Studio & Vulnerability Template Scanner (YAML Rule Engine)',
      'Auth & Access Control Studio, JWT Security Analyzer & Exploitation Validator',
    ],
  },
  {
    title: 'Code, Supply Chain, Infrastructure & Mobile',
    items: [
      'SAST Studio (JavaScript AST Taint Analysis + Python & SQL Pattern Rules)',
      'SCA & SBOM Engine (CycloneDX 1.5 Export + Dependency Audit)',
      'Secrets Scanner (Entropy & Signature Detection With Mandatory Masking)',
      'Network Discovery (Userspace TCP Connect, Banner Grabbing & Service Probes)',
      'DNS & TLS Posture Analyzer, Container Security & Cloud/IaC Auditor',
      'Mobile APK/Manifest Security, WebSocket Security & Live OAST Callback Server',
    ],
  },
  {
    title: 'Native SIEM, SOC & Forensics Subsystem',
    items: [
      'SIEM Event Ingestion & Multi-Format Log Normalization',
      'MITRE ATT&CK Detection Rules & Multi-Stage Correlation Engine',
      'Tenant-Scoped IOC Catalog & Threat Intelligence Correlator',
      'User Behavior Analytics (UBA), Threat Hunting & Digital Forensics Custody',
      'Incident Management & Human-Approved Containment Orchestration',
    ],
  },
  {
    title: 'AI Intelligence Center & Hybrid Runtimes',
    items: [
      '20-Domain Capability Registry & 9-Stage Autonomous Intelligence Pipeline',
      'Entity & Relationship Graph Separating Sourced Facts From Inferences',
      'Lawful Public OSINT Engine With Hard 403 Blocks Against Covert Abuse',
      'Telecom Connector Governance With AES-256-GCM Secret Rotation',
      'Consent-Gated Geospatial Ops & Isolated Kali XFCE Desktop via WebSocket RFB',
    ],
  },
];

export default function PlatformPage() {
  return (
    <PublicSiteLayout>
      <section className="max-w-7xl mx-auto px-6 py-16 space-y-14">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-center space-y-5">
            <div className="text-xs font-medium text-sky-400">
              Platform Architecture · System A &amp; System B
            </div>
            <h1 className="text-3xl md:text-5xl font-bold tracking-tight text-white text-balance">
              One unified platform for offensive testing, defensive SOC, and intelligence
            </h1>
            <p className="text-sm md:text-base text-slate-300 leading-relaxed">
              Every module inside AWM executes real deterministic logic against authorized targets
              and persists auditable database evidence in SQLite. Optional AI assistance in System B
              never replaces native scanner execution or fabricates findings.
            </p>
            <div className="pt-2 flex flex-wrap items-center gap-4">
              <Link
                href="/workspace"
                className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <span>Open Workbench</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <Link
                href="/technology"
                className="text-xs font-medium text-slate-300 hover:text-white transition-colors whitespace-nowrap shrink-0"
              >
                Review cryptographic &amp; isolation controls
              </Link>
            </div>
          </div>

          <div className="lg:col-span-6 min-h-[300px] lg:min-h-[380px]">
            <SiteVisualFrame variant="platform" priority className="w-full h-full min-h-[300px]" />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 border-t border-slate-800/80">
          {ENGINE_GROUPS.map((group, idx) => (
            <div
              key={group.title}
              className="p-7 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-4"
            >
              <div className="text-xs font-mono text-sky-400 tabular-nums">
                0{idx + 1}. Subsystem Coverage
              </div>
              <h2 className="text-lg font-semibold text-white">{group.title}</h2>
              <ul className="space-y-2 text-xs text-slate-300 leading-relaxed">
                {group.items.map((item) => (
                  <li key={item} className="py-1.5 border-b border-slate-800/60 last:border-b-0">
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>
    </PublicSiteLayout>
  );
}
