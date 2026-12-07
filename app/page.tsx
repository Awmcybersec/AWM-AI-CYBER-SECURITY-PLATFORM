import React from 'react';
import Link from 'next/link';
import { ArrowRight, ShieldCheck, Layers, Lock, Server } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { SiteVisualFrame } from '@/components/public/SiteMedia';

export default function PublicHomePage() {
  return (
    <PublicSiteLayout>
      {/* 1. Hero Section: Two-column balanced split + full-width capability strip below */}
      <section className="max-w-7xl mx-auto px-6 pt-12 pb-16 lg:pt-20 lg:pb-20">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-between space-y-8">
            <div className="space-y-5">
              <div className="text-xs font-medium text-sky-400">
                Enterprise · Personal · Government Security Architecture
              </div>
              <h1
                className="font-bold tracking-tight text-white text-balance"
                style={{ fontSize: 'clamp(2.25rem, 4vw, 3.75rem)', lineHeight: 1.08 }}
              >
                Autonomous security testing grounded in real evidence
              </h1>
              <p className="text-base text-slate-300 leading-relaxed max-w-xl">
                AWM unites 21 native security assessment engines, a 15-module SIEM and SOC
                pipeline, lawful OSINT intelligence, and strict multi-tenant department governance
                into one self-contained platform.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-5 pt-2">
              <Link
                href="/workspace"
                className="inline-flex items-center justify-center gap-2 px-6 py-3 text-sm font-semibold text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <span>Launch Platform Workspace</span>
                <ArrowRight className="w-4 h-4" />
              </Link>
              <Link
                href="/register"
                className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-300 hover:text-white transition-colors whitespace-nowrap shrink-0"
              >
                <span>Request Account Access</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>

          <div className="lg:col-span-6 min-h-[320px] lg:min-h-[420px]">
            <SiteVisualFrame variant="hero" priority className="w-full h-full min-h-[320px]" />
          </div>
        </div>

        {/* Architectural Summary Row Below Hero Split */}
        <div className="mt-12 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-slate-800/90 bg-[#0c1322] rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-800/80">
          <div className="p-6 space-y-1.5">
            <div className="text-2xl font-bold text-white font-mono tabular-nums">21 Engines</div>
            <div className="text-xs text-slate-400">
              Web Proxy, DAST, SAST, SCA, Network, SQLi, Cloud/IaC, Mobile &amp; OAST
            </div>
          </div>
          <div className="p-6 space-y-1.5">
            <div className="text-2xl font-bold text-white font-mono tabular-nums">15 SOC Modules</div>
            <div className="text-xs text-slate-400">
              Native SIEM normalization, MITRE correlation, threat hunting &amp; forensics
            </div>
          </div>
          <div className="p-6 space-y-1.5">
            <div className="text-2xl font-bold text-white font-mono tabular-nums">20 Domains</div>
            <div className="text-xs text-slate-400">
              9-stage intelligence pipeline, entity graph &amp; 22-section investigation reports
            </div>
          </div>
          <div className="p-6 space-y-1.5">
            <div className="text-2xl font-bold text-white font-mono tabular-nums">Strict Isolation</div>
            <div className="text-xs text-slate-400">
              Zero-trust tenant scoping, email verification &amp; administrator approval gates
            </div>
          </div>
        </div>
      </section>

      {/* 2. Core Capabilities: Asymmetric Bento Grid */}
      <section className="border-t border-slate-800/80 bg-[#090f1d]">
        <div className="max-w-7xl mx-auto px-6 py-16 lg:py-20 space-y-10">
          <div className="max-w-2xl space-y-3">
            <h2 className="text-2xl md:text-3xl font-semibold tracking-tight text-white text-balance">
              01. Deterministic Native Engines With Human Governance
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Every security finding traces back to reproducible technical artifacts. Optional AI
              interpretation runs strictly in System B as labeled hypotheses while System A native
              scanners operate 100% independently offline.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 p-8 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>System A · Native Testing Stack</span>
                <span className="font-mono tabular-nums">21 Verified Scanners</span>
              </div>
              <h3 className="text-xl font-semibold text-white">
                AWM AI Bug Hunter &amp; Penetration Studios
              </h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Intercept live HTTP traffic in the Web Security Studio, analyze JavaScript AST and
                Python dataflows in SAST, audit CycloneDX SBOM dependencies, validate JWT
                signatures, and execute non-destructive active checks gated by human approvals and
                SSRF metadata blocks.
              </p>
              <div className="pt-2 text-xs text-slate-400">
                HTTP Proxy · OpenAPI Fuzzing · DNS &amp; TLS · Container &amp; IaC · APK Manifest · Live OAST
              </div>
            </div>

            <div className="lg:col-span-5 p-8 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Telemetry &amp; Detection</span>
                <span className="font-mono tabular-nums">15 Native Components</span>
              </div>
              <h3 className="text-xl font-semibold text-white">AI SOC &amp; SIEM Operations</h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Ingest syslog, JSON, Windows, firewall, and web server events. Correlate MITRE
                ATT&amp;CK probes, evaluate offline IOC matches per tenant, preserve forensic
                evidence chains, and gate containment actions behind human approval.
              </p>
              <div className="pt-2 text-xs text-slate-400">
                Event Normalization · Correlation Rules · Threat Hunting · Incident Containment
              </div>
            </div>

            <div className="lg:col-span-5 p-8 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Sovereign Execution</span>
                <span className="font-mono tabular-nums">On-Premises Ready</span>
              </div>
              <h3 className="text-xl font-semibold text-white">
                Isolated Hybrid &amp; Kali Desktop Runtimes
              </h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Manage isolated XFCE Kali desktop sessions over authenticated single-use WebSocket
                RFB tickets, confined file transfer scopes, and dedicated runtime agents scoped to
                your authorized organization.
              </p>
              <div className="pt-2 text-xs text-slate-400">
                Single-Use Tickets · Origin Guard · UID Isolation · Cgroup Telemetry
              </div>
            </div>

            <div className="lg:col-span-7 p-8 bg-[#0c1322] border border-slate-800/90 rounded-lg space-y-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Orchestration &amp; Lawful Governance</span>
                <span className="font-mono tabular-nums">20 Capabilities</span>
              </div>
              <h3 className="text-xl font-semibold text-white">
                AI Intelligence Center, Telecom Crypto &amp; Consent Geospatial Ops
              </h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Classify prompts and multi-format artifacts across a 9-stage orchestration pipeline,
                encrypt carrier connector credentials with versioned AES-256-GCM keys, and enforce
                immediate revocation on consent-gated geospatial coordinate sessions.
              </p>
              <div className="pt-2 text-xs text-slate-400">
                Entity Graph · Lawful Public OSINT · AES-256-GCM Rotation · 22-Section Reports
              </div>
            </div>
          </div>

          <div>
            <Link
              href="/platform"
              className="inline-flex items-center gap-2 text-sm font-medium text-sky-400 hover:text-sky-300 transition-colors"
            >
              <span>Inspect the full subsystem architecture</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </section>

      {/* 3. Account Categories & Access Workflows */}
      <section className="max-w-7xl mx-auto px-6 py-16 lg:py-20 space-y-10">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="max-w-2xl space-y-3">
            <h2 className="text-2xl md:text-3xl font-semibold tracking-tight text-white text-balance">
              02. Multi-Tenant Account &amp; Approval Architecture
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Every workspace is tenant-isolated at the database query, session, and action-gate
              layers. Accounts verify email ownership before entering approval workflows.
            </p>
          </div>
          <Link
            href="/status"
            className="text-xs font-medium text-slate-300 hover:text-white underline underline-offset-4 whitespace-nowrap shrink-0"
          >
            Track existing application status
          </Link>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="p-7 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col justify-between space-y-6">
            <div className="space-y-3">
              <div className="text-xs text-slate-400">Account Category · Individual</div>
              <h3 className="text-lg font-semibold text-white">Personal Security Research</h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Dedicated single-operator isolated workspace for authorized bug bounty targets,
                static code auditing, and lawful public-source OSINT research.
              </p>
            </div>
            <div className="pt-4 border-t border-slate-800/80 space-y-3">
              <div className="text-xs text-slate-400">
                Email verification required · Self-contained personal tenant boundary
              </div>
              <Link
                href="/register?category=personal"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 hover:text-sky-300"
              >
                <span>Register Personal Account</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>

          <div className="p-7 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col justify-between space-y-6">
            <div className="space-y-3">
              <div className="text-xs text-slate-400">Account Category · Commercial Team</div>
              <h3 className="text-lg font-semibold text-white">Enterprise Security Operations</h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Isolated organizational tenants with custom RBAC roles, invitation-gated team
                onboarding, organization switching, and full SOC and Bug Hunter pipelines.
              </p>
            </div>
            <div className="pt-4 border-t border-slate-800/80 space-y-3">
              <div className="text-xs text-slate-400">
                Email verification + Admin approval · Invitation-only team membership
              </div>
              <Link
                href="/register?category=enterprise"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 hover:text-sky-300"
              >
                <span>Apply for Enterprise Organization</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>

          <div className="p-7 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col justify-between space-y-6">
            <div className="space-y-3">
              <div className="text-xs text-slate-400">Account Category · Sovereign Institution</div>
              <h3 className="text-lg font-semibold text-white">Government &amp; Public Sector</h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Zero operational privileges until formally verified. Includes 18+ department
                templates, legal-reference restricted cases, and audited cross-department sharing.
              </p>
            </div>
            <div className="pt-4 border-t border-slate-800/80 space-y-3">
              <div className="text-xs text-slate-400">
                Multi-stage verification · Chain-of-custody evidence logging
              </div>
              <Link
                href="/register?category=government"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 hover:text-sky-300"
              >
                <span>Submit Institution Application</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* 4. Engineering Assurance & Conversion Row */}
      <section className="border-t border-slate-800/80 bg-[#090f1d]">
        <div className="max-w-7xl mx-auto px-6 py-16 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          <div className="lg:col-span-7 space-y-3">
            <h2 className="text-2xl font-semibold text-white text-balance">
              03. Honest Security Engineering Without Fabricated Claims
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed max-w-2xl">
              AWM explicitly distinguishes verified system evidence from AI hypotheses, flags missing
              external binaries or unconfigured provider keys instead of fabricating scans, and
              records tamper-evident hash-chained audit logs for every privileged operation.
            </p>
            <div className="pt-2 grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs text-slate-400">
              <div className="flex items-start gap-2.5">
                <Lock className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                <span>Fail-closed AWM_SECRET_KEY &amp; versioned AES-256-GCM secret storage</span>
              </div>
              <div className="flex items-start gap-2.5">
                <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                <span>PBKDF2-SHA512 hashing with immediate DB-backed session revocation</span>
              </div>
              <div className="flex items-start gap-2.5">
                <Layers className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                <span>Department-level isolation and supervisor approval workflows</span>
              </div>
              <div className="flex items-start gap-2.5">
                <Server className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
                <span>Local, on-premises, private cloud, and hybrid runtime deployment</span>
              </div>
            </div>
          </div>

          <div className="lg:col-span-5 p-8 bg-[#0c1322] border border-slate-800 rounded-lg space-y-5">
            <div className="text-base font-semibold text-white">
              Ready to deploy or evaluate AWM?
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Sign into your existing operator workspace, submit an organizational verification
              request, or contact the AWM engineering team for deployment guidance.
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href="/login"
                className="px-5 py-2.5 text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                Operator Sign In
              </Link>
              <Link
                href="/contact"
                className="px-5 py-2.5 text-xs font-medium text-slate-200 border border-slate-700 hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                Contact Engineering
              </Link>
            </div>
          </div>
        </div>
      </section>
    </PublicSiteLayout>
  );
}
