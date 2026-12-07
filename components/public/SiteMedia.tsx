'use client';

import React from 'react';
import Image from 'next/image';
import {
  ShieldCheck,
  Server,
  Lock,
  Network,
  Cpu,
  Landmark,
  Database,
  FileCheck2,
  GitBranch,
  Layers,
} from 'lucide-react';
import awmOfficialLogo from '@/public/assets/aistudio/FB_IMG_1785710602404_b413568f.jpg';

export type SiteVisualVariant = 'hero' | 'platform' | 'solutions';

export function SiteVisualFrame({
  variant,
  className = '',
}: {
  variant: SiteVisualVariant;
  priority?: boolean;
  className?: string;
}) {
  if (variant === 'platform') {
    return (
      <div
        className={`relative overflow-hidden border border-slate-800 bg-[#090f1d] rounded-lg p-6 flex flex-col justify-between ${className}`}
      >
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Cpu className="w-4 h-4 text-sky-400" />
            <span className="text-xs font-semibold text-white">
              Modular Engine Isolation Architecture
            </span>
          </div>
          <span className="text-[11px] font-mono text-sky-400">SYSTEM A + SYSTEM B</span>
        </div>

        <div className="grid grid-cols-2 gap-3 my-5">
          {[
            {
              icon: Network,
              title: 'Web, API & Network',
              meta: 'HTTP Proxy · DAST · SQLi · TLS',
            },
            {
              icon: Layers,
              title: 'Code & Supply Chain',
              meta: 'AST SAST · SCA · Secrets · IaC',
            },
            {
              icon: Database,
              title: 'SIEM & SOC Pipeline',
              meta: 'Normalization · MITRE · Hunting',
            },
            {
              icon: FileCheck2,
              title: 'Immutable Evidence',
              meta: 'SHA-256 Chain · SQLite WAL',
            },
          ].map((block) => {
            const Icon = block.icon;
            return (
              <div
                key={block.title}
                className="p-3.5 bg-[#0c1322] border border-slate-800/90 rounded-md space-y-1.5"
              >
                <div className="flex items-center gap-2 text-slate-200">
                  <Icon className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                  <span className="text-xs font-medium">{block.title}</span>
                </div>
                <div className="text-[11px] font-mono text-slate-400">{block.meta}</div>
              </div>
            );
          })}
        </div>

        <div className="border-t border-slate-800 pt-3 flex items-center justify-between text-[11px] font-mono text-slate-400">
          <span>Offline Engine Execution Guaranteed</span>
          <span className="text-slate-300">21 Native Studios</span>
        </div>
      </div>
    );
  }

  if (variant === 'solutions') {
    return (
      <div
        className={`relative overflow-hidden border border-slate-800 bg-[#090f1d] rounded-lg p-6 flex flex-col justify-between ${className}`}
      >
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Landmark className="w-4 h-4 text-amber-400" />
            <span className="text-xs font-semibold text-white">
              Sovereign &amp; Multi-Tenant Boundary Model
            </span>
          </div>
          <span className="text-[11px] font-mono text-amber-300">RBAC + DEPARTMENT SCOPE</span>
        </div>

        <div className="space-y-2.5 my-5">
          {[
            {
              tier: 'PERSONAL',
              scope: 'Isolated Operator Workspace',
              rule: 'Self-scoped assets, findings, and reports',
            },
            {
              tier: 'ENTERPRISE',
              scope: 'Organization + Team Memberships',
              rule: 'Invitation tokens, custom roles, and approval queues',
            },
            {
              tier: 'GOVERNMENT',
              scope: 'Verified Institution + 18+ Departments',
              rule: 'Restricted cases, legal references, and audited cross-dept sharing',
            },
          ].map((row) => (
            <div
              key={row.tier}
              className="p-3 bg-[#0c1322] border border-slate-800/90 rounded-md flex items-start justify-between gap-4"
            >
              <div>
                <div className="text-xs font-semibold text-white">{row.scope}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{row.rule}</div>
              </div>
              <span className="text-[10px] font-mono text-sky-400 border border-slate-700 px-2 py-0.5 rounded shrink-0">
                {row.tier}
              </span>
            </div>
          ))}
        </div>

        <div className="border-t border-slate-800 pt-3 flex items-center justify-between text-[11px] font-mono text-slate-400">
          <span>AES-256-GCM Secret Vault</span>
          <span className="text-slate-300">On-Premises · Hybrid · Restricted</span>
        </div>
      </div>
    );
  }

  return (
    <div
      className={`relative overflow-hidden border border-slate-800 bg-[#090f1d] rounded-lg p-6 flex flex-col justify-between ${className}`}
    >
      <div className="flex items-center justify-between border-b border-slate-800 pb-4">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-4 h-4 text-sky-400" />
          <span className="text-xs font-semibold text-white">
            AWM Unified Security &amp; Intelligence Control Plane
          </span>
        </div>
        <span className="text-[11px] font-mono text-sky-400">EVIDENCE-FIRST ARCHITECTURE</span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 my-5">
        <div className="p-4 bg-[#0c1322] border border-slate-800 rounded-md space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-white">
            <Server className="w-3.5 h-3.5 text-sky-400" />
            <span>System A · Native Engines</span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed">
            Deterministic probes across web, API, network, source code, containers, IaC, mobile, and SIEM telemetry.
          </p>
        </div>

        <div className="p-4 bg-[#0c1322] border border-slate-800 rounded-md space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-white">
            <GitBranch className="w-3.5 h-3.5 text-sky-400" />
            <span>9-Stage Orchestration</span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed">
            Automated classification, tenant boundary enforcement, approval gates, entity graph, and 22-section reports.
          </p>
        </div>
      </div>

      <div className="p-3.5 bg-[#070b14] border border-slate-800 rounded-md space-y-2">
        <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
          <span className="flex items-center gap-1.5 text-slate-200">
            <Lock className="w-3.5 h-3.5 text-emerald-400" />
            Zero-Trust Governance Controls
          </span>
          <span>Fail-Closed Runtime</span>
        </div>
        <div className="grid grid-cols-3 gap-2 pt-1 text-[11px] font-mono">
          <div className="p-2 bg-[#0c1322] border border-slate-800/80 rounded text-slate-300">
            PBKDF2-SHA512 Auth
          </div>
          <div className="p-2 bg-[#0c1322] border border-slate-800/80 rounded text-slate-300">
            SSRF Scope Guard
          </div>
          <div className="p-2 bg-[#0c1322] border border-slate-800/80 rounded text-slate-300">
            SHA-256 Audit Chain
          </div>
        </div>
      </div>

      <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400">
        <span>AWM AI CYBER SECURITY PLATFORM</span>
        <span className="font-mono text-slate-300">On-Premises &amp; Cloud Ready</span>
      </div>
    </div>
  );
}

export function AwmBrandLogo({ size = 36 }: { size?: number }) {
  return (
    <div className="inline-flex items-center justify-center bg-white rounded-md p-1 border border-slate-200 shrink-0">
      <Image
        src={awmOfficialLogo}
        alt="AWM Official Brand Logo"
        width={size}
        height={size}
        referrerPolicy="no-referrer"
        className="w-auto object-contain"
        style={{ height: `${size}px` }}
      />
    </div>
  );
}
