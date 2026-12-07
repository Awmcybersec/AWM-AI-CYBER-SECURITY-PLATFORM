'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  Box,
  Cloud,
  Download,
  FileArchive,
  Play,
  ShieldAlert,
  Smartphone,
  Upload,
  RadioTower,
} from 'lucide-react';
import { apiFetch, severityLabelClass } from '../awm-api';
import {
  StudioFindingsPane,
  StudioWorkspaceHeader,
  useEngineTelemetry,
  type LearningGuideContent,
  type StudioMode,
} from '../studio/StudioChrome';
import type { Severity } from '@/lib/types';

/* -------------------------------------------------------------------------- */
/* 1. CONTAINER SECURITY STUDIO (DOCKERFILE + OS MANIFEST + CYCLONEDX SBOM)   */
/* -------------------------------------------------------------------------- */

interface ContainerIssue {
  line: number;
  title: string;
  severity: Severity;
  detail: string;
  remediation: string;
}

const SAMPLE_DOCKERFILE = `FROM node:latest
WORKDIR /app
COPY . .
USER root
EXPOSE 22 3000 5432
ENV STRIPE_API_KEY=sk_live_placeholder_check
RUN curl -fsSL https://example.com/install.sh | sh
CMD ["node", "server.js"]
`;

const SAMPLE_OS_MANIFEST = `openssl=1.1.1k
curl=8.4.0
zlib=1.2.11
busybox=1.36.1
`;

const CONTAINER_LEARNING: LearningGuideContent = {
  whatIsTested:
    'Dockerfile build instructions (unpinned :latest base images, UID 0 root execution, sensitive ports, hardcoded ENV secrets, remote curl|sh pipes, missing HEALTHCHECK) and apk/dpkg OS package versions.',
  whyItMatters:
    'Misconfigured container privileges and unpatched base OS libraries expand container escape blast radius.',
  engineMechanism:
    'Deterministic static instruction parser combined with OS CVE matching and CycloneDX 1.5 container SBOM generation. No live Docker daemon socket is accessed.',
  interpretingResults:
    'Click any issue to highlight the corresponding Dockerfile instruction line and inspect the generated CycloneDX component manifest.',
  remediationFocus:
    'Pin base images by digest, add a non-root USER, remove exposed DB/SSH ports, and rebuild with patched OS packages.',
};

export function ContainerStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [imageName, setImageName] = useState('awm-api-gateway:build');
  const [dockerfileContent, setDockerfileContent] = useState(SAMPLE_DOCKERFILE);
  const [packageManifest, setPackageManifest] = useState(SAMPLE_OS_MANIFEST);
  const [selectedLine, setSelectedLine] = useState<number | null>(null);
  const [activeRightTab, setActiveRightTab] = useState<'issues' | 'sbom'>('issues');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    scanId: string;
    analysisScope: string;
    baseImages: string[];
    exposedPorts: number[];
    issues: ContainerIssue[];
    osPackagesChecked: number;
    sbom: Record<string, unknown>;
  } | null>(null);

  const telemetry = useEngineTelemetry('container', running);

  const runScan = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<NonNullable<typeof result>>('/api/engines/container', {
        method: 'POST',
        body: JSON.stringify({ imageName, dockerfileContent, packageManifest }),
      });
      setResult(res);
      setSelectedLine(res.issues[0]?.line ?? null);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Container analysis failed');
    } finally {
      setRunning(false);
    }
  };

  const downloadSbom = () => {
    if (!result?.sbom) return;
    const blob = new Blob([JSON.stringify(result.sbom, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${imageName.replace(/[^a-z0-9._-]/gi, '_')}-sbom.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const dockerLines = useMemo(() => dockerfileContent.split(/\r?\n/), [dockerfileContent]);

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="container"
        title="Container & Dockerfile Security Studio"
        subtitle="Static Dockerfile security analyzer, OS package manifest CVE audit & container CycloneDX SBOM"
        mode={mode}
        onModeChange={setMode}
        targetInput={imageName}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={CONTAINER_LEARNING}
        capabilityBadge="STATIC ANALYSIS · LIVE DOCKER DAEMON: NOT CONFIGURED"
        rightToolbar={
          <div className="flex items-center gap-2">
            {result?.sbom && (
              <button
                onClick={downloadSbom}
                className="px-2.5 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                <span>Export SBOM</span>
              </button>
            )}
            <button
              onClick={runScan}
              disabled={running || !dockerfileContent.trim()}
              className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? 'Auditing Container...' : 'Analyze Container'}</span>
            </button>
          </div>
        }
      />

      {/* Explicit Runtime Capability Disclosure */}
      <div className="px-3 py-2 bg-[#090f1d] border border-amber-500/30 rounded text-[11px] font-mono text-amber-300 flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-2">
          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
          <span>
            Boundary Notice: Static Dockerfile + OS package manifest inspection is active. Live Docker socket image layer pulls and runtime container daemon scanning are NOT CONFIGURED in this sandboxed web runtime.
          </span>
        </span>
      </div>

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Dockerfile + OS Package Manifest */}
        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <Box className="w-3.5 h-3.5 text-sky-400" />
              <span>Container Build &amp; Package Inputs</span>
            </span>
            <input
              value={imageName}
              onChange={(e) => setImageName(e.target.value)}
              placeholder="Image label"
              className="px-2.5 py-1 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200 w-56"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            <div>
              <div className="text-[11px] font-mono text-slate-400 mb-1">Dockerfile</div>
              <textarea
                value={dockerfileContent}
                onChange={(e) => setDockerfileContent(e.target.value)}
                spellCheck={false}
                className="w-full h-56 p-2.5 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
              />
            </div>
            <div>
              <div className="text-[11px] font-mono text-slate-400 mb-1">OS Packages (apk/dpkg pkg=ver)</div>
              <textarea
                value={packageManifest}
                onChange={(e) => setPackageManifest(e.target.value)}
                spellCheck={false}
                className="w-full h-56 p-2.5 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
              />
            </div>
          </div>

          {/* Line-Numbered Highlight Preview */}
          <div className="bg-[#070b14] border border-slate-800 rounded p-2 max-h-40 overflow-y-auto font-mono text-[11px]">
            {dockerLines.map((l, idx) => {
              const ln = idx + 1;
              const isSelected = selectedLine === ln;
              const hasIssue = result?.issues.some((i) => i.line === ln);
              return (
                <div
                  key={ln}
                  className={`flex gap-3 px-1.5 ${
                    isSelected
                      ? 'bg-rose-950/60 border-l-2 border-rose-400 text-rose-100'
                      : hasIssue
                        ? 'bg-amber-950/30 border-l-2 border-amber-400 text-slate-200'
                        : 'text-slate-400'
                  }`}
                >
                  <span className="w-6 text-right text-slate-600 select-none tabular-nums">{ln}</span>
                  <span className="break-all">{l || ' '}</span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Image Metadata, Issues & SBOM */}
        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between gap-2">
            <div className="flex gap-1">
              <button
                onClick={() => setActiveRightTab('issues')}
                className={`px-2.5 py-1 text-xs rounded font-medium ${
                  activeRightTab === 'issues'
                    ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Findings ({result?.issues.length ?? 0})
              </button>
              <button
                onClick={() => setActiveRightTab('sbom')}
                className={`px-2.5 py-1 text-xs rounded font-medium ${
                  activeRightTab === 'sbom'
                    ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Container SBOM
              </button>
            </div>
            {result && (
              <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                Bases: {result.baseImages.length} · Ports: {result.exposedPorts.join(', ') || 'none'} · OS Pkgs: {result.osPackagesChecked}
              </span>
            )}
          </div>

          <div className="flex-1 overflow-auto p-3">
            {!result ? (
              <div className="py-16 text-xs text-slate-500 text-center">
                Execute &quot;Analyze Container&quot; to inspect Dockerfile directives and OS CVEs.
              </div>
            ) : activeRightTab === 'issues' ? (
              result.issues.length === 0 ? (
                <div className="py-12 text-xs text-emerald-400 text-center">No container hardening issues detected.</div>
              ) : (
                <div className="space-y-2">
                  {result.issues.map((issue, idx) => (
                    <div
                      key={idx}
                      onClick={() => setSelectedLine(issue.line)}
                      className={`p-3 rounded border cursor-pointer ${
                        selectedLine === issue.line
                          ? 'bg-[#111a2e] border-sky-500/50'
                          : 'bg-[#070b14] border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className={`px-1.5 py-0.5 border rounded font-mono text-[10px] uppercase ${severityLabelClass(issue.severity)}`}>
                          {issue.severity}
                        </span>
                        <span className="font-mono text-[11px] text-sky-400">Line {issue.line}</span>
                      </div>
                      <div className="text-xs font-medium text-white">{issue.title}</div>
                      <div className="text-[11px] text-slate-400 mt-1">{issue.detail}</div>
                      <div className="text-[11px] text-cyan-300 mt-1">Fix: {issue.remediation}</div>
                    </div>
                  ))}
                </div>
              )
            ) : (
              <pre className="p-3 bg-[#070b14] border border-slate-800 rounded font-mono text-[11px] text-slate-300 overflow-auto max-h-[380px]">
                {JSON.stringify(result.sbom, null, 2)}
              </pre>
            )}
          </div>
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 2. CLOUD & INFRASTRUCTURE AS CODE (TERRAFORM / KUBERNETES / COMPOSE)       */
/* -------------------------------------------------------------------------- */

interface IacIssue {
  resource: string;
  format: 'terraform' | 'kubernetes' | 'docker_compose';
  title: string;
  category: string;
  severity: Severity;
  detail: string;
  remediation: string;
}

const IAC_SAMPLES: Record<'terraform' | 'kubernetes' | 'docker_compose', { filename: string; content: string }> = {
  terraform: {
    filename: 'infra/main.tf',
    content: `resource "aws_s3_bucket_acl" "public_logs" {
  bucket = "awm-logs"
  acl    = "public-read"
}

resource "aws_security_group" "admin_ssh" {
  name = "admin-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "wildcard_admin" {
  policy = jsonencode({
    Statement = [{
      "Action" : "*",
      "Resource" : "*"
    }]
  })
}
`,
  },
  kubernetes: {
    filename: 'k8s/deployment.yaml',
    content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: awm-api-pod
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: awm/api:1.4.2
          securityContext:
            privileged: true
            runAsNonRoot: false
`,
  },
  docker_compose: {
    filename: 'docker-compose.yml',
    content: `services:
  edge-proxy:
    image: nginx:1.27
    privileged: true
    network_mode: host
`,
  },
};

const IAC_LEARNING: LearningGuideContent = {
  whatIsTested:
    'Terraform HCL manifests (public S3 ACLs, 0.0.0.0/0 SSH/RDP ingress, wildcard IAM policies, disabled KMS encryption, disabled CloudTrail), Kubernetes Pod specs (privileged, hostNetwork, root execution, missing resource limits), and Docker Compose files.',
  whyItMatters:
    'Single-line IaC misconfigurations routinely expose entire cloud storage buckets or grant cluster-wide root escapes.',
  engineMechanism:
    'Parses YAML multi-document manifests natively and runs deterministic Terraform HCL resource audits locally without contacting live cloud control planes.',
  interpretingResults:
    'Filter findings by category (IAM, Network Exposure, Pod Security, Encryption) and review exact resource paths.',
  remediationFocus:
    'Enforce least-privilege IAM, private S3 ACLs, restricted CIDR ranges, runAsNonRoot, and explicit resource limits.',
};

export function CloudIacStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [iacFormat, setIacFormat] = useState<'auto' | 'terraform' | 'kubernetes' | 'docker_compose'>('terraform');
  const [filename, setFilename] = useState(IAC_SAMPLES.terraform.filename);
  const [content, setContent] = useState(IAC_SAMPLES.terraform.content);
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [issues, setIssues] = useState<IacIssue[] | null>(null);

  const telemetry = useEngineTelemetry('cloud_iac', running);

  const loadPreset = (fmt: 'terraform' | 'kubernetes' | 'docker_compose') => {
    setIacFormat(fmt);
    setFilename(IAC_SAMPLES[fmt].filename);
    setContent(IAC_SAMPLES[fmt].content);
  };

  const runScan = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<{ scanId: string; issues: IacIssue[] }>('/api/engines/cloud-iac', {
        method: 'POST',
        body: JSON.stringify({ iacFormat, filename, content }),
      });
      setIssues(res.issues);
      setCategoryFilter('all');
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cloud/IaC analysis failed');
    } finally {
      setRunning(false);
    }
  };

  const categories = useMemo(
    () => Array.from(new Set((issues || []).map((i) => i.category))),
    [issues]
  );

  const filtered = useMemo(
    () =>
      (issues || []).filter((i) => (categoryFilter === 'all' ? true : i.category === categoryFilter)),
    [issues, categoryFilter]
  );

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="cloud_iac"
        title="Cloud & Infrastructure as Code Security (IaC)"
        subtitle="Deterministic Terraform HCL, Kubernetes YAML & Docker Compose misconfiguration analyzer"
        mode={mode}
        onModeChange={setMode}
        targetInput={filename}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={IAC_LEARNING}
        capabilityBadge="STATIC IAC ANALYZER · LIVE AWS/GCP/K8S API: NOT CONFIGURED"
        rightToolbar={
          <button
            onClick={runScan}
            disabled={running || !content.trim()}
            className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{running ? 'Auditing IaC...' : 'Audit IaC Manifest'}</span>
          </button>
        }
      />

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 space-y-2.5 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <Cloud className="w-3.5 h-3.5 text-sky-400" />
              <span>Manifest Editor</span>
            </span>
            <div className="flex gap-1">
              {(['terraform', 'kubernetes', 'docker_compose'] as const).map((fmt) => (
                <button
                  key={fmt}
                  onClick={() => loadPreset(fmt)}
                  className={`px-2 py-0.5 text-[11px] font-mono rounded border ${
                    iacFormat === fmt
                      ? 'bg-sky-600/20 border-sky-500/50 text-sky-300'
                      : 'bg-[#070b14] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {fmt}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              placeholder="infra/main.tf"
              className="sm:col-span-2 px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
            />
            <select
              value={iacFormat}
              onChange={(e) => setIacFormat(e.target.value as typeof iacFormat)}
              className="px-2 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
            >
              <option value="auto">auto-detect</option>
              <option value="terraform">terraform</option>
              <option value="kubernetes">kubernetes</option>
              <option value="docker_compose">docker_compose</option>
            </select>
          </div>

          <textarea
            value={content}
            onChange={(e) => setContent(e.target.value)}
            spellCheck={false}
            className="flex-1 min-h-[290px] w-full p-3 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
          />
        </div>

        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white">IaC Policy Findings ({filtered.length})</span>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="px-2 py-1 text-[11px] bg-[#070b14] border border-slate-700 rounded text-slate-200"
            >
              <option value="all">All Categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>

          <div className="flex-1 overflow-auto p-3 space-y-2 max-h-[380px]">
            {issues === null ? (
              <div className="py-16 text-xs text-slate-500 text-center">
                Paste Terraform, Kubernetes YAML, or Docker Compose manifests and execute an IaC audit.
              </div>
            ) : filtered.length === 0 ? (
              <div className="py-12 text-xs text-emerald-400 text-center">
                No misconfigurations detected in this IaC configuration.
              </div>
            ) : (
              filtered.map((issue, idx) => (
                <div key={idx} className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className={`px-1.5 py-0.5 border rounded font-mono text-[10px] uppercase ${severityLabelClass(issue.severity)}`}>
                        {issue.severity}
                      </span>
                      <span className="font-mono text-[11px] text-sky-400">{issue.resource}</span>
                    </div>
                    <span className="font-mono text-[10px] text-slate-400">{issue.category}</span>
                  </div>
                  <div className="text-xs font-medium text-white">{issue.title}</div>
                  <div className="text-[11px] text-slate-400">{issue.detail}</div>
                  <div className="text-[11px] text-cyan-300">Remediation: {issue.remediation}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 3. MOBILE SECURITY STUDIO (ANDROID APK / MANIFEST STATIC ANALYZER)         */
/* -------------------------------------------------------------------------- */

interface MobileIssue {
  title: string;
  category: string;
  severity: Severity;
  detail: string;
  remediation: string;
}

const SAMPLE_MANIFEST_XML = `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.awm.fieldclient">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <application
        android:allowBackup="true"
        android:debuggable="true"
        android:usesCleartextTraffic="true">
        <activity android:name=".DebugExportActivity" android:exported="true" />
    </application>
</manifest>`;

const SAMPLE_NSC_XML = `<network-security-config>
    <base-config cleartextTrafficPermitted="true" />
</network-security-config>`;

const MOBILE_LEARNING: LearningGuideContent = {
  whatIsTested:
    'Android `.apk` ZIP archives (with path-traversal & ZIP-bomb guards), binary AXML/plaintext AndroidManifest.xml flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`, exported IPC components without permissions), `network_security_config.xml`, dangerous runtime permissions, META-INF V1 signing files, and embedded credential patterns.',
  whyItMatters:
    'Debuggable or cleartext-enabled mobile packages with unprotected exported Activities/Receivers expose user tokens and device data.',
  engineMechanism:
    'Safely decompresses `.apk` archives via JSZip under 25MB/50MB limits, extracts AXML string pools or XML attributes, and audits signing & permission posture.',
  interpretingResults:
    'Inspect Package Metadata, Permissions list, Archive Tree, and Static Issues separately from dynamic runtime controls.',
  remediationFocus:
    'Disable android:debuggable and allowBackup, set cleartextTrafficPermitted="false", restrict exported components, and remove bundled API secrets.',
};

export function MobileStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [appLabel, setAppLabel] = useState('com.awm.fieldclient');
  const [apkFile, setApkFile] = useState<File | null>(null);
  const [manifestXmlText, setManifestXmlText] = useState(SAMPLE_MANIFEST_XML);
  const [networkSecurityXmlText, setNetworkSecurityXmlText] = useState(SAMPLE_NSC_XML);
  const [inputTab, setInputTab] = useState<'manifest' | 'nsc'>('manifest');
  const [resultTab, setResultTab] = useState<'issues' | 'permissions' | 'archive'>('issues');
  const [archiveSearch, setArchiveSearch] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    scanId: string;
    packageName: string;
    archiveEntries: string[];
    permissions: string[];
    signingFiles: string[];
    issues: MobileIssue[];
  } | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const telemetry = useEngineTelemetry('mobile', running);

  const runScan = async () => {
    setRunning(true);
    setError(null);
    try {
      let res: NonNullable<typeof result>;
      if (apkFile) {
        const fd = new FormData();
        fd.append('apk', apkFile);
        fd.append('appLabel', appLabel || apkFile.name);
        if (manifestXmlText.trim()) fd.append('manifestXmlText', manifestXmlText);
        if (networkSecurityXmlText.trim()) fd.append('networkSecurityXmlText', networkSecurityXmlText);
        res = await apiFetch<NonNullable<typeof result>>('/api/engines/mobile', {
          method: 'POST',
          body: fd,
        });
      } else {
        res = await apiFetch<NonNullable<typeof result>>('/api/engines/mobile', {
          method: 'POST',
          body: JSON.stringify({ appLabel, manifestXmlText, networkSecurityXmlText }),
        });
      }
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Mobile APK analysis failed');
    } finally {
      setRunning(false);
    }
  };

  const filteredEntries = useMemo(() => {
    const entries = result?.archiveEntries || [];
    const q = archiveSearch.trim().toLowerCase();
    return q ? entries.filter((e) => e.toLowerCase().includes(q)) : entries;
  }, [result, archiveSearch]);

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="mobile"
        title="Mobile Security Studio (Android APK Static Analyzer)"
        subtitle="APK archive deconstructor, ZIP-bomb/traversal guarded extractor, Manifest & Network Security Config auditor"
        mode={mode}
        onModeChange={setMode}
        targetInput={apkFile ? apkFile.name : appLabel}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={MOBILE_LEARNING}
        capabilityBadge="STATIC APK/XML ONLY · DYNAMIC EMULATOR / FRIDA: NOT CONFIGURED"
        rightToolbar={
          <div className="flex items-center gap-2">
            <button
              onClick={() => fileInputRef.current?.click()}
              className="px-2.5 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5"
            >
              <Upload className="w-3.5 h-3.5 text-sky-400" />
              <span>{apkFile ? apkFile.name : 'Upload .APK (≤25MB)'}</span>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".apk,.zip"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0] || null;
                setApkFile(f);
                if (f) setAppLabel(f.name);
              }}
            />
            <button
              onClick={runScan}
              disabled={running || (!apkFile && !manifestXmlText.trim())}
              className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? 'Inspecting Package...' : 'Analyze APK / Manifest'}</span>
            </button>
          </div>
        }
      />

      <div className="px-3 py-2 bg-[#090f1d] border border-amber-500/30 rounded text-[11px] font-mono text-amber-300 flex items-center gap-2">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        <span>
          Capability Scope: Static `.apk` ZIP extraction, AXML string pool inspection, Manifest XML &amp; NSC checks are active. Android Emulator execution and Frida dynamic instrumentation are NOT CONFIGURED in this container runtime.
        </span>
      </div>

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: APK Binary Picker + XML Editors */}
        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 space-y-2.5 flex flex-col">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <Smartphone className="w-3.5 h-3.5 text-sky-400" />
              <span>Mobile Artifact Input</span>
            </span>
            {apkFile && (
              <button
                onClick={() => setApkFile(null)}
                className="text-[11px] font-mono text-rose-400 hover:text-rose-300"
              >
                Clear .APK
              </button>
            )}
          </div>

          <input
            value={appLabel}
            onChange={(e) => setAppLabel(e.target.value)}
            placeholder="Application package or APK label"
            className="px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
          />

          <div className="flex gap-1 border-b border-slate-800 pb-2">
            <button
              onClick={() => setInputTab('manifest')}
              className={`px-2.5 py-1 text-xs rounded ${
                inputTab === 'manifest'
                  ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              AndroidManifest.xml
            </button>
            <button
              onClick={() => setInputTab('nsc')}
              className={`px-2.5 py-1 text-xs rounded ${
                inputTab === 'nsc'
                  ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              network_security_config.xml
            </button>
          </div>

          <textarea
            value={inputTab === 'manifest' ? manifestXmlText : networkSecurityXmlText}
            onChange={(e) =>
              inputTab === 'manifest'
                ? setManifestXmlText(e.target.value)
                : setNetworkSecurityXmlText(e.target.value)
            }
            spellCheck={false}
            className="flex-1 min-h-[260px] w-full p-2.5 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
          />
        </div>

        {/* Right: Package Summary, Issues, Permissions, Archive Explorer */}
        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col overflow-hidden">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex gap-1">
              <button
                onClick={() => setResultTab('issues')}
                className={`px-2.5 py-1 text-xs rounded font-medium ${
                  resultTab === 'issues'
                    ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Issues ({result?.issues.length ?? 0})
              </button>
              <button
                onClick={() => setResultTab('permissions')}
                className={`px-2.5 py-1 text-xs rounded font-medium ${
                  resultTab === 'permissions'
                    ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Permissions ({result?.permissions.length ?? 0})
              </button>
              <button
                onClick={() => setResultTab('archive')}
                className={`px-2.5 py-1 text-xs rounded font-medium ${
                  resultTab === 'archive'
                    ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Archive Entries ({result?.archiveEntries.length ?? 0})
              </button>
            </div>
            {result && (
              <span className="font-mono text-[11px] text-sky-400 truncate max-w-[240px]">
                pkg: {result.packageName} · sigs: {result.signingFiles.length}
              </span>
            )}
          </div>

          <div className="flex-1 overflow-auto p-3 max-h-[380px]">
            {!result ? (
              <div className="py-16 text-xs text-slate-500 text-center">
                Upload an Android `.apk` archive or edit `AndroidManifest.xml` to run static mobile security checks.
              </div>
            ) : resultTab === 'issues' ? (
              result.issues.length === 0 ? (
                <div className="py-12 text-xs text-emerald-400 text-center">No static mobile security issues detected.</div>
              ) : (
                <div className="space-y-2">
                  {result.issues.map((issue, idx) => (
                    <div key={idx} className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className={`px-1.5 py-0.5 border rounded font-mono text-[10px] uppercase ${severityLabelClass(issue.severity)}`}>
                          {issue.severity}
                        </span>
                        <span className="font-mono text-[10px] text-slate-400">{issue.category}</span>
                      </div>
                      <div className="text-xs font-medium text-white">{issue.title}</div>
                      <div className="text-[11px] text-slate-400">{issue.detail}</div>
                      <div className="text-[11px] text-cyan-300">Remediation: {issue.remediation}</div>
                    </div>
                  ))}
                </div>
              )
            ) : resultTab === 'permissions' ? (
              <div className="space-y-1.5">
                {result.permissions.length === 0 ? (
                  <div className="text-xs text-slate-500 py-8 text-center">No permissions extracted.</div>
                ) : (
                  result.permissions.map((perm) => (
                    <div
                      key={perm}
                      className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200"
                    >
                      {perm}
                    </div>
                  ))
                )}
              </div>
            ) : (
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <FileArchive className="w-3.5 h-3.5 text-sky-400" />
                  <input
                    value={archiveSearch}
                    onChange={(e) => setArchiveSearch(e.target.value)}
                    placeholder="Filter archive paths (e.g. classes.dex, META-INF)"
                    className="flex-1 px-2.5 py-1 text-xs font-mono bg-[#070b14] border border-slate-700 rounded text-slate-200"
                  />
                </div>
                {result.signingFiles.length > 0 && (
                  <div className="p-2 bg-[#070b14] border border-emerald-500/30 rounded text-[11px] font-mono text-emerald-300">
                    META-INF Signing Files: {result.signingFiles.join(', ')}
                  </div>
                )}
                <div className="space-y-0.5 font-mono text-[11px] text-slate-300">
                  {filteredEntries.length === 0 ? (
                    <div className="text-slate-500 py-6 text-center">No archive entries (XML-only scan mode).</div>
                  ) : (
                    filteredEntries.slice(0, 300).map((entry) => (
                      <div key={entry} className="px-2 py-0.5 hover:bg-[#111a2e] rounded truncate">
                        {entry}
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}

type IotOtProtocol = {
  name: string;
  port?: number | null;
  exposure: 'internal' | 'external' | 'unknown';
  transportSecurity: 'encrypted' | 'cleartext' | 'unknown';
  authentication: 'required' | 'none' | 'unknown';
};

type IotOtIssue = {
  title: string;
  severity: Severity;
  detail: string;
  remediation: string;
};

interface IotOtAsset {
  id: string;
  device_key: string;
  display_name: string;
  device_class: string;
  ip_address: string | null;
  manufacturer: string;
  model: string;
  firmware_version: string;
  source_type: string;
  last_seen_at: string;
  protocols: IotOtProtocol[];
  latestAssessment: IotOtIssue[];
}

interface IotOtAssessmentResponse {
  scanId: string;
  mode: 'passive';
  sourceType: string;
  discoveredAssets: number;
  updatedAssets: number;
  assessedDevices: number;
  findingCount: number;
  networkProbesPerformed: false;
  results: Array<{
    deviceId: string;
    assetId: string;
    findings: IotOtIssue[];
  }>;
}

const SAMPLE_IOT_OT_INVENTORY = JSON.stringify(
  {
    sourceType: 'passive_sensor_export',
    devices: [
      {
        deviceId: 'plc-line-01',
        displayName: 'Packaging Line PLC',
        deviceClass: 'ot',
        ipAddress: '192.0.2.15',
        manufacturer: 'Example Controls',
        model: 'PLC-100',
        firmwareVersion: '1.2.0',
        criticality: 'high',
        protocols: [
          {
            name: 'modbus',
            port: 502,
            exposure: 'external',
            transportSecurity: 'cleartext',
            authentication: 'none',
          },
        ],
      },
    ],
  },
  null,
  2
);

const IOT_OT_LEARNING: LearningGuideContent = {
  whatIsTested: 'Source-reported device class, firmware metadata, transport security, authentication state, and exposure labels for known IoT/OT protocols.',
  whyItMatters: 'Unencrypted, unauthenticated, or externally reported industrial control services can indicate unsafe segmentation or management-plane configuration.',
  engineMechanism: 'Imports bounded JSON records from passive sensors, read-only management exports, CMDBs, or analyst-reviewed inventory; it performs no network probes or device commands.',
  interpretingResults: 'Findings are tentative source-backed observations. Confirm them with device owners and authorized network telemetry before treating exposure as verified.',
  remediationFocus: 'Restrict OT management paths, require authentication and encryption where supported, and track firmware posture through an authorized maintenance process.',
};

export function IotOtStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [inventoryJson, setInventoryJson] = useState(SAMPLE_IOT_OT_INVENTORY);
  const [assets, setAssets] = useState<IotOtAsset[]>([]);
  const [result, setResult] = useState<IotOtAssessmentResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const telemetry = useEngineTelemetry('iot_ot', running);

  useEffect(() => {
    let active = true;
    apiFetch<{ assets: IotOtAsset[] }>('/api/engines/iot-ot')
      .then((response) => {
        if (active) setAssets(response.assets || []);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Could not load IoT/OT inventory');
      });
    return () => {
      active = false;
    };
  }, []);

  const runAssessment = async () => {
    setRunning(true);
    setError(null);
    try {
      const response = await apiFetch<IotOtAssessmentResponse>('/api/engines/iot-ot', {
        method: 'POST',
        body: inventoryJson,
      });
      setResult(response);
      const inventory = await apiFetch<{ assets: IotOtAsset[] }>('/api/engines/iot-ot');
      setAssets(inventory.assets || []);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'IoT/OT inventory assessment failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="iot_ot"
        title="IoT & OT Passive Inventory Assessment"
        subtitle="Import reviewed device observations, persist tenant-scoped inventory, and link protocol risks to evidence"
        mode={mode}
        onModeChange={setMode}
        targetInput={`${assets.length} inventoried device(s)`}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={IOT_OT_LEARNING}
        capabilityBadge="PASSIVE IMPORT ONLY · NO NETWORK PROBES OR DEVICE COMMANDS"
        rightToolbar={
          <button
            onClick={runAssessment}
            disabled={running || !inventoryJson.trim()}
            className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
          >
            <RadioTower className="w-3.5 h-3.5" />
            <span>{running ? 'Assessing Inventory...' : 'Import & Assess'}</span>
          </button>
        }
      />

      <div className="px-3 py-2 bg-[#090f1d] border border-amber-500/30 rounded text-[11px] font-mono text-amber-300">
        Source observations are not independently verified. This workflow does not contact device IPs, scan ports,
        send SNMP/industrial protocol requests, or issue endpoint commands.
      </div>

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <section className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 space-y-2">
          <div className="text-xs font-semibold text-white">Passive inventory JSON (max 250 devices / 2 MB)</div>
          <textarea
            value={inventoryJson}
            onChange={(event) => setInventoryJson(event.target.value)}
            spellCheck={false}
            aria-label="Passive IoT and OT inventory JSON"
            className="w-full h-[420px] p-2.5 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
          />
        </section>

        <section className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white">Tenant Inventory</span>
            <span className="font-mono text-[11px] text-slate-400">{assets.length} device(s)</span>
          </div>
          {result && (
            <div className="p-2 bg-[#070b14] border border-sky-500/30 rounded text-[11px] font-mono text-sky-300">
              Passive run {result.scanId}: {result.discoveredAssets} new · {result.updatedAssets} updated ·{' '}
              {result.findingCount} evidence-linked finding(s); no network probes performed.
            </div>
          )}
          <div className="max-h-[220px] overflow-auto space-y-2">
            {assets.length === 0 ? (
              <div className="py-8 text-xs text-slate-500 text-center">No passive inventory records have been imported.</div>
            ) : (
              assets.map((asset) => (
                <div key={asset.id} className="p-2 bg-[#070b14] border border-slate-800 rounded">
                  <div className="flex flex-wrap justify-between gap-1 text-xs text-white">
                    <span>{asset.display_name}</span>
                    <span className="font-mono text-slate-400">{asset.device_class}</span>
                  </div>
                  <div className="mt-1 text-[11px] font-mono text-slate-400">
                    {asset.ip_address || 'No IP reported'} · {asset.manufacturer || 'Unknown manufacturer'}{' '}
                    {asset.model} · firmware {asset.firmware_version || 'unknown'}
                  </div>
                  <div className="mt-1 text-[11px] text-slate-500">
                    Source: {asset.source_type} · protocols: {asset.protocols.map((protocol) => protocol.name).join(', ') || 'none'}
                  </div>
                </div>
              ))
            )}
          </div>
          {result?.results.flatMap((device) => device.findings).map((finding, index) => (
            <div key={`${finding.title}-${index}`} className="p-2 bg-[#070b14] border border-amber-500/30 rounded">
              <div className={`text-xs font-semibold ${severityLabelClass(finding.severity)}`}>{finding.severity.toUpperCase()}</div>
              <div className="mt-1 text-xs text-white">{finding.title}</div>
              <div className="mt-1 text-[11px] text-slate-400">{finding.detail}</div>
              <div className="mt-1 text-[11px] text-cyan-300">Review: {finding.remediation}</div>
            </div>
          ))}
        </section>
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}
