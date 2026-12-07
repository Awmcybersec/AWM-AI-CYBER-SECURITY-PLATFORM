'use client';

import React, { useState } from 'react';
import { Play, Download, Upload } from 'lucide-react';
import { apiFetch, severityLabelClass } from './awm-api';

const SAMPLE_SAST_JS = `import { exec } from 'child_process';
import crypto from 'crypto';

export function handleUserRequest(req, db) {
  const userId = req.query.id;
  const cmd = req.body.tool;
  // Tainted flow into SQL query & command execution
  db.query(\`SELECT * FROM accounts WHERE id = \${userId}\`);
  exec('ping -c 1 ' + cmd);
  return crypto.createHash('md5').update(userId).digest('hex');
}`;

const SAMPLE_SCA_NPM = `{
  "name": "awm-sample-service",
  "version": "1.0.0",
  "license": "GPL-3.0-only",
  "dependencies": {
    "lodash": "4.17.19",
    "axios": "1.4.0",
    "jsonwebtoken": "8.5.1"
  }
}`;

const SAMPLE_DOCKERFILE = `FROM node:latest
ENV API_SECRET_KEY=sample_build_secret_value
RUN curl -sSL https://example.invalid/install.sh | sh
USER root
EXPOSE 22 3000
CMD ["node", "server.js"]`;

const SAMPLE_TERRAFORM = `resource "aws_s3_bucket" "public_artifacts" {
  bucket = "awm-lab-artifacts"
  acl    = "public-read"
}

resource "aws_security_group" "admin_ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "lab_db" {
  storage_encrypted = false
}`;

const SAMPLE_ANDROID_MANIFEST = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.awm.lab.mobile">
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <application
        android:allowBackup="true"
        android:debuggable="true"
        android:usesCleartextTraffic="true">
        <activity android:name=".DebugExportedActivity" android:exported="true" />
    </application>
</manifest>`;

export function SastStudioView() {
  const [filename, setFilename] = useState('routes/userController.js');
  const [content, setContent] = useState(SAMPLE_SAST_JS);
  const [issues, setIssues] = useState<
    Array<{
      filename: string;
      language: string;
      startLine: number;
      endLine: number;
      title: string;
      severity: string;
      confidence: string;
      detectionMethod: string;
      snippet: string;
      remediation: string;
    }>
  >([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    setContent(await file.text());
  };

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ issues: typeof issues }>('/api/engines/sast', {
        method: 'POST',
        body: JSON.stringify({ files: [{ filename, content }], projectName: filename }),
      });
      setIssues(res.issues);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SAST analysis failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StaticCard
      title="AWM SAST Studio (AST & Taint Analysis)"
      subtitle="Supports JavaScript, TypeScript (Acorn AST + Taint Flow), Python, Java, PHP, Go, and C/C++ with exact line-range evidence."
      error={error}
    >
      <div className="flex flex-wrap gap-3 items-end">
        <div className="flex-1 min-w-[200px]">
          <label className="block text-xs text-slate-400 mb-1">Filename (extension determines parser)</label>
          <input
            value={filename}
            onChange={(e) => setFilename(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <label className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-200 cursor-pointer flex items-center gap-1.5">
          <Upload className="w-3.5 h-3.5" /> Load Source File
          <input type="file" onChange={handleFileUpload} className="hidden" />
        </label>
        <button
          onClick={run}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center gap-1.5"
        >
          <Play className="w-3.5 h-3.5" /> {busy ? 'Analyzing AST...' : 'Run SAST Scan'}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <textarea
          rows={13}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          className="p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        />
        <div className="space-y-2.5 max-h-[340px] overflow-y-auto">
          {issues.length === 0 ? (
            <p className="text-xs text-slate-500">Run SAST to inspect AST taint findings and line snippets.</p>
          ) : (
            issues.map((issue, idx) => (
              <div key={idx} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-white">{issue.title}</span>
                  <span className={`px-2 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(issue.severity)}`}>
                    {issue.severity}
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 font-mono">
                  {issue.filename}:{issue.startLine}-{issue.endLine} · {issue.confidence} · {issue.detectionMethod}
                </div>
                <pre className="p-2 bg-[#0c1322] rounded text-[11px] font-mono text-sky-300 overflow-x-auto">
                  {issue.snippet}
                </pre>
              </div>
            ))
          )}
        </div>
      </div>
    </StaticCard>
  );
}

export function ScaStudioView() {
  const [manifestType, setManifestType] = useState<'npm' | 'pypi' | 'maven' | 'nuget'>('npm');
  const [manifestContent, setManifestContent] = useState(SAMPLE_SCA_NPM);
  const [enableLiveOsv, setEnableLiveOsv] = useState(false);
  const [result, setResult] = useState<{
    dependencies: Array<{ name: string; version: string; ecosystem: string }>;
    vulnerabilities: Array<{ packageName: string; version: string; cve: string; severity: string; title: string; fixedVersion: string }>;
    licenseRisks: Array<{ packageName: string; license: string; risk: string }>;
    sbomCycloneDx: Record<string, unknown>;
    feedMetadata: { feedName: string; lastUpdated: string };
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<typeof result>('/api/engines/sca', {
        method: 'POST',
        body: JSON.stringify({ manifestType, manifestContent, enableLiveOsv }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SCA failed');
    } finally {
      setBusy(false);
    }
  };

  const downloadSbom = () => {
    if (!result) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(
      new Blob([JSON.stringify(result.sbomCycloneDx, null, 2)], { type: 'application/json' })
    );
    a.download = 'awm-cyclonedx-sbom.json';
    a.click();
  };

  return (
    <StaticCard
      title="AWM SCA Studio (Dependencies, CVEs, Licenses &amp; CycloneDX SBOM)"
      subtitle="Analyzes npm, PyPI, Maven/Gradle, and NuGet manifests against vulnerability intelligence with freshness tracking."
      error={error}
    >
      <div className="flex flex-wrap gap-3 items-center justify-between">
        <div className="flex items-center gap-3">
          <select
            value={manifestType}
            onChange={(e) => setManifestType(e.target.value as 'npm' | 'pypi' | 'maven' | 'nuget')}
            className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="npm">npm (package.json / lockfile)</option>
            <option value="pypi">Python (requirements.txt)</option>
            <option value="maven">Maven (pom.xml)</option>
            <option value="nuget">NuGet (.csproj)</option>
          </select>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={enableLiveOsv}
              onChange={(e) => setEnableLiveOsv(e.target.checked)}
            />
            <span>Enrich via Live OSV.dev API</span>
          </label>
        </div>

        <div className="flex gap-2">
          {result && (
            <button
              onClick={downloadSbom}
              className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs rounded-lg flex items-center gap-1.5"
            >
              <Download className="w-3.5 h-3.5" /> Export CycloneDX SBOM
            </button>
          )}
          <button
            onClick={run}
            disabled={busy}
            className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
          >
            {busy ? 'Analyzing...' : 'Analyze Dependencies'}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <textarea
          rows={11}
          value={manifestContent}
          onChange={(e) => setManifestContent(e.target.value)}
          className="p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        />
        <div className="space-y-3 text-xs">
          {result && (
            <>
              <div className="text-slate-400">
                {result.dependencies.length} dependencies parsed · {result.vulnerabilities.length} CVEs · Feed Updated{' '}
                {result.feedMetadata.lastUpdated}
              </div>
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {result.vulnerabilities.map((v, i) => (
                  <div key={i} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
                    <div className="flex justify-between">
                      <span className="font-mono text-white">
                        {v.cve} · {v.packageName}@{v.version}
                      </span>
                      <span className={`px-2 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(v.severity)}`}>
                        {v.severity}
                      </span>
                    </div>
                    <div className="text-slate-400 mt-1">
                      {v.title} · Upgrade to {v.fixedVersion}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </StaticCard>
  );
}

export function SecretsScannerView() {
  const [filename, setFilename] = useState('config/deploy.env');
  const [content, setContent] = useState(
    'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7LABTEST\nDB_URL=postgres://awm_user:LabStrongPass123!@db.internal:5432/awm\n'
  );
  const [customRegex, setCustomRegex] = useState('');
  const [matches, setMatches] = useState<
    Array<{ filename: string; line: number; ruleName: string; severity: string; maskedValue: string; entropy: number }>
  >([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ matches: typeof matches }>('/api/engines/secrets', {
        method: 'POST',
        body: JSON.stringify({ files: [{ filename, content }], customRegex: customRegex || undefined }),
      });
      setMatches(res.matches);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Secrets scan failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StaticCard
      title="AWM Secrets Scanner"
      subtitle="Detects API keys, cloud credentials, private keys, and connection strings using deterministic formats + Shannon entropy. Matched values are always masked."
      error={error}
    >
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-4">
          <label className="block text-xs text-slate-400 mb-1">File / Git Diff Name</label>
          <input
            value={filename}
            onChange={(e) => setFilename(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-5">
          <label className="block text-xs text-slate-400 mb-1">Optional Custom Secret Regex</label>
          <input
            value={customRegex}
            onChange={(e) => setCustomRegex(e.target.value)}
            placeholder="e.g. AWM_TOKEN_[A-Z0-9]{16}"
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div className="md:col-span-3">
          <button
            onClick={run}
            disabled={busy}
            className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
          >
            {busy ? 'Scanning...' : 'Scan & Mask Secrets'}
          </button>
        </div>
      </div>

      <textarea
        rows={7}
        value={content}
        onChange={(e) => setContent(e.target.value)}
        className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
      />

      {matches.length > 0 && (
        <div className="space-y-2">
          {matches.map((m, i) => (
            <div key={i} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg flex items-center justify-between text-xs">
              <div>
                <div className="font-medium text-white">{m.ruleName}</div>
                <div className="font-mono text-slate-400">
                  {m.filename}:{m.line} · Masked: <span className="text-amber-300">{m.maskedValue}</span> · Entropy {m.entropy}
                </div>
              </div>
              <span className={`px-2 py-0.5 rounded border text-[10px] uppercase ${severityLabelClass(m.severity)}`}>
                {m.severity}
              </span>
            </div>
          ))}
        </div>
      )}
    </StaticCard>
  );
}

export function ContainerSecurityView() {
  const [imageName, setImageName] = useState('awm-lab-service:dev');
  const [dockerfileContent, setDockerfileContent] = useState(SAMPLE_DOCKERFILE);
  const [packageManifest, setPackageManifest] = useState('openssl=3.0.2\ncurl=8.4.0');
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/engines/container', {
        method: 'POST',
        body: JSON.stringify({ imageName, dockerfileContent, packageManifest }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Container scan failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StaticCard
      title="AWM Container Security Studio"
      subtitle="Static Dockerfile security audit, exposed port & root checks, OS package manifest CVE matching, and Container SBOM. Clearly separates static analysis from daemon runtime scanning."
      error={error}
    >
      <div className="flex gap-3 items-end">
        <div className="flex-1">
          <label className="block text-xs text-slate-400 mb-1">Image / Target Name</label>
          <input
            value={imageName}
            onChange={(e) => setImageName(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <button
          onClick={run}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
        >
          {busy ? 'Auditing...' : 'Analyze Container'}
        </button>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div>
          <label className="block text-xs text-slate-400 mb-1">Dockerfile</label>
          <textarea
            rows={8}
            value={dockerfileContent}
            onChange={(e) => setDockerfileContent(e.target.value)}
            className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">OS Package List (optional apk/dpkg pkg=version)</label>
          <textarea
            rows={8}
            value={packageManifest}
            onChange={(e) => setPackageManifest(e.target.value)}
            className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
      </div>
      {result && (
        <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto max-h-72">
          {JSON.stringify(result, null, 2)}
        </pre>
      )}
    </StaticCard>
  );
}

export function CloudIacStudioView() {
  const [iacFormat, setIacFormat] = useState<'auto' | 'terraform' | 'kubernetes' | 'docker_compose'>('auto');
  const [content, setContent] = useState(SAMPLE_TERRAFORM);
  const [issues, setIssues] = useState<Array<{ resource: string; format: string; title: string; severity: string; detail: string }>>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ issues: typeof issues }>('/api/engines/cloud-iac', {
        method: 'POST',
        body: JSON.stringify({ iacFormat, content, filename: `infrastructure.${iacFormat}` }),
      });
      setIssues(res.issues);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'IaC audit failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StaticCard
      title="AWM Cloud &amp; Infrastructure Security"
      subtitle="Local static analysis for Terraform HCL, Kubernetes YAML, and Docker Compose (IAM, public storage, ingress, encryption, logging)."
      error={error}
    >
      <div className="flex gap-3 items-center justify-between">
        <select
          value={iacFormat}
          onChange={(e) => setIacFormat(e.target.value as 'auto' | 'terraform' | 'kubernetes' | 'docker_compose')}
          className="px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
        >
          <option value="auto">Auto-Detect (Terraform / K8s / Compose)</option>
          <option value="terraform">Terraform HCL</option>
          <option value="kubernetes">Kubernetes YAML</option>
          <option value="docker_compose">Docker Compose YAML</option>
        </select>
        <button
          onClick={run}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
        >
          {busy ? 'Auditing IaC...' : 'Audit IaC Manifest'}
        </button>
      </div>
      <textarea
        rows={10}
        value={content}
        onChange={(e) => setContent(e.target.value)}
        className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
      />
      {issues.length > 0 && (
        <div className="space-y-2">
          {issues.map((i, idx) => (
            <div key={idx} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg flex justify-between gap-4 text-xs">
              <div>
                <div className="font-medium text-white">{i.title}</div>
                <div className="text-slate-400 mt-0.5">
                  {i.resource} · {i.detail}
                </div>
              </div>
              <span className={`px-2 py-0.5 h-fit rounded border text-[10px] uppercase ${severityLabelClass(i.severity)}`}>
                {i.severity}
              </span>
            </div>
          ))}
        </div>
      )}
    </StaticCard>
  );
}

export function MobileSecurityView() {
  const [appLabel, setAppLabel] = useState('com.awm.lab.mobile');
  const [manifestXmlText, setManifestXmlText] = useState(SAMPLE_ANDROID_MANIFEST);
  const [apkFile, setApkFile] = useState<File | null>(null);
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      let res: Record<string, unknown>;
      if (apkFile) {
        const fd = new FormData();
        fd.append('apk', apkFile);
        fd.append('appLabel', appLabel);
        res = await apiFetch<Record<string, unknown>>('/api/engines/mobile', {
          method: 'POST',
          body: fd,
        });
      } else {
        res = await apiFetch<Record<string, unknown>>('/api/engines/mobile', {
          method: 'POST',
          body: JSON.stringify({ appLabel, manifestXmlText }),
        });
      }
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Mobile APK analysis failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <StaticCard
      title="AWM Mobile Security Studio (Android Static Analysis)"
      subtitle="Upload a real Android .apk archive or inspect AndroidManifest.xml for permissions, exported components, cleartext traffic, debuggable flags, embedded secrets, and signing certs."
      error={error}
    >
      <div className="flex flex-wrap gap-3 items-end">
        <div className="flex-1 min-w-[200px]">
          <label className="block text-xs text-slate-400 mb-1">App Label / Package</label>
          <input
            value={appLabel}
            onChange={(e) => setAppLabel(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
        <label className="px-3 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-200 cursor-pointer flex items-center gap-1.5">
          <Upload className="w-3.5 h-3.5" /> {apkFile ? apkFile.name : 'Upload .apk Binary'}
          <input
            type="file"
            accept=".apk,.zip"
            onChange={(e) => setApkFile(e.target.files?.[0] || null)}
            className="hidden"
          />
        </label>
        <button
          onClick={run}
          disabled={busy}
          className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg"
        >
          {busy ? 'Analyzing APK...' : 'Run Static APK Audit'}
        </button>
      </div>
      <textarea
        rows={9}
        value={manifestXmlText}
        onChange={(e) => setManifestXmlText(e.target.value)}
        className="w-full p-3 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
      />
      {result && (
        <pre className="p-4 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 overflow-x-auto max-h-72">
          {JSON.stringify(result, null, 2)}
        </pre>
      )}
    </StaticCard>
  );
}

function StaticCard({
  title,
  subtitle,
  error,
  children,
}: {
  title: string;
  subtitle: string;
  error: string | null;
  children: React.ReactNode;
}) {
  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-6 space-y-4">
      <div>
        <h1 className="text-lg font-semibold text-white">{title}</h1>
        <p className="text-xs text-slate-400 mt-1">{subtitle}</p>
      </div>
      {error && (
        <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">
          {error}
        </div>
      )}
      {children}
    </div>
  );
}
