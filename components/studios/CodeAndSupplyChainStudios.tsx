'use client';

import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Code2,
  Download,
  FileCode,
  FilePlus2,
  KeySquare,
  PackageSearch,
  Play,
  ShieldAlert,
  Trash2,
  Upload,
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
/* 1. SAST STUDIO (IDE-STYLE MULTI-FILE STATIC & AST TAINT ANALYZER)          */
/* -------------------------------------------------------------------------- */

interface SastSourceFile {
  filename: string;
  content: string;
  language?: string;
}

interface SastIssue {
  filename: string;
  language: string;
  startLine: number;
  endLine: number;
  title: string;
  category: string;
  severity: Severity;
  confidence: string;
  detectionMethod: string;
  snippet: string;
  remediation: string;
}

const SAST_MAX_FILES = 50;
const SAST_MAX_BYTES = 2 * 1024 * 1024;
const SAST_SOURCE_EXTENSION = /\.(?:js|jsx|ts|tsx|py|java|php|go|c|cpp|h|hpp)$/i;

const SAST_SAMPLE_PROJECT: { name: string; files: SastSourceFile[] } = {
  name: 'awm-sample-node-py-service',
  files: [
    {
      filename: 'src/routes/users.ts',
      language: 'typescript',
      content: `import { exec } from 'node:child_process';

export async function lookupUser(req: any, db: any) {
  const userId = req.query.id;
  // Tainted user input concatenated directly into SQL query
  const sql = "SELECT id, email, role FROM users WHERE id = '" + userId + "'";
  const rows = await db.query(sql);
  return rows;
}

export function runDiagnostics(req: any) {
  const host = req.body.hostname;
  return exec("ping -c 1 " + host);
}

export function renderBio(bioHtml: string) {
  const el = document.getElementById('bio');
  if (el) el.innerHTML = bioHtml;
}
`,
    },
    {
      filename: 'services/report_worker.py',
      language: 'python',
      content: `import pickle
import subprocess
import yaml

def load_report_state(raw_bytes):
    return pickle.loads(raw_bytes)

def parse_template_cfg(cfg_text):
    return yaml.load(cfg_text)

def export_pdf(filename):
    subprocess.run("wkhtmltopdf " + filename + " out.pdf", shell=True)
`,
    },
  ],
};

const SAST_LEARNING: LearningGuideContent = {
  whatIsTested:
    'Source code across JS/TS (Acorn AST + intra-file taint tracking), Python, Java, PHP, Go, and C/C++ for injection sinks, unsafe deserialization, DOM XSS, and command execution.',
  whyItMatters:
    'Source-to-sink flaws allow attackers to hijack database queries, execute OS commands, or run arbitrary scripts without needing authentication bypasses.',
  engineMechanism:
    'JS/TS files are parsed into an abstract syntax tree via Acorn to track tainted variables from req/params into SQL, eval, exec, and DOM sinks; non-JS files undergo structural AST/rule analysis.',
  interpretingResults:
    'Click any detected finding to highlight the exact line span in the code editor and review the detection method and taint sink.',
  remediationFocus:
    'Replace string concatenation with parameterized queries, execFile argument arrays, safe JSON/YAML loaders, and textContent.',
};

export function SastStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [projectName, setProjectName] = useState(SAST_SAMPLE_PROJECT.name);
  const [files, setFiles] = useState<SastSourceFile[]>(SAST_SAMPLE_PROJECT.files);
  const [activeFilename, setActiveFilename] = useState(SAST_SAMPLE_PROJECT.files[0].filename);
  const [newFilename, setNewFilename] = useState('');
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [selectedIssueIdx, setSelectedIssueIdx] = useState<number>(0);
  const [running, setRunning] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [result, setResult] = useState<{ scanId: string; filesScanned: number; issues: SastIssue[] } | null>(null);
  const fileUploadRef = useRef<HTMLInputElement | null>(null);
  const projectFolderUploadRef = useRef<HTMLInputElement | null>(null);

  const telemetry = useEngineTelemetry('sast', running);

  const activeFile = useMemo(
    () => files.find((f) => f.filename === activeFilename) || files[0] || null,
    [files, activeFilename]
  );

  const filteredIssues = useMemo(() => {
    const all = result?.issues || [];
    return sevFilter === 'all' ? all : all.filter((i) => i.severity === sevFilter);
  }, [result, sevFilter]);

  const selectedIssue = filteredIssues[selectedIssueIdx] || null;

  const invalidateAnalysis = () => {
    setResult(null);
    setSelectedIssueIdx(0);
  };

  const updateActiveContent = (nextContent: string) => {
    if (!activeFile) return;
    setFiles((prev) =>
      prev.map((f) => (f.filename === activeFile.filename ? { ...f, content: nextContent } : f))
    );
    setUploadNotice(null);
    invalidateAnalysis();
  };

  const handleAddFile = () => {
    const clean = newFilename.trim().replace(/\\/g, '/');
    if (!clean) return;
    if (clean.startsWith('/') || clean.split('/').includes('..')) {
      setError('Source file paths must stay inside the project workspace.');
      return;
    }
    if (files.some((f) => f.filename === clean)) {
      setActiveFilename(clean);
      setNewFilename('');
      return;
    }
    if (files.length >= SAST_MAX_FILES) {
      setError(`SAST accepts at most ${SAST_MAX_FILES} source files per project.`);
      return;
    }
    setFiles((prev) => [...prev, { filename: clean, content: '// Paste or type source code\n' }]);
    setActiveFilename(clean);
    setNewFilename('');
    setError(null);
    setUploadNotice(null);
    invalidateAnalysis();
  };

  const handleUploadFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setUploading(true);
    setError(null);
    setUploadNotice(null);
    try {
      const nextFiles = new Map(files.map((file) => [file.filename, file]));
      let totalBytes = files.reduce((total, file) => total + new TextEncoder().encode(file.content).byteLength, 0);
      const loaded: SastSourceFile[] = [];
      let skippedFiles = 0;

      for (const file of Array.from(fileList)) {
        const filename = (file.webkitRelativePath || file.name).replace(/\\/g, '/');
        if (
          !filename ||
          filename.startsWith('/') ||
          filename.split('/').some((part) => part === '..' || part === '')
        ) {
          throw new Error(`Invalid project-relative source path: ${filename || file.name}`);
        }
        if (!SAST_SOURCE_EXTENSION.test(filename)) {
          skippedFiles += 1;
          continue;
        }

        const existing = nextFiles.get(filename);
        if (!existing && nextFiles.size >= SAST_MAX_FILES) {
          throw new Error(`SAST accepts at most ${SAST_MAX_FILES} source files per project.`);
        }

        const content = await file.text();
        const existingBytes = existing ? new TextEncoder().encode(existing.content).byteLength : 0;
        const contentBytes = new TextEncoder().encode(content).byteLength;
        if (totalBytes - existingBytes + contentBytes > SAST_MAX_BYTES) {
          throw new Error('Total source content exceeds the 2MB SAST analysis limit.');
        }
        const sourceFile = { filename, content };
        nextFiles.set(filename, sourceFile);
        totalBytes = totalBytes - existingBytes + contentBytes;
        loaded.push(sourceFile);
      }

      if (loaded.length === 0) {
        throw new Error('No supported source files were selected.');
      }

      setFiles(Array.from(nextFiles.values()));
      setActiveFilename(loaded[0].filename);
      setUploadNotice(
        skippedFiles > 0
          ? `Loaded ${loaded.length} supported source file(s); skipped ${skippedFiles} unsupported file(s).`
          : `Loaded ${loaded.length} source file(s) from the selection.`
      );
      invalidateAnalysis();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load source files');
    } finally {
      setUploading(false);
    }
  };

  const handleRemoveFile = (filename: string) => {
    const nextFiles = files.filter((file) => file.filename !== filename);
    setFiles(nextFiles);
    if (activeFilename === filename) setActiveFilename(nextFiles[0]?.filename || '');
    setError(null);
    setUploadNotice(null);
    invalidateAnalysis();
  };

  const runScan = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<{ scanId: string; filesScanned: number; issues: SastIssue[] }>(
        '/api/engines/sast',
        {
          method: 'POST',
          body: JSON.stringify({ files, projectName }),
        }
      );
      setResult(res);
      setSelectedIssueIdx(0);
      if (res.issues[0]) {
        setActiveFilename(res.issues[0].filename);
      }
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SAST analysis failed');
    } finally {
      setRunning(false);
    }
  };

  const codeLines = useMemo(() => (activeFile?.content || '').split(/\r?\n/), [activeFile]);

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="sast"
        title="Static Application Security Testing (SAST IDE)"
        subtitle="Multi-file Acorn AST taint analyzer & structural code auditor (JS/TS, Python, Java, PHP, Go, C/C++)"
        mode={mode}
        onModeChange={setMode}
        targetInput={projectName}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={SAST_LEARNING}
        capabilityBadge="STATIC LOCAL ANALYSIS · MAX 50 FILES / 2MB"
        rightToolbar={
          <div className="flex items-center gap-2">
            <button
              onClick={() => fileUploadRef.current?.click()}
              disabled={uploading}
              className="px-2.5 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5"
            >
              <Upload className="w-3.5 h-3.5 text-sky-400" />
              <span>{uploading ? 'Loading Files...' : 'Upload Files'}</span>
            </button>
            <input
              ref={fileUploadRef}
              type="file"
              multiple
              accept=".js,.jsx,.ts,.tsx,.py,.java,.php,.go,.c,.cpp,.h,.hpp"
              className="hidden"
              onChange={(e) => {
                void handleUploadFiles(e.target.files);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => projectFolderUploadRef.current?.click()}
              disabled={uploading}
              className="px-2.5 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5 disabled:opacity-50"
            >
              <FileCode className="w-3.5 h-3.5 text-sky-400" />
              <span>Upload Project Folder</span>
            </button>
            <input
              ref={(input) => {
                projectFolderUploadRef.current = input;
                input?.setAttribute('webkitdirectory', '');
              }}
              type="file"
              multiple
              accept=".js,.jsx,.ts,.tsx,.py,.java,.php,.go,.c,.cpp,.h,.hpp"
              className="hidden"
              onChange={(e) => {
                void handleUploadFiles(e.target.files);
                e.target.value = '';
              }}
            />
            <button
              onClick={runScan}
              disabled={running || uploading || files.length === 0}
              className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? 'Analyzing AST...' : 'Run SAST Scan'}</span>
            </button>
          </div>
        }
      />

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}
      {uploadNotice && (
        <div className="px-3 py-2 bg-sky-950/30 border border-sky-500/30 rounded text-xs text-sky-200">
          {uploadNotice}
        </div>
      )}

      {/* 3-Pane Enterprise IDE Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left Pane: Project File Explorer */}
        <div className="lg:col-span-3 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col min-h-[470px]">
          <div className="px-3 py-2.5 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <Code2 className="w-3.5 h-3.5 text-sky-400" />
              <span>Project Workspace</span>
            </span>
            <button
              onClick={() => {
                setProjectName(SAST_SAMPLE_PROJECT.name);
                setFiles(SAST_SAMPLE_PROJECT.files);
                setActiveFilename(SAST_SAMPLE_PROJECT.files[0].filename);
                setError(null);
                setUploadNotice(null);
                invalidateAnalysis();
              }}
              className="text-[11px] font-mono text-sky-400 hover:text-sky-300"
            >
              Reset Sample
            </button>
          </div>

          <div className="p-2.5 border-b border-slate-800/80 space-y-2">
            <input
              value={projectName}
              disabled={uploading}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="Project identifier"
              className="w-full px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
            />
            <div className="flex gap-1.5">
              <input
                value={newFilename}
                disabled={uploading}
                onChange={(e) => setNewFilename(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleAddFile()}
                placeholder="src/auth.ts"
                className="flex-1 min-w-0 px-2 py-1 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
              />
              <button
                onClick={handleAddFile}
                disabled={uploading}
                title="Add Source File"
                className="px-2 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded disabled:opacity-50"
              >
                <FilePlus2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-1.5 space-y-0.5">
            <div className="px-2.5 py-1 text-[10px] font-mono text-slate-500">
              {files.length}/{SAST_MAX_FILES} files · {Math.ceil(files.reduce((total, file) => total + new TextEncoder().encode(file.content).byteLength, 0) / 1024)}KB / 2048KB
            </div>
            {files.map((f) => {
              const count = (result?.issues || []).filter((i) => i.filename === f.filename).length;
              const active = activeFile?.filename === f.filename;
              return (
                <div key={f.filename} className="flex items-center gap-2 px-2.5 py-1.5 rounded text-xs">
                  <button
                    type="button"
                    disabled={uploading}
                    onClick={() => setActiveFilename(f.filename)}
                    className={`flex items-center gap-1.5 min-w-0 flex-1 text-left ${
                      active ? 'text-sky-200' : 'text-slate-300 hover:text-white'
                    }`}
                  >
                    <FileCode className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                    <span className="font-mono text-[11px] truncate">{f.filename}</span>
                  </button>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {count > 0 && (
                      <span className="font-mono text-[10px] px-1 border border-rose-500/40 text-rose-300 rounded">
                        {count}
                      </span>
                    )}
                    {files.length > 1 && (
                      <button
                        onClick={() => handleRemoveFile(f.filename)}
                        disabled={uploading}
                        className="text-slate-500 hover:text-rose-400"
                        title="Remove file"
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Center Pane: Line-Highlighted Code Viewer + Editor */}
        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col min-h-[470px]">
          <div className="px-3 py-2.5 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-mono text-sky-300 truncate">{activeFile?.filename || 'No file selected'}</span>
            <span className="font-mono text-[11px] text-slate-400">{codeLines.length} lines</span>
          </div>

          {/* Highlighted Read/Trace View when issues exist on current file, plus direct source editor */}
          <div className="grid grid-rows-2 flex-1 divide-y divide-slate-800">
            <div className="bg-[#070b14] overflow-auto p-2 font-mono text-[11px] leading-5 max-h-[225px]">
              {codeLines.map((lineText, idx) => {
                const ln = idx + 1;
                const isSelectedHit =
                  selectedIssue &&
                  selectedIssue.filename === activeFile?.filename &&
                  ln >= selectedIssue.startLine &&
                  ln <= selectedIssue.endLine;
                const hasAnyHit = (result?.issues || []).some(
                  (i) => i.filename === activeFile?.filename && ln >= i.startLine && ln <= i.endLine
                );
                return (
                  <div
                    key={ln}
                    className={`flex gap-3 px-1.5 rounded-sm ${
                      isSelectedHit
                        ? 'bg-rose-950/60 border-l-2 border-rose-400 text-rose-100'
                        : hasAnyHit
                          ? 'bg-amber-950/30 border-l-2 border-amber-400 text-slate-200'
                          : 'text-slate-300'
                    }`}
                  >
                    <span className="w-8 text-right text-slate-500 select-none shrink-0 tabular-nums">{ln}</span>
                    <pre className="whitespace-pre-wrap break-all">{lineText || ' '}</pre>
                  </div>
                );
              })}
            </div>

            <div className="flex flex-col">
              <div className="px-3 py-1 bg-[#090f1d] text-[10px] font-mono uppercase tracking-wider text-slate-400 border-b border-slate-800">
                Source Editor (Live Editable)
              </div>
              <textarea
                value={activeFile?.content || ''}
                disabled={uploading}
                onChange={(e) => updateActiveContent(e.target.value)}
                spellCheck={false}
                className="flex-1 w-full p-2.5 bg-[#070b14] text-xs font-mono text-slate-200 focus:outline-none resize-none"
              />
            </div>
          </div>
        </div>

        {/* Right Pane: Detected Issues & Taint Details */}
        <div className="lg:col-span-4 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col min-h-[470px]">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white">
              AST & Taint Issues ({filteredIssues.length})
            </span>
            <select
              value={sevFilter}
              onChange={(e) => {
                setSevFilter(e.target.value);
                setSelectedIssueIdx(0);
              }}
              className="px-2 py-1 text-[11px] bg-[#070b14] border border-slate-700 rounded text-slate-200"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-slate-800/70 max-h-[250px]">
            {!result ? (
              <div className="p-6 text-xs text-slate-500 text-center">
                Execute &quot;Run SAST Scan&quot; to inspect Acorn AST and multi-language sinks.
              </div>
            ) : filteredIssues.length === 0 ? (
              <div className="p-6 text-xs text-emerald-400 text-center">
                No static issues matched the current filter across {result.filesScanned} file(s).
              </div>
            ) : (
              filteredIssues.map((issue, idx) => (
                <div
                  key={`${issue.filename}-${issue.startLine}-${idx}`}
                  onClick={() => {
                    setSelectedIssueIdx(idx);
                    setActiveFilename(issue.filename);
                  }}
                  className={`p-2.5 cursor-pointer hover:bg-[#111a2e] ${
                    selectedIssueIdx === idx ? 'bg-[#111a2e]' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className={`px-1.5 py-0.5 border rounded font-mono text-[10px] uppercase ${severityLabelClass(issue.severity)}`}>
                      {issue.severity}
                    </span>
                    <span className="font-mono text-[10px] text-sky-400">
                      {issue.filename}:{issue.startLine}-{issue.endLine}
                    </span>
                  </div>
                  <div className="text-xs font-medium text-slate-100">{issue.title}</div>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5">{issue.category}</div>
                </div>
              ))
            )}
          </div>

          {selectedIssue && (
            <div className="p-3 bg-[#070b14] border-t border-slate-800 space-y-2 text-xs">
              <div className="font-mono text-[11px] text-cyan-300">
                {selectedIssue.detectionMethod} · confidence: {selectedIssue.confidence}
              </div>
              <pre className="p-2 bg-[#0c1322] border border-slate-800 rounded font-mono text-[11px] text-slate-200 overflow-x-auto max-h-24">
                {selectedIssue.snippet}
              </pre>
              <div className="text-[11px] text-slate-300 leading-relaxed">
                <strong className="text-slate-100">Remediation:</strong> {selectedIssue.remediation}
              </div>
            </div>
          )}
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 2. SCA STUDIO (DEPENDENCIES, CVE ADVISORIES, LICENSES & CYCLONEDX SBOM)    */
/* -------------------------------------------------------------------------- */

interface ScaParsedDependency {
  ecosystem: string;
  name: string;
  version: string;
  direct: boolean;
  license?: string;
}

interface ScaVulnerability {
  packageName: string;
  version: string;
  ecosystem: string;
  cve: string;
  severity: Severity;
  title: string;
  fixedVersion: string;
  source: string;
}

const SCA_SAMPLES: Record<'npm' | 'pypi' | 'maven' | 'nuget', { projectName: string; content: string }> = {
  npm: {
    projectName: 'awm-portal-frontend',
    content: JSON.stringify(
      {
        name: 'awm-portal-frontend',
        version: '2.1.0',
        license: 'MIT',
        dependencies: {
          lodash: '4.17.19',
          axios: '1.4.0',
          jsonwebtoken: '8.5.1',
          next: '15.4.9',
        },
        devDependencies: {
          typescript: '5.9.3',
        },
      },
      null,
      2
    ),
  },
  pypi: {
    projectName: 'awm-ml-worker',
    content: `pyyaml==5.3.1\ndjango==4.2.11\nrequests==2.32.3\n`,
  },
  maven: {
    projectName: 'awm-billing-core',
    content: `<project>\n  <dependencies>\n    <dependency>\n      <groupId>org.apache.logging.log4j</groupId>\n      <artifactId>log4j-core</artifactId>\n      <version>2.14.1</version>\n    </dependency>\n  </dependencies>\n</project>`,
  },
  nuget: {
    projectName: 'AwmEdgeGateway',
    content: `<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n    <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />\n  </ItemGroup>\n</Project>`,
  },
};

const SCA_LEARNING: LearningGuideContent = {
  whatIsTested:
    'Software manifests (npm package.json / package-lock, PyPI requirements.txt, Maven pom.xml, NuGet .csproj) for vulnerable CVEs, risky copyleft licenses, and CycloneDX 1.5 SBOM generation.',
  whyItMatters:
    'Supply-chain vulnerabilities such as Log4Shell or prototype pollution compromise applications indirectly through transitive libraries.',
  engineMechanism:
    'Parses direct and transitive coordinates, checks AWM curated offline CVE rules deterministically, and optionally queries api.osv.dev/v1/querybatch.',
  interpretingResults:
    'Inspect matched CVEs alongside fixed upgrade versions, review license risks, and export the CycloneDX 1.5 SBOM JSON.',
  remediationFocus:
    'Pin patched versions in lockfiles and regenerate SBOM artifacts during CI builds.',
};

export function ScaStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [manifestType, setManifestType] = useState<'npm' | 'pypi' | 'maven' | 'nuget'>('npm');
  const [projectName, setProjectName] = useState(SCA_SAMPLES.npm.projectName);
  const [manifestContent, setManifestContent] = useState(SCA_SAMPLES.npm.content);
  const [enableLiveOsv, setEnableLiveOsv] = useState(false);
  const [activeTab, setActiveTab] = useState<'advisories' | 'dependencies' | 'licenses' | 'sbom'>('advisories');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    scanId: string;
    dependencies: ScaParsedDependency[];
    vulnerabilities: ScaVulnerability[];
    licenseRisks: Array<{ packageName: string; license: string; risk: string; reason: string }>;
    sbomCycloneDx: Record<string, unknown>;
    feedMetadata: { feedName: string; lastUpdated: string };
  } | null>(null);

  const telemetry = useEngineTelemetry('sca', running);

  const switchEcosystem = (eco: 'npm' | 'pypi' | 'maven' | 'nuget') => {
    setManifestType(eco);
    setProjectName(SCA_SAMPLES[eco].projectName);
    setManifestContent(SCA_SAMPLES[eco].content);
  };

  const runScan = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<NonNullable<typeof result>>('/api/engines/sca', {
        method: 'POST',
        body: JSON.stringify({ manifestType, manifestContent, projectName, enableLiveOsv }),
      });
      setResult(res);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SCA scan failed');
    } finally {
      setRunning(false);
    }
  };

  const downloadSbom = () => {
    if (!result?.sbomCycloneDx) return;
    const blob = new Blob([JSON.stringify(result.sbomCycloneDx, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${projectName || 'awm'}-cyclonedx-sbom.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="sca"
        title="Software Composition Analysis & SBOM (SCA)"
        subtitle="Deterministic dependency manifest parser, CVE matcher, license auditor & CycloneDX 1.5 SBOM builder"
        mode={mode}
        onModeChange={setMode}
        targetInput={projectName}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={SCA_LEARNING}
        capabilityBadge={enableLiveOsv ? 'LOCAL RULES + LIVE OSV.DEV' : 'LOCAL DETERMINISTIC FEED'}
        rightToolbar={
          <div className="flex items-center gap-2">
            {result?.sbomCycloneDx && (
              <button
                onClick={downloadSbom}
                className="px-2.5 py-1.5 text-xs bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                <span>Export CycloneDX</span>
              </button>
            )}
            <button
              onClick={runScan}
              disabled={running || !manifestContent.trim()}
              className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? 'Inspecting Dependencies...' : 'Analyze Manifest'}</span>
            </button>
          </div>
        }
      />

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Manifest Input */}
        <div className="lg:col-span-5 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col">
          <div className="px-3 py-2.5 bg-[#090f1d] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <PackageSearch className="w-3.5 h-3.5 text-sky-400" />
              <span>Manifest Input</span>
            </span>
            <div className="flex gap-1">
              {(['npm', 'pypi', 'maven', 'nuget'] as const).map((eco) => (
                <button
                  key={eco}
                  onClick={() => switchEcosystem(eco)}
                  className={`px-2 py-0.5 text-[11px] font-mono rounded border ${
                    manifestType === eco
                      ? 'bg-sky-600/20 border-sky-500/50 text-sky-300'
                      : 'bg-[#070b14] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {eco}
                </button>
              ))}
            </div>
          </div>

          <div className="p-3 space-y-2.5 flex-1 flex flex-col">
            <div className="flex items-center gap-2">
              <input
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder="Application / service name"
                className="flex-1 px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
              />
              <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={enableLiveOsv}
                  onChange={(e) => setEnableLiveOsv(e.target.checked)}
                />
                <span>Live OSV.dev</span>
              </label>
            </div>

            <textarea
              value={manifestContent}
              onChange={(e) => setManifestContent(e.target.value)}
              spellCheck={false}
              className="flex-1 min-h-[300px] w-full p-3 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
            />
          </div>
        </div>

        {/* Right: Advisories, Dependency Table, Licenses, CycloneDX */}
        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/90 rounded-lg flex flex-col min-h-[420px]">
          <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1">
              {[
                { id: 'advisories', label: `CVEs (${result?.vulnerabilities.length ?? 0})` },
                { id: 'dependencies', label: `Dependencies (${result?.dependencies.length ?? 0})` },
                { id: 'licenses', label: `License Risks (${result?.licenseRisks.length ?? 0})` },
                { id: 'sbom', label: 'CycloneDX 1.5 SBOM' },
              ].map((t) => (
                <button
                  key={t.id}
                  onClick={() => setActiveTab(t.id as typeof activeTab)}
                  className={`px-2.5 py-1 text-xs rounded font-medium ${
                    activeTab === t.id
                      ? 'bg-sky-600/20 text-sky-300 border border-sky-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
            {result?.feedMetadata && (
              <span className="font-mono text-[10px] text-slate-400">
                Feed: {result.feedMetadata.lastUpdated.slice(0, 10)}
              </span>
            )}
          </div>

          <div className="flex-1 overflow-auto p-3">
            {!result ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 py-16">
                Select an ecosystem manifest and click &quot;Analyze Manifest&quot; to build inventory &amp; inspect CVEs.
              </div>
            ) : activeTab === 'advisories' ? (
              result.vulnerabilities.length === 0 ? (
                <div className="text-xs text-emerald-400 py-12 text-center">
                  No known vulnerabilities matched for {result.dependencies.length} parsed dependencies.
                </div>
              ) : (
                <div className="space-y-2">
                  {result.vulnerabilities.map((v, i) => (
                    <div key={`${v.cve}-${i}`} className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className={`px-1.5 py-0.5 border rounded font-mono text-[10px] uppercase ${severityLabelClass(v.severity)}`}>
                            {v.severity}
                          </span>
                          <span className="font-mono text-xs font-semibold text-white">{v.cve}</span>
                          <span className="font-mono text-xs text-sky-400">
                            {v.packageName}@{v.version}
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-emerald-400">Fix: {v.fixedVersion}</span>
                      </div>
                      <div className="text-xs text-slate-200">{v.title}</div>
                      <div className="font-mono text-[10px] text-slate-500">Source: {v.source}</div>
                    </div>
                  ))}
                </div>
              )
            ) : activeTab === 'dependencies' ? (
              <table className="w-full text-xs text-left">
                <thead className="bg-[#070b14] text-slate-400 font-mono text-[11px]">
                  <tr>
                    <th className="p-2">Package</th>
                    <th className="p-2">Version</th>
                    <th className="p-2">Scope</th>
                    <th className="p-2">License</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {result.dependencies.map((d, idx) => (
                    <tr key={`${d.name}-${idx}`}>
                      <td className="p-2 font-mono text-slate-200">{d.name}</td>
                      <td className="p-2 font-mono text-sky-300">{d.version}</td>
                      <td className="p-2 font-mono text-slate-400">{d.direct ? 'direct' : 'transitive'}</td>
                      <td className="p-2 font-mono text-slate-300">{d.license || 'unspecified'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : activeTab === 'licenses' ? (
              result.licenseRisks.length === 0 ? (
                <div className="text-xs text-slate-400 py-10 text-center">No high-risk copyleft licenses flagged.</div>
              ) : (
                <div className="space-y-2">
                  {result.licenseRisks.map((lr, idx) => (
                    <div key={idx} className="p-3 bg-[#070b14] border border-amber-500/30 rounded text-xs">
                      <div className="font-mono text-amber-300">
                        {lr.packageName} · {lr.license} ({lr.risk})
                      </div>
                      <div className="text-slate-300 mt-1">{lr.reason}</div>
                    </div>
                  ))}
                </div>
              )
            ) : (
              <pre className="p-3 bg-[#070b14] border border-slate-800 rounded font-mono text-[11px] text-slate-300 overflow-auto max-h-[340px]">
                {JSON.stringify(result.sbomCycloneDx, null, 2)}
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
/* 3. SECRETS SCANNER STUDIO (ENTROPY + MASKED CREDENTIAL DETECTOR)           */
/* -------------------------------------------------------------------------- */

interface SecretMatch {
  filename: string;
  line: number;
  ruleName: string;
  severity: Severity;
  maskedValue: string;
  entropy: number;
}

const SECRETS_SAMPLE_FILES = [
  {
    filename: 'config/deploy.env.bak',
    content: `# Accidentally committed configuration snapshot
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7AWMTEST99
GITHUB_PAT=ghp_1234567890abcdefghijklmnopqrstuvWX
STRIPE_SECRET=sk_live_51N9xYzAbCdEfGhIjKlMnOpQr
DATABASE_URL=postgres://awm_admin:Sup3rS3cretP@ssw0rd@db.internal.awm.local:5432/prod
`,
  },
];

const SECRETS_LEARNING: LearningGuideContent = {
  whatIsTested:
    'Source code, `.env` backups, config snapshots, and Git diffs for cloud access keys, GitHub/Stripe/Slack tokens, PEM private keys, DB connection URIs, and custom regex patterns.',
  whyItMatters:
    'Committed credentials in code or CI logs enable immediate lateral movement and cloud takeover.',
  engineMechanism:
    'Combines deterministic provider regex signatures with Shannon entropy scoring and masks every finding prior to database persistence or API output.',
  interpretingResults:
    'Review rule matches, line numbers, entropy density, and masked tokens—AWM intentionally redacts middle characters so secrets are never leaked in telemetry.',
  remediationFocus:
    'Revoke and rotate matched credentials, purge Git history, and inject runtime secrets via environment/KMS.',
};

export function SecretsStudio() {
  const [mode, setMode] = useState<StudioMode>('professional');
  const [filename, setFilename] = useState(SECRETS_SAMPLE_FILES[0].filename);
  const [content, setContent] = useState(SECRETS_SAMPLE_FILES[0].content);
  const [customRegex, setCustomRegex] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [matches, setMatches] = useState<SecretMatch[] | null>(null);

  const telemetry = useEngineTelemetry('secrets', running);

  const runScan = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<{ scanId: string; matches: SecretMatch[] }>('/api/engines/secrets', {
        method: 'POST',
        body: JSON.stringify({
          files: [{ filename: filename.trim() || 'snippet.txt', content }],
          customRegex: customRegex.trim() || undefined,
        }),
      });
      setMatches(res.matches);
      await telemetry.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Secrets scan failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-3">
      <StudioWorkspaceHeader
        engineId="secrets"
        title="Secrets & Credential Entropy Scanner"
        subtitle="Deterministic credential signature & Shannon entropy scanner with strict secret masking"
        mode={mode}
        onModeChange={setMode}
        targetInput={filename}
        requiresApproval={false}
        telemetry={telemetry}
        learningGuide={SECRETS_LEARNING}
        capabilityBadge="MASKED OUTPUT ONLY · SAFE REGEX GUARDED"
        rightToolbar={
          <button
            onClick={runScan}
            disabled={running || !content.trim()}
            className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{running ? 'Scanning...' : 'Scan for Secrets'}</span>
          </button>
        }
      />

      {error && (
        <div className="px-3 py-2 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg p-3 space-y-2.5 flex flex-col">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <KeySquare className="w-3.5 h-3.5 text-sky-400" />
              <span>Code / Diff / Config Buffer</span>
            </span>
            <span className="font-mono text-[10px] text-amber-300 flex items-center gap-1">
              <ShieldAlert className="w-3 h-3" /> Raw secrets are never stored unmasked
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              placeholder="Filename or diff label"
              className="px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
            />
            <input
              value={customRegex}
              onChange={(e) => setCustomRegex(e.target.value)}
              placeholder="Optional custom regex (e.g. AWM_KEY_[A-Z0-9]{12})"
              className="px-2.5 py-1.5 text-xs font-mono bg-[#070b14] border border-slate-700/80 rounded text-slate-200"
            />
          </div>

          <textarea
            value={content}
            onChange={(e) => setContent(e.target.value)}
            spellCheck={false}
            className="flex-1 min-h-[280px] w-full p-3 bg-[#070b14] border border-slate-800 rounded font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
          />
        </div>

        <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/90 rounded-lg overflow-hidden flex flex-col">
          <div className="px-3 py-2.5 bg-[#090f1d] border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-white">Masked Detections ({matches?.length ?? 0})</span>
            <span className="font-mono text-[11px] text-slate-400">Shannon Entropy (bits/char)</span>
          </div>

          <div className="flex-1 overflow-auto">
            {matches === null ? (
              <div className="p-8 text-xs text-slate-500 text-center">
                Paste code, environment configs, or git diffs and run the Secrets Scanner.
              </div>
            ) : matches.length === 0 ? (
              <div className="p-8 text-xs text-emerald-400 text-center">
                No credential patterns or high-entropy secret tokens detected.
              </div>
            ) : (
              <table className="w-full text-xs text-left">
                <thead className="bg-[#070b14] text-slate-400 font-mono text-[11px]">
                  <tr>
                    <th className="p-2.5">Severity</th>
                    <th className="p-2.5">Rule &amp; Location</th>
                    <th className="p-2.5">Masked Value</th>
                    <th className="p-2.5">Entropy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {matches.map((m, idx) => (
                    <tr key={`${m.filename}-${m.line}-${idx}`}>
                      <td className="p-2.5">
                        <span className={`px-1.5 py-0.5 border rounded font-mono text-[10px] uppercase ${severityLabelClass(m.severity)}`}>
                          {m.severity}
                        </span>
                      </td>
                      <td className="p-2.5">
                        <div className="text-slate-100 font-medium">{m.ruleName}</div>
                        <div className="font-mono text-[11px] text-sky-400">
                          {m.filename}:{m.line}
                        </div>
                      </td>
                      <td className="p-2.5 font-mono text-amber-300">{m.maskedValue}</td>
                      <td className="p-2.5">
                        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
                          <span>{m.entropy.toFixed(2)}</span>
                          <div className="w-16 h-1.5 bg-slate-800 rounded overflow-hidden">
                            <div
                              className="h-full bg-amber-400"
                              style={{ width: `${Math.min(100, (m.entropy / 5.5) * 100)}%` }}
                            />
                          </div>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="px-3 py-2 bg-[#070b14] border-t border-slate-800 text-[11px] text-slate-400 flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span>Use the Persisted Findings pane below to mark false positives or track credential rotation.</span>
          </div>
        </div>
      </div>

      <StudioFindingsPane telemetry={telemetry} />
    </div>
  );
}
