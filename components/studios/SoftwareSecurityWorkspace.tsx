'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Archive,
  Bot,
  Bug,
  CheckCircle2,
  Code2,
  Cpu,
  Download,
  FileCheck2,
  FileCode2,
  FileDiff,
  FileText,
  FolderGit2,
  FolderKanban,
  Gauge,
  GitBranch,
  History,
  Layers,
  LayoutDashboard,
  Lock,
  Play,
  RotateCcw,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  Terminal,
  Upload,
  Wrench,
} from 'lucide-react';
import { apiFetch, getAuthToken } from '../awm-api';
import type {
  SseAgentDefinition,
  SseAgentExecutionRecord,
  SseAssessmentJobRecord,
  SseFindingLifecycle,
  SseFindingRecord,
  SseOperatingMode,
  SseProjectRecord,
  SseProjectTechnologyRecord,
  SseProjectVersionRecord,
  SseRemediationRecord,
  SseReportRecord,
  SseTestCheckResult,
  SseTestRunRecord,
  UserRecord,
} from '@/lib/types';

type SseWorkspaceTab =
  | 'overview'
  | 'projects'
  | 'upload'
  | 'repository'
  | 'discovery'
  | 'assessment'
  | 'native_engines'
  | 'ai_analysis'
  | 'ai_agents'
  | 'security_findings'
  | 'bugs'
  | 'performance'
  | 'quality'
  | 'architecture'
  | 'remediation'
  | 'code_review'
  | 'diff_viewer'
  | 'versions'
  | 'testing'
  | 'verification'
  | 'reports'
  | 'settings';

interface WorkspaceFilePreview {
  path: string;
  size: number;
  language: string;
  sha256: string;
  preview: string;
}

interface WorkspaceBundle {
  agentsCatalog: SseAgentDefinition[];
  projects: SseProjectRecord[];
  activeProject: SseProjectRecord | null;
  versions: Array<Omit<SseProjectVersionRecord, 'files_json'>>;
  technologies: SseProjectTechnologyRecord[];
  jobs: SseAssessmentJobRecord[];
  agentExecutions: SseAgentExecutionRecord[];
  findings: SseFindingRecord[];
  remediations: SseRemediationRecord[];
  testRuns: SseTestRunRecord[];
  reports: SseReportRecord[];
  activeFiles: WorkspaceFilePreview[];
}

const WORKSPACE_TABS: Array<{
  id: SseWorkspaceTab;
  label: string;
  group: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Overview', group: 'Workspace', icon: LayoutDashboard },
  { id: 'projects', label: 'Project Management', group: 'Onboarding', icon: FolderKanban },
  { id: 'upload', label: 'Project Upload', group: 'Onboarding', icon: Upload },
  { id: 'repository', label: 'Repository Connection', group: 'Onboarding', icon: FolderGit2 },
  { id: 'discovery', label: 'Technology Discovery', group: 'Onboarding', icon: Layers },
  { id: 'assessment', label: 'Full-Stack Assessment', group: 'Analysis', icon: Play },
  { id: 'native_engines', label: 'Native Engine Results', group: 'Analysis', icon: Cpu },
  { id: 'ai_analysis', label: 'AI Engineering Analysis', group: 'Analysis', icon: Sparkles },
  { id: 'ai_agents', label: 'AI Agent Activity', group: 'Analysis', icon: Bot },
  { id: 'security_findings', label: 'Security Findings', group: 'Diagnostics', icon: ShieldAlert },
  { id: 'bugs', label: 'Software Bug Analysis', group: 'Diagnostics', icon: Bug },
  { id: 'performance', label: 'Performance Analysis', group: 'Diagnostics', icon: Gauge },
  { id: 'quality', label: 'Code Quality', group: 'Diagnostics', icon: Code2 },
  { id: 'architecture', label: 'Architecture Review', group: 'Diagnostics', icon: GitBranch },
  { id: 'remediation', label: 'Remediation Studio', group: 'Engineering', icon: Wrench },
  { id: 'code_review', label: 'Code Review', group: 'Engineering', icon: FileCode2 },
  { id: 'diff_viewer', label: 'Diff Viewer', group: 'Engineering', icon: FileDiff },
  { id: 'versions', label: 'Version History', group: 'Engineering', icon: History },
  { id: 'testing', label: 'Testing Center', group: 'Verification', icon: Terminal },
  { id: 'verification', label: 'Verification Center', group: 'Verification', icon: FileCheck2 },
  { id: 'reports', label: 'Reports', group: 'Governance', icon: FileText },
  { id: 'settings', label: 'Settings & Permissions', group: 'Governance', icon: Settings },
];

const SEVERITY_TEXT: Record<string, string> = {
  CRITICAL: 'text-rose-400',
  HIGH: 'text-orange-400',
  MEDIUM: 'text-amber-300',
  LOW: 'text-sky-400',
  INFORMATIONAL: 'text-slate-400',
};

const OUTCOME_TEXT: Record<string, string> = {
  PASS: 'text-emerald-400',
  VERIFIED: 'text-emerald-400',
  FAIL: 'text-rose-400',
  FAILED: 'text-rose-400',
  PARTIAL: 'text-amber-300',
  BLOCKED: 'text-amber-400',
  UNAVAILABLE: 'text-amber-400',
  NOT_TESTED: 'text-slate-400',
};

const SAMPLE_VULN_SOURCE = `import express from 'express';
const router = express.Router();

router.get('/users', async (req, res) => {
  const userId = req.query.id;
  // Intentionally seeded sample for offline deterministic evaluation
  const sql = \`SELECT id, email FROM users WHERE id = \${userId}\`;
  res.cookie('awm_session', 'token-sample', { httpOnly: false });
  return res.json({ query: sql });
});

export function parsePayload(raw) {
  try {
    return JSON.parse(raw);
  } catch (e) {}
}
`;

export default function SoftwareSecurityWorkspace({ currentUser }: { currentUser: UserRecord }) {
  const [tab, setTab] = useState<SseWorkspaceTab>('overview');
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [bundle, setBundle] = useState<WorkspaceBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Onboarding forms
  const [projName, setProjName] = useState('Sample Express & SQL Service');
  const [projDesc, setProjDesc] = useState('Full-stack service submitted for native + AI engineering review.');
  const [uploadMode, setUploadMode] = useState<SseOperatingMode>('hybrid_ai_native');
  const [inlineFilename, setInlineFilename] = useState('src/routes/users.js');
  const [inlineContent, setInlineContent] = useState(SAMPLE_VULN_SOURCE);
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [multiFiles, setMultiFiles] = useState<Array<{ path: string; content: string }>>([]);

  // Git form
  const [gitName, setGitName] = useState('Connected HTTPS Repository');
  const [gitUrl, setGitUrl] = useState('https://github.com/example-org/sample-service');
  const [gitBranch, setGitBranch] = useState('main');
  const [gitConfirmed, setGitConfirmed] = useState(false);

  // Assessment options
  const [assessMode, setAssessMode] = useState<SseOperatingMode>('hybrid_ai_native');
  const [aiEnabled, setAiEnabled] = useState(true);

  // Remediation & diff state
  const [selectedFindingId, setSelectedFindingId] = useState<string>('');
  const [customOrig, setCustomOrig] = useState('');
  const [customProposed, setCustomProposed] = useState('');
  const [customNote, setCustomNote] = useState('');
  const [baseDiffVer, setBaseDiffVer] = useState('');
  const [targetDiffVer, setTargetDiffVer] = useState('');
  const [diffResult, setDiffResult] = useState<{
    changedFilesCount: number;
    fileDiffs: Array<{ path: string; changeType: string; unifiedDiff: string }>;
  } | null>(null);
  const [selectedFileIndex, setSelectedFileIndex] = useState(0);

  const loadWorkspace = useCallback(async (projId?: string) => {
    try {
      const q = projId ? `?projectId=${encodeURIComponent(projId)}` : '';
      const data = await apiFetch<WorkspaceBundle>(`/api/sse${q}`);
      setBundle(data);
      if (data.activeProject) {
        setSelectedProjectId(data.activeProject.id);
        setAssessMode(data.activeProject.operating_mode);
        if (data.versions.length >= 2) {
          setBaseDiffVer((prev) => prev || data.versions[data.versions.length - 1].id);
          setTargetDiffVer((prev) => prev || data.versions[0].id);
        }
        if (data.findings.length > 0) {
          setSelectedFindingId((prev) =>
            data.findings.some((f) => f.id === prev) ? prev : data.findings[0].id
          );
        }
      }
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to load workspace' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    async function init() {
      try {
        const data = await apiFetch<WorkspaceBundle>('/api/sse');
        if (!active) return;
        setBundle(data);
        if (data.activeProject) {
          setSelectedProjectId(data.activeProject.id);
          setAssessMode(data.activeProject.operating_mode);
          if (data.versions.length >= 2) {
            setBaseDiffVer((prev) => prev || data.versions[data.versions.length - 1].id);
            setTargetDiffVer((prev) => prev || data.versions[0].id);
          }
          if (data.findings.length > 0) {
            setSelectedFindingId((prev) =>
              data.findings.some((f) => f.id === prev) ? prev : data.findings[0].id
            );
          }
        }
      } catch (err) {
        if (active) {
          setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to load workspace' });
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    void init();
    return () => {
      active = false;
    };
  }, []);

  const activeProject = bundle?.activeProject || null;
  const latestJob = bundle?.jobs?.[0] || null;
  const parsedCoverage = (() => {
    try {
      return JSON.parse(latestJob?.coverage_json || '{}') as {
        coveragePct?: number;
        filesAnalyzed?: number;
        nativeFindingsCount?: number;
        aiFindingsCount?: number;
        executedAnalyzers?: Array<{
          id: string;
          name: string;
          kind: string;
          status: string;
          findingsCount: number;
          note: string;
        }>;
      };
    } catch {
      return {};
    }
  })();

  const handleUploadZip = async () => {
    if (!zipFile) {
      setNotice({ kind: 'err', text: 'Select a .zip archive first.' });
      return;
    }
    setBusy('zip');
    setNotice(null);
    try {
      const fd = new FormData();
      fd.append('file', zipFile);
      fd.append('name', projName.trim() || zipFile.name.replace(/\.zip$/i, ''));
      fd.append('description', projDesc);
      fd.append('operatingMode', uploadMode);
      const token = getAuthToken();
      const res = await fetch('/api/sse', {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: fd,
      });
      const data = (await res.json()) as { error?: string; project?: SseProjectRecord };
      if (!res.ok) throw new Error(data.error || 'ZIP upload failed');
      setNotice({ kind: 'ok', text: `Onboarded ZIP project "${data.project?.name}" safely.` });
      setZipFile(null);
      await loadWorkspace(data.project?.id);
      setTab('discovery');
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'ZIP upload failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleUploadFiles = async () => {
    setBusy('files');
    setNotice(null);
    try {
      const payloadFiles =
        multiFiles.length > 0
          ? multiFiles
          : [
              { path: inlineFilename.trim() || 'src/index.js', content: inlineContent },
              {
                path: 'package.json',
                content: JSON.stringify(
                  { name: projName.toLowerCase().replace(/[^a-z0-9-]+/g, '-'), version: '1.0.0', dependencies: { express: '4.18.2' } },
                  null,
                  2
                ),
              },
            ];
      const data = await apiFetch<{ project: SseProjectRecord }>('/api/sse', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_project',
          name: projName,
          description: projDesc,
          sourceType: multiFiles.length > 0 ? 'directory' : 'files',
          operatingMode: uploadMode,
          files: payloadFiles,
          ownerConfirmedAuth: true,
        }),
      });
      setNotice({ kind: 'ok', text: `Ingested "${data.project.name}" with immutable original + working copy.` });
      setMultiFiles([]);
      await loadWorkspace(data.project.id);
      setTab('discovery');
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Source ingestion failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleLocalFilePicker = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const collected: Array<{ path: string; content: string }> = [];
    for (let i = 0; i < Math.min(fileList.length, 80); i++) {
      const f = fileList[i];
      if (f.size > 500_000) continue;
      const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
      const text = await f.text();
      if (!text.includes('\u0000')) {
        collected.push({ path: rel, content: text });
      }
    }
    setMultiFiles(collected);
    setNotice({ kind: 'ok', text: `Staged ${collected.length} text source files ready for ingestion.` });
  };

  const handleGitConnect = async () => {
    setBusy('git');
    setNotice(null);
    try {
      const data = await apiFetch<{ project: SseProjectRecord }>('/api/sse', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_project',
          name: gitName,
          description: `Git HTTPS Repository (${gitBranch})`,
          sourceType: 'git',
          repoUrl: gitUrl,
          defaultBranch: gitBranch,
          ownerConfirmedAuth: gitConfirmed,
          operatingMode: uploadMode,
        }),
      });
      setNotice({ kind: 'ok', text: `Connected repository "${data.project.name}".` });
      await loadWorkspace(data.project.id);
      setTab('discovery');
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Repository connection failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleRunAssessment = async () => {
    if (!activeProject) return;
    setBusy('assess');
    setNotice(null);
    try {
      const res = await apiFetch<{
        findingsCount: number;
        aiStatus: string;
        aiMessage: string;
      }>('/api/sse', {
        method: 'POST',
        body: JSON.stringify({
          action: 'run_assessment',
          projectId: activeProject.id,
          operatingMode: assessMode,
          aiEnabled,
        }),
      });
      setNotice({
        kind: 'ok',
        text: `Assessment complete (${res.findingsCount} correlated findings · AI status: ${res.aiStatus.toUpperCase()}).`,
      });
      await loadWorkspace(activeProject.id);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Assessment failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleProposeRemediation = async (findingId: string, useCustom = false) => {
    setBusy('remed');
    setNotice(null);
    try {
      await apiFetch('/api/sse', {
        method: 'POST',
        body: JSON.stringify({
          action: 'propose_remediation',
          findingId,
          preferAi: aiEnabled,
          ...(useCustom && customOrig && customProposed
            ? {
                customOriginalSnippet: customOrig,
                customProposedSnippet: customProposed,
                customExplanation: customNote,
              }
            : {}),
        }),
      });
      setNotice({ kind: 'ok', text: 'Remediation patch & unified diff generated.' });
      await loadWorkspace(activeProject?.id);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Remediation generation failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleDecideRemediation = async (
    remediationId: string,
    decision: 'approve_and_apply' | 'approve' | 'reject'
  ) => {
    setBusy(remediationId);
    setNotice(null);
    try {
      await apiFetch('/api/sse', {
        method: 'POST',
        body: JSON.stringify({ action: 'decide_remediation', remediationId, decision }),
      });
      setNotice({
        kind: 'ok',
        text:
          decision === 'approve_and_apply'
            ? 'Human approval recorded and patch applied into isolated new working snapshot.'
            : `Remediation decision (${decision}) recorded.`,
      });
      await loadWorkspace(activeProject?.id);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Remediation approval failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleRunTests = async (findingId?: string, remediationId?: string) => {
    if (!activeProject) return;
    setBusy('test');
    setNotice(null);
    try {
      const res = await apiFetch<{ testRun: SseTestRunRecord }>('/api/sse', {
        method: 'POST',
        body: JSON.stringify({
          action: 'run_tests',
          projectId: activeProject.id,
          findingId: findingId || null,
          remediationId: remediationId || null,
          testTypes: ['syntax_validation', 'dependency_sanity', 'security_retest'],
        }),
      });
      setNotice({
        kind: res.testRun.overall_status === 'FAIL' ? 'err' : 'ok',
        text: `Isolated Verification Run completed: ${res.testRun.overall_status}`,
      });
      await loadWorkspace(activeProject.id);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Verification test failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleRollback = async (targetVersionId: string) => {
    if (!activeProject) return;
    setBusy('rollback');
    setNotice(null);
    try {
      await apiFetch('/api/sse', {
        method: 'POST',
        body: JSON.stringify({
          action: 'rollback_version',
          projectId: activeProject.id,
          targetVersionId,
        }),
      });
      setNotice({ kind: 'ok', text: 'Rolled back workspace to selected version snapshot.' });
      await loadWorkspace(activeProject.id);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Rollback failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleCompareDiff = async () => {
    if (!activeProject || !baseDiffVer || !targetDiffVer) return;
    setBusy('diff');
    try {
      const res = await apiFetch<typeof diffResult>('/api/sse', {
        method: 'POST',
        body: JSON.stringify({
          action: 'diff_versions',
          projectId: activeProject.id,
          baseVersionId: baseDiffVer,
          targetVersionId: targetDiffVer,
        }),
      });
      setDiffResult(res);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Diff comparison failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleGenerateReport = async (reportType: 'technical' | 'executive') => {
    if (!activeProject) return;
    setBusy(`rpt_${reportType}`);
    setNotice(null);
    try {
      await apiFetch('/api/sse', {
        method: 'POST',
        body: JSON.stringify({ action: 'generate_report', projectId: activeProject.id, reportType }),
      });
      setNotice({ kind: 'ok', text: `Generated ${reportType} assessment report with SHA-256 integrity hash.` });
      await loadWorkspace(activeProject.id);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Report generation failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleHandoff = async (findingId: string, target: 'awm_findings' | 'soc_event') => {
    setBusy(findingId);
    try {
      await apiFetch('/api/sse', {
        method: 'POST',
        body: JSON.stringify({ action: 'handoff_finding', findingId, target }),
      });
      setNotice({
        kind: 'ok',
        text: target === 'awm_findings' ? 'Promoted to AWM Central Findings.' : 'Forwarded telemetry event to AWM SOC.',
      });
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Cross-division handoff failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleTriage = async (findingId: string, lifecycleStatus: SseFindingLifecycle) => {
    setBusy(findingId);
    try {
      await apiFetch('/api/sse', {
        method: 'POST',
        body: JSON.stringify({ action: 'update_finding_status', findingId, lifecycleStatus }),
      });
      await loadWorkspace(activeProject?.id);
    } catch (err) {
      setNotice({ kind: 'err', text: err instanceof Error ? err.message : 'Status update failed' });
    } finally {
      setBusy(null);
    }
  };

  const handleDownloadSnapshotZip = async (versionId?: string) => {
    if (!activeProject) return;
    const token = getAuthToken();
    const q = versionId ? `&versionId=${encodeURIComponent(versionId)}` : '';
    const res = await fetch(`/api/sse/${activeProject.id}?download=zip${q}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      setNotice({ kind: 'err', text: 'Failed to export snapshot ZIP.' });
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeProject.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-snapshot.zip`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const findings = bundle?.findings || [];
  const securityFindings = findings.filter((f) => !['bug', 'performance', 'quality', 'architecture'].includes(f.domain));
  const bugFindings = findings.filter((f) => f.domain === 'bug');
  const perfFindings = findings.filter((f) => f.domain === 'performance');
  const qualityFindings = findings.filter((f) => f.domain === 'quality');
  const archFindings = findings.filter((f) => f.domain === 'architecture');
  const selectedFinding = findings.find((f) => f.id === selectedFindingId) || findings[0] || null;

  const renderFindingRows = (items: SseFindingRecord[], emptyMsg: string) => {
    if (items.length === 0) {
      return <div className="p-6 text-xs text-slate-400 bg-[#070b14] border border-slate-800 rounded-lg">{emptyMsg}</div>;
    }
    return (
      <div className="space-y-2.5">
        {items.map((f) => (
          <div key={f.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-white">
                <span className={`font-mono mr-2 ${SEVERITY_TEXT[f.severity] || 'text-slate-300'}`}>{f.severity}</span>
                {f.title}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                {f.domain} · {f.confidence} ·{' '}
                <span className={OUTCOME_TEXT[f.lifecycle_status] || 'text-sky-400'}>{f.lifecycle_status}</span>
              </div>
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              {f.file_path}:{f.line_number} · Source: {f.source_type} ({f.source_id})
              {f.cwe_id ? ` · ${f.cwe_id}` : ''}
            </div>
            <p className="text-xs text-slate-300">{f.root_cause}</p>
            {f.evidence && (
              <pre className="p-2.5 bg-[#0c1322] border border-slate-800/80 rounded text-[11px] font-mono text-slate-300 overflow-x-auto">
                {f.evidence}
              </pre>
            )}
            <div className="text-[11px] text-emerald-300/90">Remediation: {f.recommended_remediation}</div>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                onClick={() => {
                  setSelectedFindingId(f.id);
                  void handleProposeRemediation(f.id);
                  setTab('remediation');
                }}
                disabled={busy !== null}
                className="px-2.5 py-1 bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-medium rounded"
              >
                Propose Fix
              </button>
              <button
                onClick={() => void handleRunTests(f.id)}
                disabled={busy !== null}
                className="px-2.5 py-1 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] rounded"
              >
                Isolated Retest
              </button>
              <button
                onClick={() => void handleTriage(f.id, 'TRIAGED')}
                disabled={busy !== null}
                className="px-2.5 py-1 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] rounded"
              >
                Mark Triaged
              </button>
              <button
                onClick={() => void handleTriage(f.id, 'FALSE_POSITIVE')}
                disabled={busy !== null}
                className="px-2.5 py-1 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-400 text-[11px] rounded"
              >
                False Positive
              </button>
              <button
                onClick={() => void handleHandoff(f.id, 'awm_findings')}
                disabled={busy !== null}
                className="px-2.5 py-1 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-sky-300 text-[11px] rounded"
              >
                Send to Findings
              </button>
              <button
                onClick={() => void handleHandoff(f.id, 'soc_event')}
                disabled={busy !== null}
                className="px-2.5 py-1 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-amber-300 text-[11px] rounded"
              >
                Send to SOC
              </button>
            </div>
          </div>
        ))}
      </div>
    );
  };

  if (loading) {
    return (
      <div className="bg-[#0c1322] border border-slate-800 rounded-xl p-6 text-xs text-slate-300 font-mono">
        Loading AWM Software Security Engineering division...
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Division Header */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-white">AWM Software Security Engineering</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Full-Stack Software Assessment · Native Deterministic Engines · 14 AI Engineering Agents · Isolated Remediation &amp; Verification
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {bundle && bundle.projects.length > 0 && (
            <select
              aria-label="Active Software Project"
              value={selectedProjectId}
              onChange={(e) => {
                setSelectedProjectId(e.target.value);
                void loadWorkspace(e.target.value);
              }}
              className="px-3 py-1.5 text-xs bg-[#070b14] border border-slate-700 rounded-lg text-slate-100 max-w-[240px]"
            >
              {bundle.projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.source_type})
                </option>
              ))}
            </select>
          )}
          <button
            onClick={() => setTab('upload')}
            className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg flex items-center gap-1.5"
          >
            <Upload className="w-3.5 h-3.5" /> New Project
          </button>
          {activeProject && (
            <button
              onClick={() => void handleRunAssessment()}
              disabled={busy !== null}
              className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-100 text-xs font-medium rounded-lg flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5 text-emerald-400" />
              {busy === 'assess' ? 'Assessing...' : 'Run Assessment'}
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center justify-between ${
            notice.kind === 'ok'
              ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/30 border-rose-500/40 text-rose-300'
          }`}
        >
          <span>{notice.text}</span>
          <button onClick={() => setNotice(null)} className="text-[11px] font-mono opacity-80 hover:opacity-100">
            Dismiss
          </button>
        </div>
      )}

      {/* Main Split Layout: 22-Workspace Navigation + Active Workspace Canvas */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <aside className="lg:col-span-3 bg-[#0c1322] border border-slate-800/80 rounded-xl p-3 space-y-3 h-fit">
          {['Workspace', 'Onboarding', 'Analysis', 'Diagnostics', 'Engineering', 'Verification', 'Governance'].map(
            (grp) => (
              <div key={grp} className="space-y-1">
                <div className="px-2 text-[11px] font-medium text-slate-500">{grp}</div>
                {WORKSPACE_TABS.filter((t) => t.group === grp).map((item) => {
                  const Icon = item.icon;
                  const active = tab === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => setTab(item.id)}
                      className={`w-full flex items-center gap-2 px-2.5 py-1.5 text-xs rounded-lg transition-colors text-left ${
                        active
                          ? 'bg-sky-600/20 text-sky-300 border border-sky-500/30 font-medium'
                          : 'text-slate-400 hover:text-slate-100 hover:bg-[#111a2e] border border-transparent'
                      }`}
                    >
                      <Icon className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            )
          )}
        </aside>

        <section className="lg:col-span-9 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-4 min-w-0">
          {tab === 'overview' && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg">
                  <div className="text-[11px] text-slate-400">Projects Onboarded</div>
                  <div className="text-xl font-semibold text-white tabular-nums mt-1">{bundle?.projects.length || 0}</div>
                </div>
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg">
                  <div className="text-[11px] text-slate-400">Active Findings</div>
                  <div className="text-xl font-semibold text-rose-400 tabular-nums mt-1">{findings.length}</div>
                </div>
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg">
                  <div className="text-[11px] text-slate-400">Verified Fixes</div>
                  <div className="text-xl font-semibold text-emerald-400 tabular-nums mt-1">
                    {findings.filter((f) => f.lifecycle_status === 'VERIFIED').length}
                  </div>
                </div>
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg">
                  <div className="text-[11px] text-slate-400">Engine Coverage</div>
                  <div className="text-xl font-semibold text-sky-400 tabular-nums mt-1">
                    {parsedCoverage.coveragePct ?? 0}%
                  </div>
                </div>
              </div>

              {activeProject ? (
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">{activeProject.name}</span>
                    <span className="font-mono text-slate-400">
                      Mode: {activeProject.operating_mode} · Versions: {bundle?.versions.length || 0}
                    </span>
                  </div>
                  <p className="text-slate-400">{activeProject.description || 'Authorized software project workspace.'}</p>
                  <div className="text-[11px] font-mono text-slate-400">
                    Immutable Original: {activeProject.original_version_id} · Active Working Snapshot: {activeProject.active_version_id}
                  </div>
                  {latestJob && (
                    <div className="text-[11px] font-mono text-slate-300 pt-1">
                      Latest Job ({latestJob.id}): {latestJob.status} · AI Engine:{' '}
                      <span className={OUTCOME_TEXT[latestJob.ai_status.toUpperCase()] || 'text-slate-300'}>
                        {latestJob.ai_status.toUpperCase()}
                      </span>
                    </div>
                  )}
                </div>
              ) : (
                <div className="p-6 bg-[#070b14] border border-slate-800 rounded-lg text-xs text-slate-400 space-y-3">
                  <div>No software project onboarded yet inside your tenant scope.</div>
                  <button
                    onClick={() => setTab('upload')}
                    className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium"
                  >
                    Upload Source Archive or Files
                  </button>
                </div>
              )}
            </div>
          )}

          {tab === 'projects' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-white">Managed Software Projects ({bundle?.projects.length || 0})</h2>
              <div className="space-y-2">
                {(bundle?.projects || []).map((p) => (
                  <div key={p.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div>
                      <div className="font-semibold text-white">{p.name}</div>
                      <div className="font-mono text-[11px] text-slate-400">
                        {p.id} · {p.source_type} · {p.operating_mode} · Created by {p.created_by}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => void loadWorkspace(p.id)}
                        className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded text-[11px]"
                      >
                        Open Workspace
                      </button>
                      <button
                        onClick={() => {
                          setSelectedProjectId(p.id);
                          void handleDownloadSnapshotZip(p.active_version_id || undefined);
                        }}
                        className="px-3 py-1.5 bg-[#111a2e] border border-slate-700 text-slate-200 rounded text-[11px] flex items-center gap-1"
                      >
                        <Download className="w-3 h-3" /> Export ZIP
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'upload' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">Secure Software Project Ingestion</h2>
              <p className="text-slate-400">
                Enforces ZIP Slip traversal blocking, symlink rejection, 20MB decompression cap, immutable v1 original preservation, and zero automatic script execution.
              </p>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Project Name</label>
                  <input
                    value={projName}
                    onChange={(e) => setProjName(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Operating Mode</label>
                  <select
                    value={uploadMode}
                    onChange={(e) => setUploadMode(e.target.value as SseOperatingMode)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-100"
                  >
                    <option value="hybrid_ai_native">Hybrid AI + Native Engines (Recommended)</option>
                    <option value="autonomous_ai">Autonomous AI-Assisted</option>
                    <option value="human_supervised_ai">Human-Supervised AI</option>
                    <option value="human_manual">Human Manual / Native Engines Only</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Project Description / Scope</label>
                <input
                  value={projDesc}
                  onChange={(e) => setProjDesc(e.target.value)}
                  className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-100"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-3">
                  <div className="font-semibold text-white flex items-center gap-1.5">
                    <Archive className="w-4 h-4 text-sky-400" /> Upload ZIP Archive
                  </div>
                  <input
                    type="file"
                    accept=".zip"
                    onChange={(e) => setZipFile(e.target.files?.[0] || null)}
                    className="block w-full text-slate-300"
                  />
                  <button
                    onClick={() => void handleUploadZip()}
                    disabled={busy !== null}
                    className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium"
                  >
                    {busy === 'zip' ? 'Extracting & Verifying...' : 'Upload & Analyze ZIP'}
                  </button>
                </div>

                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-3">
                  <div className="font-semibold text-white flex items-center gap-1.5">
                    <FileCode2 className="w-4 h-4 text-emerald-400" /> Multi-File / Local Directory Picker
                  </div>
                  <input
                    type="file"
                    multiple
                    onChange={(e) => void handleLocalFilePicker(e.target.files)}
                    className="block w-full text-slate-300"
                  />
                  <div className="text-[11px] font-mono text-slate-400">
                    {multiFiles.length > 0 ? `${multiFiles.length} local files staged` : 'Or edit single source file below'}
                  </div>
                  <button
                    onClick={() => void handleUploadFiles()}
                    disabled={busy !== null}
                    className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg font-medium"
                  >
                    {busy === 'files' ? 'Ingesting...' : 'Create Project from Files'}
                  </button>
                </div>
              </div>

              {multiFiles.length === 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <label className="text-slate-400">Inline Source File Path</label>
                    <input
                      value={inlineFilename}
                      onChange={(e) => setInlineFilename(e.target.value)}
                      className="px-2.5 py-1 font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200 w-72"
                    />
                  </div>
                  <textarea
                    rows={8}
                    value={inlineContent}
                    onChange={(e) => setInlineContent(e.target.value)}
                    className="w-full p-3 font-mono text-[11px] bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  />
                </div>
              )}
            </div>
          )}

          {tab === 'repository' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">Authorized Git Repository Connection (HTTPS)</h2>
              <p className="text-slate-400">
                Validates HTTPS URLs against SSRF rules, confirms explicit authorization, and fetches a read-only snapshot without running repository hooks or scripts.
              </p>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Project Label</label>
                  <input
                    value={gitName}
                    onChange={(e) => setGitName(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">HTTPS Repository URL</label>
                  <input
                    value={gitUrl}
                    onChange={(e) => setGitUrl(e.target.value)}
                    className="w-full px-3 py-2 font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Branch</label>
                  <input
                    value={gitBranch}
                    onChange={(e) => setGitBranch(e.target.value)}
                    className="w-full px-3 py-2 font-mono bg-[#070b14] border border-slate-800 rounded-lg text-slate-100"
                  />
                </div>
              </div>
              <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={gitConfirmed}
                  onChange={(e) => setGitConfirmed(e.target.checked)}
                />
                <span>I confirm legal ownership or written authorization to ingest and assess this source repository.</span>
              </label>
              <button
                onClick={() => void handleGitConnect()}
                disabled={busy !== null}
                className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium"
              >
                {busy === 'git' ? 'Connecting...' : 'Connect & Pull Repository Snapshot'}
              </button>
            </div>
          )}

          {tab === 'discovery' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">Automatic Technology &amp; Architecture Discovery</h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {(bundle?.technologies || []).map((t) => (
                  <div key={t.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">{t.name}</span>
                      <span className="font-mono text-[11px] text-sky-400">{t.category}</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-1">
                      Confidence: {t.confidence} · Files: {JSON.parse(t.evidence_files_json || '[]').join(', ')}
                    </div>
                  </div>
                ))}
                {(bundle?.technologies || []).length === 0 && (
                  <div className="text-slate-400">Select or onboard a project to inspect discovered technologies.</div>
                )}
              </div>
            </div>
          )}

          {tab === 'assessment' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">Full-Stack Assessment &amp; Operating Modes</h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
                <div>
                  <label className="block text-slate-400 mb-1">Operating Mode</label>
                  <select
                    value={assessMode}
                    onChange={(e) => setAssessMode(e.target.value as SseOperatingMode)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-100"
                  >
                    <option value="hybrid_ai_native">Hybrid AI + Native Engines</option>
                    <option value="autonomous_ai">Autonomous AI-Assisted</option>
                    <option value="human_supervised_ai">Human-Supervised AI</option>
                    <option value="human_manual">Human Manual (Native Only)</option>
                  </select>
                </div>
                <label className="flex items-center gap-2 py-2 text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={aiEnabled}
                    onChange={(e) => setAiEnabled(e.target.checked)}
                    disabled={assessMode === 'human_manual'}
                  />
                  <span>Enable AI Engineering Intelligence (14 Agents)</span>
                </label>
                <button
                  onClick={() => void handleRunAssessment()}
                  disabled={!activeProject || busy !== null}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium flex items-center justify-center gap-1.5"
                >
                  <Play className="w-3.5 h-3.5" /> {busy === 'assess' ? 'Running Assessment...' : 'Execute Full-Stack Assessment'}
                </button>
              </div>

              {(bundle?.jobs || []).length > 0 && (
                <div className="space-y-2 pt-2">
                  <div className="font-semibold text-white">Assessment Execution History</div>
                  {bundle?.jobs.map((j) => (
                    <div key={j.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="text-slate-200">{j.id} · {j.operating_mode}</span>
                      <span className="text-slate-400">
                        Status: <span className="text-sky-400">{j.status}</span> · AI: {j.ai_status}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'native_engines' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">Native Deterministic Software Engine Results (Zero AI Dependency)</h2>
              <div className="space-y-2">
                {(parsedCoverage.executedAnalyzers || []).map((eng) => (
                  <div key={eng.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-white">{eng.name}</div>
                      <div className="text-[11px] text-slate-400">{eng.note}</div>
                    </div>
                    <div className="font-mono text-[11px] text-slate-300">
                      {eng.kind} · <span className="text-emerald-400">{eng.status.toUpperCase()}</span> · {eng.findingsCount} findings
                    </div>
                  </div>
                ))}
              </div>
              {renderFindingRows(
                findings.filter((f) => f.source_type === 'native_engine' || f.source_type === 'correlated'),
                'No native engine findings recorded yet. Run an assessment first.'
              )}
            </div>
          )}

          {tab === 'ai_analysis' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">AWM AI Software Engineering Intelligence</h2>
              <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-1">
                <div className="font-mono text-slate-300">
                  AI Provider Status:{' '}
                  <span className={OUTCOME_TEXT[(latestJob?.ai_status || 'UNAVAILABLE').toUpperCase()] || 'text-amber-400'}>
                    {(latestJob?.ai_status || 'unavailable').toUpperCase()}
                  </span>{' '}
                  {latestJob?.ai_provider_used ? `(${latestJob.ai_provider_used})` : ''}
                </div>
                <p className="text-slate-400">
                  When external Gemini AI is unavailable or disabled, AWM honestly marks AI analysis UNAVAILABLE/SKIPPED without fabricating outputs, while all deterministic native analyzers remain 100% operational.
                </p>
              </div>
              {renderFindingRows(
                findings.filter((f) => f.source_type === 'ai_agent'),
                'No live AI-generated hypotheses recorded on the active job.'
              )}
            </div>
          )}

          {tab === 'ai_agents' && (
            <div className="space-y-3 text-xs">
              <h2 className="text-sm font-semibold text-white">14 Specialized AI Software Engineering Agents</h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {(bundle?.agentsCatalog || []).map((agent) => {
                  const exec = bundle?.agentExecutions.find((e) => e.agent_id === agent.id);
                  const statusLabel = (exec?.status || 'NOT_RUN').toUpperCase();
                  return (
                    <div key={agent.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-white">
                          {agent.order}. {agent.name}
                        </span>
                        <span className={`font-mono text-[11px] ${OUTCOME_TEXT[statusLabel] || 'text-slate-400'}`}>
                          {statusLabel}
                        </span>
                      </div>
                      <p className="text-slate-400 text-[11px]">{agent.responsibility}</p>
                      <div className="text-[11px] font-mono text-slate-500">
                        Guardrail: {agent.permissionBoundary}
                      </div>
                      {exec && (
                        <div className="text-[11px] text-slate-300 pt-1 border-t border-slate-800/70">
                          {(() => {
                            try {
                              const out = JSON.parse(exec.output_json) as { summary?: string };
                              return out.summary || exec.error_message || '';
                            } catch {
                              return exec.error_message || '';
                            }
                          })()}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {tab === 'security_findings' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-white">Full-Stack Security Findings ({securityFindings.length})</h2>
              {renderFindingRows(securityFindings, 'No security vulnerabilities recorded for active project snapshot.')}
            </div>
          )}

          {tab === 'bugs' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-white">Software Bug &amp; Reliability Analysis ({bugFindings.length})</h2>
              {renderFindingRows(bugFindings, 'No AST/structural software bugs detected in active snapshot.')}
            </div>
          )}

          {tab === 'performance' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-white">Performance Engineering Analysis ({perfFindings.length})</h2>
              {renderFindingRows(perfFindings, 'No N+1, sync blocking I/O, or O(n²) performance bottlenecks detected.')}
            </div>
          )}

          {tab === 'quality' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-white">Code Quality &amp; Maintainability ({qualityFindings.length})</h2>
              {renderFindingRows(qualityFindings, 'No excessive module complexity or duplication hotspots detected.')}
            </div>
          )}

          {tab === 'architecture' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-white">Architecture &amp; Coupling Review ({archFindings.length})</h2>
              {renderFindingRows(archFindings, 'No circular imports or client/server layer boundary violations detected.')}
            </div>
          )}

          {tab === 'remediation' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">Remediation Studio (Human-Approved Isolated Patching)</h2>
              {selectedFinding && (
                <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">Target: {selectedFinding.title}</span>
                    <button
                      onClick={() => void handleProposeRemediation(selectedFinding.id)}
                      disabled={busy !== null}
                      className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded font-medium"
                    >
                      Auto-Generate Safe Patch
                    </button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    <textarea
                      rows={3}
                      value={customOrig}
                      onChange={(e) => setCustomOrig(e.target.value)}
                      placeholder="Optional manual original snippet to replace..."
                      className="p-2.5 font-mono text-[11px] bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                    />
                    <textarea
                      rows={3}
                      value={customProposed}
                      onChange={(e) => setCustomProposed(e.target.value)}
                      placeholder="Optional manual patched replacement snippet..."
                      className="p-2.5 font-mono text-[11px] bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                    />
                  </div>
                  <div className="flex gap-2">
                    <input
                      value={customNote}
                      onChange={(e) => setCustomNote(e.target.value)}
                      placeholder="Engineering justification / change note"
                      className="flex-1 px-3 py-1.5 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                    />
                    <button
                      onClick={() => void handleProposeRemediation(selectedFinding.id, true)}
                      disabled={!customOrig || !customProposed || busy !== null}
                      className="px-3 py-1.5 bg-[#111a2e] border border-slate-700 text-slate-200 rounded disabled:opacity-40"
                    >
                      Submit Manual Patch Proposal
                    </button>
                  </div>
                </div>
              )}

              <div className="space-y-3">
                {(bundle?.remediations || []).map((rem) => (
                  <div key={rem.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-white">
                        {rem.target_file} · {rem.proposal_type}
                      </span>
                      <span className="font-mono text-[11px] text-sky-400">
                        Approval: {rem.approval_status.toUpperCase()} · Risk: {rem.regression_risk}
                      </span>
                    </div>
                    <p className="text-slate-300">{rem.explanation}</p>
                    <pre className="p-3 bg-[#0c1322] border border-slate-800 rounded font-mono text-[11px] text-slate-200 overflow-x-auto">
                      {rem.unified_diff}
                    </pre>
                    <div className="flex flex-wrap items-center gap-2">
                      {rem.approval_status === 'pending' && (
                        <>
                          <button
                            onClick={() => void handleDecideRemediation(rem.id, 'approve_and_apply')}
                            disabled={busy !== null}
                            className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded font-medium flex items-center gap-1"
                          >
                            <CheckCircle2 className="w-3.5 h-3.5" /> Approve &amp; Apply to Working Copy
                          </button>
                          <button
                            onClick={() => void handleDecideRemediation(rem.id, 'reject')}
                            disabled={busy !== null}
                            className="px-3 py-1.5 bg-rose-950/60 border border-rose-500/40 text-rose-300 rounded"
                          >
                            Reject
                          </button>
                        </>
                      )}
                      {rem.approval_status === 'applied' && (
                        <button
                          onClick={() => void handleRunTests(rem.finding_id, rem.id)}
                          disabled={busy !== null}
                          className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded font-medium"
                        >
                          Verify Patched Version in Isolated Sandbox
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'code_review' && (
            <div className="space-y-3 text-xs">
              <h2 className="text-sm font-semibold text-white">Source Code &amp; Peer Review Inspector</h2>
              {(bundle?.activeFiles || []).length > 0 ? (
                <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                  <div className="md:col-span-4 space-y-1 max-h-96 overflow-y-auto">
                    {bundle?.activeFiles.map((f, idx) => (
                      <button
                        key={f.path}
                        onClick={() => setSelectedFileIndex(idx)}
                        className={`w-full text-left px-2.5 py-1.5 rounded font-mono text-[11px] truncate ${
                          selectedFileIndex === idx
                            ? 'bg-sky-600/20 text-sky-300 border border-sky-500/30'
                            : 'bg-[#070b14] text-slate-300 border border-slate-800/80'
                        }`}
                      >
                        {f.path}
                      </button>
                    ))}
                  </div>
                  <div className="md:col-span-8">
                    {bundle?.activeFiles[selectedFileIndex] && (
                      <pre className="p-3 bg-[#070b14] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-200 max-h-96 overflow-auto">
                        {bundle.activeFiles[selectedFileIndex].preview}
                      </pre>
                    )}
                  </div>
                </div>
              ) : (
                <div className="text-slate-400">No source files available in active project.</div>
              )}
            </div>
          )}

          {tab === 'diff_viewer' && (
            <div className="space-y-3 text-xs">
              <h2 className="text-sm font-semibold text-white">Before / After Version Diff Viewer</h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
                <div>
                  <label className="block text-slate-400 mb-1">Base Snapshot</label>
                  <select
                    value={baseDiffVer}
                    onChange={(e) => setBaseDiffVer(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    {(bundle?.versions || []).map((v) => (
                      <option key={v.id} value={v.id}>
                        v{v.version_number} · {v.version_kind}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Target Snapshot</label>
                  <select
                    value={targetDiffVer}
                    onChange={(e) => setTargetDiffVer(e.target.value)}
                    className="w-full px-3 py-2 bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                  >
                    {(bundle?.versions || []).map((v) => (
                      <option key={v.id} value={v.id}>
                        v{v.version_number} · {v.version_kind}
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  onClick={() => void handleCompareDiff()}
                  disabled={busy !== null}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium"
                >
                  Compute Version Diff
                </button>
              </div>

              {diffResult && (
                <div className="space-y-2">
                  <div className="font-mono text-slate-300">Changed files: {diffResult.changedFilesCount}</div>
                  {diffResult.fileDiffs.map((d) => (
                    <div key={d.path} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg space-y-1.5">
                      <div className="font-mono text-sky-400">
                        {d.path} ({d.changeType})
                      </div>
                      <pre className="p-2.5 bg-[#0c1322] rounded font-mono text-[11px] text-slate-200 overflow-x-auto">
                        {d.unifiedDiff}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'versions' && (
            <div className="space-y-3 text-xs">
              <h2 className="text-sm font-semibold text-white">Immutable Original &amp; Working Version History</h2>
              <div className="space-y-2">
                {(bundle?.versions || []).map((v) => (
                  <div key={v.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-white">
                        {v.label} {v.id === activeProject?.active_version_id ? '(ACTIVE)' : ''}
                      </div>
                      <div className="font-mono text-[11px] text-slate-400">
                        {v.version_kind} · {v.file_count} files · SHA-256 {v.sha256_tree_hash.slice(0, 14)}... · Verification:{' '}
                        <span className={OUTCOME_TEXT[v.verification_status] || 'text-slate-400'}>
                          {v.verification_status}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{v.change_reason}</div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => void handleDownloadSnapshotZip(v.id)}
                        className="px-2.5 py-1.5 bg-[#111a2e] border border-slate-700 text-slate-200 rounded text-[11px] flex items-center gap-1"
                      >
                        <Download className="w-3 h-3" /> ZIP
                      </button>
                      {v.id !== activeProject?.active_version_id && (
                        <button
                          onClick={() => void handleRollback(v.id)}
                          disabled={busy !== null}
                          className="px-2.5 py-1.5 bg-amber-950/50 border border-amber-500/40 text-amber-300 rounded text-[11px] flex items-center gap-1"
                        >
                          <RotateCcw className="w-3 h-3" /> Rollback to v{v.version_number}
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {(tab === 'testing' || tab === 'verification') && (
            <div className="space-y-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-white">
                  {tab === 'testing' ? 'Isolated Testing Sandbox' : 'Evidence-Gated Verification Center'}
                </h2>
                <button
                  onClick={() => void handleRunTests()}
                  disabled={!activeProject || busy !== null}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium"
                >
                  {busy === 'test' ? 'Executing...' : 'Run Isolated Verification Suite'}
                </button>
              </div>
              <div className="space-y-2.5">
                {(bundle?.testRuns || []).map((tr) => {
                  const checks = (() => {
                    try {
                      return JSON.parse(tr.checks_json) as SseTestCheckResult[];
                    } catch {
                      return [];
                    }
                  })();
                  return (
                    <div key={tr.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2">
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="text-white">
                          Run {tr.id} · Version {tr.version_id}
                        </span>
                        <span className={OUTCOME_TEXT[tr.overall_status] || 'text-slate-300'}>{tr.overall_status}</span>
                      </div>
                      <div className="text-[11px] text-slate-400">{tr.isolated_workdir_note}</div>
                      <div className="space-y-1">
                        {checks.map((c, idx) => (
                          <div key={idx} className="p-2 bg-[#0c1322] rounded flex flex-wrap items-center justify-between gap-2">
                            <span className="text-slate-200">{c.name}</span>
                            <span className={`font-mono ${OUTCOME_TEXT[c.status] || 'text-slate-400'}`}>{c.status}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
                {(bundle?.testRuns || []).length === 0 && (
                  <div className="text-slate-400">No isolated verification runs recorded yet.</div>
                )}
              </div>
            </div>
          )}

          {tab === 'reports' && (
            <div className="space-y-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-white">Technical &amp; Executive Engineering Reports</h2>
                <div className="flex gap-2">
                  <button
                    onClick={() => void handleGenerateReport('technical')}
                    disabled={!activeProject || busy !== null}
                    className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded-lg font-medium"
                  >
                    Generate Technical Report
                  </button>
                  <button
                    onClick={() => void handleGenerateReport('executive')}
                    disabled={!activeProject || busy !== null}
                    className="px-3 py-1.5 bg-[#111a2e] border border-slate-700 text-slate-200 rounded-lg font-medium"
                  >
                    Generate Executive Summary
                  </button>
                </div>
              </div>
              <div className="space-y-3">
                {(bundle?.reports || []).map((r) => (
                  <div key={r.id} className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-white">{r.title}</span>
                      <span className="font-mono text-[11px] text-emerald-400">
                        Coverage {r.coverage_pct}% · SHA-256 {r.integrity_sha256.slice(0, 14)}...
                      </span>
                    </div>
                    <pre className="p-3 bg-[#0c1322] border border-slate-800 rounded font-mono text-[11px] text-slate-300 max-h-72 overflow-auto whitespace-pre-wrap">
                      {r.markdown_content}
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'settings' && (
            <div className="space-y-4 text-xs">
              <h2 className="text-sm font-semibold text-white">Division Governance, Tenant Scope &amp; Permissions</h2>
              <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-2 font-mono text-[11px] text-slate-300">
                <div>Operator: {currentUser.email}</div>
                <div>Organization Scope: {currentUser.organization_id || 'org-default-enterprise'}</div>
                <div>Department Scope: {currentUser.department_id || 'All authorized tenant scopes'}</div>
                <div>Granular Role: {currentUser.granular_role || currentUser.role}</div>
                <div>Human Approval Gate: Active for auth, database, dependency, infrastructure, and non-autonomous patches</div>
              </div>
              <div className="p-4 bg-[#070b14] border border-slate-800 rounded-lg space-y-1 text-slate-400">
                <div className="text-white font-semibold flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-sky-400" /> Engineering Safety Guarantees
                </div>
                <div>1. Uploaded source archives never execute install scripts, postinstall hooks, or arbitrary shell payloads.</div>
                <div>2. Version 1 original upload remains strictly immutable; rollbacks restore cleanly across snapshots.</div>
                <div>3. Cross-organization and cross-department isolation is enforced server-side on all endpoints.</div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
