'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Briefcase,
  CheckCircle2,
  ClipboardCheck,
  Download,
  FileCheck2,
  FilePlus2,
  FileText,
  GitFork,
  HardDriveUpload,
  History,
  Lock,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
  XCircle,
} from 'lucide-react';
import { apiFetch } from '../awm-api';
import type {
  EvidenceAccessLogRecord,
  InvestigationAuthorizationRecord,
  InvestigationCaseRecord,
  InvestigationEvidenceRecord,
  InvestigationFindingRecord,
  InvestigationNoteRecord,
  InvestigationReportRecord,
  InvestigationTimelineRecord,
  Severity,
  SyncEventRecord,
} from '@/lib/types';

interface CaseBundleResponse {
  case: InvestigationCaseRecord;
  authorizations: InvestigationAuthorizationRecord[];
  activeAuthorization: InvestigationAuthorizationRecord | null;
  evidence: InvestigationEvidenceRecord[];
  timelines: InvestigationTimelineRecord[];
  notes: InvestigationNoteRecord[];
  findings: InvestigationFindingRecord[];
  reports: InvestigationReportRecord[];
  entities: Array<{
    id: string;
    entity_type: string;
    entity_value: string;
    confidence_tier: string;
    source_engine: string;
  }>;
  relationships: Array<{
    id: string;
    source_entity_id: string;
    target_entity_id: string;
    relation_type: string;
    confidence_tier: string;
  }>;
  custodyLogs: EvidenceAccessLogRecord[];
  syncEvents: SyncEventRecord[];
}

export default function HumanInvestigationWorkspace({
  selectedCaseId: initialCaseId,
  onSelectCase,
  restrictedDefault = false,
}: {
  selectedCaseId?: string;
  onSelectCase?: (id: string) => void;
  restrictedDefault?: boolean;
}) {
  const [subTab, setSubTab] = useState<
    'authorizations' | 'evidence' | 'timeline_notes' | 'findings' | 'reports_sync'
  >('authorizations');
  const [cases, setCases] = useState<InvestigationCaseRecord[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState(initialCaseId || '');
  const [bundle, setBundle] = useState<CaseBundleResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create case state
  const [newCaseTitle, setNewCaseTitle] = useState('');
  const [newCasePurpose, setNewCasePurpose] = useState('');
  const [newCaseLegalRef, setNewCaseLegalRef] = useState('');

  // Workflow update state
  const [workflowStatus, setWorkflowStatus] = useState<InvestigationCaseRecord['status']>('active');
  const [supervisorInput, setSupervisorInput] = useState('');

  // Authorization form
  const [authPurpose, setAuthPurpose] = useState('');
  const [authLegalBasis, setAuthLegalBasis] = useState('');
  const [authRef, setAuthRef] = useState('');
  const [authOrg, setAuthOrg] = useState('');
  const [authDept, setAuthDept] = useState('');
  const [authInvestigator, setAuthInvestigator] = useState('');
  const [authScope, setAuthScope] = useState('');
  const [authSources, setAuthSources] = useState('case_evidence, telecom_cdr, geo_kml');
  const [authActivities, setAuthActivities] = useState(
    'evidence_collection, offline_analysis, report_export, offline_sync'
  );
  const [authExpiryDays, setAuthExpiryDays] = useState('30');
  const [authDecisionReason, setAuthDecisionReason] = useState('Reviewed authorization mandate and scope.');

  // Evidence form
  const [evidFilename, setEvidFilename] = useState('');
  const [evidSource, setEvidSource] = useState('manual_local_acquisition');
  const [evidParentId, setEvidParentId] = useState('');
  const [evidContent, setEvidContent] = useState('');
  const [transferRecipient, setTransferRecipient] = useState('');
  const [transferReason, setTransferReason] = useState('Supervisory forensic custody transfer');

  // Timeline / Notes / Entity form
  const [tlTitle, setTlTitle] = useState('');
  const [tlDesc, setTlDesc] = useState('');
  const [tlType, setTlType] = useState<InvestigationTimelineRecord['event_type']>('observation');
  const [tlTime, setTlTime] = useState(() => new Date().toISOString().slice(0, 16));
  const [noteTitle, setNoteTitle] = useState('');
  const [noteType, setNoteType] = useState<InvestigationNoteRecord['note_type']>('analyst_assessment');
  const [noteContent, setNoteContent] = useState('');
  const [entType, setEntType] = useState('suspect_identifier');
  const [entValue, setEntValue] = useState('');
  const [entTier, setEntTier] = useState<'sourced_fact' | 'inferred_relationship' | 'unverified_hypothesis'>('sourced_fact');
  const [entLinkTarget, setEntLinkTarget] = useState('');
  const [entRelation, setEntRelation] = useState('');

  // Finding form
  const [fndTitle, setFndTitle] = useState('');
  const [fndSeverity, setFndSeverity] = useState<Severity>('high');
  const [fndCategory, setFndCategory] = useState('forensic_correlation');
  const [fndTier, setFndTier] = useState<InvestigationFindingRecord['confidence_tier']>('confirmed_fact');
  const [fndSummary, setFndSummary] = useState('');
  const [fndRemediation, setFndRemediation] = useState('');

  // Manual Report & Offline Sync
  const [repTitle, setRepTitle] = useState('');
  const [repMethodology, setRepMethodology] = useState(
    'Human-led deterministic correlation of authenticated local evidence artifacts, custody records, and chronological timelines without mandatory AI assistance.'
  );
  const [repSources, setRepSources] = useState('Local SHA-256 verified case evidence, analyst notes, custody ledger');
  const [repLimitations, setRepLimitations] = useState(
    'Analysis restricted to local case artifacts and authorized organizational data sources.'
  );
  const [previewReport, setPreviewReport] = useState<string | null>(null);
  const [syncDeviceId, setSyncDeviceId] = useState('field-workstation-01');
  const [syncOfflineNoteTitle, setSyncOfflineNoteTitle] = useState('');
  const [syncOfflineNoteBody, setSyncOfflineNoteBody] = useState('');
  const [syncSummary, setSyncSummary] = useState<string | null>(null);

  const loadCasesAndBundle = useCallback(
    async (overrideCaseId?: string) => {
      try {
        const res = await apiFetch<{ cases: InvestigationCaseRecord[] }>('/api/investigation');
        const list = res.cases || [];
        setCases(list);
        const targetId = overrideCaseId || selectedCaseId || initialCaseId || list[0]?.id || '';
        if (targetId && targetId !== selectedCaseId) {
          setSelectedCaseId(targetId);
          onSelectCase?.(targetId);
        }
        if (targetId) {
          const b = await apiFetch<CaseBundleResponse>(
            `/api/investigation?caseId=${encodeURIComponent(targetId)}`
          );
          setBundle(b);
          setWorkflowStatus(b.case.status);
          setSupervisorInput(b.case.supervisor_email || '');
        } else {
          setBundle(null);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load human investigation workspace');
      }
    },
    [initialCaseId, onSelectCase, selectedCaseId]
  );

  useEffect(() => {
    let active = true;
    apiFetch<{ cases: InvestigationCaseRecord[] }>('/api/investigation')
      .then(async (res) => {
        if (!active) return;
        const list = res.cases || [];
        setCases(list);
        const targetId = initialCaseId || list[0]?.id || '';
        if (targetId) {
          setSelectedCaseId(targetId);
          const b = await apiFetch<CaseBundleResponse>(
            `/api/investigation?caseId=${encodeURIComponent(targetId)}`
          );
          if (!active) return;
          setBundle(b);
          setWorkflowStatus(b.case.status);
          setSupervisorInput(b.case.supervisor_email || '');
        }
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to load investigation cases');
        }
      });
    return () => {
      active = false;
    };
  }, [initialCaseId]);

  const handleCaseSwitch = async (nextId: string) => {
    setSelectedCaseId(nextId);
    onSelectCase?.(nextId);
    setError(null);
    await loadCasesAndBundle(nextId);
  };

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ case: InvestigationCaseRecord }>('/api/intelligence/cases', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create',
          title: newCaseTitle,
          purpose: newCasePurpose,
          legalAuthReference: newCaseLegalRef || undefined,
          restricted: restrictedDefault,
        }),
      });
      setNewCaseTitle('');
      setNewCasePurpose('');
      setNewCaseLegalRef('');
      setNotice(`Case ${res.case.case_number} created for Human Investigation Mode.`);
      await loadCasesAndBundle(res.case.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Case creation failed');
    } finally {
      setLoading(false);
    }
  };

  const postAction = async (payload: Record<string, unknown>, okMessage: string) => {
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/investigation', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setNotice(okMessage);
      await loadCasesAndBundle(selectedCaseId);
      return res;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Investigation action rejected');
      return null;
    } finally {
      setLoading(false);
    }
  };

  const handleLocalFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setEvidFilename(file.name);
    setEvidContent(text.slice(0, 450_000));
  };

  const handleDownloadOfflineBundle = async () => {
    if (!selectedCaseId) return;
    setError(null);
    try {
      const bundleJson = await apiFetch<Record<string, unknown>>(
        `/api/investigation/sync?caseId=${encodeURIComponent(selectedCaseId)}`
      );
      const blob = new Blob([JSON.stringify(bundleJson, null, 2)], {
        type: 'application/json;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `awm-offline-case-${bundle?.case.case_number || selectedCaseId}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setNotice(`Portable offline bundle exported (SHA-256 ${String(bundleJson.bundleSha256)}).`);
      await loadCasesAndBundle(selectedCaseId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bundle export failed');
    }
  };

  const handleSyncOfflineNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCaseId || !syncOfflineNoteTitle.trim()) return;
    setLoading(true);
    setError(null);
    setSyncSummary(null);
    try {
      const payload = {
        noteType: 'investigation_note',
        title: syncOfflineNoteTitle,
        content: syncOfflineNoteBody,
        confidenceTier: 'analyst_assessment',
      };
      const encoder = new TextEncoder();
      const digestBuf = await crypto.subtle.digest(
        'SHA-256',
        encoder.encode(JSON.stringify(payload))
      );
      const hashHex = Array.from(new Uint8Array(digestBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');

      const res = await apiFetch<{
        bundleId: string;
        serverReceiptTimestamp: string;
        accepted: number;
        duplicates: number;
        conflicts: number;
        rejectedRevoked: number;
      }>('/api/investigation/sync', {
        method: 'POST',
        body: JSON.stringify({
          bundleId: `bnd-ui-${Date.now()}`,
          deviceId: syncDeviceId,
          caseId: selectedCaseId,
          items: [
            {
              eventId: `evt-ui-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
              recordType: 'note',
              originalTimestamp: new Date().toISOString(),
              localTimestamp: new Date().toISOString(),
              provenance: `offline_workstation:${syncDeviceId}`,
              recordHash: hashHex,
              payload,
            },
          ],
        }),
      });
      setSyncOfflineNoteTitle('');
      setSyncOfflineNoteBody('');
      setSyncSummary(
        `Sync ${res.bundleId}: accepted=${res.accepted}, duplicates=${res.duplicates}, conflicts=${res.conflicts}, rejected_revoked=${res.rejectedRevoked} at ${res.serverReceiptTimestamp}`
      );
      await loadCasesAndBundle(selectedCaseId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Offline bundle sync rejected');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Offline-First Human Mode Guarantee Banner */}
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <WifiOff className="w-4 h-4 text-emerald-400" />
            <span>System A — Human Investigation &amp; Legal Accountability Mode (AI-Optional / Offline-First)</span>
          </div>
          <p className="text-xs text-slate-400">
            All case creation, authorization approvals, SHA-256 evidence custody, timelines, manual findings, and signed Markdown reports operate 100% deterministically without external AI APIs or internet access.
          </p>
        </div>
        <button
          onClick={() => loadCasesAndBundle(selectedCaseId)}
          className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 inline-flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Sync View</span>
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300 flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="p-3.5 rounded bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-300 flex items-start gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{notice}</span>
        </div>
      )}

      {/* Case Selector + Quick Case Creation */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="text-xs font-semibold text-white flex items-center gap-1.5">
              <Briefcase className="w-3.5 h-3.5 text-sky-400" />
              <span>Active Investigation Case</span>
            </label>
            {bundle?.activeAuthorization ? (
              <span className="px-2 py-0.5 rounded bg-emerald-950/50 border border-emerald-500/40 text-[11px] font-mono text-emerald-300">
                AUTH ACTIVE: {bundle.activeAuthorization.authorization_reference}
              </span>
            ) : bundle?.authorizations.length ? (
              <span className="px-2 py-0.5 rounded bg-rose-950/50 border border-rose-500/40 text-[11px] font-mono text-rose-300">
                AUTH GATE BLOCKED ({bundle.authorizations[0].approval_status.toUpperCase()})
              </span>
            ) : (
              <span className="px-2 py-0.5 rounded bg-amber-950/40 border border-amber-500/30 text-[11px] font-mono text-amber-300">
                NO FORMAL AUTH RECORD YET
              </span>
            )}
          </div>

          <select
            value={selectedCaseId}
            onChange={(e) => handleCaseSwitch(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded text-slate-200"
          >
            <option value="">Select or create an investigation case...</option>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>
                [{c.case_number}] {c.title} ({c.status} · {c.classification_label})
              </option>
            ))}
          </select>

          {bundle && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1 text-xs">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Case Status</label>
                <select
                  value={workflowStatus}
                  onChange={(e) =>
                    setWorkflowStatus(e.target.value as InvestigationCaseRecord['status'])
                  }
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                >
                  <option value="open">open</option>
                  <option value="active">active</option>
                  <option value="under_review">under_review</option>
                  <option value="approved">approved</option>
                  <option value="closed">closed</option>
                  <option value="archived">archived</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Supervisor Reviewer Email</label>
                <input
                  type="email"
                  value={supervisorInput}
                  onChange={(e) => setSupervisorInput(e.target.value)}
                  placeholder="supervisor@agency.gov"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div className="flex items-end">
                <button
                  type="button"
                  disabled={loading}
                  onClick={() =>
                    postAction(
                      {
                        action: 'update_case_workflow',
                        caseId: bundle.case.id,
                        status: workflowStatus,
                        supervisorEmail: supervisorInput || null,
                      },
                      'Case status and supervisor attribution updated.'
                    )
                  }
                  className="w-full py-1.5 px-3 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded text-sky-300 font-medium"
                >
                  Save Workflow
                </button>
              </div>
            </div>
          )}
        </div>

        <form
          onSubmit={handleCreateCase}
          className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-2.5 text-xs"
        >
          <div className="font-semibold text-white">New Human Investigation Case</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input
              type="text"
              required
              value={newCaseTitle}
              onChange={(e) => setNewCaseTitle(e.target.value)}
              placeholder="Case Title"
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
            <input
              type="text"
              required={restrictedDefault}
              value={newCaseLegalRef}
              onChange={(e) => setNewCaseLegalRef(e.target.value)}
              placeholder="Legal Auth Ref (Warrant / Mandate)"
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              required
              value={newCasePurpose}
              onChange={(e) => setNewCasePurpose(e.target.value)}
              placeholder="Authorized purpose and operational boundary"
              className="flex-1 px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-3.5 py-1.5 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded whitespace-nowrap"
            >
              Create Case
            </button>
          </div>
        </form>
      </div>

      {bundle && (
        <>
          {/* Sub-tab Switcher */}
          <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
            {[
              { id: 'authorizations', label: `Authorizations (${bundle.authorizations.length})`, icon: Scale },
              { id: 'evidence', label: `Evidence & Custody (${bundle.evidence.length})`, icon: Lock },
              {
                id: 'timeline_notes',
                label: `Timeline (${bundle.timelines.length}) & Notes (${bundle.notes.length})`,
                icon: History,
              },
              { id: 'findings', label: `Findings (${bundle.findings.length})`, icon: ClipboardCheck },
              { id: 'reports_sync', label: `Reports (${bundle.reports.length}) & Offline Sync`, icon: FileText },
            ].map((t) => {
              const Icon = t.icon;
              const active = subTab === t.id;
              return (
                <button
                  key={t.id}
                  onClick={() => setSubTab(t.id as typeof subTab)}
                  className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 border ${
                    active
                      ? 'bg-sky-600/20 text-sky-300 border-sky-500/40'
                      : 'bg-[#0c1322] text-slate-400 border-slate-800 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{t.label}</span>
                </button>
              );
            })}
          </div>

          {subTab === 'authorizations' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const startDate = new Date().toISOString();
                  const days = Math.max(1, Number(authExpiryDays) || 30);
                  const expiryDate = new Date(Date.now() + days * 86400_000).toISOString();
                  await postAction(
                    {
                      action: 'create_authorization',
                      caseId: bundle.case.id,
                      purpose: authPurpose,
                      legalBasis: authLegalBasis,
                      authorizationReference: authRef,
                      authorizedOrganization: authOrg || bundle.case.organization_id,
                      responsibleDepartment: authDept || bundle.case.department_id || '',
                      assignedInvestigator: authInvestigator || bundle.case.lead_investigator,
                      scope: authScope,
                      authorizedDataSources: authSources.split(',').map((s) => s.trim()).filter(Boolean),
                      permittedActivities: authActivities.split(',').map((s) => s.trim()).filter(Boolean),
                      startDate,
                      expiryDate,
                    },
                    'Investigation authorization request logged (pending supervisor approval).'
                  );
                  setAuthPurpose('');
                  setAuthLegalBasis('');
                  setAuthRef('');
                  setAuthScope('');
                }}
                className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3 text-xs"
              >
                <h3 className="text-sm font-semibold text-white">Request Formal Investigation Authorization</h3>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    required
                    value={authRef}
                    onChange={(e) => setAuthRef(e.target.value)}
                    placeholder="Warrant / Order Ref"
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="text"
                    required
                    value={authLegalBasis}
                    onChange={(e) => setAuthLegalBasis(e.target.value)}
                    placeholder="Legal Basis (Statute / Charter)"
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
                <input
                  type="text"
                  required
                  value={authPurpose}
                  onChange={(e) => setAuthPurpose(e.target.value)}
                  placeholder="Specific investigative purpose"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <input
                  type="text"
                  required
                  value={authScope}
                  onChange={(e) => setAuthScope(e.target.value)}
                  placeholder="Explicit target & collection scope boundaries"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={authOrg}
                    onChange={(e) => setAuthOrg(e.target.value)}
                    placeholder="Authorized Org"
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="text"
                    value={authDept}
                    onChange={(e) => setAuthDept(e.target.value)}
                    placeholder="Department"
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={authInvestigator}
                    onChange={(e) => setAuthInvestigator(e.target.value)}
                    placeholder="Assigned Investigator Email"
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="number"
                    min={1}
                    max={365}
                    value={authExpiryDays}
                    onChange={(e) => setAuthExpiryDays(e.target.value)}
                    placeholder="Valid Days"
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                </div>
                <input
                  type="text"
                  value={authSources}
                  onChange={(e) => setAuthSources(e.target.value)}
                  placeholder="Authorized data sources (comma-separated)"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <input
                  type="text"
                  value={authActivities}
                  onChange={(e) => setAuthActivities(e.target.value)}
                  placeholder="Permitted activities"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded"
                >
                  Submit Authorization Request
                </button>
              </form>

              <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-white">Authorization Gate &amp; Supervisor Decisions</h3>
                  <input
                    type="text"
                    value={authDecisionReason}
                    onChange={(e) => setAuthDecisionReason(e.target.value)}
                    placeholder="Decision rationale..."
                    className="px-2.5 py-1 bg-[#070b14] border border-slate-800 rounded text-slate-200 w-64"
                  />
                </div>
                {bundle.authorizations.length === 0 ? (
                  <p className="text-slate-500 py-6">No formal authorization records created for this case yet.</p>
                ) : (
                  bundle.authorizations.map((a) => (
                    <div key={a.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-sky-400 font-semibold">
                          {a.authorization_reference} ({a.legal_basis})
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded font-mono text-[11px] ${
                            a.approval_status === 'approved'
                              ? 'bg-emerald-950/50 text-emerald-300 border border-emerald-500/40'
                              : a.approval_status === 'pending'
                                ? 'bg-amber-950/50 text-amber-300 border border-amber-500/40'
                                : 'bg-rose-950/50 text-rose-300 border border-rose-500/40'
                          }`}
                        >
                          {a.approval_status.toUpperCase()}
                        </span>
                      </div>
                      <div className="text-white font-medium">{a.purpose}</div>
                      <div className="text-slate-400">
                        Scope: {a.scope} · Investigator: {a.assigned_investigator} · Expires: {a.expiry_date}
                      </div>
                      {a.decided_by && (
                        <div className="text-[11px] font-mono text-slate-500">
                          Decided by {a.decided_by} at {a.decided_at}: {a.decision_reason}
                        </div>
                      )}
                      <div className="flex flex-wrap gap-2 pt-1">
                        {a.approval_status === 'pending' && (
                          <>
                            <button
                              disabled={loading}
                              onClick={() =>
                                postAction(
                                  {
                                    action: 'decide_authorization',
                                    authorizationId: a.id,
                                    decision: 'approved',
                                    reason: authDecisionReason || 'Approved by supervisor',
                                  },
                                  `Authorization ${a.authorization_reference} approved.`
                                )
                              }
                              className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded inline-flex items-center gap-1"
                            >
                              <ShieldCheck className="w-3 h-3" /> Approve
                            </button>
                            <button
                              disabled={loading}
                              onClick={() =>
                                postAction(
                                  {
                                    action: 'decide_authorization',
                                    authorizationId: a.id,
                                    decision: 'rejected',
                                    reason: authDecisionReason || 'Rejected by supervisor',
                                  },
                                  `Authorization ${a.authorization_reference} rejected.`
                                )
                              }
                              className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded inline-flex items-center gap-1"
                            >
                              <XCircle className="w-3 h-3" /> Reject
                            </button>
                          </>
                        )}
                        {a.approval_status === 'approved' && (
                          <button
                            disabled={loading}
                            onClick={() =>
                              postAction(
                                {
                                  action: 'decide_authorization',
                                  authorizationId: a.id,
                                  decision: 'revoked',
                                  reason: authDecisionReason || 'Authorization revoked immediately',
                                },
                                `Authorization ${a.authorization_reference} revoked.`
                              )
                            }
                            className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded"
                          >
                            Revoke Immediately
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {subTab === 'evidence' && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await postAction(
                      {
                        action: 'register_evidence',
                        caseId: bundle.case.id,
                        source: evidSource,
                        originalFilename: evidFilename || 'manual-artifact.txt',
                        contentText: evidContent,
                        parentEvidenceId: evidParentId || null,
                      },
                      'Evidence artifact hashed (SHA-256) and recorded in chain of custody.'
                    );
                    setEvidFilename('');
                    setEvidContent('');
                    setEvidParentId('');
                  }}
                  className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3 text-xs"
                >
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <FilePlus2 className="w-4 h-4 text-sky-400" />
                    <span>Upload / Register Evidence Artifact</span>
                  </h3>
                  <input
                    type="file"
                    onChange={handleLocalFileUpload}
                    className="w-full text-xs text-slate-400 file:mr-3 file:py-1.5 file:px-3 file:rounded file:border-0 file:bg-[#111a2e] file:text-sky-300"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      required
                      value={evidFilename}
                      onChange={(e) => setEvidFilename(e.target.value)}
                      placeholder="Original Filename"
                      className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    />
                    <input
                      type="text"
                      required
                      value={evidSource}
                      onChange={(e) => setEvidSource(e.target.value)}
                      placeholder="Source Provenance"
                      className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    />
                  </div>
                  <select
                    value={evidParentId}
                    onChange={(e) => setEvidParentId(e.target.value)}
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  >
                    <option value="">Original Primary Acquisition (no parent)</option>
                    {bundle.evidence.map((ev) => (
                      <option key={ev.id} value={ev.id}>
                        Derive from: {ev.original_filename} ({ev.id})
                      </option>
                    ))}
                  </select>
                  <textarea
                    rows={4}
                    required
                    value={evidContent}
                    onChange={(e) => setEvidContent(e.target.value)}
                    placeholder="Raw evidence payload, extracted logs, CDR excerpt, or derived artifact notes..."
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded font-mono text-slate-200"
                  />
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded"
                  >
                    Hash &amp; Store Evidence
                  </button>
                </form>

                <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-white">Case Evidence Inventory &amp; SHA-256 Verification</h3>
                    <div className="flex gap-1.5">
                      <input
                        type="email"
                        value={transferRecipient}
                        onChange={(e) => setTransferRecipient(e.target.value)}
                        placeholder="Transfer recipient email"
                        className="px-2 py-1 bg-[#070b14] border border-slate-800 rounded text-slate-200 w-44"
                      />
                      <input
                        type="text"
                        value={transferReason}
                        onChange={(e) => setTransferReason(e.target.value)}
                        placeholder="Custody reason"
                        className="px-2 py-1 bg-[#070b14] border border-slate-800 rounded text-slate-200 w-40"
                      />
                    </div>
                  </div>
                  {bundle.evidence.length === 0 ? (
                    <p className="text-slate-500 py-6">No case evidence registered yet.</p>
                  ) : (
                    bundle.evidence.map((ev) => (
                      <div key={ev.id} className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-white">
                            {ev.original_filename} ({ev.file_size} bytes)
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded font-mono text-[11px] ${
                              ev.integrity_status === 'mismatch'
                                ? 'bg-rose-950/60 text-rose-300 border border-rose-500/50'
                                : ev.verification_status === 'verified'
                                  ? 'bg-emerald-950/50 text-emerald-300 border border-emerald-500/40'
                                  : 'bg-slate-900 text-amber-300 border border-slate-700'
                            }`}
                          >
                            {ev.integrity_status === 'mismatch'
                              ? 'HASH MISMATCH'
                              : `${ev.verification_status.toUpperCase()} / ${ev.integrity_status.toUpperCase()}`}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-sky-400 break-all">
                          SHA-256: {ev.sha256_hash}
                        </div>
                        <div className="text-[11px] text-slate-400">
                          ID: {ev.id} · Source: {ev.source} · Collector: {ev.collector}
                          {ev.parent_evidence_id ? ` · Derived From: ${ev.parent_evidence_id}` : ''}
                        </div>
                        <div className="flex flex-wrap gap-2 pt-1">
                          <button
                            disabled={loading}
                            onClick={() =>
                              postAction(
                                {
                                  action: 'verify_evidence',
                                  evidenceId: ev.id,
                                  markVerified: true,
                                  reason: 'Manual SHA-256 verification check',
                                },
                                `Integrity verified for ${ev.original_filename}.`
                              )
                            }
                            className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded inline-flex items-center gap-1"
                          >
                            <FileCheck2 className="w-3 h-3" /> Verify SHA-256
                          </button>
                          <button
                            disabled={loading}
                            onClick={() =>
                              postAction(
                                {
                                  action: 'custody_action',
                                  evidenceId: ev.id,
                                  custodyAction: 'TRANSFER',
                                  reason: transferReason || 'Custody handoff',
                                  recipientEmail: transferRecipient || undefined,
                                },
                                `Custody transfer logged for ${ev.original_filename}.`
                              )
                            }
                            className="px-2.5 py-1 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-slate-200 rounded"
                          >
                            Transfer Custody
                          </button>
                          <button
                            disabled={loading}
                            onClick={() =>
                              postAction(
                                {
                                  action: 'custody_action',
                                  evidenceId: ev.id,
                                  custodyAction: 'DOWNLOAD',
                                  reason: 'Analyst local inspection download',
                                },
                                `Download custody event recorded for ${ev.original_filename}.`
                              )
                            }
                            className="px-2.5 py-1 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-sky-300 rounded"
                          >
                            Log Download
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-2 text-xs">
                <h3 className="text-sm font-semibold text-white">Immutable Chain-of-Custody Log ({bundle.custodyLogs.length})</h3>
                <div className="overflow-x-auto max-h-64 overflow-y-auto">
                  <table className="w-full text-left">
                    <thead className="text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="py-1.5 pr-3">Timestamp</th>
                        <th className="py-1.5 pr-3">Action</th>
                        <th className="py-1.5 pr-3">Actor</th>
                        <th className="py-1.5 pr-3">Evidence</th>
                        <th className="py-1.5">Reason</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {bundle.custodyLogs.map((l) => (
                        <tr key={l.id}>
                          <td className="py-1.5 pr-3 font-mono text-slate-400">{l.created_at}</td>
                          <td className="py-1.5 pr-3 font-mono text-sky-400">{l.action}</td>
                          <td className="py-1.5 pr-3 text-slate-200">{l.actor_email}</td>
                          <td className="py-1.5 pr-3 font-mono text-slate-400">{l.evidence_id}</td>
                          <td className="py-1.5 text-slate-300">{l.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {subTab === 'timeline_notes' && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 text-xs">
              {/* Timeline Builder */}
              <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3">
                <h3 className="text-sm font-semibold text-white">Chronological Timeline ({bundle.timelines.length})</h3>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await postAction(
                      {
                        action: 'add_timeline',
                        caseId: bundle.case.id,
                        eventTimestamp: new Date(tlTime).toISOString(),
                        eventType: tlType,
                        title: tlTitle,
                        description: tlDesc,
                      },
                      'Timeline event recorded.'
                    );
                    setTlTitle('');
                    setTlDesc('');
                  }}
                  className="space-y-2 border-b border-slate-800 pb-3"
                >
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="datetime-local"
                      value={tlTime}
                      onChange={(e) => setTlTime(e.target.value)}
                      className="px-2 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    />
                    <select
                      value={tlType}
                      onChange={(e) => setTlType(e.target.value as InvestigationTimelineRecord['event_type'])}
                      className="px-2 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    >
                      <option value="observation">observation</option>
                      <option value="analysis">analysis</option>
                      <option value="decision">decision</option>
                      <option value="telecom_event">telecom_event</option>
                      <option value="geo_point">geo_point</option>
                    </select>
                  </div>
                  <input
                    type="text"
                    required
                    value={tlTitle}
                    onChange={(e) => setTlTitle(e.target.value)}
                    placeholder="Event title"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="text"
                    required
                    value={tlDesc}
                    onChange={(e) => setTlDesc(e.target.value)}
                    placeholder="Factual description and source reference"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <button type="submit" disabled={loading} className="w-full py-1.5 bg-sky-600 text-white rounded font-medium">
                    Append Timeline Entry
                  </button>
                </form>
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {bundle.timelines.map((tl) => (
                    <div key={tl.id} className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                      <div className="font-mono text-[11px] text-sky-400">
                        {tl.event_timestamp} · {tl.event_type}
                      </div>
                      <div className="font-medium text-white">{tl.title}</div>
                      <div className="text-slate-400">{tl.description}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Analyst Notes */}
              <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3">
                <h3 className="text-sm font-semibold text-white">Analyst Notes &amp; Assessments ({bundle.notes.length})</h3>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await postAction(
                      {
                        action: 'add_note',
                        caseId: bundle.case.id,
                        noteType,
                        title: noteTitle,
                        content: noteContent,
                      },
                      'Investigation note saved.'
                    );
                    setNoteTitle('');
                    setNoteContent('');
                  }}
                  className="space-y-2 border-b border-slate-800 pb-3"
                >
                  <select
                    value={noteType}
                    onChange={(e) => setNoteType(e.target.value as InvestigationNoteRecord['note_type'])}
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  >
                    <option value="analyst_assessment">analyst_assessment</option>
                    <option value="investigation_note">investigation_note</option>
                    <option value="supervisor_review">supervisor_review</option>
                    <option value="hypothesis">hypothesis (explicitly unverified)</option>
                  </select>
                  <input
                    type="text"
                    required
                    value={noteTitle}
                    onChange={(e) => setNoteTitle(e.target.value)}
                    placeholder="Note heading"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <textarea
                    rows={2}
                    required
                    value={noteContent}
                    onChange={(e) => setNoteContent(e.target.value)}
                    placeholder="Structured analyst observation..."
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <button type="submit" disabled={loading} className="w-full py-1.5 bg-sky-600 text-white rounded font-medium">
                    Save Note
                  </button>
                </form>
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {bundle.notes.map((n) => (
                    <div key={n.id} className="p-2.5 bg-[#070b14] border border-slate-800 rounded">
                      <div className="flex items-center justify-between font-mono text-[11px] text-amber-300">
                        <span>{n.note_type}</span>
                        <span>{n.confidence_tier}</span>
                      </div>
                      <div className="font-medium text-white mt-0.5">{n.title}</div>
                      <div className="text-slate-300 mt-0.5">{n.content}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Manual Entity & Link Builder */}
              <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3">
                <h3 className="text-sm font-semibold text-white flex items-center gap-1.5">
                  <GitFork className="w-3.5 h-3.5 text-sky-400" />
                  <span>Manual Entity &amp; Link Graph ({bundle.entities.length})</span>
                </h3>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await postAction(
                      {
                        action: 'add_entity',
                        caseId: bundle.case.id,
                        entityType: entType,
                        entityValue: entValue,
                        confidenceTier: entTier,
                        linkToEntityId: entLinkTarget || undefined,
                        relationType: entRelation || undefined,
                      },
                      'Manual intelligence entity added.'
                    );
                    setEntValue('');
                    setEntRelation('');
                  }}
                  className="space-y-2 border-b border-slate-800 pb-3"
                >
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      required
                      value={entType}
                      onChange={(e) => setEntType(e.target.value)}
                      placeholder="Entity Type"
                      className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    />
                    <select
                      value={entTier}
                      onChange={(e) => setEntTier(e.target.value as typeof entTier)}
                      className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    >
                      <option value="sourced_fact">sourced_fact</option>
                      <option value="inferred_relationship">inferred_relationship</option>
                      <option value="unverified_hypothesis">unverified_hypothesis</option>
                    </select>
                  </div>
                  <input
                    type="text"
                    required
                    value={entValue}
                    onChange={(e) => setEntValue(e.target.value)}
                    placeholder="Entity value (domain, phone, IP, organization)"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={entLinkTarget}
                      onChange={(e) => setEntLinkTarget(e.target.value)}
                      className="px-2 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    >
                      <option value="">No relationship link</option>
                      {bundle.entities.map((en) => (
                        <option key={en.id} value={en.id}>
                          {en.entity_value}
                        </option>
                      ))}
                    </select>
                    <input
                      type="text"
                      value={entRelation}
                      onChange={(e) => setEntRelation(e.target.value)}
                      placeholder="Relation (e.g. contacted)"
                      className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                    />
                  </div>
                  <button type="submit" disabled={loading} className="w-full py-1.5 bg-sky-600 text-white rounded font-medium">
                    Add Entity
                  </button>
                </form>
                <div className="space-y-1.5 max-h-72 overflow-y-auto">
                  {bundle.entities.map((en) => (
                    <div key={en.id} className="p-2 bg-[#070b14] border border-slate-800 rounded">
                      <div className="flex justify-between font-mono text-[11px] text-sky-400">
                        <span>{en.entity_type}</span>
                        <span>{en.confidence_tier}</span>
                      </div>
                      <div className="text-white font-medium">{en.entity_value}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {subTab === 'findings' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  await postAction(
                    {
                      action: 'create_finding',
                      caseId: bundle.case.id,
                      title: fndTitle,
                      severity: fndSeverity,
                      category: fndCategory,
                      confidenceTier: fndTier,
                      evidenceIds: bundle.evidence.map((ev) => ev.id),
                      summary: fndSummary,
                      remediationOrAction: fndRemediation,
                    },
                    'Investigation finding logged.'
                  );
                  setFndTitle('');
                  setFndSummary('');
                  setFndRemediation('');
                }}
                className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3"
              >
                <h3 className="text-sm font-semibold text-white">Create Human Investigation Finding</h3>
                <input
                  type="text"
                  required
                  value={fndTitle}
                  onChange={(e) => setFndTitle(e.target.value)}
                  placeholder="Finding Title"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={fndSeverity}
                    onChange={(e) => setFndSeverity(e.target.value as Severity)}
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  >
                    <option value="critical">critical</option>
                    <option value="high">high</option>
                    <option value="medium">medium</option>
                    <option value="low">low</option>
                    <option value="info">info</option>
                  </select>
                  <select
                    value={fndTier}
                    onChange={(e) => setFndTier(e.target.value as InvestigationFindingRecord['confidence_tier'])}
                    className="px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  >
                    <option value="confirmed_fact">Confirmed Fact</option>
                    <option value="analyst_assessment">Analyst Assessment</option>
                    <option value="unverified_info">Unverified Information</option>
                    <option value="ai_hypothesis">AI Hypothesis (Unverified)</option>
                  </select>
                </div>
                <input
                  type="text"
                  value={fndCategory}
                  onChange={(e) => setFndCategory(e.target.value)}
                  placeholder="Finding Category"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <textarea
                  rows={3}
                  required
                  value={fndSummary}
                  onChange={(e) => setFndSummary(e.target.value)}
                  placeholder="Evidence-backed finding summary..."
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <input
                  type="text"
                  value={fndRemediation}
                  onChange={(e) => setFndRemediation(e.target.value)}
                  placeholder="Recommended containment or legal escalation action"
                  className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <button type="submit" disabled={loading} className="w-full py-2 bg-sky-600 text-white font-medium rounded">
                  Record Finding
                </button>
              </form>

              <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3">
                <h3 className="text-sm font-semibold text-white">Case Findings &amp; Human Verification</h3>
                {bundle.findings.length === 0 ? (
                  <p className="text-slate-500 py-6">No findings recorded for this case yet.</p>
                ) : (
                  bundle.findings.map((f) => (
                    <div key={f.id} className="p-3 bg-[#070b14] border border-slate-800 rounded space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-white">[{f.severity.toUpperCase()}] {f.title}</span>
                        <div className="flex gap-1.5 font-mono text-[11px]">
                          <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-sky-300">
                            {f.confidence_tier}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded border ${
                              f.verification_status === 'verified'
                                ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
                                : f.verification_status === 'rejected'
                                  ? 'bg-rose-950/50 border-rose-500/40 text-rose-300'
                                  : 'bg-amber-950/50 border-amber-500/40 text-amber-300'
                            }`}
                          >
                            {f.verification_status}
                          </span>
                        </div>
                      </div>
                      <p className="text-slate-300">{f.summary}</p>
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        <span className="text-[11px] text-slate-500">
                          Created by {f.created_by}{f.verified_by ? ` · Verified by ${f.verified_by}` : ''}
                        </span>
                        {f.verification_status === 'pending' && (
                          <div className="flex gap-2">
                            <button
                              disabled={loading}
                              onClick={() =>
                                postAction(
                                  {
                                    action: 'verify_finding',
                                    findingId: f.id,
                                    decision: 'verified',
                                  },
                                  `Finding "${f.title}" human-verified.`
                                )
                              }
                              className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded"
                            >
                              Verify Finding
                            </button>
                            <button
                              disabled={loading}
                              onClick={() =>
                                postAction(
                                  {
                                    action: 'verify_finding',
                                    findingId: f.id,
                                    decision: 'rejected',
                                  },
                                  `Finding "${f.title}" marked rejected.`
                                )
                              }
                              className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded"
                            >
                              Reject
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {subTab === 'reports_sync' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
              <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3">
                <h3 className="text-sm font-semibold text-white">Generate Offline Manual Report (SHA-256 Sealed)</h3>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const res = await postAction(
                      {
                        action: 'generate_report',
                        caseId: bundle.case.id,
                        title: repTitle || undefined,
                        mode: 'human_manual',
                        methodology: repMethodology,
                        dataSources: repSources.split(',').map((s) => s.trim()).filter(Boolean),
                        limitations: repLimitations.split(',').map((s) => s.trim()).filter(Boolean),
                      },
                      'Manual investigation report generated and SHA-256 sealed.'
                    );
                    const report = res?.report as InvestigationReportRecord | undefined;
                    if (report) setPreviewReport(report.report_markdown);
                  }}
                  className="space-y-2.5"
                >
                  <input
                    type="text"
                    value={repTitle}
                    onChange={(e) => setRepTitle(e.target.value)}
                    placeholder="Report Title (optional override)"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <textarea
                    rows={2}
                    required
                    value={repMethodology}
                    onChange={(e) => setRepMethodology(e.target.value)}
                    placeholder="Methodology"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="text"
                    value={repSources}
                    onChange={(e) => setRepSources(e.target.value)}
                    placeholder="Data Sources"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="text"
                    value={repLimitations}
                    onChange={(e) => setRepLimitations(e.target.value)}
                    placeholder="Limitations"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <button type="submit" disabled={loading} className="w-full py-2 bg-sky-600 text-white font-medium rounded">
                    Generate Manual Report
                  </button>
                </form>

                {bundle.reports.map((r) => (
                  <div key={r.id} className="p-2.5 bg-[#070b14] border border-slate-800 rounded flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-medium text-white truncate">{r.title}</div>
                      <div className="font-mono text-[10px] text-slate-400 truncate">
                        {r.id} · SHA-256: {r.integrity_sha256}
                      </div>
                    </div>
                    <button
                      onClick={() => setPreviewReport(r.report_markdown)}
                      className="px-2.5 py-1 bg-[#111a2e] border border-slate-700 rounded text-sky-300 shrink-0"
                    >
                      View
                    </button>
                  </div>
                ))}
              </div>

              <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-white flex items-center gap-1.5">
                    <HardDriveUpload className="w-4 h-4 text-sky-400" />
                    <span>Offline Case Bundle Export &amp; Sync</span>
                  </h3>
                  <button
                    type="button"
                    onClick={handleDownloadOfflineBundle}
                    className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded text-sky-300 inline-flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" /> Export Bundle
                  </button>
                </div>

                <form onSubmit={handleSyncOfflineNote} className="space-y-2 border-t border-slate-800 pt-3">
                  <div className="text-slate-400">
                    Simulate / submit field workstation offline delta sync with timestamp, provenance, and revocation checks:
                  </div>
                  <input
                    type="text"
                    value={syncDeviceId}
                    onChange={(e) => setSyncDeviceId(e.target.value)}
                    placeholder="Device ID"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <input
                    type="text"
                    required
                    value={syncOfflineNoteTitle}
                    onChange={(e) => setSyncOfflineNoteTitle(e.target.value)}
                    placeholder="Offline Field Note Title"
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <textarea
                    rows={2}
                    required
                    value={syncOfflineNoteBody}
                    onChange={(e) => setSyncOfflineNoteBody(e.target.value)}
                    placeholder="Offline collected observation..."
                    className="w-full px-2.5 py-1.5 bg-[#070b14] border border-slate-800 rounded text-slate-200"
                  />
                  <button type="submit" disabled={loading} className="w-full py-2 bg-emerald-700 hover:bg-emerald-600 text-white font-medium rounded">
                    Sync Offline Record to Case
                  </button>
                </form>

                {syncSummary && (
                  <div className="p-2.5 bg-[#070b14] border border-emerald-500/30 rounded font-mono text-[11px] text-emerald-300">
                    {syncSummary}
                  </div>
                )}

                {bundle.syncEvents.length > 0 && (
                  <div className="space-y-1.5 max-h-40 overflow-y-auto pt-2 border-t border-slate-800">
                    {bundle.syncEvents.map((se) => (
                      <div key={se.id} className="p-2 bg-[#070b14] border border-slate-800 rounded font-mono text-[10px] flex justify-between gap-2">
                        <span className="text-slate-300 truncate">
                          {se.device_id} · {se.record_type} ({se.event_id})
                        </span>
                        <span className={se.sync_status === 'accepted' ? 'text-emerald-400' : 'text-rose-400'}>
                          {se.sync_status}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {previewReport && (
                <div className="lg:col-span-12 bg-[#070b14] border border-slate-800 rounded-lg p-4">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-semibold text-white">Manual Report Markdown Output</span>
                    <button
                      onClick={() => {
                        const blob = new Blob([previewReport], { type: 'text/markdown;charset=utf-8' });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = `awm-manual-report-${bundle.case.case_number}.md`;
                        a.click();
                        URL.revokeObjectURL(url);
                      }}
                      className="px-2.5 py-1 bg-[#111a2e] border border-slate-700 rounded text-sky-300"
                    >
                      Download .md
                    </button>
                  </div>
                  <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap max-h-96 overflow-y-auto">
                    {previewReport}
                  </pre>
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
