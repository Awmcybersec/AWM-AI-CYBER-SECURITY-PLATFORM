'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Landmark,
  Building2,
  FileLock2,
  ShieldCheck,
  FileText,
  Share2,
  ScrollText,
  Server,
  RefreshCw,
  Scale,
} from 'lucide-react';
import { apiFetch } from '../awm-api';
import HumanInvestigationWorkspace from './HumanInvestigationWorkspace';
import type {
  EvidenceAccessLogRecord,
  GovernmentDepartmentRecord,
  InvestigationCaseRecord,
  OrganizationRecord,
  UserRecord,
} from '@/lib/types';

interface GovSummary {
  institution: OrganizationRecord | null;
  departments: GovernmentDepartmentRecord[];
  departmentPresets: Array<{ type: string; label: string; description: string }>;
  cases: InvestigationCaseRecord[];
  evidenceAccessLogs: EvidenceAccessLogRecord[];
  nationalSocBridge: {
    totalAlerts: number;
    criticalAlerts: number;
    openIncidents: number;
    readOnlyNotice: string;
  };
  deploymentReadiness: {
    currentMode: string;
    supportedModels: string[];
    controlsImplemented: string[];
    checks?: Array<{ id: string; label: string; status: string; detail: string }>;
    certificationNotice: string;
  };
}

interface TenantGovData {
  isPlatformSuperAdmin: boolean;
  organizations: OrganizationRecord[];
  users: UserRecord[];
}

export default function GovernmentIntelligenceCenter() {
  const [tab, setTab] = useState<'departments' | 'human_ops' | 'cases' | 'soc_bridge' | 'audit' | 'governance'>('human_ops');
  const [summary, setSummary] = useState<GovSummary | null>(null);
  const [governance, setGovernance] = useState<TenantGovData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [exportedReport, setExportedReport] = useState<string | null>(null);

  // Department form
  const [deptName, setDeptName] = useState('');
  const [deptType, setDeptType] = useState('cyber_crime_unit');
  const [deptDesc, setDeptDesc] = useState('');

  // Restricted Case form
  const [caseTitle, setCaseTitle] = useState('');
  const [casePurpose, setCasePurpose] = useState('');
  const [caseLegalRef, setCaseLegalRef] = useState('');
  const [caseDeptId, setCaseDeptId] = useState('');

  // Share form
  const [shareCaseId, setShareCaseId] = useState('');
  const [shareTargetDept, setShareTargetDept] = useState('');
  const [shareReason, setShareReason] = useState('');

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [govRes, tenRes] = await Promise.all([
        apiFetch<GovSummary>('/api/government'),
        apiFetch<TenantGovData>('/api/tenants'),
      ]);
      setSummary(govRes);
      setGovernance(tenRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Government Intelligence Center');
    }
  }, []);

  useEffect(() => {
    let active = true;
    Promise.all([apiFetch<GovSummary>('/api/government'), apiFetch<TenantGovData>('/api/tenants')])
      .then(([govRes, tenRes]) => {
        if (!active) return;
        setSummary(govRes);
        setGovernance(tenRes);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load Government Intelligence Center');
      });
    return () => {
      active = false;
    };
  }, []);

  const createDept = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/government', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_department',
          name: deptName,
          departmentType: deptType,
          description: deptDesc,
        }),
      });
      setDeptName('');
      setDeptDesc('');
      setNotice('Government department created with isolated evidence boundaries.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create department');
    }
  };

  const createCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/government', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_case',
          title: caseTitle,
          purpose: casePurpose,
          legalAuthReference: caseLegalRef,
          departmentId: caseDeptId || null,
          restricted: true,
        }),
      });
      setCaseTitle('');
      setCasePurpose('');
      setCaseLegalRef('');
      setNotice('Restricted case created and bound to legal authorization reference.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create restricted case');
    }
  };

  const shareCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/government', {
        method: 'POST',
        body: JSON.stringify({
          action: 'share_case',
          caseId: shareCaseId,
          targetDepartmentId: shareTargetDept,
          reason: shareReason,
        }),
      });
      setShareReason('');
      setNotice('Cross-department case share audited in evidence_access_logs.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cross-department share failed');
    }
  };

  const exportReport = async (caseId: string) => {
    setError(null);
    try {
      const res = await apiFetch<{ reportMarkdown: string }>('/api/government', {
        method: 'POST',
        body: JSON.stringify({ action: 'export_case_report', caseId }),
      });
      setExportedReport(res.reportMarkdown);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report export failed');
    }
  };

  const verifyOrg = async (organizationId: string, decision: 'verified' | 'rejected') => {
    setError(null);
    try {
      await apiFetch('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({ action: 'verify_organization', organizationId, decision }),
      });
      setNotice(`Institution verification status updated: ${decision}`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Institution verification failed');
    }
  };

  const verifyMember = async (userId: string, decision: 'active' | 'rejected') => {
    setError(null);
    try {
      await apiFetch('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({ action: 'verify_user', userId, decision }),
      });
      setNotice(`User account updated: ${decision}`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'User verification failed');
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <Landmark className="w-5 h-5 text-amber-400" />
            <h1 className="text-lg font-semibold text-white">AWM GOVERNMENT INTELLIGENCE CENTER</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Independent multi-agency intelligence governance, configurable departments, restricted cases, audited cross-department sharing, and chain-of-custody logs.
          </p>
        </div>
        <button
          onClick={loadAll}
          className="px-3.5 py-2 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-200 flex items-center gap-1.5 self-start"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Governance State
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3.5 rounded-lg bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'human_ops', label: 'Human Investigation & Legal Accountability', icon: Scale },
          { id: 'departments', label: 'Departments (18+ Presets)', icon: Building2 },
          { id: 'cases', label: 'Restricted Cases & Sharing', icon: FileLock2 },
          { id: 'soc_bridge', label: 'National SOC Bridge & Deployment', icon: Server },
          { id: 'audit', label: 'Chain-of-Custody Logs', icon: ScrollText },
          { id: 'governance', label: 'Institution Verification', icon: ShieldCheck },
        ].map((t) => {
          const Icon = t.icon;
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setTab(t.id as typeof tab)}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium flex items-center gap-2 border ${
                active
                  ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                  : 'bg-[#0c1322] text-slate-400 border-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {tab === 'human_ops' && <HumanInvestigationWorkspace restrictedDefault={true} />}

      {tab === 'departments' && summary && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <form onSubmit={createDept} className="lg:col-span-5 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3.5">
            <h2 className="text-sm font-semibold text-white">Create Government Department</h2>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Department Template (18 Presets + Custom)</label>
              <select
                value={deptType}
                onChange={(e) => setDeptType(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              >
                {summary.departmentPresets.map((p) => (
                  <option key={p.type} value={p.type}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Department Name</label>
              <input
                type="text"
                required
                value={deptName}
                onChange={(e) => setDeptName(e.target.value)}
                placeholder="Digital Forensics & Warrant Unit"
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Mandate &amp; Policy Scope</label>
              <textarea
                rows={3}
                value={deptDesc}
                onChange={(e) => setDeptDesc(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
              />
            </div>
            <button type="submit" className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg">
              Create Isolated Department
            </button>
          </form>

          <div className="lg:col-span-7 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Active Institution Departments ({summary.departments.length})
            </h3>
            <div className="space-y-2.5">
              {summary.departments.map((d) => (
                <div key={d.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{d.name}</span>
                    <span className="font-mono text-[11px] text-amber-300">{d.department_type}</span>
                  </div>
                  <p className="text-slate-400 mt-1">{d.description}</p>
                  <div className="text-[11px] text-slate-500 mt-1">{d.policy_notes}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === 'cases' && summary && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <form onSubmit={createCase} className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-white">Create Restricted Government Case</h2>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Assign Department</label>
                <select
                  value={caseDeptId}
                  onChange={(e) => setCaseDeptId(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                >
                  <option value="">Operator Assigned Department</option>
                  {summary.departments.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Case Title</label>
                <input
                  type="text"
                  required
                  value={caseTitle}
                  onChange={(e) => setCaseTitle(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Legal Authorization Reference (Required)</label>
                <input
                  type="text"
                  required
                  value={caseLegalRef}
                  onChange={(e) => setCaseLegalRef(e.target.value)}
                  placeholder="COURT-ORDER-2026-441"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200 font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Legal Scope &amp; Purpose</label>
                <textarea
                  rows={2}
                  required
                  value={casePurpose}
                  onChange={(e) => setCasePurpose(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                />
              </div>
              <button type="submit" className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg">
                Create Restricted Case
              </button>
            </form>

            <form onSubmit={shareCase} className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
              <h2 className="text-sm font-semibold text-white">Audited Cross-Department Sharing</h2>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Select Restricted Case</label>
                <select
                  required
                  value={shareCaseId}
                  onChange={(e) => setShareCaseId(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                >
                  <option value="">Choose case...</option>
                  {summary.cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.case_number} — {c.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Target Receiving Department</label>
                <select
                  required
                  value={shareTargetDept}
                  onChange={(e) => setShareTargetDept(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                >
                  <option value="">Choose target department...</option>
                  {summary.departments.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Supervisor Authorization Rationale</label>
                <input
                  type="text"
                  required
                  value={shareReason}
                  onChange={(e) => setShareReason(e.target.value)}
                  placeholder="Joint forensics chain-of-custody review"
                  className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-lg text-slate-200"
                />
              </div>
              <button type="submit" className="w-full py-2 px-4 bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium rounded-lg flex items-center justify-center gap-1.5">
                <Share2 className="w-3.5 h-3.5" />
                <span>Authorize Cross-Department Share</span>
              </button>
            </form>
          </div>

          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Department-Visible Restricted Cases</h3>
            <div className="space-y-2.5">
              {summary.cases.map((c) => (
                <div key={c.id} className="p-3.5 bg-[#070b14] border border-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="font-mono text-amber-300">{c.case_number} · {c.classification_label}</div>
                    <div className="font-semibold text-white mt-0.5">{c.title}</div>
                    <div className="text-slate-400 mt-0.5">Legal Ref: {c.legal_auth_reference || 'N/A'} | Dept: {c.department_id || 'Institution'}</div>
                  </div>
                  <button
                    onClick={() => exportReport(c.id)}
                    className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded text-sky-300 flex items-center gap-1.5"
                  >
                    <FileText className="w-3.5 h-3.5" /> Export Case Report
                  </button>
                </div>
              ))}
            </div>
            {exportedReport && (
              <pre className="mt-4 p-4 bg-[#070b14] border border-slate-700 rounded-lg text-[11px] font-mono text-slate-300 whitespace-pre-wrap">
                {exportedReport}
              </pre>
            )}
          </div>
        </div>
      )}

      {tab === 'soc_bridge' && summary && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-white">National Cyber Defense SOC Bridge</h2>
            <p className="text-slate-400">{summary.nationalSocBridge.readOnlyNotice}</p>
            <div className="grid grid-cols-3 gap-3 pt-2">
              <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
                <div className="text-slate-400">Total SOC Alerts</div>
                <div className="text-xl font-mono text-white mt-1">{summary.nationalSocBridge.totalAlerts}</div>
              </div>
              <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
                <div className="text-slate-400">Critical Alerts</div>
                <div className="text-xl font-mono text-rose-400 mt-1">{summary.nationalSocBridge.criticalAlerts}</div>
              </div>
              <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg">
                <div className="text-slate-400">Active Incidents</div>
                <div className="text-xl font-mono text-amber-300 mt-1">{summary.nationalSocBridge.openIncidents}</div>
              </div>
            </div>
          </div>

          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-white">Sovereign &amp; Air-Gapped Deployment Readiness</h2>
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-sky-400 font-mono">
                Active Profile: {summary.deploymentReadiness.currentMode}
              </span>
              <span className="text-slate-400 font-mono text-[11px]">
                Models: {summary.deploymentReadiness.supportedModels.join(' · ')}
              </span>
            </div>
            {summary.deploymentReadiness.checks && summary.deploymentReadiness.checks.length > 0 ? (
              <div className="space-y-2">
                {summary.deploymentReadiness.checks.map((chk) => {
                  const statusClass =
                    chk.status === 'OPERATIONAL'
                      ? 'text-emerald-400 border-emerald-500/30 bg-emerald-950/30'
                      : chk.status === 'BLOCKED' || chk.status === 'FAILED'
                        ? 'text-rose-400 border-rose-500/30 bg-rose-950/30'
                        : 'text-amber-300 border-amber-500/30 bg-amber-950/30';
                  return (
                    <div
                      key={chk.id}
                      className="p-3 bg-[#070b14] border border-slate-800 rounded-lg flex items-start justify-between gap-3"
                    >
                      <div>
                        <div className="font-medium text-white">{chk.label}</div>
                        <div className="text-slate-400 mt-0.5">{chk.detail}</div>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded border text-[10px] font-mono shrink-0 ${statusClass}`}
                      >
                        {chk.status}
                      </span>
                    </div>
                  );
                })}
              </div>
            ) : (
              <ul className="list-disc pl-4 space-y-1 text-slate-300">
                {summary.deploymentReadiness.controlsImplemented.map((c, i) => (
                  <li key={i}>{c}</li>
                ))}
              </ul>
            )}
            <div className="p-3 rounded-lg bg-amber-950/30 border border-amber-500/30 text-amber-200">
              {summary.deploymentReadiness.certificationNotice}
            </div>
          </div>
        </div>
      )}

      {tab === 'audit' && summary && (
        <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-white">Immutable Evidence Access &amp; Chain-of-Custody Log</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Timestamp</th>
                  <th className="py-2 pr-4">Actor</th>
                  <th className="py-2 pr-4">Action</th>
                  <th className="py-2 pr-4">Evidence Kind</th>
                  <th className="py-2">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {summary.evidenceAccessLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="py-2 pr-4 font-mono text-slate-400">{l.created_at}</td>
                    <td className="py-2 pr-4 text-slate-200">{l.actor_email}</td>
                    <td className="py-2 pr-4 font-mono text-sky-400">{l.action}</td>
                    <td className="py-2 pr-4 text-slate-300">{l.evidence_kind}</td>
                    <td className="py-2 text-slate-400">{l.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'governance' && governance && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Institutions &amp; Verification Status</h2>
            {governance.organizations.map((org) => (
              <div key={org.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-white">{org.name}</div>
                  <div className="text-[11px] font-mono text-slate-400">{org.category} · {org.verification_status}</div>
                </div>
                {governance.isPlatformSuperAdmin && org.verification_status === 'pending' && (
                  <div className="flex gap-2">
                    <button
                      onClick={() => verifyOrg(org.id, 'verified')}
                      className="px-2.5 py-1 bg-emerald-600 text-white rounded"
                    >
                      Verify
                    </button>
                    <button
                      onClick={() => verifyOrg(org.id, 'rejected')}
                      className="px-2.5 py-1 bg-rose-700 text-white rounded"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>

          <div className="bg-[#0c1322] border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Institution Members Verification</h2>
            {governance.users.map((u) => (
              <div key={u.id} className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-white">{u.email}</div>
                  <div className="text-[11px] font-mono text-slate-400">
                    {u.granular_role || u.role} · status: {u.account_status || 'active'}
                  </div>
                </div>
                {u.account_status === 'pending_verification' && (
                  <div className="flex gap-2">
                    <button
                      onClick={() => verifyMember(u.id, 'active')}
                      className="px-2.5 py-1 bg-emerald-600 text-white rounded"
                    >
                      Approve
                    </button>
                    <button
                      onClick={() => verifyMember(u.id, 'rejected')}
                      className="px-2.5 py-1 bg-rose-700 text-white rounded"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
