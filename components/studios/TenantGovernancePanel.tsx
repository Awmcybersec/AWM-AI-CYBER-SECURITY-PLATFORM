'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  Building2,
  CheckCircle2,
  KeyRound,
  MailPlus,
  RefreshCw,
  ShieldCheck,
  UserCheck,
  Users,
  XCircle,
  MessageSquare,
} from 'lucide-react';
import { apiFetch } from '../awm-api';
import type {
  ContactInquiryRecord,
  CustomRoleRecord,
  DepartmentMembershipRecord,
  GovernmentDepartmentRecord,
  InvitationRecord,
  OrganizationRecord,
  OrganizationVerificationRecord,
  PermissionKey,
  RegistrationApplicationRecord,
  UserRecord,
  UserRole,
} from '@/lib/types';

interface TenantGovernanceResponse {
  isPlatformSuperAdmin: boolean;
  organizations: OrganizationRecord[];
  departments: GovernmentDepartmentRecord[];
  users: UserRecord[];
  roles: CustomRoleRecord[];
  applications: RegistrationApplicationRecord[];
  organizationVerifications: OrganizationVerificationRecord[];
  invitations: InvitationRecord[];
  departmentMemberships: DepartmentMembershipRecord[];
  departmentTypes: Array<{ type: string; label: string; description: string }>;
  allPermissions: PermissionKey[];
}

export default function TenantGovernancePanel({ currentUser }: { currentUser: UserRecord }) {
  const [tab, setTab] = useState<'approvals' | 'invitations' | 'departments' | 'roles' | 'inquiries'>(
    'approvals'
  );
  const [data, setData] = useState<TenantGovernanceResponse | null>(null);
  const [inquiries, setInquiries] = useState<ContactInquiryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Invitation form state
  const [invEmail, setInvEmail] = useState('');
  const [invOrgId, setInvOrgId] = useState(currentUser.organization_id || 'org-default-enterprise');
  const [invRole, setInvRole] = useState<UserRole>('analyst');
  const [invGranularRole, setInvGranularRole] = useState('');
  const [invDeptId, setInvDeptId] = useState('');
  const [invDeptRole, setInvDeptRole] = useState<DepartmentMembershipRecord['department_role']>('dept_analyst');
  const [issuedToken, setIssuedToken] = useState<string | null>(null);

  // Department form state
  const [deptInstId, setDeptInstId] = useState(currentUser.organization_id || 'org-default-enterprise');
  const [deptName, setDeptName] = useState('');
  const [deptType, setDeptType] = useState('cyber_crime_unit');
  const [deptDesc, setDeptDesc] = useState('');

  // Assign membership state
  const [memUserId, setMemUserId] = useState('');
  const [memDeptId, setMemDeptId] = useState('');
  const [memRole, setMemRole] = useState<DepartmentMembershipRecord['department_role']>('dept_analyst');

  // Custom role state
  const [roleOrgId, setRoleOrgId] = useState(currentUser.organization_id || 'org-default-enterprise');
  const [roleCategory, setRoleCategory] = useState<'personal' | 'enterprise' | 'government'>('enterprise');
  const [roleName, setRoleName] = useState('');
  const [roleDesc, setRoleDesc] = useState('');
  const [roleBase, setRoleBase] = useState<UserRole>('analyst');
  const [rolePerms, setRolePerms] = useState<PermissionKey[]>(['view_module', 'use_module']);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const gov = await apiFetch<TenantGovernanceResponse>('/api/tenants');
      setData(gov);
      if (gov.organizations.length && !gov.organizations.some((o) => o.id === invOrgId)) {
        setInvOrgId(gov.organizations[0].id);
        setDeptInstId(gov.organizations[0].id);
        setRoleOrgId(gov.organizations[0].id);
      }
      if (gov.isPlatformSuperAdmin) {
        const inqRes = await apiFetch<{ inquiries: ContactInquiryRecord[] }>('/api/contact').catch(() => ({
          inquiries: [],
        }));
        setInquiries(inqRes.inquiries || []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load tenant governance data');
    } finally {
      setLoading(false);
    }
  }, [invOrgId]);

  useEffect(() => {
    let active = true;
    apiFetch<TenantGovernanceResponse>('/api/tenants')
      .then(async (gov) => {
        if (!active) return;
        setData(gov);
        if (gov.organizations.length) {
          setInvOrgId((prev) =>
            gov.organizations.some((o) => o.id === prev) ? prev : gov.organizations[0].id
          );
          setDeptInstId((prev) =>
            gov.organizations.some((o) => o.id === prev) ? prev : gov.organizations[0].id
          );
          setRoleOrgId((prev) =>
            gov.organizations.some((o) => o.id === prev) ? prev : gov.organizations[0].id
          );
        }
        if (gov.isPlatformSuperAdmin) {
          const inqRes = await apiFetch<{ inquiries: ContactInquiryRecord[] }>('/api/contact').catch(() => ({
            inquiries: [],
          }));
          if (active) setInquiries(inqRes.inquiries || []);
        }
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to load tenant governance data');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const verifyOrganization = async (organizationId: string, decision: 'verified' | 'rejected' | 'suspended') => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({ action: 'verify_organization', organizationId, decision }),
      });
      setNotice(`Organization ${organizationId} marked as ${decision}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Organization verification failed');
    } finally {
      setBusy(false);
    }
  };

  const verifyUser = async (
    userId: string,
    decision: 'APPROVED' | 'REJECTED' | 'SUSPENDED' | 'DISABLED',
    assignDepartmentId?: string | null
  ) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({
          action: 'verify_user',
          userId,
          decision,
          assignDepartmentId: assignDepartmentId ?? undefined,
        }),
      });
      setNotice(`Account updated to ${decision}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'User status update failed');
    } finally {
      setBusy(false);
    }
  };

  const createInvitation = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    setIssuedToken(null);
    try {
      const res = await apiFetch<{ invitation: InvitationRecord; invitationToken: string }>(
        '/api/tenants/invitations',
        {
          method: 'POST',
          body: JSON.stringify({
            organizationId: invOrgId,
            email: invEmail,
            invitedRole: invRole,
            granularRole: invGranularRole.trim() || null,
            departmentId: invDeptId || null,
            departmentRole: invDeptId ? invDeptRole : null,
          }),
        }
      );
      setIssuedToken(res.invitationToken);
      setInvEmail('');
      setNotice(`Invitation issued for ${res.invitation.email}. Share the single-use token securely.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create invitation');
    } finally {
      setBusy(false);
    }
  };

  const revokeInvitation = async (invitationId: string) => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/tenants/invitations', {
        method: 'POST',
        body: JSON.stringify({ action: 'revoke', invitationId }),
      });
      setNotice('Invitation revoked.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke invitation');
    } finally {
      setBusy(false);
    }
  };

  const createDepartment = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_department',
          institutionId: deptInstId,
          name: deptName,
          departmentType: deptType,
          description: deptDesc,
        }),
      });
      setDeptName('');
      setDeptDesc('');
      setNotice('Department created with isolated tenant scope.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create department');
    } finally {
      setBusy(false);
    }
  };

  const assignMembership = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!memUserId || !memDeptId) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({
          action: 'assign_department_membership',
          userId: memUserId,
          departmentId: memDeptId,
          departmentRole: memRole,
          status: 'active',
        }),
      });
      setNotice('Department membership updated.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to assign membership');
    } finally {
      setBusy(false);
    }
  };

  const createRole = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/tenants', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_role',
          organizationId: roleOrgId,
          category: roleCategory,
          name: roleName,
          description: roleDesc,
          baseRole: roleBase,
          permissions: rolePerms,
        }),
      });
      setRoleName('');
      setRoleDesc('');
      setNotice('Custom RBAC role saved.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create custom role');
    } finally {
      setBusy(false);
    }
  };

  const togglePermission = (perm: PermissionKey) => {
    setRolePerms((prev) =>
      prev.includes(perm) ? prev.filter((p) => p !== perm) : [...prev, perm]
    );
  };

  if (loading) {
    return (
      <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-6 text-xs text-slate-400">
        Loading multi-tenant IAM and approval governance...
      </div>
    );
  }

  return (
    <div className="bg-[#0c1322] border border-slate-800/80 rounded-lg p-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white">
            Multi-Tenant IAM, Approval Queues &amp; Department Governance
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Review onboarding applications, verify organizations, issue tenant invitations, and manage department access policies.
          </p>
        </div>
        <button
          onClick={() => loadAll()}
          className="px-3 py-1.5 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 rounded-md text-xs text-slate-200 inline-flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh</span>
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-md bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-md bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'approvals', label: 'Approval Queues', icon: UserCheck },
          { id: 'invitations', label: 'Tenant Invitations', icon: MailPlus },
          { id: 'departments', label: 'Orgs & Departments', icon: Building2 },
          { id: 'roles', label: 'Custom Roles', icon: KeyRound },
          ...(data?.isPlatformSuperAdmin
            ? [{ id: 'inquiries', label: `Contact Inquiries (${inquiries.length})`, icon: MessageSquare }]
            : []),
        ].map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id as typeof tab)}
              className={`px-3.5 py-2 rounded-md text-xs font-medium inline-flex items-center gap-1.5 border whitespace-nowrap ${
                active
                  ? 'bg-sky-600/20 text-sky-300 border-sky-500/40'
                  : 'bg-[#070b14] text-slate-400 border-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </div>

      {tab === 'approvals' && data && (
        <div className="space-y-6">
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-sky-400" />
              <span>Organizations &amp; Institution Verification ({data.organizations.length})</span>
            </h3>
            <div className="space-y-2">
              {data.organizations.map((org) => (
                <div
                  key={org.id}
                  className="p-3.5 bg-[#070b14] border border-slate-800 rounded-md text-xs flex flex-wrap items-center justify-between gap-3"
                >
                  <div>
                    <div className="font-semibold text-white">{org.name}</div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      ID: {org.id} · Category: {org.category} · Mode: {org.deployment_mode} · Status:{' '}
                      <span className="text-sky-300">{org.verification_status}</span>
                    </div>
                  </div>
                  {data.isPlatformSuperAdmin && (
                    <div className="flex flex-wrap gap-2">
                      {org.verification_status !== 'verified' && (
                        <button
                          disabled={busy}
                          onClick={() => verifyOrganization(org.id, 'verified')}
                          className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded inline-flex items-center gap-1"
                        >
                          <CheckCircle2 className="w-3 h-3" /> Verify
                        </button>
                      )}
                      {org.verification_status === 'pending' && (
                        <button
                          disabled={busy}
                          onClick={() => verifyOrganization(org.id, 'rejected')}
                          className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded inline-flex items-center gap-1"
                        >
                          <XCircle className="w-3 h-3" /> Reject
                        </button>
                      )}
                      {org.verification_status === 'verified' && org.id !== 'org-default-enterprise' && (
                        <button
                          disabled={busy}
                          onClick={() => verifyOrganization(org.id, 'suspended')}
                          className="px-2.5 py-1 bg-amber-700 hover:bg-amber-600 text-white rounded"
                        >
                          Suspend
                        </button>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Users className="w-4 h-4 text-sky-400" />
              <span>Registration Applications &amp; Member Lifecycle ({data.users.length})</span>
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 pr-4">Operator</th>
                    <th className="py-2 pr-4">Category / Org</th>
                    <th className="py-2 pr-4">Role</th>
                    <th className="py-2 pr-4">Email Verified</th>
                    <th className="py-2 pr-4">Lifecycle</th>
                    <th className="py-2 text-right">Governance Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.users.map((u) => {
                    const isSelf = u.id === currentUser.id;
                    const st = u.account_status || 'active';
                    return (
                      <tr key={u.id}>
                        <td className="py-2.5 pr-4">
                          <div className="text-white font-medium">{u.name}</div>
                          <div className="font-mono text-[11px] text-slate-400">{u.email}</div>
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-300">
                          {u.account_category || 'enterprise'} / {u.organization_id || 'default'}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-sky-300">
                          {u.granular_role || u.role}
                        </td>
                        <td className="py-2.5 pr-4 font-mono">
                          {u.email_verified ? 'Verified' : 'Unverified'}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-amber-300">{st}</td>
                        <td className="py-2.5 text-right space-x-1.5 whitespace-nowrap">
                          {st === 'SUSPENDED' || st === 'suspended' || st === 'DISABLED' ? (
                            <button
                              disabled={busy}
                              onClick={() => verifyUser(u.id, 'APPROVED')}
                              className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded"
                            >
                              Recover
                            </button>
                          ) : (
                            st !== 'active' &&
                            st !== 'APPROVED' && (
                              <button
                                disabled={busy}
                                onClick={() => verifyUser(u.id, 'APPROVED')}
                                className="px-2.5 py-1 bg-emerald-700 hover:bg-emerald-600 text-white rounded"
                              >
                                Approve
                              </button>
                            )
                          )}
                          {!isSelf && (st === 'active' || st === 'APPROVED') && (
                            <button
                              disabled={busy}
                              onClick={() => verifyUser(u.id, 'SUSPENDED')}
                              className="px-2.5 py-1 bg-amber-700 hover:bg-amber-600 text-white rounded"
                            >
                              Suspend
                            </button>
                          )}
                          {!isSelf && st !== 'DISABLED' && (
                            <button
                              disabled={busy}
                              onClick={() => verifyUser(u.id, 'DISABLED')}
                              className="px-2.5 py-1 bg-slate-700 hover:bg-slate-600 text-white rounded"
                            >
                              Disable
                            </button>
                          )}
                          {!isSelf && st !== 'REJECTED' && st !== 'rejected' && st !== 'active' && st !== 'APPROVED' && (
                            <button
                              disabled={busy}
                              onClick={() => verifyUser(u.id, 'REJECTED')}
                              className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded"
                            >
                              Reject
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {data.applications.length > 0 && (
            <div className="space-y-2 pt-2 border-t border-slate-800">
              <h4 className="text-xs font-semibold text-slate-300">
                Recent Registration Application Records ({data.applications.length})
              </h4>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {data.applications.slice(0, 12).map((app) => (
                  <div
                    key={app.id}
                    className="p-3 bg-[#070b14] border border-slate-800 rounded text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between font-mono">
                      <span className="text-sky-400">{app.application_ref}</span>
                      <span className="text-amber-300">{app.status}</span>
                    </div>
                    <div className="text-white font-medium">
                      {app.name} ({app.email})
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Mode: {app.registration_mode} · Org: {app.requested_org_name || app.organization_id || 'Personal'}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'invitations' && data && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <form
            onSubmit={createInvitation}
            className="lg:col-span-5 p-4 bg-[#070b14] border border-slate-800 rounded-md space-y-3 text-xs"
          >
            <h3 className="text-sm font-semibold text-white">Issue Tenant Invitation</h3>
            <div>
              <label className="block text-slate-400 mb-1">Organization</label>
              <select
                value={invOrgId}
                onChange={(e) => setInvOrgId(e.target.value)}
                className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
              >
                {data.organizations.map((org) => (
                  <option key={org.id} value={org.id}>
                    {org.name} ({org.category})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Invitee Email</label>
              <input
                type="email"
                required
                value={invEmail}
                onChange={(e) => setInvEmail(e.target.value)}
                placeholder="operator@organization.org"
                className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
              />
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-slate-400 mb-1">Base RBAC Role</label>
                <select
                  value={invRole}
                  onChange={(e) => setInvRole(e.target.value as UserRole)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  <option value="analyst">Analyst</option>
                  <option value="lead_analyst">Lead Analyst</option>
                  <option value="viewer">Viewer</option>
                  <option value="admin">Admin</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Granular Preset</label>
                <input
                  type="text"
                  value={invGranularRole}
                  onChange={(e) => setInvGranularRole(e.target.value)}
                  placeholder="soc_analyst / optional"
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-slate-400 mb-1">Department (Optional)</label>
                <select
                  value={invDeptId}
                  onChange={(e) => setInvDeptId(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  <option value="">Organization-Wide</option>
                  {data.departments
                    .filter((d) => d.institution_id === invOrgId)
                    .map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name}
                      </option>
                    ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Department Role</label>
                <select
                  value={invDeptRole}
                  onChange={(e) =>
                    setInvDeptRole(e.target.value as DepartmentMembershipRecord['department_role'])
                  }
                  disabled={!invDeptId}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200 disabled:opacity-50"
                >
                  <option value="dept_analyst">dept_analyst</option>
                  <option value="dept_lead">dept_lead</option>
                  <option value="dept_admin">dept_admin</option>
                  <option value="dept_auditor">dept_auditor</option>
                  <option value="dept_viewer">dept_viewer</option>
                </select>
              </div>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded"
            >
              Generate Single-Use Invitation
            </button>

            {issuedToken && (
              <div className="p-3 bg-[#0c1322] border border-sky-500/40 rounded space-y-1">
                <div className="text-[11px] text-sky-300 font-medium">
                  Issued Single-Use Invitation Token (shown once):
                </div>
                <pre className="text-[11px] font-mono text-white break-all whitespace-pre-wrap select-all">
                  {issuedToken}
                </pre>
              </div>
            )}
          </form>

          <div className="lg:col-span-7 space-y-2.5">
            <h3 className="text-sm font-semibold text-white">
              Organization Invitations ({data.invitations.length})
            </h3>
            {data.invitations.length === 0 ? (
              <p className="text-xs text-slate-500 py-6">No invitations issued yet.</p>
            ) : (
              data.invitations.map((inv) => (
                <div
                  key={inv.id}
                  className="p-3.5 bg-[#070b14] border border-slate-800 rounded-md text-xs flex flex-wrap items-center justify-between gap-3"
                >
                  <div>
                    <div className="font-medium text-white">{inv.email}</div>
                    <div className="font-mono text-[11px] text-slate-400">
                      Role: {inv.granular_role || inv.invited_role} · Status: {inv.status} ·
                      Expires: {inv.expires_at}
                    </div>
                  </div>
                  {inv.status === 'pending' && (
                    <button
                      disabled={busy}
                      onClick={() => revokeInvitation(inv.id)}
                      className="px-2.5 py-1 bg-rose-700 hover:bg-rose-600 text-white rounded"
                    >
                      Revoke
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {tab === 'departments' && data && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-4">
            <form
              onSubmit={createDepartment}
              className="p-4 bg-[#070b14] border border-slate-800 rounded-md space-y-3 text-xs"
            >
              <h3 className="text-sm font-semibold text-white">Create Department</h3>
              <div>
                <label className="block text-slate-400 mb-1">Parent Organization</label>
                <select
                  value={deptInstId}
                  onChange={(e) => setDeptInstId(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  {data.organizations.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name} ({o.category})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Department Template</label>
                <select
                  value={deptType}
                  onChange={(e) => setDeptType(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  {data.departmentTypes.map((dt) => (
                    <option key={dt.type} value={dt.type}>
                      {dt.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Department Name</label>
                <input
                  type="text"
                  required
                  value={deptName}
                  onChange={(e) => setDeptName(e.target.value)}
                  placeholder="Incident Response Unit"
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Description</label>
                <input
                  type="text"
                  value={deptDesc}
                  onChange={(e) => setDeptDesc(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded"
              >
                Create Department
              </button>
            </form>

            <form
              onSubmit={assignMembership}
              className="p-4 bg-[#070b14] border border-slate-800 rounded-md space-y-3 text-xs"
            >
              <h3 className="text-sm font-semibold text-white">Assign User to Department</h3>
              <div>
                <label className="block text-slate-400 mb-1">Operator</label>
                <select
                  required
                  value={memUserId}
                  onChange={(e) => setMemUserId(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  <option value="">Select user...</option>
                  {data.users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.email} ({u.organization_id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Department</label>
                <select
                  required
                  value={memDeptId}
                  onChange={(e) => setMemDeptId(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  <option value="">Select department...</option>
                  {data.departments.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} ({d.institution_id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Department Role</label>
                <select
                  value={memRole}
                  onChange={(e) =>
                    setMemRole(e.target.value as DepartmentMembershipRecord['department_role'])
                  }
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  <option value="dept_analyst">dept_analyst</option>
                  <option value="dept_lead">dept_lead</option>
                  <option value="dept_admin">dept_admin</option>
                  <option value="dept_auditor">dept_auditor</option>
                  <option value="dept_viewer">dept_viewer</option>
                </select>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2 px-4 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-white font-medium rounded"
              >
                Assign Department Membership
              </button>
            </form>
          </div>

          <div className="lg:col-span-7 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Departments ({data.departments.length})
            </h3>
            {data.departments.length === 0 ? (
              <p className="text-xs text-slate-500">No departments created yet.</p>
            ) : (
              data.departments.map((d) => (
                <div
                  key={d.id}
                  className="p-3.5 bg-[#070b14] border border-slate-800 rounded-md text-xs space-y-1"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{d.name}</span>
                    <span className="font-mono text-[11px] text-sky-400">{d.department_type}</span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Org: {d.institution_id} · Status: {d.status}
                  </div>
                  <div className="text-[11px] text-slate-500">{d.policy_notes}</div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {tab === 'roles' && data && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <form
            onSubmit={createRole}
            className="lg:col-span-5 p-4 bg-[#070b14] border border-slate-800 rounded-md space-y-3 text-xs"
          >
            <h3 className="text-sm font-semibold text-white">Define Custom Tenant Role</h3>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-slate-400 mb-1">Organization</label>
                <select
                  value={roleOrgId}
                  onChange={(e) => setRoleOrgId(e.target.value)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  {data.organizations.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Base Role</label>
                <select
                  value={roleBase}
                  onChange={(e) => setRoleBase(e.target.value as UserRole)}
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  <option value="analyst">analyst</option>
                  <option value="lead_analyst">lead_analyst</option>
                  <option value="viewer">viewer</option>
                  <option value="admin">admin</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-slate-400 mb-1">Role Name</label>
                <input
                  type="text"
                  required
                  value={roleName}
                  onChange={(e) => setRoleName(e.target.value)}
                  placeholder="SOC Tier-2 Responder"
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Category</label>
                <select
                  value={roleCategory}
                  onChange={(e) =>
                    setRoleCategory(e.target.value as 'personal' | 'enterprise' | 'government')
                  }
                  className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
                >
                  <option value="enterprise">enterprise</option>
                  <option value="government">government</option>
                  <option value="personal">personal</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Description</label>
              <input
                type="text"
                value={roleDesc}
                onChange={(e) => setRoleDesc(e.target.value)}
                className="w-full px-3 py-2 bg-[#0c1322] border border-slate-800 rounded text-slate-200"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1.5">Granted Permissions</label>
              <div className="grid grid-cols-2 gap-1.5 max-h-40 overflow-y-auto p-2 bg-[#0c1322] border border-slate-800 rounded">
                {data.allPermissions.map((perm) => (
                  <label key={perm} className="flex items-center gap-1.5 text-[11px] text-slate-300">
                    <input
                      type="checkbox"
                      checked={rolePerms.includes(perm)}
                      onChange={() => togglePermission(perm)}
                    />
                    <span className="truncate">{perm}</span>
                  </label>
                ))}
              </div>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded"
            >
              Create Custom Role
            </button>
          </form>

          <div className="lg:col-span-7 space-y-2.5">
            <h3 className="text-sm font-semibold text-white">Configured Roles ({data.roles.length})</h3>
            <div className="space-y-2 max-h-96 overflow-y-auto">
              {data.roles.map((r) => (
                <div
                  key={r.id}
                  className="p-3 bg-[#070b14] border border-slate-800 rounded-md text-xs space-y-1"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{r.name}</span>
                    <span className="font-mono text-[11px] text-sky-400">
                      {r.category} · {r.base_role}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{r.description}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === 'inquiries' && data?.isPlatformSuperAdmin && (
        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-white">
            Public Website Inquiries ({inquiries.length})
          </h3>
          {inquiries.length === 0 ? (
            <p className="text-xs text-slate-500 py-6">No contact inquiries recorded yet.</p>
          ) : (
            <div className="space-y-2.5">
              {inquiries.map((inq) => (
                <div
                  key={inq.id}
                  className="p-4 bg-[#070b14] border border-slate-800 rounded-md text-xs space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">{inq.subject}</span>
                    <span className="font-mono text-[11px] text-sky-400">
                      {inq.id} · {inq.account_category} · {inq.created_at}
                    </span>
                  </div>
                  <div className="text-slate-400">
                    From: {inq.name} ({inq.email})
                    {inq.organization ? ` · Org: ${inq.organization}` : ''}
                  </div>
                  <p className="text-slate-300 leading-relaxed pt-1">{inq.message}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
