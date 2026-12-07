'use client';

import React, { Suspense, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { CheckCircle2, AlertCircle, UserPlus, ArrowRight } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { apiFetch } from '@/components/awm-api';
import type { AccountCategory } from '@/lib/types';

const GOV_DEPT_PRESETS = [
  { value: 'cyber_crime_unit', label: 'Cyber Crime Unit' },
  { value: 'national_cert', label: 'National CERT / Cyber Defense' },
  { value: 'digital_forensics', label: 'Digital Forensics Unit' },
  { value: 'counter_fraud', label: 'Counter-Fraud & Financial Cyber' },
  { value: 'critical_infrastructure', label: 'Critical Infrastructure Security' },
  { value: 'telecom_compliance', label: 'Telecom & Legal Compliance Unit' },
  { value: 'geospatial_emergency', label: 'Emergency Search & Geospatial Ops' },
  { value: 'threat_intelligence', label: 'Threat Intelligence Directorate' },
  { value: 'custom', label: 'Custom Government Department' },
];

function RegisterWizardContent() {
  const searchParams = useSearchParams();
  const initialCategory = searchParams.get('category');
  const initialInvite = searchParams.get('invite') || '';

  const [mode, setMode] = useState<'new' | 'invite'>(initialInvite ? 'invite' : 'new');
  const [accountCategory, setAccountCategory] = useState<AccountCategory>(
    initialCategory === 'personal' || initialCategory === 'government'
      ? initialCategory
      : 'enterprise'
  );
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [organizationDomain, setOrganizationDomain] = useState('');
  const [departmentType, setDepartmentType] = useState('cyber_crime_unit');
  const [departmentName, setDepartmentName] = useState('');
  const [invitationToken, setInvitationToken] = useState(initialInvite);
  const [justification, setJustification] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    applicationRef: string;
    status: string;
    message: string;
    delivery?: {
      mailWebhookSent?: boolean;
      localOutboxWritten?: boolean;
      detail?: string;
    };
  } | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const payload =
        mode === 'invite'
          ? {
              name,
              email,
              password,
              accountCategory,
              invitationToken: invitationToken.trim(),
              justification: justification.trim() || undefined,
            }
          : {
              name,
              email,
              password,
              accountCategory,
              organizationName:
                accountCategory === 'personal' ? undefined : organizationName.trim() || undefined,
              organizationDomain:
                accountCategory === 'personal' ? undefined : organizationDomain.trim() || undefined,
              departmentType: accountCategory === 'government' ? departmentType : undefined,
              departmentName:
                accountCategory === 'government' && departmentName.trim()
                  ? departmentName.trim()
                  : undefined,
              justification: justification.trim() || undefined,
            };

      const res = await apiFetch<NonNullable<typeof result>>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration submission failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-5xl mx-auto px-6 py-14 grid grid-cols-1 lg:grid-cols-12 gap-8">
      <div className="lg:col-span-5 space-y-5">
        <div className="text-xs font-medium text-sky-400">Account Onboarding</div>
        <h1 className="text-3xl font-bold tracking-tight text-white text-balance">
          Register an isolated AWM workspace
        </h1>
        <p className="text-sm text-slate-300 leading-relaxed">
          All accounts require email verification before authentication. Enterprise and Government
          applications enter administrator verification with zero operational privileges until
          approved.
        </p>

        <div className="p-5 bg-[#0c1322] border border-slate-800 rounded-lg space-y-3 text-xs text-slate-300">
          <div className="font-semibold text-white">Onboarding Stages</div>
          <ol className="space-y-2 text-slate-400 list-decimal pl-4">
            <li>Submit registration details or accept an administrator invitation token.</li>
            <li>Verify email ownership via the verification token sent to your mail channel.</li>
            <li>
              Enterprise organizations and Government institutions undergo Platform Admin /
              Institution verification before login is unlocked.
            </li>
          </ol>
        </div>

        <div className="text-xs text-slate-400 space-y-1.5">
          <div>
            Already have a verification token?{' '}
            <Link href="/verify-email" className="text-sky-400 hover:underline">
              Verify Email
            </Link>
          </div>
          <div>
            Already submitted?{' '}
            <Link href="/status" className="text-sky-400 hover:underline">
              Check Application Status
            </Link>
          </div>
        </div>
      </div>

      <div className="lg:col-span-7">
        {result ? (
          <div className="p-8 bg-[#0c1322] border border-emerald-500/40 rounded-lg space-y-5">
            <div className="flex items-center gap-2.5 text-emerald-400">
              <CheckCircle2 className="w-5 h-5 shrink-0" />
              <h2 className="text-lg font-semibold text-white">Application Submitted</h2>
            </div>
            <p className="text-sm text-slate-300">{result.message}</p>
            <div className="p-4 bg-[#070b14] border border-slate-800 rounded-md text-xs font-mono text-slate-200 space-y-1.5 tabular-nums">
              <div>Application Reference: {result.applicationRef}</div>
              <div>Current Lifecycle Status: {result.status}</div>
              <div>Registered Email: {email}</div>
              {result.delivery?.detail && (
                <div className="text-slate-400">Delivery: {result.delivery.detail}</div>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href="/verify-email"
                className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md"
              >
                <span>Proceed to Email Verification</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <Link
                href={`/status?email=${encodeURIComponent(email)}&applicationRef=${encodeURIComponent(result.applicationRef)}`}
                className="px-4 py-2.5 border border-slate-700 text-slate-200 text-xs rounded-md hover:bg-slate-800"
              >
                Track Application Status
              </Link>
            </div>
          </div>
        ) : (
          <form
            onSubmit={handleSubmit}
            className="p-8 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4"
          >
            <div className="flex gap-2 p-1 bg-[#070b14] border border-slate-800 rounded-md">
              <button
                type="button"
                onClick={() => setMode('new')}
                className={`flex-1 py-2 px-3 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  mode === 'new' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                New Account / Organization
              </button>
              <button
                type="button"
                onClick={() => setMode('invite')}
                className={`flex-1 py-2 px-3 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  mode === 'invite' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Join With Invitation Token
              </button>
            </div>

            {error && (
              <div className="p-3 rounded-md bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Full legal or operator name"
                  className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Account Category
                </label>
                <select
                  value={accountCategory}
                  onChange={(e) => setAccountCategory(e.target.value as AccountCategory)}
                  className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                >
                  <option value="personal">Personal Security Research</option>
                  <option value="enterprise">Enterprise Security Operations</option>
                  <option value="government">Government / Public Sector</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Work Email</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="operator@domain.org"
                  className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Password (min 8 characters)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                />
              </div>
            </div>

            {mode === 'invite' ? (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Administrator Invitation Token
                </label>
                <input
                  type="text"
                  required
                  minLength={10}
                  value={invitationToken}
                  onChange={(e) => setInvitationToken(e.target.value)}
                  placeholder="Paste single-use invitation token issued by your administrator"
                  className="w-full px-3.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                />
              </div>
            ) : (
              <>
                {(accountCategory === 'enterprise' || accountCategory === 'government') && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">
                        {accountCategory === 'government'
                          ? 'Institution Name'
                          : 'Organization Name'}
                      </label>
                      <input
                        type="text"
                        required
                        value={organizationName}
                        onChange={(e) => setOrganizationName(e.target.value)}
                        placeholder={
                          accountCategory === 'government'
                            ? 'National Cyber Defense Directorate'
                            : 'Acme Security Operations'
                        }
                        className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">
                        Official Domain (Optional)
                      </label>
                      <input
                        type="text"
                        value={organizationDomain}
                        onChange={(e) => setOrganizationDomain(e.target.value)}
                        placeholder="domain.gov or company.com"
                        className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                      />
                    </div>
                  </div>
                )}

                {accountCategory === 'government' && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">
                        Department Preset
                      </label>
                      <select
                        value={departmentType}
                        onChange={(e) => setDepartmentType(e.target.value)}
                        className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white"
                      >
                        {GOV_DEPT_PRESETS.map((d) => (
                          <option key={d.value} value={d.value}>
                            {d.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">
                        Department Name
                      </label>
                      <input
                        type="text"
                        value={departmentName}
                        onChange={(e) => setDepartmentName(e.target.value)}
                        placeholder="Digital Forensics Unit"
                        className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white"
                      />
                    </div>
                  </div>
                )}
              </>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Operational Mandate / Verification Notes (Optional)
              </label>
              <textarea
                rows={3}
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                placeholder="Authorized testing scope, department mandate, or compliance contact reference..."
                className="w-full px-3.5 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-sm font-semibold rounded-md transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
            >
              <UserPlus className="w-4 h-4" />
              <span>{loading ? 'Submitting Request...' : 'Submit Account Application'}</span>
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

export default function RegisterPage() {
  return (
    <PublicSiteLayout>
      <Suspense
        fallback={
          <div className="py-20 text-center text-xs text-slate-400">
            Loading registration workflow...
          </div>
        }
      >
        <RegisterWizardContent />
      </Suspense>
    </PublicSiteLayout>
  );
}
