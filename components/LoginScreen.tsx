'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import Image from 'next/image';
import {
  Lock,
  ShieldCheck,
  KeyRound,
  AlertCircle,
  UserPlus,
  CheckCircle2,
  ArrowRight,
} from 'lucide-react';
import { AWM_LOGO_PATH, apiFetch, setAuthToken } from './awm-api';
import type { AccountCategory, UserRecord } from '@/lib/types';

interface LoginScreenProps {
  initialized: boolean;
  hasEnvPasscode: boolean;
  onAuthenticated: (user: UserRecord) => void;
  embedded?: boolean;
}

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

export default function LoginScreen({
  initialized,
  hasEnvPasscode,
  onAuthenticated,
  embedded = false,
}: LoginScreenProps) {
  const [mode, setMode] = useState<'setup' | 'login' | 'register'>(
    !initialized && !hasEnvPasscode ? 'setup' : 'login'
  );
  const [name, setName] = useState(!initialized && !hasEnvPasscode ? 'Eng. Abdulkadir Mohamud' : '');
  const [email, setEmail] = useState(!initialized && !hasEnvPasscode ? 'admin@awm.local' : '');
  const [password, setPassword] = useState('');
  const [accountCategory, setAccountCategory] = useState<AccountCategory>('enterprise');
  const [organizationName, setOrganizationName] = useState('');
  const [departmentName, setDepartmentName] = useState('');
  const [departmentType, setDepartmentType] = useState('cyber_crime_unit');
  const [invitationToken, setInvitationToken] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [regOutcome, setRegOutcome] = useState<{
    applicationRef: string;
    status: string;
    message: string;
    deliverySummary: string;
  } | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setRegOutcome(null);
    setLoading(true);
    try {
      if (mode === 'register') {
        const res = await apiFetch<{
          applicationRef: string;
          status: string;
          message: string;
          delivery?: {
            mailWebhookSent?: boolean;
            localOutboxWritten?: boolean;
            detail?: string;
          };
        }>('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            name,
            email,
            password,
            accountCategory,
            organizationName: invitationToken.trim() ? undefined : organizationName.trim() || undefined,
            invitationToken: invitationToken.trim() || undefined,
            departmentName:
              accountCategory === 'government' && departmentName.trim()
                ? departmentName.trim()
                : undefined,
            departmentType: accountCategory === 'government' ? departmentType : undefined,
          }),
        });
        setRegOutcome({
          applicationRef: res.applicationRef,
          status: res.status,
          message: res.message,
          deliverySummary: res.delivery?.detail || 'Verification token queued.',
        });
        setPassword('');
        return;
      }

      const endpoint = mode === 'setup' ? '/api/auth/setup' : '/api/auth/login';
      const payload = mode === 'setup' ? { name, email, password } : { email, password };
      const res = await apiFetch<{ token: string; user: UserRecord }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  const container = (
    <div className="max-w-5xl w-full mx-auto my-auto grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
      <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-lg p-8 flex flex-col justify-between">
        <div>
          <div className="inline-flex items-center justify-center bg-white rounded-md p-3 border border-slate-200 mb-6">
            <Image
              src={AWM_LOGO_PATH}
              alt="AWM Cybersecurity Official Logo"
              width={96}
              height={96}
              priority
              referrerPolicy="no-referrer"
              className="h-24 w-auto object-contain"
            />
          </div>

          <h1 className="text-2xl md:text-3xl font-semibold tracking-tight text-white text-balance">
            AWM AI CYBER SECURITY PLATFORM
          </h1>
          <p className="mt-2 text-sm text-sky-400 font-medium">
            Enterprise, Personal &amp; Government Security Platform
          </p>
          <p className="mt-4 text-sm text-slate-400 leading-relaxed">
            Multi-tenant security testing, SIEM/SOC operations, lawful public OSINT, and
            human-governed investigation platform. Accounts require email verification and, for
            Enterprise or Government institutions, administrator approval prior to workspace access.
          </p>
        </div>

        <div className="mt-8 pt-6 border-t border-slate-800/80 space-y-2.5 text-xs text-slate-400">
          <div className="flex items-center gap-2 text-slate-300">
            <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
            <span>21 Native Pentesting Engines · 15 Native SIEM/SOC Components</span>
          </div>
          <div className="flex items-center gap-2 text-slate-300">
            <KeyRound className="w-4 h-4 text-sky-400 shrink-0" />
            <span>Strict Multi-Tenant &amp; Government Department Isolation</span>
          </div>
          <div className="pt-2 flex flex-wrap items-center gap-4 text-xs">
            <Link href="/" className="text-sky-400 hover:text-sky-300">
              Public Website
            </Link>
            <Link href="/verify-email" className="text-slate-300 hover:text-white">
              Verify Email
            </Link>
            <Link href="/reset-password" className="text-slate-300 hover:text-white">
              Reset Password
            </Link>
            <Link href="/status" className="text-slate-300 hover:text-white">
              Application Status
            </Link>
          </div>
          <p className="pt-1 text-slate-500">
            Built by AWM. Engineered by Eng. Abdulkadir Mohamud.
          </p>
        </div>
      </div>

      <div className="lg:col-span-6 bg-[#0c1322] border border-slate-800/80 rounded-lg p-8 flex flex-col justify-center">
        <div className="mb-5">
          <h2 className="text-xl font-semibold text-white">
            {mode === 'setup'
              ? 'Initialize Administrator Account'
              : mode === 'register'
                ? 'Request Platform Account'
                : 'Operator Sign In'}
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            {mode === 'setup'
              ? 'First-run setup: claim the primary Platform Super Admin account.'
              : mode === 'register'
                ? 'Create an isolated Personal, Enterprise, or Government verification request.'
                : 'Sign in with your verified AWM operator credentials.'}
          </p>
        </div>

        <div className="mb-5 flex gap-2 p-1 bg-[#070b14] border border-slate-800 rounded-md">
          {!initialized && !hasEnvPasscode && (
            <button
              type="button"
              onClick={() => {
                setMode('setup');
                setError(null);
                setRegOutcome(null);
              }}
              className={`flex-1 py-2 px-3 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                mode === 'setup' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Admin Setup
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setMode('login');
              setError(null);
              setRegOutcome(null);
            }}
            className={`flex-1 py-2 px-3 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              mode === 'login' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('register');
              setName('');
              setEmail('');
              setError(null);
              setRegOutcome(null);
            }}
            className={`flex-1 py-2 px-3 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              mode === 'register' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Register
          </button>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-md bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300 space-y-2">
            <div className="flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
            {(error.toLowerCase().includes('email verification') ||
              error.toLowerCase().includes('pending') ||
              error.toLowerCase().includes('approval')) && (
              <div className="flex flex-wrap items-center gap-3 pl-6 text-sky-300">
                <Link href="/verify-email" className="hover:underline">
                  Verify or resend token
                </Link>
                <Link href="/status" className="hover:underline">
                  Check application status
                </Link>
              </div>
            )}
          </div>
        )}

        {regOutcome && (
          <div className="mb-4 p-4 rounded-md bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-200 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-white">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Registration Recorded ({regOutcome.applicationRef})</span>
            </div>
            <p className="text-slate-300">{regOutcome.message}</p>
            <div className="font-mono text-[11px] text-slate-400">
              Status: {regOutcome.status} · {regOutcome.deliverySummary}
            </div>
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Link
                href="/verify-email"
                className="inline-flex items-center gap-1 text-sky-300 hover:underline font-medium"
              >
                <span>Complete Email Verification</span>
                <ArrowRight className="w-3 h-3" />
              </Link>
              <Link href="/status" className="text-slate-300 hover:underline">
                Track Status
              </Link>
            </div>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-3.5">
          {(mode === 'setup' || mode === 'register') && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                placeholder="Eng. Abdulkadir Mohamud"
              />
            </div>
          )}

          {mode === 'register' && (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Account Category
                </label>
                <select
                  value={accountCategory}
                  onChange={(e) => setAccountCategory(e.target.value as AccountCategory)}
                  className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                >
                  <option value="enterprise">Enterprise Security Operations</option>
                  <option value="personal">Personal Security Research</option>
                  <option value="government">Government / Public Sector Institution</option>
                </select>
              </div>

              {(accountCategory === 'enterprise' || accountCategory === 'government') && (
                <>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">
                      Invitation Token (Optional — if joining existing organization)
                    </label>
                    <input
                      type="text"
                      value={invitationToken}
                      onChange={(e) => setInvitationToken(e.target.value)}
                      className="w-full px-3.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                      placeholder="Paste single-use invitation token if invited"
                    />
                  </div>
                  {!invitationToken.trim() && (
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">
                        {accountCategory === 'government'
                          ? 'Government Institution Name'
                          : 'Enterprise Organization Name'}
                      </label>
                      <input
                        type="text"
                        required
                        value={organizationName}
                        onChange={(e) => setOrganizationName(e.target.value)}
                        className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
                        placeholder={
                          accountCategory === 'government'
                            ? 'National Cyber Defense Directorate'
                            : 'Acme Security Ops'
                        }
                      />
                    </div>
                  )}
                </>
              )}

              {accountCategory === 'government' && !invitationToken.trim() && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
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
                      className="w-full px-3 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white"
                      placeholder="Cyber Investigations Division"
                    />
                  </div>
                </div>
              )}
            </>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Operator Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
              placeholder="operator@domain.org"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              {mode === 'login' && hasEnvPasscode
                ? 'Password or Server Passcode'
                : 'Password (min 8 characters)'}
            </label>
            <input
              type="password"
              required
              minLength={mode === 'login' ? 1 : 8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
              placeholder="••••••••••••"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 px-4 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-sm font-medium rounded-md transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
          >
            {mode === 'register' ? <UserPlus className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
            <span>
              {loading
                ? 'Processing...'
                : mode === 'setup'
                  ? 'Claim Admin & Enter Workspace'
                  : mode === 'register'
                    ? 'Submit Registration Request'
                    : 'Sign In to Workspace'}
            </span>
          </button>

          {mode === 'login' && (
            <div className="pt-1 text-center text-[11px] text-slate-400">
              Forgot your password?{' '}
              <Link href="/reset-password" className="text-sky-400 hover:underline">
                Reset Password with Single-Use Token
              </Link>
            </div>
          )}

          {mode === 'register' && (
            <div className="pt-1 text-center text-[11px] text-slate-400">
              Need detailed onboarding options?{' '}
              <Link href="/register" className="text-sky-400 hover:underline">
                Open Full Registration Wizard
              </Link>
            </div>
          )}
        </form>
      </div>
    </div>
  );

  if (embedded) {
    return container;
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col justify-between p-6 md:p-10">
      {container}
      <footer className="max-w-5xl w-full mx-auto pt-6 text-center text-xs text-slate-500">
        AWM AI CYBER SECURITY PLATFORM · Built by AWM. Engineered by Eng. Abdulkadir Mohamud.
      </footer>
    </div>
  );
}
