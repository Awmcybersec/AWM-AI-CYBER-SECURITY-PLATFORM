'use client';

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { Search, AlertCircle } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { apiFetch } from '@/components/awm-api';

interface ApplicationLookupResult {
  found: boolean;
  application: {
    application_ref: string;
    account_category: string;
    registration_mode: string;
    requested_org_name?: string | null;
    requested_department_name?: string | null;
    email_verified: number;
    email_verified_at?: string | null;
    status: string;
    review_notes?: string | null;
    reviewed_at?: string | null;
    created_at: string;
    updated_at: string;
  } | null;
}

function StatusTrackerContent() {
  const searchParams = useSearchParams();
  const [email, setEmail] = useState(searchParams.get('email') || '');
  const [applicationRef, setApplicationRef] = useState(searchParams.get('applicationRef') || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ApplicationLookupResult | null>(null);

  const performLookup = useCallback(async (lookupEmail: string, lookupRef: string) => {
    setError(null);
    setLoading(true);
    try {
      const qs = new URLSearchParams({
        email: lookupEmail.trim(),
        applicationRef: lookupRef.trim(),
      });
      const res = await apiFetch<ApplicationLookupResult>(`/api/auth/application-status?${qs}`);
      setResult(res);
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : 'Status lookup failed');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const qEmail = searchParams.get('email');
    const qRef = searchParams.get('applicationRef');
    if (!qEmail || !qRef) return;
    let active = true;
    const qs = new URLSearchParams({
      email: qEmail.trim(),
      applicationRef: qRef.trim(),
    });
    apiFetch<ApplicationLookupResult>(`/api/auth/application-status?${qs}`)
      .then((res) => {
        if (active) setResult(res);
      })
      .catch((err) => {
        if (active) {
          setResult(null);
          setError(err instanceof Error ? err.message : 'Status lookup failed');
        }
      });
    return () => {
      active = false;
    };
  }, [searchParams]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await performLookup(email, applicationRef);
  };

  return (
    <div className="max-w-4xl mx-auto px-6 py-16 space-y-8">
      <div className="max-w-2xl space-y-2">
        <div className="text-xs font-medium text-sky-400">Onboarding Verification Tracker</div>
        <h1 className="text-3xl font-bold tracking-tight text-white">
          Check Application Status
        </h1>
        <p className="text-sm text-slate-300 leading-relaxed">
          Enter your registered email address and application reference issued during signup to
          inspect email verification and administrator approval state.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="p-6 bg-[#0c1322] border border-slate-800 rounded-lg grid grid-cols-1 md:grid-cols-12 gap-4 items-end"
      >
        <div className="md:col-span-5">
          <label className="block text-xs font-medium text-slate-300 mb-1.5">
            Registered Email
          </label>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="operator@domain.org"
            className="w-full px-3.5 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
          />
        </div>
        <div className="md:col-span-4">
          <label className="block text-xs font-medium text-slate-300 mb-1.5">
            Application Reference
          </label>
          <input
            type="text"
            required
            value={applicationRef}
            onChange={(e) => setApplicationRef(e.target.value)}
            placeholder="AWM-APP-2026-..."
            className="w-full px-3.5 py-2 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
          />
        </div>
        <div className="md:col-span-3">
          <button
            type="submit"
            disabled={loading}
            className="w-full py-2 px-4 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-xs font-semibold rounded-md inline-flex items-center justify-center gap-1.5 whitespace-nowrap"
          >
            <Search className="w-3.5 h-3.5" />
            <span>{loading ? 'Checking...' : 'Check Status'}</span>
          </button>
        </div>
      </form>

      {error && (
        <div className="p-3.5 rounded-md bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300 flex items-start gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {result?.application && (
        <div className="p-7 bg-[#0c1322] border border-slate-800 rounded-lg space-y-5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800">
            <div>
              <div className="font-mono text-sky-400">{result.application.application_ref}</div>
              <div className="text-base font-semibold text-white mt-0.5">
                {result.application.account_category.toUpperCase()} Account Application
              </div>
            </div>
            <div className="font-mono text-sm font-semibold text-amber-300">
              {result.application.status}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 tabular-nums">
            <div className="p-3.5 bg-[#070b14] border border-slate-800 rounded">
              <div className="text-slate-400">Email Ownership Verified</div>
              <div className="text-white font-medium mt-1">
                {result.application.email_verified ? 'Verified' : 'Pending Email Verification'}
              </div>
            </div>
            <div className="p-3.5 bg-[#070b14] border border-slate-800 rounded">
              <div className="text-slate-400">Registration Mode</div>
              <div className="text-white font-medium mt-1">
                {result.application.registration_mode}
              </div>
            </div>
            {result.application.requested_org_name && (
              <div className="p-3.5 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-400">Requested Organization</div>
                <div className="text-white font-medium mt-1">
                  {result.application.requested_org_name}
                </div>
              </div>
            )}
            {result.application.requested_department_name && (
              <div className="p-3.5 bg-[#070b14] border border-slate-800 rounded">
                <div className="text-slate-400">Requested Department</div>
                <div className="text-white font-medium mt-1">
                  {result.application.requested_department_name}
                </div>
              </div>
            )}
          </div>

          {result.application.review_notes && (
            <div className="p-3.5 bg-[#070b14] border border-slate-800 rounded text-slate-300">
              <span className="text-slate-400">Reviewer Notes:</span>{' '}
              {result.application.review_notes}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-4 pt-2 text-xs">
            {!result.application.email_verified && (
              <Link href="/verify-email" className="text-sky-400 hover:underline font-medium">
                Complete Email Verification
              </Link>
            )}
            {(result.application.status === 'APPROVED' ||
              result.application.status === 'active') && (
              <Link href="/login" className="text-emerald-400 hover:underline font-medium">
                Sign In to Platform Workspace
              </Link>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default function StatusPage() {
  return (
    <PublicSiteLayout>
      <Suspense
        fallback={
          <div className="py-20 text-center text-xs text-slate-400">
            Loading application tracker...
          </div>
        }
      >
        <StatusTrackerContent />
      </Suspense>
    </PublicSiteLayout>
  );
}
