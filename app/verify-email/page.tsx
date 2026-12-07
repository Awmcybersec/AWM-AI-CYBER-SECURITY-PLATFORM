'use client';

import React, { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { CheckCircle2, AlertCircle, MailCheck, RefreshCw, ArrowRight } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { apiFetch } from '@/components/awm-api';

function VerifyEmailContent() {
  const searchParams = useSearchParams();
  const initialToken = searchParams.get('token') || '';
  const autoTriggered = useRef(false);

  const [token, setToken] = useState(initialToken);
  const [resendEmail, setResendEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [resendBusy, setResendBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [verifiedState, setVerifiedState] = useState<{
    nextStatus: string;
    canLoginNow: boolean;
    applicationRef: string | null;
    message: string;
  } | null>(null);
  const [resendMsg, setResendMsg] = useState<string | null>(null);

  const submitVerify = useCallback(async (tok: string) => {
    const clean = tok.trim();
    if (!clean) return;
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch<{
        verified: boolean;
        nextStatus: string;
        canLoginNow: boolean;
        applicationRef: string | null;
        message: string;
      }>('/api/auth/verify-email', {
        method: 'POST',
        body: JSON.stringify({ token: clean }),
      });
      setVerifiedState({
        nextStatus: res.nextStatus,
        canLoginNow: res.canLoginNow,
        applicationRef: res.applicationRef,
        message: res.message,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Email verification failed');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialToken && !autoTriggered.current) {
      autoTriggered.current = true;
      void submitVerify(initialToken);
    }
  }, [initialToken, submitVerify]);

  const handleVerifyForm = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitVerify(token);
  };

  const handleResend = async (e: React.FormEvent) => {
    e.preventDefault();
    setResendBusy(true);
    setResendMsg(null);
    setError(null);
    try {
      const res = await apiFetch<{ message: string; delivery?: { detail?: string } | null }>(
        '/api/auth/resend-verification',
        {
          method: 'POST',
          body: JSON.stringify({ email: resendEmail }),
        }
      );
      setResendMsg(
        res.delivery?.detail ? `${res.message} (${res.delivery.detail})` : res.message
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to process resend request');
    } finally {
      setResendBusy(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-6 py-16 grid grid-cols-1 md:grid-cols-12 gap-8">
      <div className="md:col-span-7 space-y-5">
        <div className="space-y-2">
          <div className="text-xs font-medium text-sky-400">Account Verification</div>
          <h1 className="text-3xl font-bold tracking-tight text-white">Verify Email Ownership</h1>
          <p className="text-sm text-slate-300 leading-relaxed">
            Paste the verification token delivered to your email or outbox, or open this page
            directly from your verification link.
          </p>
        </div>

        {error && (
          <div className="p-3.5 rounded-md bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300 flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {verifiedState ? (
          <div className="p-6 bg-[#0c1322] border border-emerald-500/40 rounded-lg space-y-4">
            <div className="flex items-center gap-2 text-emerald-400">
              <CheckCircle2 className="w-5 h-5 shrink-0" />
              <h2 className="text-base font-semibold text-white">Email Verified</h2>
            </div>
            <p className="text-sm text-slate-300">{verifiedState.message}</p>
            <div className="p-3.5 bg-[#070b14] border border-slate-800 rounded text-xs font-mono text-slate-300 space-y-1">
              <div>Next Lifecycle Status: {verifiedState.nextStatus}</div>
              {verifiedState.applicationRef && (
                <div>Application Reference: {verifiedState.applicationRef}</div>
              )}
              <div>Immediate Sign-In Allowed: {verifiedState.canLoginNow ? 'Yes' : 'Pending Approval'}</div>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              {verifiedState.canLoginNow ? (
                <Link
                  href="/login"
                  className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md"
                >
                  <span>Sign In Now</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
              ) : (
                <Link
                  href="/status"
                  className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md"
                >
                  <span>Check Approval Status</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
              )}
            </div>
          </div>
        ) : (
          <form
            onSubmit={handleVerifyForm}
            className="p-6 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4"
          >
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Email Verification Token
              </label>
              <input
                type="text"
                required
                minLength={16}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste verification token"
                className="w-full px-3.5 py-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="px-5 py-2.5 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-xs font-semibold rounded-md inline-flex items-center gap-2"
            >
              <MailCheck className="w-4 h-4" />
              <span>{loading ? 'Verifying Token...' : 'Verify Email Address'}</span>
            </button>
          </form>
        )}
      </div>

      <div className="md:col-span-5">
        <form
          onSubmit={handleResend}
          className="p-6 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4"
        >
          <h2 className="text-sm font-semibold text-white">Resend Verification Token</h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            Issuing a fresh verification token automatically invalidates any previous unused token
            for your account.
          </p>
          {resendMsg && (
            <div className="p-3 rounded-md bg-sky-950/40 border border-sky-500/40 text-xs text-sky-200">
              {resendMsg}
            </div>
          )}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Registered Email Address
            </label>
            <input
              type="email"
              required
              value={resendEmail}
              onChange={(e) => setResendEmail(e.target.value)}
              placeholder="operator@domain.org"
              className="w-full px-3.5 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
            />
          </div>
          <button
            type="submit"
            disabled={resendBusy}
            className="w-full py-2.5 px-4 border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium rounded-md inline-flex items-center justify-center gap-2"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>{resendBusy ? 'Issuing Token...' : 'Request New Verification Token'}</span>
          </button>
        </form>
      </div>
    </div>
  );
}

export default function VerifyEmailPage() {
  return (
    <PublicSiteLayout>
      <Suspense
        fallback={
          <div className="py-20 text-center text-xs text-slate-400">
            Preparing email verification...
          </div>
        }
      >
        <VerifyEmailContent />
      </Suspense>
    </PublicSiteLayout>
  );
}
