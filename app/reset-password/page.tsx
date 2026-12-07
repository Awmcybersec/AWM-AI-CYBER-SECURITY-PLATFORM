'use client';

import React, { Suspense, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { KeyRound, CheckCircle2, AlertCircle, Mail, ArrowRight } from 'lucide-react';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import { apiFetch } from '@/components/awm-api';

function ResetPasswordContent() {
  const searchParams = useSearchParams();
  const initialToken = searchParams.get('token') || '';

  const [email, setEmail] = useState('');
  const [reqBusy, setReqBusy] = useState(false);
  const [reqMessage, setReqMessage] = useState<string | null>(null);

  const [token, setToken] = useState(initialToken);
  const [newPassword, setNewPassword] = useState('');
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [resetSuccess, setResetSuccess] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRequestReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setReqMessage(null);
    setReqBusy(true);
    try {
      const res = await apiFetch<{ message: string; delivery?: { detail?: string } }>('/api/auth/password-reset', {
        method: 'POST',
        body: JSON.stringify({ action: 'request', email }),
      });
      setReqMessage(res.delivery?.detail ? `${res.message} (${res.delivery.detail})` : res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to process password reset request');
    } finally {
      setReqBusy(false);
    }
  };

  const handleConfirmReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setConfirmBusy(true);
    try {
      await apiFetch<{ reset: boolean; message: string }>('/api/auth/password-reset', {
        method: 'POST',
        body: JSON.stringify({ action: 'confirm', token: token.trim(), newPassword }),
      });
      setResetSuccess(true);
      setNewPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Password reset confirmation failed');
    } finally {
      setConfirmBusy(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-6 py-16 space-y-8">
      <div className="space-y-2 max-w-2xl">
        <div className="text-xs font-medium text-sky-400">Account Recovery</div>
        <h1 className="text-3xl font-bold tracking-tight text-white">Operator Password Reset</h1>
        <p className="text-sm text-slate-300 leading-relaxed">
          Request a single-use password reset token or apply a verified token to rotate your password. Confirming a
          reset immediately invalidates all active sessions across devices.
        </p>
      </div>

      {error && (
        <div className="p-3.5 rounded-md bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300 flex items-start gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {resetSuccess ? (
        <div className="p-6 bg-[#0c1322] border border-emerald-500/40 rounded-lg space-y-4">
          <div className="flex items-center gap-2 text-emerald-400">
            <CheckCircle2 className="w-5 h-5" />
            <h2 className="text-base font-semibold text-white">Password Updated &amp; Active Sessions Revoked</h2>
          </div>
          <p className="text-sm text-slate-300">
            Your operator password has been re-hashed and stored with a fresh salt. All prior bearer sessions were
            terminated server-side.
          </p>
          <Link
            href="/login"
            className="inline-flex items-center gap-2 px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md"
          >
            <span>Sign In with New Password</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-6">
          <form
            onSubmit={handleRequestReset}
            className="md:col-span-5 p-6 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4"
          >
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Mail className="w-4 h-4 text-sky-400" />
              <span>1. Request Reset Token</span>
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Tokens expire automatically after 60 minutes and are delivered via configured mail transport or local
              outbox.
            </p>
            {reqMessage && (
              <div className="p-3 rounded bg-sky-950/40 border border-sky-500/40 text-xs text-sky-200">{reqMessage}</div>
            )}
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Operator Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@domain.org"
                className="w-full px-3.5 py-2 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <button
              type="submit"
              disabled={reqBusy}
              className="w-full py-2.5 px-4 border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium rounded-md"
            >
              {reqBusy ? 'Generating Reset Token...' : 'Request Reset Token'}
            </button>
          </form>

          <form
            onSubmit={handleConfirmReset}
            className="md:col-span-7 p-6 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4"
          >
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-sky-400" />
              <span>2. Apply Token &amp; Set New Password</span>
            </h2>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Single-Use Reset Token</label>
              <input
                type="text"
                required
                minLength={12}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste reset token"
                className="w-full px-3.5 py-2.5 text-xs font-mono bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                New Password (minimum 8 characters)
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full px-3.5 py-2.5 text-xs bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <button
              type="submit"
              disabled={confirmBusy}
              className="px-5 py-2.5 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-xs font-semibold rounded-md"
            >
              {confirmBusy ? 'Updating Password...' : 'Confirm Password Reset'}
            </button>
          </form>
        </div>
      )}
    </div>
  );
}

export default function ResetPasswordPage() {
  return (
    <PublicSiteLayout>
      <Suspense fallback={<div className="py-20 text-center text-xs text-slate-400">Preparing password reset...</div>}>
        <ResetPasswordContent />
      </Suspense>
    </PublicSiteLayout>
  );
}
