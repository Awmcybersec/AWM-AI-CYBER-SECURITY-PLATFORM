'use client';

import React, { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import LoginScreen from '@/components/LoginScreen';
import { apiFetch } from '@/components/awm-api';
import type { UserRecord } from '@/lib/types';

export default function LoginPage() {
  const router = useRouter();
  const [status, setStatus] = useState<{
    loading: boolean;
    initialized: boolean;
    hasEnvPasscode: boolean;
    user: UserRecord | null;
  }>({
    loading: true,
    initialized: true,
    hasEnvPasscode: false,
    user: null,
  });

  useEffect(() => {
    apiFetch<{
      initialized: boolean;
      hasEnvPasscode: boolean;
      authenticated: boolean;
      user: UserRecord | null;
    }>('/api/auth/status')
      .then((res) => {
        setStatus({
          loading: false,
          initialized: res.initialized,
          hasEnvPasscode: res.hasEnvPasscode,
          user: res.user,
        });
      })
      .catch(() => setStatus((prev) => ({ ...prev, loading: false })));
  }, []);

  return (
    <PublicSiteLayout>
      <section className="max-w-6xl mx-auto px-6 py-12">
        {status.loading ? (
          <div className="py-20 text-center text-xs text-slate-400">
            Checking platform authentication status...
          </div>
        ) : status.user ? (
          <div className="max-w-lg mx-auto p-8 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4">
            <h1 className="text-xl font-semibold text-white">Operator Session Active</h1>
            <p className="text-sm text-slate-300">
              Currently signed in as <span className="font-mono text-sky-400">{status.user.email}</span>.
            </p>
            <div className="flex items-center gap-3 pt-2">
              <Link
                href="/workspace"
                className="px-5 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-md"
              >
                Enter Workspace
              </Link>
              <Link
                href="/status"
                className="px-4 py-2.5 border border-slate-700 text-slate-200 text-xs rounded-md"
              >
                View Application Status
              </Link>
            </div>
          </div>
        ) : (
          <LoginScreen
            embedded
            initialized={status.initialized}
            hasEnvPasscode={status.hasEnvPasscode}
            onAuthenticated={() => {
              router.push('/workspace');
            }}
          />
        )}
      </section>
    </PublicSiteLayout>
  );
}
