'use client';

import React, { useEffect, useState } from 'react';
import LoginScreen from '@/components/LoginScreen';
import AwmShell from '@/components/AwmShell';
import { apiFetch } from '@/components/awm-api';
import type { UserRecord } from '@/lib/types';

export default function WorkspacePage() {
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
      .catch(() => {
        setStatus((prev) => ({ ...prev, loading: false }));
      });
  }, []);

  if (status.loading) {
    return (
      <div className="min-h-screen bg-[#070b14] flex items-center justify-center text-xs text-slate-400">
        Initializing AWM AI Cyber Security Workspace...
      </div>
    );
  }

  if (!status.user) {
    return (
      <LoginScreen
        initialized={status.initialized}
        hasEnvPasscode={status.hasEnvPasscode}
        onAuthenticated={(user) => setStatus((prev) => ({ ...prev, initialized: true, user }))}
      />
    );
  }

  return (
    <AwmShell
      user={status.user}
      onUserUpdated={(nextUser) => setStatus((prev) => ({ ...prev, user: nextUser }))}
      onLoggedOut={() => setStatus((prev) => ({ ...prev, user: null }))}
    />
  );
}
