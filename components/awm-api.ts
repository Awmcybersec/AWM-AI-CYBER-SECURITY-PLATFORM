'use client';

import awmOfficialLogo from '@/public/assets/aistudio/FB_IMG_1785710602404_b413568f.jpg';
import type { Severity } from '@/lib/types';

export const AWM_LOGO_PATH = awmOfficialLogo;

// Session token is held strictly in JS memory (never localStorage or sessionStorage)
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null) {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

export async function apiFetch<T = unknown>(
  url: string,
  options: RequestInit = {}
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (inMemoryToken) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }
  if (!(options.body instanceof FormData) && !headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(url, { ...options, headers });
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.error || `Request failed with HTTP ${res.status}`);
    }
    return data as T;
  }

  const text = await res.text();
  if (!res.ok) {
    throw new Error(text || `Request failed with HTTP ${res.status}`);
  }
  return text as unknown as T;
}

export function severityLabelClass(severity: Severity | string): string {
  switch (severity) {
    case 'critical':
      return 'text-rose-400 border-rose-500/40 bg-rose-950/40';
    case 'high':
      return 'text-orange-400 border-orange-500/40 bg-orange-950/40';
    case 'medium':
      return 'text-amber-300 border-amber-500/40 bg-amber-950/40';
    case 'low':
      return 'text-sky-300 border-sky-500/40 bg-sky-950/40';
    default:
      return 'text-slate-300 border-slate-700 bg-slate-900/60';
  }
}

export function statusColorClass(status: string): string {
  switch (status) {
    case 'OPERATIONAL':
    case 'completed':
    case 'authorized':
    case 'approved':
    case 'verified':
      return 'text-emerald-400';
    case 'DEGRADED':
    case 'running':
    case 'pending':
    case 'in_review':
      return 'text-amber-400';
    case 'FAILED':
    case 'BLOCKED':
    case 'failed':
    case 'revoked':
    case 'rejected':
      return 'text-rose-400';
    default:
      return 'text-slate-400';
  }
}
