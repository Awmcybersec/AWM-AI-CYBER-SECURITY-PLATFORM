'use client';

import React, { useState } from 'react';
import { CheckCircle2, AlertCircle, Send } from 'lucide-react';
import { apiFetch } from '@/components/awm-api';

export default function ContactForm() {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [accountCategory, setAccountCategory] = useState('enterprise');
  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState<{
    inquiryId: string;
    createdAt: string;
    message: string;
  } | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        inquiryId: string;
        createdAt: string;
        message: string;
      }>('/api/contact', {
        method: 'POST',
        body: JSON.stringify({
          name,
          email,
          organization,
          accountCategory,
          subject,
          message,
        }),
      });
      setSubmitted({
        inquiryId: res.inquiryId,
        createdAt: res.createdAt,
        message: res.message,
      });
      setName('');
      setEmail('');
      setOrganization('');
      setSubject('');
      setMessage('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to submit inquiry');
    } finally {
      setLoading(false);
    }
  };

  if (submitted) {
    return (
      <div className="p-7 bg-[#0c1322] border border-emerald-500/40 rounded-lg space-y-4">
        <div className="flex items-center gap-2.5 text-emerald-400">
          <CheckCircle2 className="w-5 h-5 shrink-0" />
          <h2 className="text-base font-semibold text-white">Inquiry Recorded</h2>
        </div>
        <p className="text-sm text-slate-300">{submitted.message}</p>
        <div className="p-4 bg-[#070b14] border border-slate-800 rounded text-xs font-mono text-slate-300 space-y-1 tabular-nums">
          <div>Inquiry Reference: {submitted.inquiryId}</div>
          <div>Recorded Timestamp: {submitted.createdAt}</div>
        </div>
        <button
          type="button"
          onClick={() => setSubmitted(null)}
          className="px-4 py-2 text-xs font-medium text-sky-400 border border-slate-700 hover:bg-slate-800 rounded-md"
        >
          Submit Another Inquiry
        </button>
      </div>
    );
  }

  return (
    <form
      onSubmit={handleSubmit}
      className="p-7 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4"
    >
      <h2 className="text-base font-semibold text-white">Send Engineering or Governance Inquiry</h2>

      {error && (
        <div className="p-3 rounded-md bg-rose-950/50 border border-rose-500/40 text-xs text-rose-300 flex items-start gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
          <input
            type="text"
            required
            minLength={2}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Your full name"
            className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="name@organization.org"
            className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">
            Organization or Institution (Optional)
          </label>
          <input
            type="text"
            value={organization}
            onChange={(e) => setOrganization(e.target.value)}
            placeholder="Organization name"
            className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">Inquiry Category</label>
          <select
            value={accountCategory}
            onChange={(e) => setAccountCategory(e.target.value)}
            className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
          >
            <option value="enterprise">Enterprise Deployment</option>
            <option value="government">Government / Sovereign Verification</option>
            <option value="personal">Personal Research Account</option>
            <option value="technical_support">Technical Support</option>
            <option value="security_disclosure">Security Disclosure</option>
            <option value="general">General Inquiry</option>
          </select>
        </div>
      </div>

      <div>
        <label className="block text-xs font-medium text-slate-300 mb-1.5">Subject</label>
        <input
          type="text"
          required
          minLength={3}
          value={subject}
          onChange={(e) => setSubject(e.target.value)}
          placeholder="Concise summary of your inquiry"
          className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
        />
      </div>

      <div>
        <label className="block text-xs font-medium text-slate-300 mb-1.5">Message</label>
        <textarea
          rows={5}
          required
          minLength={10}
          value={message}
          onChange={(e) => setMessage(e.target.value)}
          placeholder="Describe your operational requirements, deployment environment, or governance question..."
          className="w-full px-3.5 py-2 text-sm bg-[#070b14] border border-slate-800 rounded-md text-white focus:outline-none focus:border-sky-500"
        />
      </div>

      <button
        type="submit"
        disabled={loading}
        className="px-6 py-2.5 bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white text-sm font-semibold rounded-md transition-colors inline-flex items-center gap-2 whitespace-nowrap"
      >
        <Send className="w-4 h-4" />
        <span>{loading ? 'Submitting Inquiry...' : 'Submit Inquiry'}</span>
      </button>
    </form>
  );
}
