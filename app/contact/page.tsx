import React from 'react';
import Link from 'next/link';
import PublicSiteLayout from '@/components/public/PublicSiteLayout';
import ContactForm from '@/components/public/ContactForm';

export default function ContactPage() {
  return (
    <PublicSiteLayout>
      <section className="max-w-7xl mx-auto px-6 py-16 grid grid-cols-1 lg:grid-cols-12 gap-10">
        <div className="lg:col-span-5 space-y-6">
          <div className="space-y-3">
            <div className="text-xs font-medium text-sky-400">Direct Platform Channel</div>
            <h1 className="text-3xl md:text-4xl font-bold tracking-tight text-white text-balance">
              Contact AWM Engineering &amp; Governance
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed">
              Inquiries submitted here are persisted directly to the platform database and audit log
              for Platform Super Admin review.
            </p>
          </div>

          <div className="p-6 bg-[#0c1322] border border-slate-800 rounded-lg space-y-4 text-xs">
            <div className="font-semibold text-white text-sm">Self-Service Account Workflows</div>
            <div className="space-y-2.5 text-slate-400">
              <p>
                Need an isolated workspace? Submit a Personal, Enterprise, or Government onboarding
                request directly through the{' '}
                <Link href="/register" className="text-sky-400 hover:underline">
                  Account Registration Portal
                </Link>
                .
              </p>
              <p>
                Already registered? Check verification or approval progress in the{' '}
                <Link href="/status" className="text-sky-400 hover:underline">
                  Application Status Tracker
                </Link>
                , or complete email verification at{' '}
                <Link href="/verify-email" className="text-sky-400 hover:underline">
                  Verify Email
                </Link>
                .
              </p>
            </div>
          </div>
        </div>

        <div className="lg:col-span-7">
          <ContactForm />
        </div>
      </section>
    </PublicSiteLayout>
  );
}
