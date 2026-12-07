'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Menu, X } from 'lucide-react';
import { AwmBrandLogo } from './SiteMedia';

const NAV_LINKS = [
  { href: '/platform', label: 'Platform' },
  { href: '/solutions', label: 'Solutions' },
  { href: '/technology', label: 'Technology' },
  { href: '/security', label: 'Security' },
  { href: '/about', label: 'About' },
  { href: '/contact', label: 'Contact' },
];

export default function PublicSiteLayout({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#070b14]/95 backdrop-blur">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          {/* Zone 1: Single text element Brand Wordmark */}
          <Link
            href="/"
            className="text-base font-bold tracking-tight text-white whitespace-nowrap shrink-0 hover:text-sky-400 transition-colors"
          >
            AWM CYBER SECURITY
          </Link>

          {/* Zone 2: 5 single-line text nav links */}
          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-400">
            {NAV_LINKS.map((item) => {
              const active = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`whitespace-nowrap shrink-0 transition-colors hover:text-white ${
                    active ? 'text-white underline underline-offset-8 decoration-sky-500' : ''
                  }`}
                >
                  {item.label}
                </Link>
              );
            })}
          </nav>

          {/* Zone 3: 1 primary CTA action */}
          <div className="flex items-center gap-3 shrink-0">
            <Link
              href="/workspace"
              className="hidden sm:inline-flex items-center justify-center px-4 py-2 text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              Launch Workspace
            </Link>
            <button
              type="button"
              onClick={() => setMobileOpen(!mobileOpen)}
              className="md:hidden p-2 text-slate-300 hover:text-white"
              aria-label="Toggle site navigation"
            >
              {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {mobileOpen && (
          <div className="md:hidden border-t border-slate-800 bg-[#0c1322] px-6 py-4 space-y-3">
            <nav className="flex flex-col space-y-2.5 text-sm">
              {NAV_LINKS.map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  onClick={() => setMobileOpen(false)}
                  className={`py-1.5 ${
                    pathname === item.href ? 'text-sky-400 font-medium' : 'text-slate-300'
                  }`}
                >
                  {item.label}
                </Link>
              ))}
            </nav>
            <div className="pt-3 border-t border-slate-800 flex items-center gap-3">
              <Link
                href="/workspace"
                onClick={() => setMobileOpen(false)}
                className="flex-1 text-center py-2.5 px-4 text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 rounded-md"
              >
                Launch Workspace
              </Link>
              <Link
                href="/login"
                onClick={() => setMobileOpen(false)}
                className="py-2.5 px-4 text-xs font-medium text-slate-200 border border-slate-700 rounded-md"
              >
                Sign In
              </Link>
            </div>
          </div>
        )}
      </header>

      <main className="flex-1">{children}</main>

      {/* Quiet Editorial Footer */}
      <footer className="border-t border-slate-800/80 bg-[#060911]">
        <div className="max-w-7xl mx-auto px-6 py-12 grid grid-cols-1 md:grid-cols-12 gap-8">
          <div className="md:col-span-5 space-y-4">
            <div className="flex items-center gap-3">
              <AwmBrandLogo size={36} />
              <div>
                <div className="text-sm font-semibold text-white">
                  AWM AI CYBER SECURITY PLATFORM
                </div>
                <div className="text-xs text-slate-400">
                  Native Security Testing, SIEM/SOC &amp; Sovereign Intelligence
                </div>
              </div>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed max-w-md">
              Unified security engineering platform combining 21 native assessment engines,
              15 SIEM/SOC detection components, and multi-tenant government and enterprise governance.
            </p>
            <p className="text-xs text-slate-500">
              Built by AWM. Engineered by Eng. Abdulkadir Mohamud.
            </p>
          </div>

          <div className="md:col-span-3 space-y-2.5 text-xs">
            <div className="font-semibold text-slate-200">Platform</div>
            <ul className="space-y-2 text-slate-400">
              <li>
                <Link href="/platform" className="hover:text-white transition-colors">
                  Architecture &amp; Engines
                </Link>
              </li>
              <li>
                <Link href="/solutions" className="hover:text-white transition-colors">
                  Account Categories
                </Link>
              </li>
              <li>
                <Link href="/technology" className="hover:text-white transition-colors">
                  Security &amp; Cryptography
                </Link>
              </li>
              <li>
                <Link href="/about" className="hover:text-white transition-colors">
                  Engineering Principles
                </Link>
              </li>
            </ul>
          </div>

          <div className="md:col-span-4 space-y-2.5 text-xs">
            <div className="font-semibold text-slate-200">Access &amp; Governance</div>
            <ul className="space-y-2 text-slate-400">
              <li>
                <Link href="/register" className="hover:text-white transition-colors">
                  Request Account Access
                </Link>
              </li>
              <li>
                <Link href="/login" className="hover:text-white transition-colors">
                  Operator Sign In
                </Link>
              </li>
              <li>
                <Link href="/security" className="hover:text-white transition-colors">
                  Security &amp; Governance
                </Link>
              </li>
              <li>
                <Link href="/verify-email" className="hover:text-white transition-colors">
                  Verify Email Address
                </Link>
              </li>
              <li>
                <Link href="/reset-password" className="hover:text-white transition-colors">
                  Reset Password
                </Link>
              </li>
              <li>
                <Link href="/status" className="hover:text-white transition-colors">
                  Check Application Status
                </Link>
              </li>
              <li>
                <Link href="/contact" className="hover:text-white transition-colors">
                  Contact &amp; Disclosures
                </Link>
              </li>
            </ul>
          </div>
        </div>
        <div className="border-t border-slate-800/60">
          <div className="max-w-7xl mx-auto px-6 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-500">
            <span>AWM AI CYBER SECURITY PLATFORM</span>
            <span>Real Engines · Real Tests · Real Evidence · Human-Governed</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
