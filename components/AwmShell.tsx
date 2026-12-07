'use client';

import React, { Component, useEffect, useState } from 'react';
import dynamic from 'next/dynamic';
import Image from 'next/image';
import Link from 'next/link';
import { motion, AnimatePresence } from 'motion/react';
import {
  LayoutDashboard,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Globe,
  Radar,
  Network,
  Zap,
  Database,
  FileCode2,
  Search,
  Lock,
  Webhook,
  KeyRound,
  Code2,
  PackageSearch,
  KeySquare,
  Box,
  Cloud,
  Smartphone,
  Cable,
  Radio,
  Server,
  AlertOctagon,
  FileCheck2,
  FileText,
  History,
  Sparkles,
  Cpu,
  Users,
  Settings,
  Bell,
  LogOut,
  Menu,
  X,
  Briefcase,
  Terminal,
  Crosshair,
  Hash,
  Layers,
  GitBranch,
  HardDrive,
  Monitor,
  BrainCircuit,
  Landmark,
  RadioTower,
} from 'lucide-react';
import { AWM_LOGO_PATH, apiFetch, setAuthToken } from './awm-api';
import { OverviewView, SecurityOperationsView } from './OverviewAndOps';
import WebSecurityStudio from './WebSecurityStudio';
import DastStudio from './studios/DastStudio';
import NetworkStudio from './studios/NetworkStudio';
import { FuzzingStudio, SqliStudio } from './studios/FuzzingAndSqliStudios';
import { ApiSecurityStudio, TemplatesStudio } from './studios/TemplatesAndApiStudios';
import { DnsTlsStudio, ReconStudio } from './studios/ReconAndTlsStudios';
import { AuthAccessStudio, JwtAnalyzerStudio } from './studios/AuthAndJwtStudios';
import { SastStudio, ScaStudio, SecretsStudio } from './studios/CodeAndSupplyChainStudios';
import { CloudIacStudio, ContainerStudio, IotOtStudio, MobileStudio } from './studios/InfraAndMobileStudios';
import { OastStudio, WebSocketStudio } from './studios/RealtimeAndOastStudios';
import RuntimeManagerView from './studios/RuntimeManagerView';
import TerminalStudio from './studios/TerminalStudio';
import { ExploitationStudio, PasswordAuditStudio } from './studios/ExploitationAndPasswordStudios';
import AiAutonomousControlCenter from './studios/AiAutonomousControlCenter';
import SocWorkspace from './studios/SocWorkspace';
import AiIntelligenceCenter from './studios/AiIntelligenceCenter';
import GovernmentIntelligenceCenter from './studios/GovernmentIntelligenceCenter';
import TelecomGeoWorkspace from './studios/TelecomGeoWorkspace';
import SoftwareSecurityWorkspace from './studios/SoftwareSecurityWorkspace';
import CyberProtectionWorkspace from './studios/CyberProtectionWorkspace';

const KaliDesktopStudio = dynamic(() => import('./studios/KaliDesktopStudio'), {
  ssr: false,
  loading: () => (
    <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-6 text-xs text-slate-300 font-mono">
      Initializing AWM Kali Full Desktop &amp; noVNC client...
    </div>
  ),
});

class KaliStudioBoundary extends Component<
  { children: React.ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error?.message || 'Failed to load Kali Desktop module' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="bg-[#0c1322] border border-rose-500/40 rounded-lg p-5 space-y-3 text-xs">
          <div className="text-rose-300 font-semibold">Kali Desktop Client Load Error</div>
          <p className="text-slate-300 font-mono">{this.state.message}</p>
          <div className="flex items-center gap-2">
            <button
              onClick={() => window.location.reload()}
              className="px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded"
            >
              Reload Application Assets
            </button>
            <button
              onClick={() => this.setState({ hasError: false, message: '' })}
              className="px-3 py-1.5 bg-[#070b14] border border-slate-700 text-slate-200 rounded"
            >
              Retry Mount
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
import { AssetIntelligenceView, AttackPathView, EngagementsView } from './EngagementAndIntelViews';
import {
  AdministrationView,
  AiIntelligenceView,
  AssetInventoryView,
  EngineHealthView,
  EvidenceVaultView,
  FindingsView,
  ReportsView,
  ScanHistoryView,
  SettingsView,
} from './GovernanceAndAiViews';
import type { UserRecord } from '@/lib/types';

interface NavGroup {
  label: string;
  items: Array<{ id: string; label: string; icon: React.ComponentType<{ className?: string }> }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Command & Operations',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'intel_center', label: 'AI Intelligence Center', icon: BrainCircuit },
      { id: 'software_security', label: 'Software Security Eng', icon: Code2 },
      { id: 'cyber_protection', label: 'Cyber Protection', icon: ShieldAlert },
      { id: 'gov_center', label: 'Government Intelligence', icon: Landmark },
      { id: 'telecom_geo', label: 'Telecom & Geospatial', icon: RadioTower },
      { id: 'ai_bug_hunter', label: 'AI Bug Hunter Control', icon: Sparkles },
      { id: 'soc_operations', label: 'AI SOC & SIEM Center', icon: ShieldCheck },
      { id: 'engagements', label: 'Engagements', icon: Briefcase },
      { id: 'secops', label: 'Security Operations', icon: Shield },
      { id: 'terminal', label: 'Terminal Studio', icon: Terminal },
      { id: 'kali_desktop', label: 'Kali Full Desktop', icon: Monitor },
      { id: 'runtimes', label: 'Hybrid Runtimes', icon: HardDrive },
    ],
  },
  {
    label: 'Dynamic & Offensive Studios',
    items: [
      { id: 'web_studio', label: 'Web Security', icon: Globe },
      { id: 'dast', label: 'DAST', icon: Radar },
      { id: 'network', label: 'Network Discovery', icon: Network },
      { id: 'fuzzing', label: 'Fuzzing', icon: Zap },
      { id: 'sqli', label: 'SQL Security', icon: Database },
      { id: 'templates', label: 'Vulnerability Scanner', icon: FileCode2 },
      { id: 'exploitation', label: 'Exploitation Validation', icon: Crosshair },
      { id: 'password_audit', label: 'Password & Hash Audit', icon: Hash },
    ],
  },
  {
    label: 'Recon, API & Auth',
    items: [
      { id: 'recon', label: 'Reconnaissance', icon: Search },
      { id: 'dns_tls', label: 'DNS & TLS', icon: Lock },
      { id: 'api_security', label: 'API Security', icon: Webhook },
      { id: 'auth_access', label: 'Authentication & Access', icon: KeyRound },
      { id: 'jwt', label: 'JWT Analyzer', icon: Lock },
    ],
  },
  {
    label: 'Code & Supply Chain',
    items: [
      { id: 'sast', label: 'SAST', icon: Code2 },
      { id: 'sca', label: 'SCA', icon: PackageSearch },
      { id: 'secrets', label: 'Secrets Scanner', icon: KeySquare },
    ],
  },
  {
    label: 'Infra, Mobile, IoT/OT & OAST',
    items: [
      { id: 'container', label: 'Container Security', icon: Box },
      { id: 'cloud_iac', label: 'Cloud & Infrastructure', icon: Cloud },
      { id: 'mobile', label: 'Mobile Security', icon: Smartphone },
      { id: 'iot_ot', label: 'IoT & OT Inventory', icon: RadioTower },
      { id: 'websocket', label: 'WebSocket Security', icon: Cable },
      { id: 'oast', label: 'OAST', icon: Radio },
    ],
  },
  {
    label: 'Intelligence & Governance',
    items: [
      { id: 'asset_intel', label: 'Asset Intelligence', icon: Layers },
      { id: 'attack_paths', label: 'Attack Paths', icon: GitBranch },
      { id: 'assets', label: 'Asset Registry', icon: Server },
      { id: 'findings', label: 'Findings', icon: AlertOctagon },
      { id: 'evidence', label: 'Evidence', icon: FileCheck2 },
      { id: 'reports', label: 'Reports', icon: FileText },
      { id: 'scans', label: 'Scan History', icon: History },
    ],
  },
  {
    label: 'System B — Optional AI',
    items: [{ id: 'ai_intelligence', label: 'AI Security Intelligence', icon: Sparkles }],
  },
  {
    label: 'Platform Control',
    items: [
      { id: 'engine_health', label: 'Engine Management', icon: Cpu },
      { id: 'admin', label: 'Administration', icon: Users },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
  },
];

export default function AwmShell({
  user,
  onUserUpdated,
  onLoggedOut,
}: {
  user: UserRecord;
  onUserUpdated?: (nextUser: UserRecord) => void;
  onLoggedOut: () => void;
}) {
  const [switchedUser, setSwitchedUser] = useState<UserRecord | null>(null);
  const currentUser = switchedUser && switchedUser.id === user.id ? switchedUser : user;
  const [activeView, setActiveView] = useState('overview');
  const [tenantGeneration, setTenantGeneration] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifications, setNotifications] = useState<
    Array<{ id: string; title: string; message: string; read: number; link_view: string | null }>
  >([]);
  const [availableOrgs, setAvailableOrgs] = useState<Array<{ id: string; name: string }>>([]);
  const [availableDepts, setAvailableDepts] = useState<
    Array<{ id: string; name: string; institution_id: string }>
  >([]);
  const [switchError, setSwitchError] = useState<string | null>(null);

  const isPendingVerification = Boolean(
    currentUser.account_status &&
      currentUser.account_status !== 'active' &&
      currentUser.account_status !== 'APPROVED'
  );

  const loadNotifications = async () => {
    if (isPendingVerification) return;
    try {
      const res = await apiFetch<{ notifications?: typeof notifications }>('/api/notifications');
      setNotifications(Array.isArray(res?.notifications) ? res.notifications : []);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (isPendingVerification) return;
    let active = true;
    apiFetch<{ notifications?: typeof notifications }>('/api/notifications')
      .then((res) => {
        if (active) setNotifications(Array.isArray(res?.notifications) ? res.notifications : []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [activeView, isPendingVerification, tenantGeneration]);

  useEffect(() => {
    if (isPendingVerification) return;
    let active = true;
    apiFetch<{
      organizations?: Array<{ id: string; name: string }>;
      departments?: Array<{ id: string; name: string; institution_id: string }>;
    }>('/api/tenants')
      .then((res) => {
        if (!active) return;
        setAvailableOrgs(Array.isArray(res?.organizations) ? res.organizations : []);
        setAvailableDepts(Array.isArray(res?.departments) ? res.departments : []);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [isPendingVerification]);

  const handleTenantSwitch = async (organizationId: string, departmentId: string | null) => {
    setSwitchError(null);
    try {
      const res = await apiFetch<{ user: UserRecord }>('/api/tenants/switch', {
        method: 'POST',
        body: JSON.stringify({ organizationId, departmentId }),
      });
      setSwitchedUser(res.user);
      onUserUpdated?.(res.user);
      setTenantGeneration((g) => g + 1);
    } catch (err) {
      setSwitchError(err instanceof Error ? err.message : 'Unable to switch tenant scope');
    }
  };

  const markAllRead = async () => {
    await apiFetch('/api/notifications', {
      method: 'PATCH',
      body: JSON.stringify({ markAllRead: true }),
    });
    await loadNotifications();
  };

  const handleLogout = async () => {
    await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    setAuthToken(null);
    onLoggedOut();
  };

  const canSeeGovCenter =
    currentUser.account_category === 'government' ||
    currentUser.granular_role === 'platform_super_admin' ||
    (currentUser.role === 'admin' && (currentUser.organization_id || 'org-default-enterprise') === 'org-default-enterprise');

  const visibleNavGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => {
      if (item.id === 'gov_center') return canSeeGovCenter;
      if (currentUser.account_category === 'personal') {
        return item.id !== 'gov_center';
      }
      return true;
    }),
  }));

  const safeNotifications = Array.isArray(notifications) ? notifications : [];
  const unreadCount = safeNotifications.filter((n) => !n.read).length;
  const activeItem =
    visibleNavGroups.flatMap((g) => g.items).find((i) => i.id === activeView)?.label || 'Overview';

  const activeOrgId = currentUser.organization_id || 'org-default-enterprise';
  const orgOptions =
    availableOrgs.length > 0
      ? availableOrgs
      : (currentUser.memberships || []).map((m) => ({
          id: m.organization_id,
          name: m.organization_id,
        }));
  const deptOptions =
    availableDepts.length > 0
      ? availableDepts.filter((d) => d.institution_id === activeOrgId)
      : (currentUser.department_memberships || [])
          .filter((dm) => dm.organization_id === activeOrgId && dm.status === 'active')
          .map((dm) => ({
            id: dm.department_id,
            name: dm.department_name || dm.department_id,
            institution_id: dm.organization_id,
          }));

  if (isPendingVerification) {
    return (
      <div className="min-h-screen bg-[#070b14] text-slate-100 flex items-center justify-center p-6">
        <div className="max-w-lg w-full bg-[#0c1322] border border-amber-500/40 rounded-xl p-8 space-y-4">
          <div className="flex items-center gap-3 text-amber-400">
            <Lock className="w-6 h-6 shrink-0" />
            <h1 className="text-lg font-semibold text-white">Account Verification Pending</h1>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">
            Your {currentUser.account_category || 'government'} account ({currentUser.email}) is currently in{' '}
            <span className="font-mono text-amber-300">{currentUser.account_status}</span> state. Zero
            operational privileges are granted until verified by a Platform Admin or verified Institution Admin.
          </p>
          <div className="p-3 bg-[#070b14] border border-slate-800 rounded-lg text-xs font-mono text-slate-400 space-y-1">
            <div>Organization ID: {currentUser.organization_id || 'pending'}</div>
            <div>Account Category: {currentUser.account_category || 'government'}</div>
            <div>Role Assigned: {currentUser.granular_role || 'pending_assignment'}</div>
          </div>
          <button
            onClick={handleLogout}
            className="w-full py-2.5 px-4 bg-[#111a2e] hover:bg-slate-800 border border-slate-700 text-xs text-slate-200 rounded-lg flex items-center justify-center gap-2"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign Out</span>
          </button>
        </div>
      </div>
    );
  }

  const renderView = () => {
    switch (activeView) {
      case 'overview':
        return <OverviewView onNavigate={setActiveView} />;
      case 'intel_center':
        return <AiIntelligenceCenter />;
      case 'software_security':
        return <SoftwareSecurityWorkspace currentUser={currentUser} />;
      case 'cyber_protection':
        return <CyberProtectionWorkspace currentUser={currentUser} />;
      case 'gov_center':
        return <GovernmentIntelligenceCenter />;
      case 'telecom_geo':
        return <TelecomGeoWorkspace />;
      case 'ai_bug_hunter':
        return <AiAutonomousControlCenter />;
      case 'soc_operations':
        return <SocWorkspace />;
      case 'engagements':
        return <EngagementsView />;
      case 'secops':
        return <SecurityOperationsView />;
      case 'terminal':
        return <TerminalStudio />;
      case 'kali_desktop':
        return (
          <KaliStudioBoundary>
            <KaliDesktopStudio />
          </KaliStudioBoundary>
        );
      case 'runtimes':
        return <RuntimeManagerView />;
      case 'web_studio':
        return <WebSecurityStudio />;
      case 'dast':
        return <DastStudio />;
      case 'network':
        return <NetworkStudio />;
      case 'fuzzing':
        return <FuzzingStudio />;
      case 'sqli':
        return <SqliStudio />;
      case 'templates':
        return <TemplatesStudio />;
      case 'exploitation':
        return <ExploitationStudio />;
      case 'password_audit':
        return <PasswordAuditStudio />;
      case 'recon':
        return <ReconStudio />;
      case 'dns_tls':
        return <DnsTlsStudio />;
      case 'api_security':
        return <ApiSecurityStudio />;
      case 'auth_access':
        return <AuthAccessStudio />;
      case 'jwt':
        return <JwtAnalyzerStudio />;
      case 'sast':
        return <SastStudio />;
      case 'sca':
        return <ScaStudio />;
      case 'secrets':
        return <SecretsStudio />;
      case 'container':
        return <ContainerStudio />;
      case 'cloud_iac':
        return <CloudIacStudio />;
      case 'mobile':
        return <MobileStudio />;
      case 'iot_ot':
        return <IotOtStudio />;
      case 'websocket':
        return <WebSocketStudio />;
      case 'oast':
        return <OastStudio />;
      case 'asset_intel':
        return <AssetIntelligenceView />;
      case 'attack_paths':
        return <AttackPathView />;
      case 'assets':
        return <AssetInventoryView />;
      case 'findings':
        return <FindingsView />;
      case 'evidence':
        return <EvidenceVaultView />;
      case 'reports':
        return <ReportsView />;
      case 'scans':
        return <ScanHistoryView />;
      case 'ai_intelligence':
        return <AiIntelligenceView />;
      case 'engine_health':
        return <EngineHealthView />;
      case 'admin':
        return <AdministrationView currentUser={currentUser} />;
      case 'settings':
        return <SettingsView currentUser={currentUser} />;
      default:
        return <OverviewView onNavigate={setActiveView} />;
    }
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#090f1d] border-r border-slate-800/80">
      <div className="p-4 border-b border-slate-800/80 flex items-center gap-3">
        <div className="bg-white rounded-md p-1 border border-slate-200 shrink-0">
          <Image
            src={AWM_LOGO_PATH}
            alt="AWM Official Logo"
            width={36}
            height={36}
            referrerPolicy="no-referrer"
            className="h-9 w-auto object-contain"
          />
        </div>
        <div className="min-w-0">
          <div className="text-xs font-semibold text-white truncate">AWM CYBER SECURITY</div>
          <div className="text-[11px] text-sky-400 truncate">Enterprise Platform</div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto p-3 space-y-5">
        {visibleNavGroups.map((group) => (
          <div key={group.label}>
            <div className="px-2.5 mb-1.5 text-[11px] font-medium text-slate-500">
              {group.label}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => {
                      setActiveView(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-xs rounded-lg transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-sky-600/20 text-sky-300 border border-sky-500/30 font-medium'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-[#111a2e] border border-transparent'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-3 border-t border-slate-800/80 space-y-1.5 text-[11px] text-slate-500">
        <Link href="/" className="block text-sky-400 hover:text-sky-300 font-medium">
          Public Website
        </Link>
        <div>Built by AWM · Eng. Abdulkadir Mohamud</div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-[264px] shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-[264px] h-full relative z-10">{sidebarContent}</div>
          <div
            className="flex-1 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
        </div>
      )}

      {/* Main Viewport */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 px-6 border-b border-slate-800/80 bg-[#090f1d]/90 backdrop-blur flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="lg:hidden p-1.5 text-slate-300 hover:text-white"
              aria-label="Toggle Navigation"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
            <div className="text-xs text-slate-400 truncate">
              <span>AWM Platform</span>
              <span className="mx-2" aria-hidden="true">/</span>
              <span className="text-slate-100 font-medium">{activeItem}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0 relative">
            {orgOptions.length > 0 && (
              <div className="hidden xl:flex items-center gap-2">
                <select
                  aria-label="Active Organization"
                  value={activeOrgId}
                  onChange={(e) => void handleTenantSwitch(e.target.value, null)}
                  className="px-2.5 py-1.5 text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200 max-w-[180px]"
                >
                  {orgOptions.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name}
                    </option>
                  ))}
                </select>
                {deptOptions.length > 0 && (
                  <select
                    aria-label="Active Department"
                    value={currentUser.department_id || ''}
                    onChange={(e) => void handleTenantSwitch(activeOrgId, e.target.value || null)}
                    className="px-2.5 py-1.5 text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200 max-w-[180px]"
                  >
                    <option value="">All Visible Scopes</option>
                    {deptOptions.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            )}

            <button
              onClick={() => setNotifOpen(!notifOpen)}
              className="relative p-1.5 text-slate-400 hover:text-white transition-colors"
              aria-label="Notifications"
            >
              <Bell className="w-4 h-4" />
              {unreadCount > 0 && (
                <span className="absolute -top-0.5 -right-0.5 px-1 min-w-[16px] h-4 bg-sky-600 text-[10px] font-mono text-white rounded flex items-center justify-center">
                  {unreadCount}
                </span>
              )}
            </button>

            {notifOpen && (
              <div className="absolute right-0 top-11 w-80 bg-[#0c1322] border border-slate-700 rounded-xl p-3 shadow-xl z-40 space-y-2 text-xs">
                <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                  <span className="font-semibold text-white">Security Notifications</span>
                  <button onClick={markAllRead} className="text-sky-400 text-[11px]">
                    Mark all read
                  </button>
                </div>
                {safeNotifications.length === 0 ? (
                  <p className="text-slate-500 py-4 text-center">No notifications</p>
                ) : (
                  <div className="max-h-60 overflow-y-auto space-y-1.5">
                    {safeNotifications.slice(0, 8).map((n) => (
                      <div
                        key={n.id}
                        onClick={() => {
                          if (n.link_view) setActiveView(n.link_view);
                          setNotifOpen(false);
                        }}
                        className={`p-2 rounded border cursor-pointer ${
                          n.read
                            ? 'bg-[#070b14] border-slate-800/70 text-slate-400'
                            : 'bg-[#111a2e] border-sky-500/30 text-slate-200'
                        }`}
                      >
                        <div className="font-medium">{n.title}</div>
                        <div className="text-[11px] text-slate-400 truncate">{n.message}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="hidden sm:block text-right text-xs">
              <div className="text-slate-200 font-medium">{currentUser.name}</div>
              <div className="text-[11px] text-slate-400 font-mono">
                {currentUser.account_category || 'enterprise'} · {currentUser.granular_role || currentUser.role}
              </div>
            </div>

            <button
              onClick={handleLogout}
              className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-[#111a2e] hover:bg-slate-800 border border-slate-700/80 rounded-lg flex items-center gap-1.5 whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-5 max-w-[1680px] w-full mx-auto space-y-4">
          {switchError && (
            <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-300 flex items-center justify-between">
              <span>{switchError}</span>
              <button
                onClick={() => setSwitchError(null)}
                className="text-rose-200 hover:text-white text-[11px] font-mono"
              >
                Dismiss
              </button>
            </div>
          )}
          <AnimatePresence mode="wait">
            <motion.div
              key={`${activeView}:${tenantGeneration}`}
              initial={{ opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.14 }}
            >
              {renderView()}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
    </div>
  );
}
