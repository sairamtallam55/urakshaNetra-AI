import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Dna,
  Download,
  FileSearch,
  History,
  ImageUp,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  MessageSquare,
  Moon,
  Radar,
  ScanSearch,
  Settings,
  Shield,
  Sun,
  Trash2,
  User,
  X,
} from 'lucide-react';
import { BrandMark } from './BrandMark';
import { SmartScanCenter } from './SmartScanCenter';
import { ReportView, riskLabelStyle } from './ReportView';
import { CopilotView } from './CopilotView';
import { AnalyticsView } from './AnalyticsView';
import { ScamDnaBars } from './ScamDnaBars';
import { AnimatedCounter } from './MotionPrimitives';
import {
  ActivityLineChart,
  CategoryBarChart,
  RiskDoughnutChart,
  ScamDnaRadarChart,
} from './ChartPanel';
import { LANG_LABELS } from '../lib/i18n';
import { auth } from '../lib/firebase';
import { computeDashboardMetrics } from '../lib/securityUi';
import {
  deleteScanFromFirestore,
  listScanDetails,
  listUserScans,
  saveScanToFirestore,
  updateUserProfile,
} from '../lib/firestoreService';
import type {
  AppLanguage,
  InputType,
  IntegrationsStatus,
  InvestigationReport,
  ThemeMode,
  UserProfile,
} from '../types';

type UserTab =
  | 'overview'
  | 'scan'
  | 'reports'
  | 'scam-dna'
  | 'threat-intel'
  | 'copilot'
  | 'screenshot'
  | 'history'
  | 'analytics'
  | 'profile'
  | 'settings';

interface WorkspaceShellProps {
  userProfile: UserProfile | null;
  onProfileUpdate: (patch: Partial<UserProfile>) => void;
  language: AppLanguage;
  onLanguageChange: (lang: AppLanguage) => void;
  themeMode: ThemeMode;
  onThemeModeChange: (mode: ThemeMode) => void;
  isDark: boolean;
  onToggleTheme: () => void;
  onLogout: () => void;
  onOpenAdmin?: () => void;
  onOpenAuth: (mode: 'login' | 'register' | 'admin') => void;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
  initialTab?: UserTab;
}

export function WorkspaceShell({
  userProfile,
  onProfileUpdate,
  language,
  onLanguageChange,
  themeMode,
  onThemeModeChange,
  isDark,
  onToggleTheme,
  onLogout,
  onOpenAdmin,
  onOpenAuth,
  onNotify,
  initialTab = 'overview',
}: WorkspaceShellProps) {
  const [tab, setTab] = useState<UserTab>(initialTab);
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [scans, setScans] = useState<InvestigationReport[]>([]);
  const [loadingScans, setLoadingScans] = useState(false);
  const [selectedReport, setSelectedReport] = useState<InvestigationReport | null>(null);
  const [copilotReport, setCopilotReport] = useState<InvestigationReport | null>(null);
  const [historyQuery, setHistoryQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<'all' | 'Low' | 'Medium' | 'High'>('all');
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [integrations, setIntegrations] = useState<IntegrationsStatus | null>(null);
  const [profileName, setProfileName] = useState(userProfile?.fullName ?? '');
  const [quickInput, setQuickInput] = useState('');
  const [scanPreset, setScanPreset] = useState<{ mode: InputType; value: string }>({
    mode: 'message',
    value: '',
  });

  useEffect(() => {
    setProfileName(userProfile?.fullName ?? '');
  }, [userProfile?.fullName]);

  useEffect(() => {
    fetch('/api/integrations/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setIntegrations(d);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!userProfile?.uid) {
      setScans([]);
      return;
    }
    setLoadingScans(true);
    listUserScans(userProfile.uid, 50)
      .then((rows) => setScans(rows))
      .catch((err) => onNotify(err instanceof Error ? err.message : 'Could not load scan history.', 'error'))
      .finally(() => setLoadingScans(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userProfile?.uid]);

  const handleScanComplete = async (report: InvestigationReport) => {
    setScans((prev) => [report, ...prev.filter((s) => s.scanId !== report.scanId)]);
    setSelectedReport(report);
    if (userProfile?.uid) {
      if (auth.currentUser && !auth.currentUser.emailVerified) {
        onNotify('Scan completed locally. Verify your email address to save scans to Firebase.', 'info');
        return;
      }
      try {
        await saveScanToFirestore(userProfile.uid, report);
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Scan analyzed locally, but saving to Firebase failed.', 'error');
      }
    }
  };

  const handleOpenReport = async (scan: InvestigationReport) => {
    setSelectedReport(scan);
    setTab('reports');
    if (userProfile?.uid && scan.signals.length === 0 && scan.agentTrace.length === 0) {
      try {
        const details = await listScanDetails(scan.scanId);
        setSelectedReport({
          ...scan,
          signals: details.signals,
          agentTrace: details.agentLogs,
        });
      } catch {
        // Keep top-level summary fields if subcollections are empty.
      }
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    const id = deleteTarget;
    setDeleteTarget(null);
    setScans((prev) => prev.filter((s) => s.scanId !== id));
    if (selectedReport?.scanId === id) setSelectedReport(null);
    if (userProfile?.uid) {
      try {
        await deleteScanFromFirestore(id);
        onNotify('Scan deleted from Firebase.', 'success');
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'Delete failed.', 'error');
      }
    }
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!userProfile?.uid || !profileName.trim()) return;
    try {
      await updateUserProfile(userProfile.uid, {
        fullName: profileName.trim(),
        preferredTheme: themeMode,
        preferredLanguage: language,
      });
      onProfileUpdate({ fullName: profileName.trim(), preferredTheme: themeMode, preferredLanguage: language });
      onNotify('Profile updated in Firebase.', 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Profile update failed.', 'error');
    }
  };

  const handleQuickScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickInput.trim();
    const looksLikeUrl = /^https?:\/\//i.test(trimmed) || (/^[^\s]+\.[a-z]{2,}(\/|$)/i.test(trimmed) && !trimmed.includes(' '));
    setScanPreset({
      mode: looksLikeUrl ? 'url' : 'message',
      value: trimmed,
    });
    setTab('scan');
  };

  const metrics = useMemo(() => computeDashboardMetrics(scans), [scans]);

  const filteredHistory = useMemo(() => {
    return scans.filter((s) => {
      if (riskFilter !== 'all' && s.riskLevel !== riskFilter) return false;
      if (historyQuery.trim()) {
        const q = historyQuery.toLowerCase();
        return (
          s.scanId.toLowerCase().includes(q) ||
          s.contentMasked.toLowerCase().includes(q) ||
          s.inputType.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [scans, riskFilter, historyQuery]);

  const firstName = userProfile?.fullName?.trim().split(/\s+/)[0] || '';

  const navItems: Array<{ id: UserTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'scan', label: 'Smart Scan Center', icon: Radar },
    { id: 'reports', label: 'Investigation Reports', icon: FileSearch },
    { id: 'scam-dna', label: 'Scam DNA', icon: Dna },
    { id: 'threat-intel', label: 'Threat Intelligence', icon: Activity },
    { id: 'copilot', label: 'AI Safety Gemini', icon: MessageSquare },
    { id: 'screenshot', label: 'Screenshot Analyzer', icon: ImageUp },
    { id: 'history', label: 'Scan History', icon: History },
    { id: 'analytics', label: 'Security Analytics', icon: BarChart3 },
    { id: 'profile', label: 'My Profile', icon: User },
    { id: 'settings', label: 'Settings', icon: Settings },
  ];

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-[#132630] border-r border-[#E2ECEF] dark:border-[#25414A]">
      <div className="h-16 px-4 flex items-center justify-between border-b border-[#E2ECEF] dark:border-[#25414A]">
        <div className="flex items-center gap-2.5 overflow-hidden">
          <BrandMark className="w-7 h-7 shrink-0" />
          {!collapsed && (
            <span className="font-display font-bold text-sm tracking-tight text-[#102A35] dark:text-[#EAF6F7] truncate">
              SurakshaNetra
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => setCollapsed((v) => !v)}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className="hidden lg:inline-flex p-1.5 rounded-lg hover:bg-[#EFF6F8] dark:hover:bg-[#19313E] text-[#586F78] dark:text-[#8FAAB3] transition-colors cursor-pointer"
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          aria-label="Close menu"
          className="lg:hidden p-1 text-[#586F78] dark:text-[#8FAAB3]"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto p-3 space-y-0.5" aria-label="Workspace navigation">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              title={item.label}
              onClick={() => {
                setTab(item.id);
                setMobileOpen(false);
              }}
              className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-sm font-medium transition-all cursor-pointer ${
                active
                  ? 'bg-[#DDF9F7] dark:bg-[#16CFC2]/15 text-[#102A35] dark:text-[#16CFC2] font-semibold'
                  : 'text-[#586F78] dark:text-[#8FAAB3] hover:bg-[#F7FBFC] dark:hover:bg-[#0B1720]/70 hover:text-[#172F3A] dark:hover:text-[#EAF6F7]'
              }`}
            >
              <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#0E8E85] dark:text-[#16CFC2]' : ''}`} />
              {!collapsed && <span className="truncate">{item.label}</span>}
            </button>
          );
        })}
      </nav>

      <div className="p-3 border-t border-[#E2ECEF] dark:border-[#25414A] space-y-2">
        {!collapsed && userProfile && (
          <div className="px-3 py-1.5 rounded-xl bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A]">
            <p className="text-xs font-semibold text-[#172F3A] dark:text-[#EAF6F7] truncate">{userProfile.fullName}</p>
            <p className="text-[11px] text-[#586F78] dark:text-[#8FAAB3] truncate">{userProfile.email}</p>
          </div>
        )}
        {userProfile?.role === 'admin' && onOpenAdmin && (
          <button
            type="button"
            onClick={onOpenAdmin}
            className="w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-sm font-semibold bg-[#102A35] text-white dark:bg-[#16CFC2]/20 dark:text-[#16CFC2] hover:opacity-90 transition-opacity cursor-pointer"
          >
            <Shield className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Admin Console</span>}
          </button>
        )}
        {userProfile ? (
          <button
            type="button"
            onClick={onLogout}
            className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-sm font-medium text-[#C83249] dark:text-[#F0687C] hover:bg-[#E34F64]/10 transition-colors cursor-pointer"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Logout</span>}
          </button>
        ) : (
          <button
            type="button"
            onClick={() => onOpenAuth('login')}
            className="sn-btn-primary w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl text-xs font-bold cursor-pointer"
          >
            {collapsed ? <User className="w-4 h-4" /> : 'Sign in to Save Scans'}
          </button>
        )}
      </div>
    </div>
  );

  const activeDna = selectedReport?.scamDna ?? metrics.averageScamDna;

  return (
    <div className="min-h-screen flex bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7]">
      <aside
        className={`hidden lg:block shrink-0 sticky top-0 h-screen transition-[width] duration-200 ${
          collapsed ? 'w-[74px]' : 'w-64'
        }`}
      >
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full animate-sn-in">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Close overlay"
            className="flex-1 bg-[#102A35]/50 backdrop-blur-[2px]"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-5 lg:px-8 flex items-center justify-between gap-4 border-b border-[#E2ECEF] dark:border-[#25414A] bg-white/90 dark:bg-[#132630]/90 backdrop-blur-md sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 rounded-lg hover:bg-[#EFF6F8] dark:hover:bg-[#19313E]"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="font-display font-bold text-base sm:text-lg text-[#102A35] dark:text-[#EAF6F7] truncate">
              {navItems.find((n) => n.id === tab)?.label}
            </h1>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {tab !== 'scan' && (
              <button
                type="button"
                onClick={() => {
                  setScanPreset({ mode: 'message', value: '' });
                  setTab('scan');
                }}
                className="sn-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-bold whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ScanSearch className="w-3.5 h-3.5" />
                <span>New Scan</span>
              </button>
            )}
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
              className="p-2 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2] transition-colors cursor-pointer"
            >
              {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          </div>
        </header>

        <main className="p-5 lg:p-8 max-w-6xl w-full mx-auto space-y-6">
          {!userProfile && (
            <div className="p-4 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
              <p className="text-[#586F78] dark:text-[#8FAAB3]">
                Guest session: scans run against the live backend and stay in memory. Sign in to persist your scan history and analytics in Firebase.
              </p>
              <button
                type="button"
                onClick={() => onOpenAuth('login')}
                className="px-3.5 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] font-semibold text-[#102A35] dark:text-[#EAF6F7] hover:border-[#16CFC2] whitespace-nowrap shrink-0 transition-colors cursor-pointer"
              >
                Sign In
              </button>
            </div>
          )}

          {tab === 'overview' && (
            <div className="space-y-6 animate-sn-in">
              {/* Welcome + Quick Scan */}
              <div className="rounded-2xl bg-[#102A35] dark:bg-[#132630] border border-[#1E404F] dark:border-[#25414A] p-6 sm:p-7 text-[#EAF6F7] relative overflow-hidden">
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute -top-20 -right-16 w-72 h-72 rounded-full bg-[#16CFC2]/15 blur-3xl"
                />
                <div className="relative flex flex-col lg:flex-row lg:items-center justify-between gap-6">
                  <div className="space-y-1.5 max-w-xl">
                    <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                      {firstName ? `Welcome back, ${firstName}` : 'Security Command Overview'}
                    </h2>
                    <p className="text-sm text-[#B7D0D6] leading-relaxed">
                      Monitor real scam signals, inspect suspicious links safely without visiting them, and review your behavioral Scam DNA trends.
                    </p>
                  </div>

                  <form onSubmit={handleQuickScanSubmit} className="w-full lg:max-w-md flex flex-col sm:flex-row gap-2.5">
                    <div className="relative flex-1">
                      <Link2 className="w-4 h-4 text-[#16CFC2] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={quickInput}
                        onChange={(e) => setQuickInput(e.target.value)}
                        placeholder="Quick scan URL or suspicious text..."
                        aria-label="Quick scan URL or suspicious text"
                        className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-white/10 border border-white/20 text-sm text-white placeholder:text-[#9CB7BF] focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                      />
                    </div>
                    <button
                      type="submit"
                      className="sn-btn-primary inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl text-sm font-bold whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <span>Quick Scan</span>
                      <ArrowRight className="w-4 h-4" />
                    </button>
                  </form>
                </div>
              </div>

              {/* Real KPI Strip */}
              <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4">
                {[
                  { label: 'Total Scans', value: metrics.totalScans, accent: 'text-[#102A35] dark:text-[#EAF6F7]', bar: '#16CFC2' },
                  { label: 'Safe / Low-Risk URLs', value: metrics.lowRiskUrls, accent: 'text-[#128A63] dark:text-[#33C997]', bar: '#16A879' },
                  { label: 'Suspicious URLs', value: metrics.suspiciousUrls, accent: 'text-[#B27416] dark:text-[#F0B44C]', bar: '#E6A23C' },
                  { label: 'High-Risk Threats', value: metrics.highRiskScans, accent: 'text-[#C83249] dark:text-[#F0687C]', bar: '#E34F64' },
                  {
                    label: 'Average Risk Score',
                    value: metrics.averageRiskScore,
                    accent: 'text-[#0E8E85] dark:text-[#16CFC2]',
                    bar: '#102A35',
                  },
                ].map((kpi) => (
                  <div
                    key={kpi.label}
                    className="sn-card-hover p-5 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-xs font-medium text-[#586F78] dark:text-[#8FAAB3]">{kpi.label}</p>
                      <span
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{ backgroundColor: kpi.bar }}
                        aria-hidden="true"
                      />
                    </div>
                    <p className={`font-mono text-2xl sm:text-3xl font-bold tabular-nums ${kpi.accent}`}>
                      {kpi.value === null ? '—' : <AnimatedCounter value={kpi.value} />}
                    </p>
                  </div>
                ))}
              </div>

              {/* Charts Row */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                  <div>
                    <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                      Threat Distribution
                    </h2>
                    <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
                      Breakdown across Low, Medium, and High risk investigations.
                    </p>
                  </div>
                  <RiskDoughnutChart
                    low={metrics.lowRiskScans}
                    medium={metrics.mediumRiskScans}
                    high={metrics.highRiskScans}
                    isDark={isDark}
                  />
                </div>
                <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                  <div>
                    <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                      Scan Activity
                    </h2>
                    <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
                      Daily volume of investigations recorded in this workspace.
                    </p>
                  </div>
                  <ActivityLineChart labels={metrics.dayLabels} counts={metrics.dayCounts} isDark={isDark} />
                </div>
              </div>

              {/* Scam DNA + Pattern Analytics */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A]">
                  <div className="flex items-start justify-between gap-3 mb-4">
                    <div>
                      <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                        Average Scam DNA Across Your Scans
                      </h2>
                      <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-0.5">
                        Behavioral pressure signals computed directly from your completed investigations.
                      </p>
                    </div>
                    {metrics.averageScamDna && (
                      <button
                        type="button"
                        onClick={() => setTab('scam-dna')}
                        className="text-xs font-semibold text-[#0E8E85] dark:text-[#16CFC2] hover:underline shrink-0 cursor-pointer"
                      >
                        Full DNA
                      </button>
                    )}
                  </div>
                  <ScamDnaBars dna={metrics.averageScamDna} compact />
                </div>

                <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                  <div>
                    <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                      Scam Pattern Analytics
                    </h2>
                    <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
                      Frequency of behavioral signals scoring 30% or higher.
                    </p>
                  </div>
                  <CategoryBarChart
                    labels={metrics.patternCounts.map((p) => p.label)}
                    values={metrics.patternCounts.map((p) => p.count)}
                    isDark={isDark}
                  />
                </div>
              </div>

              {/* Recent Scan Activity */}
              <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4">
                <div className="flex items-center justify-between gap-3">
                  <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                    Recent Scan Activity
                  </h2>
                  <button
                    type="button"
                    onClick={() => setTab('scan')}
                    className="text-xs font-semibold text-[#0E8E85] dark:text-[#16CFC2] hover:underline cursor-pointer"
                  >
                    Start Smart Scan
                  </button>
                </div>
                {loadingScans ? (
                  <div className="space-y-2.5" aria-label="Loading saved scans">
                    {[1, 2, 3].map((row) => (
                      <div key={row} className="h-10 rounded-lg bg-[#EFF6F8] dark:bg-[#19313E] animate-pulse" />
                    ))}
                  </div>
                ) : scans.length === 0 ? (
                  <div className="py-10 text-center space-y-3">
                    <p className="text-sm text-[#586F78] dark:text-[#8FAAB3]">
                      No investigations yet. Run your first Smart Scan to populate live analytics, Scam DNA, and reports.
                    </p>
                    <button
                      type="button"
                      onClick={() => setTab('scan')}
                      className="sn-btn-primary px-5 py-2.5 rounded-xl text-xs font-bold cursor-pointer"
                    >
                      Open Smart Scan Center
                    </button>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-[#E2ECEF] dark:border-[#25414A] text-[#586F78] dark:text-[#8FAAB3]">
                          <th className="py-2.5 pr-4 font-medium">Scan ID</th>
                          <th className="py-2.5 pr-4 font-medium">Type</th>
                          <th className="py-2.5 pr-4 font-medium">Risk Level</th>
                          <th className="py-2.5 pr-4 font-medium text-right">Score</th>
                          <th className="py-2.5 pr-4 font-medium">Date</th>
                          <th className="py-2.5 text-right font-medium">Report</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
                        {scans.slice(0, 8).map((s) => (
                          <tr key={s.scanId} className="hover:bg-[#F7FBFC] dark:hover:bg-[#0B1720]/50 transition-colors">
                            <td className="py-3 pr-4 font-mono font-medium text-[#172F3A] dark:text-[#EAF6F7]">{s.scanId}</td>
                            <td className="py-3 pr-4 capitalize text-[#586F78] dark:text-[#8FAAB3]">{s.inputType}</td>
                            <td className={`py-3 pr-4 font-semibold ${riskLabelStyle(s.riskLevel)}`}>{s.riskLevel}</td>
                            <td className="py-3 pr-4 text-right font-mono tabular-nums font-semibold text-[#172F3A] dark:text-[#EAF6F7]">
                              {s.score}
                            </td>
                            <td className="py-3 pr-4 font-mono text-[#586F78] dark:text-[#8FAAB3]">
                              {new Date(s.createdAt).toLocaleDateString()}
                            </td>
                            <td className="py-3 text-right">
                              <button
                                type="button"
                                onClick={() => handleOpenReport(s)}
                                className="text-[#0E8E85] dark:text-[#16CFC2] font-semibold hover:underline cursor-pointer"
                              >
                                View report
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'scan' && (
            <SmartScanCenter
              initialMode={scanPreset.mode}
              initialValue={scanPreset.value}
              language={language}
              isDark={isDark}
              userId={userProfile?.uid}
              onScanComplete={handleScanComplete}
              onAskCopilot={(rep) => {
                setCopilotReport(rep);
                setTab('copilot');
              }}
              onNotify={onNotify}
            />
          )}

          {tab === 'screenshot' && (
            <SmartScanCenter
              initialMode="screenshot"
              language={language}
              isDark={isDark}
              userId={userProfile?.uid}
              onScanComplete={handleScanComplete}
              onAskCopilot={(rep) => {
                setCopilotReport(rep);
                setTab('copilot');
              }}
              onNotify={onNotify}
            />
          )}

          {tab === 'reports' &&
            (selectedReport ? (
              <ReportView
                report={selectedReport}
                isDark={isDark}
                userId={userProfile?.uid}
                onAskCopilot={(rep) => {
                  setCopilotReport(rep);
                  setTab('copilot');
                }}
                onNotify={onNotify}
                onClose={() => setSelectedReport(null)}
              />
            ) : (
              <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4">
                <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                  Investigation Reports
                </h2>
                {scans.length === 0 ? (
                  <p className="text-sm text-[#586F78] dark:text-[#8FAAB3]">
                    No investigation reports yet. Run a Smart Scan to generate one.
                  </p>
                ) : (
                  <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
                    {scans.map((s) => (
                      <div key={s.scanId} className="py-3.5 flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[#172F3A] dark:text-[#EAF6F7]">
                            <span className="font-mono">{s.scanId}</span> ·{' '}
                            <span className={`font-semibold ${riskLabelStyle(s.riskLevel)}`}>
                              {s.riskLevel} ({s.score}/100)
                            </span>
                          </p>
                          <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] truncate max-w-xl">
                            {s.contentMasked}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleOpenReport(s)}
                          className="px-3.5 py-1.5 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs font-semibold hover:border-[#16CFC2] transition-colors cursor-pointer"
                        >
                          Open Report
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}

          {tab === 'scam-dna' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 animate-sn-in">
              <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4">
                <div>
                  <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                    {selectedReport ? `Scam DNA — ${selectedReport.scanId}` : 'Average Scam DNA Across Your Scans'}
                  </h2>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-0.5">
                    SurakshaNetra scores eight behavioral manipulation vectors so recurring scam patterns become easy to spot.
                  </p>
                </div>
                <ScamDnaBars dna={activeDna} />
              </div>

              <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                  Radar Signature
                </h3>
                {activeDna ? (
                  <ScamDnaRadarChart dna={activeDna} isDark={isDark} />
                ) : (
                  <div className="h-64 flex items-center justify-center text-sm text-[#586F78] dark:text-[#8FAAB3] text-center px-6">
                    Run your first scan to render your behavioral Scam DNA radar.
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'threat-intel' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-5 animate-sn-in">
              <div>
                <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                  Threat Intelligence &amp; MCP Tool Status
                </h2>
                <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-0.5">
                  Honest real-time integration status. Providers remain marked unconfigured until their server-side secret key is supplied.
                </p>
              </div>
              {integrations ? (
                <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A] text-sm">
                  {[
                    integrations.database,
                    integrations.gemini,
                    integrations.safeBrowsing,
                    integrations.virusTotal,
                  ].map((item) => (
                    <div
                      key={item.provider}
                      className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                    >
                      <div>
                        <p className="font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{item.provider}</p>
                        <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">{item.note}</p>
                      </div>
                      <span
                        className={`font-mono text-xs font-semibold capitalize shrink-0 ${
                          item.status === 'configured'
                            ? 'text-[#128A63] dark:text-[#33C997]'
                            : 'text-[#B27416] dark:text-[#F0B44C]'
                        }`}
                      >
                        {item.status}
                      </span>
                    </div>
                  ))}
                  <div className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <p className="font-semibold text-[#172F3A] dark:text-[#EAF6F7]">
                        Model Context Protocol ({integrations.mcp.mode})
                      </p>
                      <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">{integrations.mcp.detail}</p>
                    </div>
                    <span className="font-mono text-xs font-semibold capitalize shrink-0 text-[#128A63] dark:text-[#33C997]">
                      {integrations.mcp.status}
                    </span>
                  </div>
                </div>
              ) : (
                <div className="space-y-2.5">
                  {[1, 2, 3].map((row) => (
                    <div key={row} className="h-12 rounded-xl bg-[#EFF6F8] dark:bg-[#19313E] animate-pulse" />
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'copilot' && (
            <CopilotView
              language={language}
              onLanguageChange={onLanguageChange}
              attachedReport={copilotReport}
              onClearAttached={() => setCopilotReport(null)}
            />
          )}

          {tab === 'history' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 animate-sn-in">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                  Scan History ({filteredHistory.length})
                </h2>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="search"
                    value={historyQuery}
                    onChange={(e) => setHistoryQuery(e.target.value)}
                    placeholder="Search scans..."
                    className="px-3 py-1.5 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  />
                  <select
                    aria-label="Filter by risk level"
                    value={riskFilter}
                    onChange={(e) => setRiskFilter(e.target.value as typeof riskFilter)}
                    className="px-3 py-1.5 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  >
                    <option value="all">All risks</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
              </div>

              {filteredHistory.length === 0 ? (
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] py-8 text-center">No matching scans found.</p>
              ) : (
                <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
                  {filteredHistory.map((s) => (
                    <div
                      key={s.scanId}
                      className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <p className="text-sm font-medium text-[#172F3A] dark:text-[#EAF6F7]">
                          <span className="font-mono">{s.scanId}</span> ·{' '}
                          <span className="capitalize">{s.inputType}</span> ·{' '}
                          <span className={`font-semibold ${riskLabelStyle(s.riskLevel)}`}>
                            {s.riskLevel} ({s.score}/100)
                          </span>
                        </p>
                        <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] truncate max-w-xl">
                          {s.contentMasked}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleOpenReport(s)}
                          className="px-3 py-1.5 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs font-semibold hover:border-[#16CFC2] transition-colors cursor-pointer"
                        >
                          View
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(s.scanId)}
                          aria-label={`Delete scan ${s.scanId}`}
                          className="p-1.5 rounded-lg text-[#C83249] dark:text-[#F0687C] hover:bg-[#E34F64]/10 transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'analytics' && <AnalyticsView scans={scans} isDark={isDark} onNotify={onNotify} />}

          {tab === 'profile' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] max-w-xl space-y-5 animate-sn-in">
              <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">My Profile</h2>
              {!userProfile ? (
                <div className="space-y-3 text-sm text-[#586F78] dark:text-[#8FAAB3]">
                  <p>Sign in with Google or an email account to view and edit your Firebase profile.</p>
                  <button
                    type="button"
                    onClick={() => onOpenAuth('login')}
                    className="sn-btn-primary px-4 py-2.5 rounded-xl text-xs font-bold cursor-pointer"
                  >
                    Sign In
                  </button>
                </div>
              ) : (
                <form onSubmit={handleSaveProfile} className="space-y-4">
                  <div className="space-y-1.5">
                    <label htmlFor="prof-name" className="block text-xs font-semibold">
                      Full name
                    </label>
                    <input
                      id="prof-name"
                      type="text"
                      value={profileName}
                      onChange={(e) => setProfileName(e.target.value)}
                      className="w-full px-3.5 py-2.5 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                    />
                  </div>
                  <div className="space-y-1 text-xs text-[#586F78] dark:text-[#8FAAB3]">
                    <p>
                      Email: <span className="font-mono text-[#172F3A] dark:text-[#EAF6F7]">{userProfile.email}</span>
                    </p>
                    <p>
                      Role: <span className="capitalize text-[#172F3A] dark:text-[#EAF6F7]">{userProfile.role}</span>{' '}
                      (managed server-side)
                    </p>
                    <p>Account created: {new Date(userProfile.createdAt).toLocaleString()}</p>
                  </div>
                  <button
                    type="submit"
                    className="sn-btn-primary px-5 py-2.5 rounded-xl text-xs font-bold cursor-pointer"
                  >
                    Save Profile
                  </button>
                </form>
              )}
            </div>
          )}

          {tab === 'settings' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] max-w-xl space-y-5 animate-sn-in">
              <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                Workspace Settings
              </h2>
              <div className="space-y-2">
                <p className="text-xs font-semibold">Theme preference</p>
                <div className="flex items-center gap-2">
                  {(['light', 'dark', 'system'] as ThemeMode[]).map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => onThemeModeChange(m)}
                      className={`px-3.5 py-2 rounded-lg text-xs font-semibold border capitalize transition-colors cursor-pointer ${
                        themeMode === m
                          ? 'bg-[#102A35] text-white border-[#102A35] dark:bg-[#16CFC2] dark:text-[#0B1720] dark:border-[#16CFC2]'
                          : 'border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720]'
                      }`}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              </div>
              <div className="space-y-2">
                <p className="text-xs font-semibold">Advisory language</p>
                <div className="flex flex-wrap items-center gap-2">
                  {(['en', 'te', 'hi'] as AppLanguage[]).map((lang) => (
                    <button
                      key={lang}
                      type="button"
                      onClick={() => onLanguageChange(lang)}
                      className={`px-3.5 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                        language === lang
                          ? 'bg-[#102A35] text-white border-[#102A35] dark:bg-[#16CFC2] dark:text-[#0B1720] dark:border-[#16CFC2]'
                          : 'border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720]'
                      }`}
                    >
                      {LANG_LABELS[lang]}
                    </button>
                  ))}
                </div>
              </div>
              <div className="pt-3 border-t border-[#E2ECEF] dark:border-[#25414A] space-y-2">
                <p className="text-xs font-semibold">Project Archive</p>
                <a
                  href="/api/export/zip"
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs font-semibold hover:border-[#16CFC2] transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Complete Source ZIP</span>
                </a>
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Confirm delete dialog */}
      {deleteTarget && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 bg-[#102A35]/55 backdrop-blur-[2px] flex items-center justify-center p-4"
        >
          <div className="max-w-sm w-full bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-4 shadow-xl animate-sn-modal">
            <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
              Delete investigation?
            </h3>
            <p className="text-sm text-[#586F78] dark:text-[#8FAAB3]">
              This permanently removes scan <span className="font-mono">{deleteTarget}</span> from your history.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="px-3.5 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] text-xs font-semibold cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmDelete}
                className="px-3.5 py-2 rounded-lg bg-[#E34F64] text-white text-xs font-bold hover:opacity-90 cursor-pointer"
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
