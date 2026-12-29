import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  BarChart3,
  BookOpen,
  Cpu,
  LayoutDashboard,
  LogOut,
  Menu,
  MessageSquare,
  Moon,
  PlugZap,
  ScrollText,
  Settings,
  Shield,
  Sun,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { BrandMark } from './BrandMark';
import { AnalyticsView } from './AnalyticsView';
import { AnimatedCounter } from './MotionPrimitives';
import { ActivityLineChart, RiskDoughnutChart } from './ChartPanel';
import { riskLabelStyle } from './ReportView';
import { computeDashboardMetrics } from '../lib/securityUi';
import {
  adminAddAdminEmail,
  adminDeleteKnowledgeDoc,
  adminListAdminEmails,
  adminListAuditLogs,
  adminListFeedback,
  adminListScans,
  adminListUsers,
  adminRemoveAdminEmail,
  adminSaveKnowledgeDoc,
  adminSetUserStatus,
  listKnowledgeDocs,
  writeAuditLog,
} from '../lib/firestoreService';
import { ADMIN_BOOTSTRAP_EMAIL } from '../lib/constants';
import type {
  AdminEmailRecord,
  AuditLogRecord,
  FeedbackRecord,
  IntegrationsStatus,
  InvestigationReport,
  KnowledgeDocRecord,
  UserProfile,
} from '../types';

type AdminTab =
  | 'overview'
  | 'users'
  | 'scans'
  | 'threat-intel'
  | 'agents'
  | 'mcp'
  | 'analytics'
  | 'feedback'
  | 'audit'
  | 'kb'
  | 'settings';

interface AdminDashboardProps {
  adminProfile: UserProfile;
  isDark: boolean;
  onToggleTheme: () => void;
  onOpenWorkspace?: () => void;
  onLogout: () => void;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
}

function formatLoadError(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  try {
    const parsed = JSON.parse(err.message);
    if (parsed && typeof parsed.error === 'string') {
      return parsed.path ? `${parsed.error} (${parsed.path})` : parsed.error;
    }
  } catch {
    // plain message
  }
  return err.message;
}

export function AdminDashboard({
  adminProfile,
  isDark,
  onToggleTheme,
  onOpenWorkspace,
  onLogout,
  onNotify,
}: AdminDashboardProps) {
  const [tab, setTab] = useState<AdminTab>('overview');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadErrors, setLoadErrors] = useState<string[]>([]);
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [scans, setScans] = useState<InvestigationReport[]>([]);
  const [feedback, setFeedback] = useState<FeedbackRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [kbDocs, setKbDocs] = useState<KnowledgeDocRecord[]>([]);
  const [adminEmails, setAdminEmails] = useState<AdminEmailRecord[]>([]);
  const [newAdminEmail, setNewAdminEmail] = useState('');
  const [savingAdminEmail, setSavingAdminEmail] = useState(false);
  const [integrations, setIntegrations] = useState<IntegrationsStatus | null>(null);
  const [userSearch, setUserSearch] = useState('');
  const [mcpTestOutput, setMcpTestOutput] = useState<string | null>(null);
  const [kbForm, setKbForm] = useState({
    title: '',
    source: 'CERT-In',
    url: 'https://www.cert-in.org.in',
    category: 'phishing_links' as KnowledgeDocRecord['category'],
    content: '',
  });

  const loadAll = async () => {
    setLoading(true);
    setLoadErrors([]);
    const errors: string[] = [];
    const results = await Promise.allSettled([
      adminListUsers(),
      adminListScans(),
      adminListFeedback(),
      adminListAuditLogs(),
      listKnowledgeDocs(),
      adminListAdminEmails(),
      fetch('/api/integrations/status').then(async (r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      }),
    ]);

    const [uRes, sRes, fbRes, audRes, kbRes, adminsRes, integRes] = results;

    if (uRes.status === 'fulfilled') setUsers(uRes.value);
    else errors.push(`Users: ${formatLoadError(uRes.reason)}`);

    if (sRes.status === 'fulfilled') setScans(sRes.value);
    else errors.push(`Scans: ${formatLoadError(sRes.reason)}`);

    if (fbRes.status === 'fulfilled') setFeedback(fbRes.value);
    else errors.push(`Feedback: ${formatLoadError(fbRes.reason)}`);

    if (audRes.status === 'fulfilled') setAuditLogs(audRes.value);
    else errors.push(`Audit logs: ${formatLoadError(audRes.reason)}`);

    if (kbRes.status === 'fulfilled') setKbDocs(kbRes.value);
    else errors.push(`Knowledge base: ${formatLoadError(kbRes.reason)}`);

    if (adminsRes.status === 'fulfilled') setAdminEmails(adminsRes.value);
    else errors.push(`Admin emails: ${formatLoadError(adminsRes.reason)}`);

    if (integRes.status === 'fulfilled') setIntegrations(integRes.value);
    else errors.push(`Integrations: ${formatLoadError(integRes.reason)}`);

    setLoadErrors(errors);
    if (errors.length > 0) {
      onNotify(`Some admin sections failed to load (${errors.length}). See banner for details.`, 'error');
    }
    setLoading(false);
  };

  const handleAddAdminEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newAdminEmail.trim().toLowerCase();
    if (!trimmed) return;
    if (trimmed === ADMIN_BOOTSTRAP_EMAIL.toLowerCase()) {
      onNotify('That email is already the primary admin owner.', 'info');
      setNewAdminEmail('');
      return;
    }
    if (adminEmails.some((a) => a.email === trimmed)) {
      onNotify('That email already has admin access.', 'info');
      setNewAdminEmail('');
      return;
    }
    setSavingAdminEmail(true);
    try {
      const added = await adminAddAdminEmail(adminProfile.uid, trimmed);
      setAdminEmails((prev) => [...prev, added].sort((a, b) => a.email.localeCompare(b.email)));
      setNewAdminEmail('');
      onNotify(`Added ${trimmed} as an administrator.`, 'success');
      const aud = await adminListAuditLogs();
      setAuditLogs(aud);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Could not add admin email.', 'error');
    } finally {
      setSavingAdminEmail(false);
    }
  };

  const handleRemoveAdminEmail = async (email: string) => {
    try {
      await adminRemoveAdminEmail(adminProfile.uid, email);
      setAdminEmails((prev) => prev.filter((a) => a.email !== email));
      onNotify(`Removed admin access for ${email}.`, 'success');
      const aud = await adminListAuditLogs();
      setAuditLogs(aud);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Could not remove admin email.', 'error');
    }
  };

  useEffect(() => {
    writeAuditLog(
      adminProfile.uid,
      'admin_console_login',
      'admin',
      adminProfile.uid,
      `Opened Admin Console as ${adminProfile.email}`
    ).catch(() => {});
    loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [adminProfile.uid]);

  const handleToggleUserStatus = async (target: UserProfile) => {
    const next = target.accountStatus === 'active' ? 'deactivated' : 'active';
    try {
      await adminSetUserStatus(adminProfile.uid, target.uid, next);
      setUsers((prev) => prev.map((u) => (u.uid === target.uid ? { ...u, accountStatus: next } : u)));
      onNotify(`User ${target.email} set to ${next}.`, 'success');
      const aud = await adminListAuditLogs();
      setAuditLogs(aud);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to update user status.', 'error');
    }
  };

  const handleAddKb = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!kbForm.title.trim() || !kbForm.content.trim()) return;
    try {
      await adminSaveKnowledgeDoc(adminProfile.uid, {
        id: `kb_${Date.now()}`,
        ...kbForm,
      });
      setKbForm({
        title: '',
        source: 'CERT-In',
        url: 'https://www.cert-in.org.in',
        category: 'phishing_links',
        content: '',
      });
      onNotify('Knowledge base article saved to Firestore.', 'success');
      setKbDocs(await listKnowledgeDocs());
      setAuditLogs(await adminListAuditLogs());
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to save article.', 'error');
    }
  };

  const handleDeleteKb = async (id: string) => {
    try {
      await adminDeleteKnowledgeDoc(adminProfile.uid, id);
      setKbDocs((prev) => prev.filter((d) => d.id !== id));
      onNotify('Article deleted.', 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to delete article.', 'error');
    }
  };

  const runMcpHealthCheck = async () => {
    setMcpTestOutput('Running live MCP tool call (retrieve_security_guidance)...');
    try {
      const res = await fetch('/api/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toolName: 'retrieve_security_guidance',
          arguments: { query: 'OTP KYC reporting 1930', topK: 2 },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setMcpTestOutput(`Error (HTTP ${res.status}): ${JSON.stringify(data, null, 2)}`);
        return;
      }
      setMcpTestOutput(JSON.stringify(data, null, 2));
    } catch (err) {
      setMcpTestOutput(err instanceof Error ? err.message : 'MCP check failed.');
    }
  };

  const navItems: Array<{ id: AdminTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'overview', label: 'Admin Overview', icon: LayoutDashboard },
    { id: 'users', label: 'User Management', icon: Users },
    { id: 'scans', label: 'Scan Monitoring', icon: Shield },
    { id: 'threat-intel', label: 'Threat Intelligence', icon: Activity },
    { id: 'agents', label: 'AI Agent Monitoring', icon: Cpu },
    { id: 'mcp', label: 'MCP Integrations', icon: PlugZap },
    { id: 'analytics', label: 'Security Analytics', icon: BarChart3 },
    { id: 'feedback', label: 'Feedback Management', icon: MessageSquare },
    { id: 'audit', label: 'Audit Logs', icon: ScrollText },
    { id: 'kb', label: 'Knowledge Base', icon: BookOpen },
    { id: 'settings', label: 'Admin Settings', icon: Settings },
  ];

  const metrics = useMemo(() => computeDashboardMetrics(scans), [scans]);

  const filteredUsers = users.filter(
    (u) =>
      u.email.toLowerCase().includes(userSearch.toLowerCase()) ||
      u.fullName.toLowerCase().includes(userSearch.toLowerCase())
  );

  const sidebar = (
    <div className="flex flex-col h-full bg-[#102A35] dark:bg-[#0D1F28] text-[#EAF6F7] border-r border-[#1E404F] dark:border-[#25414A]">
      <div className="h-16 px-5 flex items-center justify-between border-b border-[#1E404F] dark:border-[#25414A]">
        <div className="flex items-center gap-2.5">
          <BrandMark className="w-7 h-7" />
          <div>
            <span className="font-display font-bold text-sm text-white block leading-tight">SurakshaNetra</span>
            <span className="font-mono text-[10px] uppercase tracking-wider text-[#16CFC2] block">Admin Console</span>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
          className="lg:hidden text-[#A9C2C9]"
        >
          <X className="w-5 h-5" />
        </button>
      </div>
      <nav className="flex-1 overflow-y-auto p-3 space-y-0.5" aria-label="Admin navigation">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setTab(item.id);
                setMobileOpen(false);
              }}
              className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-sm font-medium transition-colors cursor-pointer ${
                active
                  ? 'bg-[#16CFC2]/15 text-[#16CFC2] font-semibold'
                  : 'text-[#B2CBD1] hover:bg-white/5 hover:text-white'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>
      <div className="p-3 border-t border-[#1E404F] dark:border-[#25414A] space-y-2">
        <p className="px-3 text-xs text-[#9AB6BE] truncate">{adminProfile.email}</p>
        {onOpenWorkspace && (
          <button
            type="button"
            onClick={onOpenWorkspace}
            className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-sm font-medium text-[#EAF6F7] hover:bg-white/10 transition-colors cursor-pointer"
          >
            <LayoutDashboard className="w-4 h-4 text-[#16CFC2]" />
            <span>User Workspace</span>
          </button>
        )}
        <button
          type="button"
          onClick={onLogout}
          className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-sm font-medium text-[#F47B8E] hover:bg-[#E34F64]/15 transition-colors cursor-pointer"
        >
          <LogOut className="w-4 h-4" />
          <span>Logout</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7]">
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">{sidebar}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full animate-sn-in">{sidebar}</div>
          <button
            type="button"
            aria-label="Close overlay"
            className="flex-1 bg-[#102A35]/55 backdrop-blur-[2px]"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-6 flex items-center justify-between gap-4 border-b border-[#E2ECEF] dark:border-[#25414A] bg-white/90 dark:bg-[#132630]/90 backdrop-blur-md sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open admin menu"
              className="lg:hidden p-1.5 rounded-lg hover:bg-[#EFF6F8] dark:hover:bg-[#19313E]"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="font-display font-bold text-base sm:text-lg text-[#102A35] dark:text-[#EAF6F7] truncate">
              {navItems.find((n) => n.id === tab)?.label}
            </h1>
          </div>
          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
            className="p-2 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] hover:border-[#16CFC2] transition-colors cursor-pointer"
          >
            {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </header>

        <main className="p-5 lg:p-8 max-w-6xl w-full mx-auto space-y-6">
          {loading && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
                {[1, 2, 3, 4, 5].map((i) => (
                  <div key={i} className="h-24 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] animate-pulse" />
                ))}
              </div>
              <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] text-sm text-[#586F78] dark:text-[#8FAAB3]">
                Loading platform records from Firebase Firestore...
              </div>
            </div>
          )}

          {!loading && loadErrors.length > 0 && (
            <div
              role="alert"
              className="p-4 rounded-xl bg-[#E34F64]/10 border border-[#E34F64]/30 text-xs text-[#B8283E] dark:text-[#F47B8E] space-y-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="font-semibold">Some admin data could not be loaded:</p>
                <button
                  type="button"
                  onClick={loadAll}
                  className="px-3 py-1 rounded-lg border border-[#E34F64]/40 font-semibold hover:bg-[#E34F64]/15 cursor-pointer"
                >
                  Retry
                </button>
              </div>
              <ul className="list-disc pl-5 space-y-1 font-mono">
                {loadErrors.map((errText) => (
                  <li key={errText}>{errText}</li>
                ))}
              </ul>
            </div>
          )}

          {!loading && tab === 'overview' && (
            <div className="space-y-6 animate-sn-in">
              <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
                {[
                  { label: 'Registered Users', value: users.length, accent: 'text-[#102A35] dark:text-[#EAF6F7]', dot: '#16CFC2' },
                  { label: 'Total Scans', value: scans.length, accent: 'text-[#0E8E85] dark:text-[#16CFC2]', dot: '#102A35' },
                  { label: 'High Risk', value: metrics.highRiskScans, accent: 'text-[#C83249] dark:text-[#F0687C]', dot: '#E34F64' },
                  { label: 'Medium Risk', value: metrics.mediumRiskScans, accent: 'text-[#B27416] dark:text-[#F0B44C]', dot: '#E6A23C' },
                  { label: 'Low Risk', value: metrics.lowRiskScans, accent: 'text-[#128A63] dark:text-[#33C997]', dot: '#16A879' },
                ].map((kpi) => (
                  <div
                    key={kpi.label}
                    className="sn-card-hover p-5 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-xs font-medium text-[#586F78] dark:text-[#8FAAB3]">{kpi.label}</p>
                      <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: kpi.dot }} />
                    </div>
                    <p className={`font-mono text-2xl sm:text-3xl font-bold tabular-nums ${kpi.accent}`}>
                      <AnimatedCounter value={kpi.value} />
                    </p>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                  <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                    Platform Threat Distribution
                  </h2>
                  <RiskDoughnutChart
                    low={metrics.lowRiskScans}
                    medium={metrics.mediumRiskScans}
                    high={metrics.highRiskScans}
                    isDark={isDark}
                  />
                </div>
                <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                  <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                    Platform Scan Activity
                  </h2>
                  <ActivityLineChart labels={metrics.dayLabels} counts={metrics.dayCounts} isDark={isDark} />
                </div>
              </div>

              {integrations && (
                <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                  <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                    Live Integration Health
                  </h2>
                  <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A] text-sm">
                    {[
                      integrations.database,
                      integrations.gemini,
                      integrations.safeBrowsing,
                      integrations.virusTotal,
                    ].map((svc) => (
                      <div
                        key={svc.provider}
                        className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div>
                          <p className="font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{svc.provider}</p>
                          <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">{svc.note}</p>
                        </div>
                        <span
                          className={`font-mono text-xs font-semibold capitalize shrink-0 ${
                            svc.status === 'configured'
                              ? 'text-[#128A63] dark:text-[#33C997]'
                              : 'text-[#B27416] dark:text-[#F0B44C]'
                          }`}
                        >
                          {svc.status}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {!loading && tab === 'users' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 animate-sn-in">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                  Registered Users ({filteredUsers.length})
                </h2>
                <input
                  type="search"
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                  placeholder="Search name or email..."
                  className="px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#E2ECEF] dark:border-[#25414A] text-[#586F78] dark:text-[#8FAAB3]">
                      <th className="py-2 pr-4 font-medium">Name</th>
                      <th className="py-2 pr-4 font-medium">Email</th>
                      <th className="py-2 pr-4 font-medium">Role</th>
                      <th className="py-2 pr-4 font-medium">Status</th>
                      <th className="py-2 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
                    {filteredUsers.map((u) => (
                      <tr key={u.uid} className="hover:bg-[#F7FBFC] dark:hover:bg-[#0B1720]/50 transition-colors">
                        <td className="py-3 pr-4 font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{u.fullName}</td>
                        <td className="py-3 pr-4 font-mono">{u.email}</td>
                        <td className="py-3 pr-4 capitalize">{u.role}</td>
                        <td className="py-3 pr-4 capitalize">{u.accountStatus}</td>
                        <td className="py-3 text-right">
                          {u.uid !== adminProfile.uid ? (
                            <button
                              type="button"
                              onClick={() => handleToggleUserStatus(u)}
                              className="px-3 py-1 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] hover:border-[#16CFC2] font-medium transition-colors cursor-pointer"
                            >
                              {u.accountStatus === 'active' ? 'Deactivate' : 'Activate'}
                            </button>
                          ) : (
                            <span className="text-[#586F78] dark:text-[#8FAAB3]">Current</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {!loading && tab === 'scans' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 animate-sn-in">
              <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                Platform Scan Monitoring ({scans.length})
              </h2>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#E2ECEF] dark:border-[#25414A] text-[#586F78] dark:text-[#8FAAB3]">
                      <th className="py-2 pr-4 font-medium">Scan ID</th>
                      <th className="py-2 pr-4 font-medium">Type</th>
                      <th className="py-2 pr-4 font-medium">Risk</th>
                      <th className="py-2 pr-4 font-medium text-right">Score</th>
                      <th className="py-2 text-right font-medium">Date</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
                    {scans.map((s) => (
                      <tr key={s.scanId} className="hover:bg-[#F7FBFC] dark:hover:bg-[#0B1720]/50 transition-colors">
                        <td className="py-3 pr-4 font-mono">{s.scanId}</td>
                        <td className="py-3 pr-4 capitalize">{s.inputType}</td>
                        <td className={`py-3 pr-4 font-semibold ${riskLabelStyle(s.riskLevel)}`}>{s.riskLevel}</td>
                        <td className="py-3 pr-4 text-right font-mono tabular-nums font-semibold">{s.score}</td>
                        <td className="py-3 text-right font-mono text-[#586F78] dark:text-[#8FAAB3]">
                          {new Date(s.createdAt).toLocaleDateString()}
                        </td>
                      </tr>
                    ))}
                    {scans.length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-6 text-center text-[#586F78] dark:text-[#8FAAB3]">
                          No scans recorded yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {!loading && tab === 'threat-intel' && integrations && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 animate-sn-in">
              <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                Threat Intelligence Providers
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {[integrations.safeBrowsing, integrations.virusTotal].map((p) => (
                  <div
                    key={p.provider}
                    className="p-4 rounded-xl bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A] space-y-1.5"
                  >
                    <div className="flex items-center justify-between">
                      <h3 className="font-semibold text-sm text-[#172F3A] dark:text-[#EAF6F7]">{p.provider}</h3>
                      <span
                        className={`font-mono text-xs font-semibold capitalize ${
                          p.status === 'configured'
                            ? 'text-[#128A63] dark:text-[#33C997]'
                            : 'text-[#B27416] dark:text-[#F0B44C]'
                        }`}
                      >
                        {p.status}
                      </span>
                    </div>
                    <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">{p.note}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {!loading && tab === 'agents' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3 animate-sn-in">
              <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                AI Agent Fleet
              </h2>
              {[
                'Text Analysis Agent',
                'URL Intelligence Agent',
                'Sender & Identity Agent',
                'Safety Advisor Agent',
                'Review & Verification Agent',
              ].map((name) => (
                <div
                  key={name}
                  className="py-3 border-b border-[#E2ECEF] dark:border-[#25414A] last:border-b-0 flex items-center justify-between text-sm"
                >
                  <span className="font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{name}</span>
                  <span className="text-xs font-mono text-[#0E8E85] dark:text-[#16CFC2]">
                    {integrations?.gemini.status === 'configured' ? 'Gemini + heuristics' : 'Local heuristics active'}
                  </span>
                </div>
              ))}
            </div>
          )}

          {!loading && tab === 'mcp' && integrations && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 animate-sn-in">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                    MCP Integrations
                  </h2>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-0.5">{integrations.mcp.detail}</p>
                </div>
                <button
                  type="button"
                  onClick={runMcpHealthCheck}
                  className="sn-btn-primary px-4 py-2 rounded-xl text-xs font-bold cursor-pointer"
                >
                  Run Live MCP Check
                </button>
              </div>
              <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A] text-xs">
                {integrations.mcp.registeredTools.map((tool) => (
                  <div
                    key={tool.name}
                    className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-1"
                  >
                    <div>
                      <span className="font-mono font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{tool.name}</span>
                      <p className="text-[#586F78] dark:text-[#8FAAB3] mt-0.5">{tool.description}</p>
                      {tool.availabilityNote && (
                        <p className="text-[11px] text-[#71858D] dark:text-[#69848F] mt-0.5">{tool.availabilityNote}</p>
                      )}
                    </div>
                    <div className="sm:text-right shrink-0">
                      <span className="text-[#586F78] dark:text-[#8FAAB3] block">{tool.provider}</span>
                      {tool.status && (
                        <span
                          className={`text-[11px] font-semibold ${
                            tool.status === 'available'
                              ? 'text-[#128A63] dark:text-[#33C997]'
                              : 'text-[#586F78] dark:text-[#8FAAB3]'
                          }`}
                        >
                          {tool.status === 'available' ? 'Available' : 'Unavailable via MCP'}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
              {mcpTestOutput && (
                <pre className="p-3.5 rounded-xl bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A] text-[11px] font-mono overflow-x-auto max-h-60">
                  {mcpTestOutput}
                </pre>
              )}
            </div>
          )}

          {!loading && tab === 'analytics' && <AnalyticsView scans={scans} isDark={isDark} onNotify={onNotify} />}

          {!loading && tab === 'feedback' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 animate-sn-in">
              <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                User Feedback ({feedback.length})
              </h2>
              <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A] text-xs">
                {feedback.map((f) => (
                  <div key={f.id} className="py-3 flex items-start justify-between gap-4">
                    <div>
                      <p className="font-mono font-semibold text-[#172F3A] dark:text-[#EAF6F7]">
                        {f.scanId} · {f.feedbackStatus}
                      </p>
                      {f.note && <p className="text-[#586F78] dark:text-[#8FAAB3] mt-1">{f.note}</p>}
                    </div>
                    <span className="font-mono text-[#586F78] dark:text-[#8FAAB3]">
                      {new Date(f.createdAt).toLocaleString()}
                    </span>
                  </div>
                ))}
                {feedback.length === 0 && (
                  <p className="py-4 text-[#586F78] dark:text-[#8FAAB3]">No feedback submitted yet.</p>
                )}
              </div>
            </div>
          )}

          {!loading && tab === 'audit' && (
            <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 animate-sn-in">
              <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                Immutable Audit Logs ({auditLogs.length})
              </h2>
              <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A] text-xs">
                {auditLogs.map((a) => (
                  <div
                    key={a.id}
                    className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-1"
                  >
                    <div>
                      <span className="font-mono font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{a.action}</span> ·{' '}
                      {a.targetType}/{a.targetId}
                      {a.detail && <p className="text-[#586F78] dark:text-[#8FAAB3] mt-0.5">{a.detail}</p>}
                    </div>
                    <span className="font-mono text-[#586F78] dark:text-[#8FAAB3] shrink-0">
                      {new Date(a.createdAt).toLocaleString()}
                    </span>
                  </div>
                ))}
                {auditLogs.length === 0 && (
                  <p className="py-4 text-[#586F78] dark:text-[#8FAAB3]">No audit events recorded yet.</p>
                )}
              </div>
            </div>
          )}

          {!loading && tab === 'kb' && (
            <div className="space-y-6 animate-sn-in">
              <form
                onSubmit={handleAddKb}
                className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4"
              >
                <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                  Add Knowledge Base Entry (Firestore)
                </h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <input
                    required
                    placeholder="Title"
                    value={kbForm.title}
                    onChange={(e) => setKbForm((f) => ({ ...f, title: e.target.value }))}
                    className="px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  />
                  <input
                    required
                    placeholder="Source agency"
                    value={kbForm.source}
                    onChange={(e) => setKbForm((f) => ({ ...f, source: e.target.value }))}
                    className="px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  />
                  <input
                    placeholder="Reference URL (https://...)"
                    value={kbForm.url}
                    onChange={(e) => setKbForm((f) => ({ ...f, url: e.target.value }))}
                    className="px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  />
                  <select
                    value={kbForm.category}
                    onChange={(e) =>
                      setKbForm((f) => ({ ...f, category: e.target.value as KnowledgeDocRecord['category'] }))
                    }
                    className="px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  >
                    <option value="upi_banking">UPI / Banking</option>
                    <option value="otp_kyc">OTP / KYC</option>
                    <option value="job_scam">Job Scam</option>
                    <option value="phishing_links">Phishing Links</option>
                    <option value="reporting">Reporting</option>
                    <option value="general">General</option>
                  </select>
                </div>
                <textarea
                  required
                  rows={4}
                  placeholder="Official advisory content..."
                  value={kbForm.content}
                  onChange={(e) => setKbForm((f) => ({ ...f, content: e.target.value }))}
                  className="w-full px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                />
                <button type="submit" className="sn-btn-primary px-4 py-2 rounded-xl text-xs font-bold cursor-pointer">
                  Save to Firestore
                </button>
              </form>

              <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3">
                <h3 className="font-display font-semibold text-sm text-[#172F3A] dark:text-[#EAF6F7]">
                  Saved Custom Advisories ({kbDocs.length})
                </h3>
                {kbDocs.length === 0 ? (
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">No custom Firestore advisories added yet.</p>
                ) : (
                  kbDocs.map((docItem) => (
                    <div
                      key={docItem.id}
                      className="py-3 border-b border-[#E2ECEF] dark:border-[#25414A] last:border-b-0 flex items-start justify-between gap-4"
                    >
                      <div className="space-y-1">
                        <p className="text-sm font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{docItem.title}</p>
                        <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
                          {docItem.source} · {docItem.category}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleDeleteKb(docItem.id)}
                        aria-label={`Delete ${docItem.title}`}
                        className="text-[#C83249] dark:text-[#F0687C] cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {!loading && tab === 'settings' && (
            <div className="space-y-6 animate-sn-in">
              <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-4 text-sm">
                <div>
                  <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                    Authorized Admin Emails
                  </h2>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-1">
                    Add verified Google/Firebase email addresses to grant Admin Console access (works even before their first login).
                  </p>
                </div>

                <form onSubmit={handleAddAdminEmail} className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="email"
                    required
                    value={newAdminEmail}
                    onChange={(e) => setNewAdminEmail(e.target.value)}
                    placeholder="colleague@example.com"
                    className="flex-1 px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  />
                  <button
                    type="submit"
                    disabled={savingAdminEmail}
                    className="sn-btn-primary px-4 py-2 rounded-xl text-xs font-bold disabled:opacity-60 whitespace-nowrap cursor-pointer"
                  >
                    {savingAdminEmail ? 'Adding...' : 'Add Admin Email'}
                  </button>
                </form>

                <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A] text-xs">
                  <div className="py-2.5 flex items-center justify-between gap-3">
                    <span className="font-mono font-semibold text-[#172F3A] dark:text-[#EAF6F7]">
                      {ADMIN_BOOTSTRAP_EMAIL}
                    </span>
                    <span className="text-[#0E8E85] dark:text-[#16CFC2] font-semibold">Primary owner</span>
                  </div>
                  {adminEmails.map((entry) => (
                    <div key={entry.email} className="py-2.5 flex items-center justify-between gap-3">
                      <div>
                        <span className="font-mono text-[#172F3A] dark:text-[#EAF6F7]">{entry.email}</span>
                        <span className="block text-[11px] text-[#586F78] dark:text-[#8FAAB3]">
                          Added {new Date(entry.grantedAt).toLocaleDateString()}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRemoveAdminEmail(entry.email)}
                        aria-label={`Remove admin ${entry.email}`}
                        className="inline-flex items-center gap-1 text-[#C83249] dark:text-[#F0687C] hover:underline cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>Remove</span>
                      </button>
                    </div>
                  ))}
                  {adminEmails.length === 0 && (
                    <p className="py-3 text-[#586F78] dark:text-[#8FAAB3]">No additional admin emails added yet.</p>
                  )}
                </div>
              </div>

              <div className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] space-y-3 text-sm">
                <h2 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
                  Administrator Provisioning &amp; Rules
                </h2>
                <p className="text-[#586F78] dark:text-[#8FAAB3]">
                  Access is enforced by Firebase Firestore security rules (<span className="font-mono">firestore.rules</span>) across the primary owner email,{' '}
                  <span className="font-mono">/admin_emails/{'{email}'}</span>, and{' '}
                  <span className="font-mono">/admins/{'{uid}'}</span>.
                </p>
                <a
                  href="/api/export/zip"
                  className="sn-btn-navy inline-block px-4 py-2.5 rounded-xl text-xs font-semibold"
                >
                  Download Complete Project ZIP
                </a>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
