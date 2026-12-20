import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  ChevronRight,
  FileText,
  Fingerprint,
  Globe,
  GraduationCap,
  LayoutDashboard,
  LogOut,
  Menu,
  Radio,
  Radar,
  Search,
  Settings,
  User,
  X,
} from 'lucide-react';
import { AhmexLogo } from './AhmexLogo.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { apiUrl, fetchWithTimeout, readApiJson, tryReadApiJson } from '../utils/safeApi.ts';
import type { SavedReport, ThreatIncident } from '../types/ahmex.ts';
import { SeverityLabel } from './SeverityText.tsx';

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  matchPrefix?: boolean;
}

export interface BreadcrumbItem {
  label: string;
  to?: string;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/threatmap', label: 'ThreatMap', icon: Globe },
  { to: '/regional', label: 'Regional Monitor', icon: Radar },
  { to: '/threats', label: 'Threat Feed', icon: Radio },
  { to: '/footprint', label: 'Footprint', icon: Fingerprint },
  { to: '/academy', label: 'SafeClick Academy', icon: GraduationCap, matchPrefix: true },
  { to: '/reports', label: 'Saved Reports', icon: FileText },
];

const ACCOUNT_ITEMS: NavItem[] = [
  { to: '/profile', label: 'Profile', icon: User },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function AppShell({
  title,
  subtitle,
  breadcrumbs,
  children,
}: {
  title: string;
  subtitle?: string;
  breadcrumbs?: BreadcrumbItem[];
  children: React.ReactNode;
}) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, isAuthenticated, isDemo, preferences, logout, authFetch } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [headerQuery, setHeaderQuery] = useState('');

  const [notifOpen, setNotifOpen] = useState(false);
  const [notifLoading, setNotifLoading] = useState(false);
  const [notifError, setNotifError] = useState<string | null>(null);
  const [notifThreats, setNotifThreats] = useState<ThreatIncident[]>([]);
  const [notifSyncFailures, setNotifSyncFailures] = useState<
    Array<{ provider: string; healthState: string; message: string }>
  >([]);
  const [notifReports, setNotifReports] = useState<SavedReport[]>([]);
  const notifRef = useRef<HTMLDivElement | null>(null);

  const isActive = (item: NavItem) => {
    if (item.matchPrefix) {
      return location.pathname === item.to || location.pathname.startsWith(item.to + '/');
    }
    return location.pathname === item.to;
  };

  const handleLogout = async () => {
    setMobileOpen(false);
    await logout();
    navigate('/login');
  };

  const handleHeaderSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = headerQuery.trim();
    if (!trimmed) {
      navigate('/threats');
      return;
    }
    navigate(`/threats?q=${encodeURIComponent(trimmed)}`);
  };

  const loadNotifications = useCallback(async () => {
    setNotifLoading(true);
    setNotifError(null);
    try {
      const qs = new URLSearchParams();
      if (preferences.alertFocusCountries && preferences.alertFocusCountries.length > 0) {
        qs.set('countries', preferences.alertFocusCountries.join(','));
      }
      qs.set('includeCritical', String(preferences.alertCriticalAdvisories !== false));
      qs.set('includeExploited', String(preferences.alertExploitedVulnerabilities !== false));
      qs.set('includeHighConf', String(preferences.alertHighConfidenceIndicators !== false));
      qs.set('includeSyncFailures', String(Boolean(preferences.alertSyncFailures)));

      const threatsRes = await fetchWithTimeout(apiUrl(`/api/threats/alerts?${qs.toString()}`), {}, 10_000);
      const threatsData = await readApiJson<{
        alerts?: ThreatIncident[];
        syncFailures?: Array<{ provider: string; healthState: string; message: string }>;
      }>(threatsRes, 'Unable to load alerts.', 'threats');
      setNotifThreats((threatsData.alerts || []).slice(0, 4));
      setNotifSyncFailures((threatsData.syncFailures || []).slice(0, 3));

      if (isAuthenticated && !isDemo) {
        const repRes = await authFetch('/api/reports');
        if (repRes.ok) {
          const repData = await tryReadApiJson<{ reports?: SavedReport[] }>(repRes);
          setNotifReports((repData?.reports || []).slice(0, 3));
        } else {
          setNotifReports([]);
        }
      } else {
        setNotifReports([]);
      }
    } catch {
      setNotifError('Unable to load notifications right now.');
    } finally {
      setNotifLoading(false);
    }
  }, [isAuthenticated, isDemo, authFetch, preferences]);

  useEffect(() => {
    if (!notifOpen) return;
    void loadNotifications();
  }, [notifOpen, loadNotifications]);

  useEffect(() => {
    if (!notifOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setNotifOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [notifOpen]);

  const renderLinks = (onClickItem?: () => void) => (
    <div className="flex flex-col gap-6">
      <div>
        <p className="px-3 mb-2 text-xs font-medium text-[#94A3B8]">Platform</p>
        <nav aria-label="Primary Workspace Navigation" className="flex flex-col gap-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = isActive(item);
            return (
              <Link
                key={item.to}
                to={item.to}
                onClick={onClickItem}
                className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#3B82F6]/15 text-[#F8FAFC] border border-[#3B82F6]/30'
                    : 'text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-slate-800/40 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#22D3EE]' : 'text-[#94A3B8]'}`} />
                <span className="truncate">{item.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>

      <div>
        <p className="px-3 mb-2 text-xs font-medium text-[#94A3B8]">Account</p>
        <nav aria-label="Account Navigation" className="flex flex-col gap-1">
          {ACCOUNT_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = isActive(item);
            return (
              <Link
                key={item.to}
                to={item.to}
                onClick={onClickItem}
                className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#3B82F6]/15 text-[#F8FAFC] border border-[#3B82F6]/30'
                    : 'text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-slate-800/40 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-[#22D3EE]' : 'text-[#94A3B8]'}`} />
                <span className="truncate">{item.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>
    </div>
  );

  const renderAuthFooter = () => (
    <div className="p-4 border-t border-slate-800/80 text-xs text-[#94A3B8]">
      {isAuthenticated && user ? (
        <div className="flex items-center justify-between gap-2">
          <Link
            to="/profile"
            onClick={() => setMobileOpen(false)}
            className="min-w-0 hover:text-white transition-colors"
          >
            <div className="flex items-center gap-1.5 min-w-0">
              <p className="font-medium text-[#F8FAFC] truncate">{user.displayName}</p>
              {isDemo && (
                <span className="shrink-0 rounded border border-amber-500/40 bg-amber-950/50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
                  DEMO
                </span>
              )}
            </div>
            <p className="truncate text-[#94A3B8]">{user.email}</p>
          </Link>
          <button
            type="button"
            onClick={handleLogout}
            aria-label="Sign out"
            title="Sign out"
            className="p-2 rounded-lg text-[#94A3B8] hover:text-white hover:bg-slate-800 transition-colors shrink-0"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          <p className="text-[#94A3B8]">Exploring public workspace</p>
          <Link
            to="/login"
            onClick={() => setMobileOpen(false)}
            className="inline-flex items-center justify-center px-3 py-2 rounded-lg bg-[#3B82F6] text-white font-medium hover:bg-blue-500 transition-colors whitespace-nowrap"
          >
            Sign In
          </Link>
        </div>
      )}
    </div>
  );

  return (
    <div className="min-h-screen bg-[#080D18] text-[#F8FAFC] flex overflow-x-hidden">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-800/80 bg-[#0D1525]">
        <div className="h-14 flex items-center px-5 border-b border-slate-800/80">
          <Link to="/" className="focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] rounded">
            <AhmexLogo />
          </Link>
        </div>
        <div className="flex-1 overflow-y-auto px-3 py-5">{renderLinks()}</div>
        {renderAuthFooter()}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-72 max-w-[85vw] bg-[#0D1525] border-r border-slate-800 flex flex-col h-full z-10">
            <div className="h-14 flex items-center justify-between px-4 border-b border-slate-800">
              <Link to="/" onClick={() => setMobileOpen(false)}>
                <AhmexLogo />
              </Link>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 text-slate-400 hover:text-white rounded-lg"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto px-3 py-5">{renderLinks(() => setMobileOpen(false))}</div>
            {renderAuthFooter()}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-14 bg-[#080D18]/95 backdrop-blur border-b border-slate-800/80 px-4 sm:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800/60"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="min-w-0">
              <h1 className="font-display text-base sm:text-lg font-semibold text-[#F8FAFC] truncate">{title}</h1>
              {subtitle && <p className="hidden sm:block text-xs text-[#94A3B8] truncate">{subtitle}</p>}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <form onSubmit={handleHeaderSearch} className="hidden md:flex items-center relative">
              <Search className="w-3.5 h-3.5 text-[#94A3B8] absolute left-2.5 pointer-events-none" />
              <input
                type="search"
                value={headerQuery}
                onChange={(e) => setHeaderQuery(e.target.value)}
                placeholder="Search threats..."
                aria-label="Quick search threat feed"
                className="w-44 xl:w-56 pl-8 pr-2.5 py-1.5 rounded-lg bg-[#111C2E] border border-slate-700/80 text-xs text-[#F8FAFC] placeholder:text-slate-500 focus:outline-none focus:border-[#3B82F6]"
              />
            </form>

            <div className="relative" ref={notifRef}>
              <button
                type="button"
                onClick={() => setNotifOpen((prev) => !prev)}
                aria-label="Open notifications"
                aria-expanded={notifOpen}
                className="p-2 rounded-lg border border-slate-700/80 bg-[#111C2E] text-[#94A3B8] hover:text-[#F8FAFC] hover:border-slate-500 transition-colors"
              >
                <Bell className="w-4 h-4" />
              </button>

              {notifOpen && (
                <div
                  role="dialog"
                  aria-label="Notifications"
                  className="fixed sm:absolute right-3 sm:right-0 top-14 sm:top-11 w-[calc(100vw-1.5rem)] sm:w-80 rounded-xl border border-slate-700 bg-[#0D1525] shadow-2xl z-50 overflow-hidden"
                >
                  <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                    <span className="font-display text-xs font-semibold text-[#F8FAFC]">
                      Alerts & Recent Activity
                    </span>
                    <button
                      type="button"
                      onClick={() => setNotifOpen(false)}
                      aria-label="Close notifications"
                      className="text-slate-400 hover:text-white"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div className="max-h-96 overflow-y-auto divide-y divide-slate-800/80 text-xs">
                    {notifLoading && (
                      <div className="p-4 text-[#94A3B8]">Loading latest records...</div>
                    )}
                    {!notifLoading && notifError && (
                      <div className="p-4 text-[#EF4444] flex items-center justify-between gap-2">
                        <span>{notifError}</span>
                        <button
                          type="button"
                          onClick={loadNotifications}
                          className="text-[#22D3EE] hover:underline shrink-0"
                        >
                          Retry
                        </button>
                      </div>
                    )}
                    {!notifLoading && !notifError && (
                      <>
                        <div className="p-3">
                          <div className="flex items-center justify-between mb-2">
                            <p className="font-medium text-[#94A3B8]">High-Severity Feed Records</p>
                            <Link
                              to="/threats"
                              onClick={() => setNotifOpen(false)}
                              className="text-[#22D3EE] hover:text-cyan-300"
                            >
                              View all
                            </Link>
                          </div>
                          {notifThreats.length === 0 ? (
                            <p className="text-slate-500">No high-severity records available.</p>
                          ) : (
                            <div className="space-y-2">
                              {notifThreats.map((item) => (
                                <Link
                                  key={item.id}
                                  to={`/threats/${encodeURIComponent(item.id)}`}
                                  onClick={() => setNotifOpen(false)}
                                  className="block rounded-lg border border-slate-800 bg-[#111C2E] p-2.5 hover:border-slate-600 transition-colors"
                                >
                                  <p className="text-[#F8FAFC] font-medium leading-snug line-clamp-2">
                                    {item.title}
                                  </p>
                                  <div className="flex items-center gap-2 mt-1 text-[11px] text-[#94A3B8]">
                                    <SeverityLabel severity={item.severity} />
                                    <span>·</span>
                                    <span>{item.sourceName}</span>
                                    <span>·</span>
                                    <span>{item.dataMode === 'live' ? 'Live' : 'Demo'}</span>
                                  </div>
                                </Link>
                              ))}
                            </div>
                          )}
                        </div>

                        {notifSyncFailures.length > 0 && (
                          <div className="p-3">
                            <div className="flex items-center justify-between mb-1.5">
                              <p className="font-medium text-[#F59E0B]">Source Sync Alerts</p>
                              <Link
                                to="/regional"
                                onClick={() => setNotifOpen(false)}
                                className="text-[#22D3EE] hover:text-cyan-300"
                              >
                                Health
                              </Link>
                            </div>
                            <div className="space-y-1.5">
                              {notifSyncFailures.map((sf) => (
                                <div key={sf.provider} className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-2.5 py-2 text-[11px]">
                                  <span className="font-medium text-[#F8FAFC]">{sf.provider}</span>{' '}
                                  <span className="text-[#F59E0B] font-mono">({sf.healthState})</span>
                                  <p className="text-[#94A3B8] line-clamp-2 mt-0.5">{sf.message}</p>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        <div className="p-3">
                          <div className="flex items-center justify-between mb-2">
                            <p className="font-medium text-[#94A3B8]">Your Saved Reports</p>
                            <Link
                              to="/reports"
                              onClick={() => setNotifOpen(false)}
                              className="text-[#22D3EE] hover:text-cyan-300"
                            >
                              Open
                            </Link>
                          </div>
                          {!isAuthenticated ? (
                            <p className="text-slate-500">
                              <Link
                                to="/login"
                                onClick={() => setNotifOpen(false)}
                                className="text-[#22D3EE] hover:underline"
                              >
                                Sign in
                              </Link>{' '}
                              to view saved footprint reports.
                            </p>
                          ) : isDemo ? (
                            <p className="text-amber-300/90">
                              Private saved reports are disabled in Demo Mode. Create a personal account to save data.
                            </p>
                          ) : notifReports.length === 0 ? (
                            <p className="text-slate-500">No saved reports yet.</p>
                          ) : (
                            <div className="space-y-1.5">
                              {notifReports.map((rep) => (
                                <Link
                                  key={rep.id}
                                  to="/reports"
                                  onClick={() => setNotifOpen(false)}
                                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#111C2E] px-2.5 py-2 hover:border-slate-600 transition-colors"
                                >
                                  <span className="truncate text-[#F8FAFC]">{rep.assetIdentifier}</span>
                                  <span className="tabular-nums text-[#94A3B8] shrink-0">
                                    {rep.exposureScore}/100
                                  </span>
                                </Link>
                              ))}
                            </div>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>

            {isAuthenticated && user ? (
              <Link
                to="/profile"
                className="px-2.5 sm:px-3 py-1.5 rounded-lg border border-slate-700/80 bg-[#111C2E] text-xs font-medium text-[#F8FAFC] hover:border-slate-600 transition-colors whitespace-nowrap truncate max-w-[110px] sm:max-w-none"
              >
                {user.displayName}
              </Link>
            ) : (
              <Link
                to="/login"
                className="px-3.5 sm:px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0"
              >
                Sign In
              </Link>
            )}
          </div>
        </header>

        {isDemo && (
          <div
            role="status"
            aria-label="Demo Workspace Mode"
            className="border-b border-amber-500/30 bg-amber-950/30 px-4 sm:px-6 py-2 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2"
          >
            <div className="flex items-center gap-2 min-w-0">
              <span className="shrink-0 rounded border border-amber-400/50 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wide text-amber-200">
                DEMO MODE
              </span>
              <span className="truncate">
                Demo Workspace — read-only sandbox for private reports and account writes.
              </span>
            </div>
            <Link
              to="/register"
              className="text-xs font-medium text-[#22D3EE] hover:text-cyan-300 whitespace-nowrap"
            >
              Create personal account →
            </Link>
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {breadcrumbs && breadcrumbs.length > 0 && (
            <nav aria-label="Breadcrumb" className="mb-4 flex flex-wrap items-center gap-1.5 text-xs text-[#94A3B8]">
              {breadcrumbs.map((crumb, idx) => {
                const isLast = idx === breadcrumbs.length - 1;
                return (
                  <React.Fragment key={`${crumb.label}-${idx}`}>
                    {idx > 0 && <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />}
                    {crumb.to && !isLast ? (
                      <Link to={crumb.to} className="hover:text-[#F8FAFC] transition-colors">
                        {crumb.label}
                      </Link>
                    ) : (
                      <span className={isLast ? 'text-[#F8FAFC] font-medium truncate max-w-[260px]' : ''}>
                        {crumb.label}
                      </span>
                    )}
                  </React.Fragment>
                );
              })}
            </nav>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
