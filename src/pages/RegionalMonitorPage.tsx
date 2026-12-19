import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AlertTriangle, ExternalLink, Filter, Globe, Info, RefreshCw, RotateCcw, ShieldAlert } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { ThreatMapCanvas } from '../components/ThreatMapCanvas.tsx';
import { IncidentDetailDrawer } from '../components/IncidentDetailDrawer.tsx';
import { SourceHealthIndicator } from '../components/SourceHealthBadge.tsx';
import { CATEGORY_COLOR_MAP, SeverityLabel } from '../components/SeverityText.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { safeExternalUrl } from '../utils/urlSafety.ts';
import type {
  FocusCountryCode,
  RegionalComparisonData,
  RegionalCountrySummary,
  ThreatCategory,
  ThreatIncident,
  ThreatIngestionMeta,
  ThreatSeverity,
  ThreatSourceName,
  ThreatSyncLog,
  VerificationStatus,
} from '../types/ahmex.ts';

const CATEGORIES: ThreatCategory[] = [
  'Ransomware',
  'Phishing',
  'DDoS',
  'Malware',
  'Data Breach',
  'Vulnerability Exploitation',
  'Other Incidents',
];
const SEVERITIES: ThreatSeverity[] = ['Critical', 'High', 'Medium', 'Low'];
const STATUSES: VerificationStatus[] = ['Confirmed', 'Reported', 'Under Investigation', 'Unverified'];
const SOURCES: ThreatSourceName[] = [
  'PKCERT',
  'CERT-In',
  'INCD',
  'CISA',
  'NVD',
  'Feodo Tracker',
  'AlienVault OTX',
  'AbuseIPDB',
  'URLhaus',
  'ThreatFox',
  'MalwareBazaar',
  'TheHackerNews',
  'BleepingComputer',
  'SANS ISC',
];

export default function RegionalMonitorPage() {
  const { isAuthenticated, authFetch } = useAuth();
  const { showToast } = useToast();

  const [countries, setCountries] = useState<RegionalCountrySummary[]>([]);
  const [focusIncidents, setFocusIncidents] = useState<ThreatIncident[]>([]);
  const [allGlobalCount, setAllGlobalCount] = useState(0);
  const [comparison, setComparison] = useState<RegionalComparisonData | null>(null);
  const [syncLogs, setSyncLogs] = useState<ThreatSyncLog[]>([]);
  const [meta, setMeta] = useState<ThreatIngestionMeta | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string>('');

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [focusCountry, setFocusCountry] = useState<FocusCountryCode | 'GLOBAL'>('GLOBAL');
  const [selectedCategories, setSelectedCategories] = useState<ThreatCategory[]>([]);
  const [selectedSeverity, setSelectedSeverity] = useState<string>('');
  const [selectedSource, setSelectedSource] = useState<string>('');
  const [selectedStatus, setSelectedStatus] = useState<string>('');
  const [timePeriod, setTimePeriod] = useState<'24h' | '7d' | '30d' | '90d' | 'all'>('90d');
  const [dataMode, setDataMode] = useState<'all' | 'live' | 'demonstration'>('all');
  const [selectedIncident, setSelectedIncident] = useState<ThreatIncident | null>(null);
  const [resetViewSignal, setResetViewSignal] = useState(0);

  const lastKnownRunRef = useRef<string>('');

  const buildQueryString = useCallback(() => {
    const params = new URLSearchParams();
    if (focusCountry !== 'GLOBAL') params.set('countries', focusCountry);
    if (selectedCategories.length > 0) params.set('categories', selectedCategories.join(','));
    if (selectedSeverity) params.set('severities', selectedSeverity);
    if (selectedSource) params.set('sources', selectedSource);
    if (selectedStatus) params.set('statuses', selectedStatus);
    params.set('timePeriod', timePeriod);
    if (dataMode !== 'all') params.set('dataMode', dataMode);
    return params.toString();
  }, [focusCountry, selectedCategories, selectedSeverity, selectedSource, selectedStatus, timePeriod, dataMode]);

  const loadRegionalData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setError(null);
    try {
      const qs = buildQueryString();
      const [regRes, globalRes] = await Promise.all([
        fetch(`/api/threats/regional?${qs}`),
        fetch('/api/threats?timePeriod=90d'),
      ]);
      if (!regRes.ok) throw new Error('Unable to load regional monitoring data.');
      const regData = (await regRes.json()) as {
        countries: RegionalCountrySummary[];
        focusIncidents: ThreatIncident[];
        comparison: RegionalComparisonData;
        syncLogs: ThreatSyncLog[];
        ingestionMeta: ThreatIngestionMeta;
        lastSyncedAt: string;
      };
      setCountries(regData.countries ?? []);
      setFocusIncidents(regData.focusIncidents ?? []);
      setComparison(regData.comparison ?? null);
      setSyncLogs(regData.syncLogs ?? []);
      setMeta(regData.ingestionMeta ?? null);
      setLastSyncedAt(regData.lastSyncedAt ?? '');
      lastKnownRunRef.current = regData.ingestionMeta?.lastPipelineRunAt ?? '';

      if (globalRes.ok) {
        const gData = (await globalRes.json()) as { totalUnfiltered?: number };
        setAllGlobalCount(gData.totalUnfiltered ?? 0);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network error loading regional threat intelligence.');
    } finally {
      setLoading(false);
    }
  }, [buildQueryString]);

  useEffect(() => {
    void loadRegionalData(false);
  }, [loadRegionalData]);

  // Lightweight polling to detect newly completed background server ingestion without refetching upstream feeds
  useEffect(() => {
    const timer = setInterval(async () => {
      try {
        const res = await fetch('/api/threats/health');
        if (!res.ok) return;
        const data = (await res.json()) as { ingestionMeta?: ThreatIngestionMeta };
        const runAt = data.ingestionMeta?.lastPipelineRunAt;
        if (runAt && lastKnownRunRef.current && runAt !== lastKnownRunRef.current) {
          await loadRegionalData(true);
          showToast('New background threat intelligence ingested.', 'info');
        }
      } catch {
        // ignore silent poll failure
      }
    }, 60_000);
    return () => clearInterval(timer);
  }, [loadRegionalData, showToast]);

  const handleManualSync = async () => {
    setRefreshing(true);
    try {
      const res = isAuthenticated
        ? await authFetch('/api/threats/sync', { method: 'POST' })
        : await fetch('/api/threats?refresh=true');
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error || 'Sync failed.');
      }
      await loadRegionalData(true);
      showToast('Source synchronization completed.', 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Unable to refresh sources.', 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const handleResetFilters = () => {
    setFocusCountry('GLOBAL');
    setSelectedCategories([]);
    setSelectedSeverity('');
    setSelectedSource('');
    setSelectedStatus('');
    setTimePeriod('90d');
    setDataMode('all');
    setSelectedIncident(null);
    setResetViewSignal((s) => s + 1);
  };

  const toggleCategory = (cat: ThreatCategory) => {
    setSelectedCategories((prev) => (prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]));
  };

  const stateCounts = useMemo(() => {
    const counts = { LIVE: 0, RECENT: 0, STALE: 0, OFFLINE: 0, UNVERIFIED: 0 };
    for (const log of syncLogs) {
      const st = log.healthState ?? 'UNVERIFIED';
      counts[st] = (counts[st] ?? 0) + 1;
    }
    return counts;
  }, [syncLogs]);

  const visibleCountries = useMemo(
    () => (focusCountry === 'GLOBAL' ? countries : countries.filter((c) => c.code === focusCountry)),
    [countries, focusCountry],
  );

  return (
    <AppShell
      title="Regional Threat Monitoring"
      subtitle="Pakistan, India, and Israel focus monitoring alongside global intelligence feeds"
      breadcrumbs={[
        { label: 'Dashboard', to: '/dashboard' },
        { label: 'ThreatMap', to: '/threatmap' },
        { label: 'Regional Monitor' },
      ]}
    >
      <div className="space-y-6">
        {/* Live Monitoring & Update Status Bar */}
        <section className="rounded-xl border border-slate-800 bg-[#111C2E] p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-3">
              <SourceHealthIndicator state={meta?.overallState} />
              <span className="text-xs text-[#94A3B8]">
                Global cache: <strong className="text-[#F8FAFC] tabular-nums">{allGlobalCount}</strong> records ·{' '}
                PK/IN/IL focus: <strong className="text-[#F8FAFC] tabular-nums">{focusIncidents.length}</strong> matching
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-[#94A3B8] tabular-nums">
              <span className="text-[#22C55E]">LIVE: {stateCounts.LIVE}</span>
              <span className="text-[#22D3EE]">RECENT: {stateCounts.RECENT}</span>
              <span className="text-[#F59E0B]">STALE: {stateCounts.STALE}</span>
              <span className="text-[#EF4444]">OFFLINE: {stateCounts.OFFLINE}</span>
              <span>New: {meta?.totalNew ?? 0}</span>
              <span>Updated: {meta?.totalUpdated ?? 0}</span>
              <span>Failed: {meta?.totalFailedSources ?? 0}</span>
              {lastSyncedAt && <span>Last sync: {new Date(lastSyncedAt).toLocaleTimeString()}</span>}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleManualSync}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              {refreshing ? 'Syncing Sources...' : 'Manual Sync'}
            </button>
            <Link
              to="/threatmap"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500 whitespace-nowrap"
            >
              <Globe className="w-3.5 h-3.5" />
              Full Global Map
            </Link>
          </div>
        </section>

        {/* Disclaimer Notice */}
        <div className="rounded-lg border border-slate-800 bg-[#0D1525] px-4 py-2.5 text-xs text-[#94A3B8] flex items-start gap-2.5">
          <Info className="w-4 h-4 text-[#22D3EE] shrink-0 mt-0.5" />
          <span>
            Regional counts reflect publicly reachable source coverage and national CERT reporting practices, NOT the
            total number of actual cyberattacks in any country. IP geolocation marks approximate hosting infrastructure
            and never establishes attacker physical location.
          </span>
        </div>

        {/* Country Focus Tabs & Filter Controls */}
        <section aria-label="Regional Filters" className="rounded-xl border border-slate-800 bg-[#111C2E] p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { code: 'GLOBAL', label: 'All Focus Countries' },
                  { code: 'PK', label: 'Pakistan (PK)' },
                  { code: 'IN', label: 'India (IN)' },
                  { code: 'IL', label: 'Israel (IL)' },
                ] as const
              ).map((item) => (
                <button
                  key={item.code}
                  type="button"
                  onClick={() => setFocusCountry(item.code)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                    focusCountry === item.code
                      ? 'bg-[#3B82F6] text-white'
                      : 'bg-[#080D18] text-[#94A3B8] border border-slate-800 hover:text-white'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={handleResetFilters}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#94A3B8] hover:text-white whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset Filters
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <select
              aria-label="Filter by threat category"
              value={selectedCategories[0] ?? ''}
              onChange={(e) => setSelectedCategories(e.target.value ? [e.target.value as ThreatCategory] : [])}
              className="px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
            >
              <option value="">All Threat Categories</option>
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by severity"
              value={selectedSeverity}
              onChange={(e) => setSelectedSeverity(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
            >
              <option value="">All Severities</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by date range"
              value={timePeriod}
              onChange={(e) => setTimePeriod(e.target.value as typeof timePeriod)}
              className="px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
            >
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
              <option value="30d">Last 30 days</option>
              <option value="90d">Last 90 days</option>
              <option value="all">All records</option>
            </select>

            <select
              aria-label="Filter by intelligence source"
              value={selectedSource}
              onChange={(e) => setSelectedSource(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
            >
              <option value="">All Sources</option>
              {SOURCES.map((src) => (
                <option key={src} value={src}>
                  {src}
                </option>
              ))}
            </select>

            <div className="flex items-center gap-2">
              <select
                aria-label="Filter by verification status"
                value={selectedStatus}
                onChange={(e) => setSelectedStatus(e.target.value)}
                className="flex-1 min-w-0 px-2.5 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
              >
                <option value="">All Statuses</option>
                {STATUSES.map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
              <select
                aria-label="Filter by data mode"
                value={dataMode}
                onChange={(e) => setDataMode(e.target.value as typeof dataMode)}
                className="px-2 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
              >
                <option value="all">All</option>
                <option value="live">Live</option>
                <option value="demonstration">Demo</option>
              </select>
            </div>
          </div>
        </section>

        {error && (
          <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-4 text-sm text-red-200 flex items-center justify-between gap-4">
            <span>{error}</span>
            <button
              type="button"
              onClick={() => void loadRegionalData(false)}
              className="px-3 py-1.5 rounded bg-red-600 text-xs font-medium text-white"
            >
              Retry
            </button>
          </div>
        )}

        {/* Regional Highlight Map */}
        <ThreatMapCanvas
          incidents={focusIncidents}
          selectedId={selectedIncident?.id ?? null}
          onSelectIncident={(inc) => setSelectedIncident(inc)}
          enabledCategories={selectedCategories}
          onToggleCategory={toggleCategory}
          focusCountry={focusCountry}
          resetViewSignal={resetViewSignal}
          heightClass="h-[380px] lg:h-[440px]"
        />

        {/* Three Dedicated Country Panels */}
        <section aria-label="Country Monitoring Panels" className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {loading
            ? [1, 2, 3].map((i) => <div key={i} className="h-96 rounded-xl bg-slate-800/40 animate-pulse" />)
            : visibleCountries.map((country) => {
                const certHref = safeExternalUrl(country.certUrl);
                return (
                  <article
                    key={country.code}
                    className="rounded-xl border border-slate-800 bg-[#111C2E] flex flex-col overflow-hidden"
                  >
                    <header className="p-4 border-b border-slate-800 bg-[#0D1525] flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-800 text-[#22D3EE]">
                            {country.code}
                          </span>
                          <h2 className="font-display text-lg font-bold text-[#F8FAFC]">{country.name}</h2>
                        </div>
                        <p className="text-[11px] text-[#94A3B8] mt-1 flex items-center gap-1.5">
                          <span>{country.certName}</span>
                          {certHref && (
                            <a
                              href={certHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              aria-label={`Open ${country.certName} website`}
                              className="text-[#22D3EE] hover:text-cyan-300"
                            >
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                        </p>
                      </div>
                      <SourceHealthIndicator state={country.primarySourceState} />
                    </header>

                    {/* Country Category Telemetry Grid */}
                    <div className="grid grid-cols-3 gap-2 p-4 border-b border-slate-800/80 text-xs">
                      <div className="rounded-lg bg-[#0D1525] border border-slate-800/80 p-2.5">
                        <p className="text-[10px] text-[#94A3B8]">Total</p>
                        <p className="font-mono text-lg font-bold text-[#F8FAFC] tabular-nums">{country.totalRecords}</p>
                      </div>
                      <div className="rounded-lg bg-[#0D1525] border border-slate-800/80 p-2.5">
                        <p className="text-[10px] text-[#94A3B8]">Critical</p>
                        <p className="font-mono text-lg font-bold text-[#EF4444] tabular-nums">{country.criticalCount}</p>
                      </div>
                      <div className="rounded-lg bg-[#0D1525] border border-slate-800/80 p-2.5">
                        <p className="text-[10px] text-[#94A3B8]">Advisories</p>
                        <p className="font-mono text-lg font-bold text-[#22D3EE] tabular-nums">
                          {country.vulnerabilityCount}
                        </p>
                      </div>
                      <div className="rounded-lg bg-[#0D1525] border border-slate-800/80 p-2">
                        <p className="text-[10px] text-[#94A3B8]">Phish / Mal</p>
                        <p className="font-mono font-semibold text-[#F8FAFC] tabular-nums">
                          {country.phishingCount} / {country.malwareCount}
                        </p>
                      </div>
                      <div className="rounded-lg bg-[#0D1525] border border-slate-800/80 p-2">
                        <p className="text-[10px] text-[#94A3B8]">Ransom / DDoS</p>
                        <p className="font-mono font-semibold text-[#F8FAFC] tabular-nums">
                          {country.ransomwareCount} / {country.ddosCount}
                        </p>
                      </div>
                      <div className="rounded-lg bg-[#0D1525] border border-slate-800/80 p-2">
                        <p className="text-[10px] text-[#94A3B8]">Crit. Infra</p>
                        <p className="font-mono font-semibold text-[#F59E0B] tabular-nums">
                          {country.criticalInfraCount}
                        </p>
                      </div>
                    </div>

                    <div className="px-4 py-2.5 text-[11px] text-[#94A3B8] border-b border-slate-800/70 bg-[#080D18]/60 flex items-start gap-2">
                      <AlertTriangle className="w-3.5 h-3.5 text-[#F59E0B] shrink-0 mt-0.5" />
                      <span>{country.coverageNote}</span>
                    </div>

                    {/* Recent Records List */}
                    <div className="flex-1 divide-y divide-slate-800/70 max-h-80 overflow-y-auto">
                      {country.recentIncidents.length === 0 ? (
                        <div className="p-6 text-center text-xs text-[#94A3B8]">
                          No verified or OSINT records currently match the active filters for {country.name}.
                        </div>
                      ) : (
                        country.recentIncidents.map((inc) => (
                          <button
                            key={inc.id}
                            type="button"
                            onClick={() => setSelectedIncident(inc)}
                            className="w-full text-left px-4 py-3 hover:bg-slate-800/40 transition-colors"
                          >
                            <div className="flex items-center justify-between gap-2 text-[11px] mb-1">
                              <span className={CATEGORY_COLOR_MAP[inc.category]?.textClass}>{inc.category}</span>
                              <SeverityLabel severity={inc.severity} />
                            </div>
                            <p className="text-xs font-medium text-[#F8FAFC] leading-snug line-clamp-2">{inc.title}</p>
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 mt-1 text-[10px] text-[#94A3B8] tabular-nums">
                              <span>{inc.sourceName}</span>
                              <span>·</span>
                              <span>{inc.confidence}% conf.</span>
                              <span>·</span>
                              <span>{inc.dataMode === 'live' ? 'Live' : 'Demo'}</span>
                              {inc.isCriticalInfrastructure && (
                                <>
                                  <span>·</span>
                                  <span className="text-[#F59E0B]">Crit. Infra</span>
                                </>
                              )}
                            </div>
                          </button>
                        ))
                      )}
                    </div>

                    <footer className="px-4 py-2.5 border-t border-slate-800 bg-[#0D1525] flex items-center justify-between text-[11px] text-[#94A3B8] tabular-nums">
                      <span>Breaches: {country.dataBreachCount} · Actors: {country.actorCampaignCount}</span>
                      <span>
                        {country.lastSyncedAt ? new Date(country.lastSyncedAt).toLocaleTimeString() : 'Not synced'}
                      </span>
                    </footer>
                  </article>
                );
              })}
        </section>

        {/* Regional Comparison Analytics */}
        {comparison && (
          <section aria-label="Regional Comparison Dashboard" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-lg font-bold text-[#F8FAFC] flex items-center gap-2">
                  <ShieldAlert className="w-5 h-5 text-[#22D3EE]" />
                  Pakistan, India & Israel Coverage Comparison
                </h2>
                <p className="text-xs text-[#94A3B8] mt-0.5">{comparison.disclaimer}</p>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
                <h3 className="font-display text-sm font-semibold text-[#F8FAFC] mb-1">
                  Threat Categories by Available Coverage
                </h3>
                <p className="text-xs text-[#94A3B8] mb-4">Observed count per category across reachable sources</p>
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={comparison.categoryComparison}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis dataKey="category" stroke="#94A3B8" fontSize={9.5} interval={0} />
                      <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{ backgroundColor: '#0D1525', borderColor: '#334155', fontSize: '12px' }}
                      />
                      <Legend wrapperStyle={{ fontSize: '11px' }} />
                      <Bar dataKey="PK" name="Pakistan" fill="#22C55E" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="IN" name="India" fill="#3B82F6" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="IL" name="Israel" fill="#22D3EE" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
                <h3 className="font-display text-sm font-semibold text-[#F8FAFC] mb-1">
                  Reported Activity Timeline
                </h3>
                <p className="text-xs text-[#94A3B8] mb-4">Daily reported records by publication date</p>
                <div className="h-60">
                  {comparison.trendSeries.length === 0 ? (
                    <div className="h-full flex items-center justify-center text-xs text-[#94A3B8]">
                      Insufficient regional dated records in the active window.
                    </div>
                  ) : (
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={comparison.trendSeries}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                        <XAxis dataKey="date" stroke="#94A3B8" fontSize={10} />
                        <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{ backgroundColor: '#0D1525', borderColor: '#334155', fontSize: '12px' }}
                        />
                        <Legend wrapperStyle={{ fontSize: '11px' }} />
                        <Line type="monotone" dataKey="PK" name="Pakistan" stroke="#22C55E" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="IN" name="India" stroke="#3B82F6" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="IL" name="Israel" stroke="#22D3EE" strokeWidth={2} dot={false} />
                      </LineChart>
                    </ResponsiveContainer>
                  )}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
              <h3 className="font-display text-sm font-semibold text-[#F8FAFC] mb-1">Severity Distribution</h3>
              <p className="text-xs text-[#94A3B8] mb-4">Reported severity breakdown across focus countries</p>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparison.severityComparison}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="severity" stroke="#94A3B8" fontSize={11} />
                    <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: '#0D1525', borderColor: '#334155', fontSize: '12px' }} />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="PK" name="Pakistan" fill="#22C55E" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="IN" name="India" fill="#3B82F6" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="IL" name="Israel" fill="#22D3EE" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </section>
        )}

        {/* Source Health Dashboard */}
        <section aria-label="Source Health Dashboard" className="rounded-xl border border-slate-800 bg-[#111C2E] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-base font-semibold text-[#F8FAFC] flex items-center gap-2">
                <Filter className="w-4 h-4 text-[#22D3EE]" />
                Intelligence Source Health & Freshness
              </h2>
              <p className="text-xs text-[#94A3B8] mt-0.5">
                Sync cadence: every {Math.round((meta?.syncIntervalSeconds ?? 900) / 60)} min (server-side background
                pipeline with caching and deduplication)
              </p>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0D1525] text-[#94A3B8] border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Source</th>
                  <th className="py-2.5 px-3 font-medium">Scope</th>
                  <th className="py-2.5 px-3 font-medium">Health</th>
                  <th className="py-2.5 px-3 font-medium">Records</th>
                  <th className="py-2.5 px-3 font-medium">Last Check</th>
                  <th className="py-2.5 px-4 font-medium">Status / Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {syncLogs.map((log) => {
                  const pHref = safeExternalUrl(log.providerUrl);
                  return (
                    <tr key={log.id} className="hover:bg-slate-800/25">
                      <td className="py-2.5 px-4 font-medium text-[#F8FAFC] whitespace-nowrap">
                        {pHref ? (
                          <a
                            href={pHref}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 hover:text-[#22D3EE]"
                          >
                            {log.provider}
                            <ExternalLink className="w-3 h-3 text-slate-500" />
                          </a>
                        ) : (
                          log.provider
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[#94A3B8] whitespace-nowrap">
                        {log.scope ?? 'Global'}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <SourceHealthIndicator state={log.healthState} />
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[#F8FAFC] tabular-nums whitespace-nowrap">
                        {log.recordsProcessed}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[#94A3B8] tabular-nums whitespace-nowrap">
                        {new Date(log.syncedAt).toLocaleTimeString()}
                      </td>
                      <td className="py-2.5 px-4 text-[#94A3B8] min-w-[260px]">
                        {log.message}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <IncidentDetailDrawer incident={selectedIncident} onClose={() => setSelectedIncident(null)} />
    </AppShell>
  );
}
