import { useEffect, useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Link } from 'react-router-dom';
import { Crosshair, Filter, Radar, RefreshCw, RotateCcw, Search, X } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { ThreatMapCanvas } from '../components/ThreatMapCanvas.tsx';
import { IncidentDetailDrawer } from '../components/IncidentDetailDrawer.tsx';
import { SourceHealthIndicator } from '../components/SourceHealthBadge.tsx';
import { CATEGORY_COLOR_MAP, SeverityLabel } from '../components/SeverityText.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { getDemoThreatIncidents } from '../data/demoThreats.ts';
import { apiUrl, fetchWithTimeout, isBackendUnavailableError, readApiJson } from '../utils/safeApi.ts';
import { computeThreatStatistics, filterThreatIncidents } from '../utils/threatFilter.ts';
import type {
  FocusCountryCode,
  LocationCategory,
  ThreatCategory,
  ThreatFilterState,
  ThreatIncident,
  ThreatIngestionMeta,
  ThreatRegion,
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
const SEVERITIES: ThreatSeverity[] = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
const REGIONS: ThreatRegion[] = ['North America', 'Europe', 'Asia', 'South America', 'Africa', 'Oceania'];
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
  'AHMEX Advisory',
];
const STATUSES: VerificationStatus[] = ['Confirmed', 'Reported', 'Under Investigation', 'Unverified'];

const INITIAL_FILTERS: ThreatFilterState = {
  search: '',
  categories: [],
  severities: [],
  regions: [],
  countries: [],
  locationCategories: [],
  sources: [],
  statuses: [],
  timePeriod: '90d',
  sortBy: 'latest',
};

export default function ThreatMapPage() {
  const { preferences } = useAuth();
  const { showToast } = useToast();
  const [incidents, setIncidents] = useState<ThreatIncident[]>([]);
  const [syncLogs, setSyncLogs] = useState<ThreatSyncLog[]>([]);
  const [lastSyncedAt, setLastSyncedAt] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [usingOfflineFallback, setUsingOfflineFallback] = useState(false);
  const [filters, setFilters] = useState<ThreatFilterState>(INITIAL_FILTERS);
  const [dataModeFilter, setDataModeFilter] = useState<'all' | 'live' | 'demonstration'>('all');
  const [selectedIncident, setSelectedIncident] = useState<ThreatIncident | null>(null);
  const [timelineDaysLimit, setTimelineDaysLimit] = useState<number>(90);
  const [focusCountry, setFocusCountry] = useState<FocusCountryCode | 'GLOBAL'>('GLOBAL');
  const [resetViewSignal, setResetViewSignal] = useState(0);

  const buildFallbackSyncLogs = (count: number): ThreatSyncLog[] => [
    {
      id: 'offline-demo-fallback',
      provider: 'AHMEX Advisory',
      status: 'unavailable',
      dataMode: 'demonstration',
      healthState: 'UNVERIFIED',
      configured: false,
      scope: 'Global',
      recordsProcessed: count,
      syncedAt: new Date().toISOString(),
      message:
        'Live API backend (/api/threats) is unavailable on this host. Showing labeled demonstration records so map, filters, and charts remain interactive.',
    },
  ];

  const fetchThreats = async (force = false) => {
    if (force) setRefreshing(true);
    else setLoading(true);
    setError(null);
    try {
      const res = await fetchWithTimeout(apiUrl(`/api/threats${force ? '?refresh=true' : ''}`), {}, force ? 25_000 : 15_000);
      const data = await readApiJson<{
        incidents?: ThreatIncident[];
        syncLogs?: ThreatSyncLog[];
        ingestionMeta?: ThreatIngestionMeta;
        lastSyncedAt?: string;
        error?: string;
      }>(res, 'Failed to load threat intelligence.', 'threats');
      const incoming = data.incidents ?? [];
      setIncidents(incoming);
      setSyncLogs(data.syncLogs ?? []);
      setLastSyncedAt(data.lastSyncedAt ?? new Date().toISOString());
      setUsingOfflineFallback(false);
      if (force) {
        showToast(`Feeds refreshed (${incoming.length} live & public records).`, 'success');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to connect to threat intelligence service.';
      if (isBackendUnavailableError(err)) {
        const fallback = getDemoThreatIncidents();
        setIncidents(fallback);
        setSyncLogs(buildFallbackSyncLogs(fallback.length));
        setLastSyncedAt('');
        setUsingOfflineFallback(true);
        setError(null);
        if (force) {
          showToast('Live API unavailable on this host; showing labeled demonstration records.', 'info');
        }
      } else {
        setError(msg);
        if (force) showToast(msg, 'error');
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    void fetchThreats(false);
  }, []);

  const filteredIncidents = useMemo(() => {
    let base = filterThreatIncidents(incidents, filters);
    if (dataModeFilter === 'live') {
      base = base.filter((item) => item.dataMode === 'live');
    } else if (dataModeFilter === 'demonstration') {
      base = base.filter((item) => item.dataMode !== 'live');
    }
    if (timelineDaysLimit < 90) {
      const cutoff = Date.now() - timelineDaysLimit * 24 * 60 * 60 * 1000;
      return base.filter((item) => Date.parse(item.sourcePublishedAt) >= cutoff);
    }
    return base;
  }, [incidents, filters, dataModeFilter, timelineDaysLimit]);

  const liveVisibleCount = useMemo(
    () => filteredIncidents.filter((item) => item.dataMode === 'live').length,
    [filteredIncidents],
  );

  const demoVisibleCount = useMemo(
    () => filteredIncidents.filter((item) => item.dataMode !== 'live').length,
    [filteredIncidents],
  );

  const highVisibleCount = useMemo(
    () => filteredIncidents.filter((item) => item.severity === 'High').length,
    [filteredIncidents],
  );

  const activeFilterChips = useMemo(() => {
    const chips: Array<{ key: string; label: string; onClear: () => void }> = [];
    if (filters.search.trim()) {
      chips.push({
        key: 'search',
        label: `Search: "${filters.search.trim()}"`,
        onClear: () => setFilters((f) => ({ ...f, search: '' })),
      });
    }
    for (const sev of filters.severities) {
      chips.push({
        key: `sev-${sev}`,
        label: `Severity: ${sev}`,
        onClear: () => setFilters((f) => ({ ...f, severities: f.severities.filter((s) => s !== sev) })),
      });
    }
    for (const cat of filters.categories) {
      chips.push({
        key: `cat-${cat}`,
        label: cat,
        onClear: () => setFilters((f) => ({ ...f, categories: f.categories.filter((c) => c !== cat) })),
      });
    }
    for (const reg of filters.regions) {
      chips.push({
        key: `reg-${reg}`,
        label: `Region: ${reg}`,
        onClear: () => setFilters((f) => ({ ...f, regions: f.regions.filter((r) => r !== reg) })),
      });
    }
    if (focusCountry !== 'GLOBAL') {
      chips.push({
        key: `focus-${focusCountry}`,
        label: `Focus: ${focusCountry}`,
        onClear: () => applyFocusCountry('GLOBAL'),
      });
    }
    for (const src of filters.sources) {
      chips.push({
        key: `src-${src}`,
        label: `Source: ${src}`,
        onClear: () => setFilters((f) => ({ ...f, sources: f.sources.filter((s) => s !== src) })),
      });
    }
    for (const st of filters.statuses) {
      chips.push({
        key: `st-${st}`,
        label: `Status: ${st}`,
        onClear: () => setFilters((f) => ({ ...f, statuses: f.statuses.filter((s) => s !== st) })),
      });
    }
    if (filters.locationCategories && filters.locationCategories.length > 0) {
      chips.push({
        key: 'loc-type',
        label: `Location: ${filters.locationCategories[0].replace(/_/g, ' ')}`,
        onClear: () => setFilters((f) => ({ ...f, locationCategories: [] })),
      });
    }
    if (dataModeFilter !== 'all') {
      chips.push({
        key: 'data-mode',
        label: dataModeFilter === 'live' ? 'Live Only' : 'Demo Only',
        onClear: () => setDataModeFilter('all'),
      });
    }
    if (filters.timePeriod !== '90d') {
      chips.push({
        key: 'period',
        label: `Period: ${filters.timePeriod}`,
        onClear: () => setFilters((f) => ({ ...f, timePeriod: '90d', customStart: undefined, customEnd: undefined })),
      });
    }
    if (timelineDaysLimit < 90) {
      chips.push({
        key: 'timeline',
        label: `Window: ${timelineDaysLimit}d`,
        onClear: () => setTimelineDaysLimit(90),
      });
    }
    return chips;
  }, [filters, focusCountry, dataModeFilter, timelineDaysLimit]);

  const stats = useMemo(() => computeThreatStatistics(filteredIncidents), [filteredIncidents]);

  const toggleItem = <T extends string>(list: T[], value: T): T[] =>
    list.includes(value) ? list.filter((i) => i !== value) : [...list, value];

  const handleResetFilters = () => {
    setFilters(INITIAL_FILTERS);
    setDataModeFilter('all');
    setTimelineDaysLimit(90);
    setFocusCountry('GLOBAL');
    setSelectedIncident(null);
    setResetViewSignal((s) => s + 1);
  };

  const applyFocusCountry = (code: FocusCountryCode | 'GLOBAL') => {
    setFocusCountry(code);
    setFilters((f) => ({
      ...f,
      countries: code === 'GLOBAL' ? [] : [code],
    }));
  };

  return (
    <AppShell
      title="Global ThreatMap"
      subtitle="Interactive visualization of source-backed cyber advisories, reported incidents, and threat indicators"
      breadcrumbs={[{ label: 'Dashboard', to: '/dashboard' }, { label: 'ThreatMap' }]}
    >
      <div className="space-y-6">
        {usingOfflineFallback ? (
          <div
            role="status"
            className="rounded-xl border border-amber-500/40 bg-amber-950/25 px-4 py-3 text-xs text-amber-100 flex flex-wrap items-center justify-between gap-3"
          >
            <div className="space-y-0.5 min-w-0">
              <p className="font-medium text-amber-200">
                Live API backend is unavailable on this host — displaying labeled demonstration records
              </p>
              <p className="text-amber-200/80">
                The live threat intelligence service is temporarily unreachable on this deployment. None of the
                demonstration items below represent live attacks.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void fetchThreats(false)}
              disabled={loading || refreshing}
              className="px-3 py-1.5 rounded-lg border border-amber-400/50 bg-amber-500/15 text-xs font-medium text-amber-100 hover:bg-amber-500/25 disabled:opacity-50 whitespace-nowrap"
            >
              Retry Live API
            </button>
          </div>
        ) : (
          preferences.showDemoBanner &&
          demoVisibleCount > 0 && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-4 py-2.5 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2">
              <span>
                Showing {demoVisibleCount} labeled demonstration record(s) alongside {liveVisibleCount} live feed
                record(s).
              </span>
              <button
                type="button"
                onClick={() => setDataModeFilter('live')}
                className="text-[#22D3EE] hover:underline whitespace-nowrap"
              >
                Show Live Only
              </button>
            </div>
          )
        )}
        {/* Top Metrics Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4">
            <p className="text-xs text-[#94A3B8]">Records in Selection</p>
            <p className="font-mono text-2xl font-bold text-[#F8FAFC] mt-1 tabular-nums">{stats.totalInPeriod}</p>
            <p className="text-[11px] text-[#94A3B8] mt-1 tabular-nums">
              {incidents.length > 0 && stats.totalInPeriod !== incidents.length
                ? `Filtered from ${incidents.length} total`
                : `${liveVisibleCount} live · ${demoVisibleCount} demo`}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4">
            <p className="text-xs text-[#94A3B8]">Critical Severity</p>
            <p className="font-mono text-2xl font-bold text-[#EF4444] mt-1 tabular-nums">{stats.criticalCount}</p>
            <p className="text-[11px] text-[#94A3B8] mt-1">
              {highVisibleCount > 0 ? `${highVisibleCount} High severity in scope` : 'Highest urgency items'}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4">
            <p className="text-xs text-[#94A3B8]">Top Category</p>
            <p className="font-display text-sm sm:text-base font-semibold text-[#22D3EE] mt-1 leading-snug">
              {stats.mostReportedCategory}
            </p>
            <p className="text-[11px] text-[#94A3B8] mt-1">Within active filters</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4">
            <p className="text-xs text-[#94A3B8]">Primary Region</p>
            <p className="font-display text-base font-semibold text-[#F8FAFC] mt-1 truncate">
              {stats.mostAffectedRegion}
            </p>
            <p className="text-[11px] text-[#94A3B8] mt-1 tabular-nums">
              {stats.recentlyUpdatedCount} updated in 7d
            </p>
          </div>
        </div>

        {/* Filter Bar */}
        <section aria-label="Global Threat Filters" className="rounded-xl border border-slate-800 bg-[#111C2E] p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-[#F8FAFC]">
              <Filter className="w-4 h-4 text-[#22D3EE]" />
              <span>Filter Intelligence</span>
              {activeFilterChips.length > 0 && (
                <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#3B82F6]/20 text-[#22D3EE] tabular-nums">
                  {activeFilterChips.length} active
                </span>
              )}
              {lastSyncedAt && !usingOfflineFallback && (
                <span className="text-[11px] font-normal font-mono text-[#94A3B8] tabular-nums">
                  · Synced {new Date(lastSyncedAt).toLocaleTimeString()}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1 mr-1">
                {(['GLOBAL', 'PK', 'IN', 'IL'] as const).map((code) => (
                  <button
                    key={code}
                    type="button"
                    onClick={() => applyFocusCountry(code)}
                    className={`px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                      focusCountry === code
                        ? 'bg-[#3B82F6] text-white'
                        : 'border border-slate-700 bg-[#0D1525] text-[#94A3B8] hover:text-white'
                    }`}
                  >
                    {code === 'GLOBAL' ? 'Global' : code}
                  </button>
                ))}
              </div>
              <Link
                to="/regional"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/20 text-xs font-medium text-[#22D3EE] hover:border-cyan-400 whitespace-nowrap"
              >
                <Radar className="w-3.5 h-3.5" />
                Regional Monitor
              </Link>
              <button
                type="button"
                onClick={() => {
                  setFocusCountry('GLOBAL');
                  setResetViewSignal((s) => s + 1);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500 whitespace-nowrap"
              >
                <Crosshair className="w-3.5 h-3.5" />
                Reset View
              </button>
              <button
                type="button"
                onClick={() => void fetchThreats(true)}
                disabled={refreshing}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500 disabled:opacity-50 whitespace-nowrap"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
                {refreshing ? 'Syncing...' : 'Sync Feeds'}
              </button>
              <button
                type="button"
                onClick={handleResetFilters}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#94A3B8] hover:text-white hover:border-slate-500 whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Reset Filters
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
            <div className="lg:col-span-2 relative">
              <Search className="w-4 h-4 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2" />
              <label htmlFor="threat-search" className="sr-only">
                Search threat titles, countries, or indicators
              </label>
              <input
                id="threat-search"
                type="text"
                value={filters.search}
                onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
                placeholder="Search CVE, country, category, indicator..."
                className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] placeholder:text-slate-500 focus:outline-none focus:border-[#3B82F6]"
              />
            </div>

            <div>
              <label htmlFor="filter-severity" className="sr-only">
                Filter by severity
              </label>
              <select
                id="filter-severity"
                value={filters.severities[0] ?? ''}
                onChange={(e) =>
                  setFilters((f) => ({
                    ...f,
                    severities: e.target.value ? [e.target.value as ThreatSeverity] : [],
                  }))
                }
                className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
              >
                <option value="">All Severities</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="filter-region" className="sr-only">
                Filter by region
              </label>
              <select
                id="filter-region"
                value={filters.regions[0] ?? ''}
                onChange={(e) =>
                  setFilters((f) => ({
                    ...f,
                    regions: e.target.value ? [e.target.value as ThreatRegion] : [],
                  }))
                }
                className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
              >
                <option value="">All Regions</option>
                {REGIONS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="filter-source" className="sr-only">
                Filter by data source
              </label>
              <select
                id="filter-source"
                value={filters.sources[0] ?? ''}
                onChange={(e) =>
                  setFilters((f) => ({
                    ...f,
                    sources: e.target.value ? [e.target.value as ThreatSourceName] : [],
                  }))
                }
                className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
              >
                <option value="">All Sources</option>
                {SOURCES.map((src) => (
                  <option key={src} value={src}>
                    {src}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="filter-period" className="sr-only">
                Time period
              </label>
              <select
                id="filter-period"
                value={filters.timePeriod}
                onChange={(e) =>
                  setFilters((f) => ({ ...f, timePeriod: e.target.value as ThreatFilterState['timePeriod'] }))
                }
                className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
              >
                <option value="24h">Last 24 hours</option>
                <option value="7d">Last 7 days</option>
                <option value="30d">Last 30 days</option>
                <option value="90d">Last 90 days</option>
                <option value="all">All records</option>
                <option value="custom">Custom date range</option>
              </select>
            </div>
          </div>

          {filters.timePeriod === 'custom' && (
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <label className="text-xs text-[#94A3B8] flex items-center gap-2">
                From
                <input
                  type="date"
                  value={filters.customStart ?? ''}
                  onChange={(e) => setFilters((f) => ({ ...f, customStart: e.target.value }))}
                  className="px-2.5 py-1.5 rounded border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
                />
              </label>
              <label className="text-xs text-[#94A3B8] flex items-center gap-2">
                To
                <input
                  type="date"
                  value={filters.customEnd ?? ''}
                  onChange={(e) => setFilters((f) => ({ ...f, customEnd: e.target.value }))}
                  className="px-2.5 py-1.5 rounded border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
                />
              </label>
            </div>
          )}

          {/* Category & Status Multi-Select Buttons */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-slate-800/70">
            <div className="flex flex-wrap items-center gap-1.5">
              {CATEGORIES.map((cat) => {
                const active = filters.categories.includes(cat);
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setFilters((f) => ({ ...f, categories: toggleItem(f.categories, cat) }))}
                    className={`px-2.5 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-[#3B82F6] text-white'
                        : 'bg-[#080D18] text-[#94A3B8] hover:text-white border border-slate-800'
                    }`}
                  >
                    {cat}
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <label htmlFor="filter-data-mode" className="text-xs text-[#94A3B8]">
                  Data:
                </label>
                <select
                  id="filter-data-mode"
                  value={dataModeFilter}
                  onChange={(e) => setDataModeFilter(e.target.value as 'all' | 'live' | 'demonstration')}
                  className="px-2.5 py-1 rounded border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
                >
                  <option value="all">All Records</option>
                  <option value="live">Live Only</option>
                  <option value="demonstration">Demo Only</option>
                </select>
              </div>

              <div className="flex items-center gap-2">
                <label htmlFor="filter-location-type" className="text-xs text-[#94A3B8]">
                  Location:
                </label>
                <select
                  id="filter-location-type"
                  value={filters.locationCategories?.[0] ?? ''}
                  onChange={(e) =>
                    setFilters((f) => ({
                      ...f,
                      locationCategories: e.target.value ? [e.target.value as LocationCategory] : [],
                    }))
                  }
                  className="px-2.5 py-1 rounded border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
                >
                  <option value="">All Location Types</option>
                  <option value="confirmed_incident_location">Confirmed Location</option>
                  <option value="target_country">Target Country</option>
                  <option value="indicator_infrastructure_location">Hosting / IP Geo</option>
                  <option value="unknown">Global / Unknown</option>
                </select>
              </div>

              <div className="flex items-center gap-2">
                <label htmlFor="filter-status" className="text-xs text-[#94A3B8]">
                  Status:
                </label>
                <select
                  id="filter-status"
                  value={filters.statuses[0] ?? ''}
                  onChange={(e) =>
                    setFilters((f) => ({
                      ...f,
                      statuses: e.target.value ? [e.target.value as VerificationStatus] : [],
                    }))
                  }
                  className="px-2.5 py-1 rounded border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
                >
                  <option value="">All Statuses</option>
                  {STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </div>
          {activeFilterChips.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-800/60">
              <span className="text-[11px] text-[#94A3B8] mr-1">Active:</span>
              {activeFilterChips.map((chip) => (
                <button
                  key={chip.key}
                  type="button"
                  onClick={chip.onClear}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-cyan-500/30 bg-cyan-950/30 text-[11px] text-[#22D3EE] hover:border-cyan-400"
                >
                  <span>{chip.label}</span>
                  <X className="w-3 h-3" />
                </button>
              ))}
            </div>
          )}
        </section>

        {error && (
          <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-4 text-sm text-red-200 flex items-center justify-between gap-4">
            <span>{error}</span>
            <button
              type="button"
              onClick={() => void fetchThreats(false)}
              className="px-3 py-1.5 rounded bg-red-600 text-xs font-medium text-white hover:bg-red-500 shrink-0"
            >
              Retry
            </button>
          </div>
        )}

        {/* Map + Live Feed Split */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 space-y-4">
            <ThreatMapCanvas
              incidents={filteredIncidents}
              selectedId={selectedIncident?.id ?? null}
              onSelectIncident={(inc) => setSelectedIncident(inc)}
              enabledCategories={filters.categories}
              onToggleCategory={(cat) =>
                setFilters((f) => ({ ...f, categories: toggleItem(f.categories, cat) }))
              }
              focusCountry={focusCountry}
              resetViewSignal={resetViewSignal}
            />

            {/* Time Slider & Scope Caveat */}
            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="flex-1">
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <label htmlFor="history-slider" className="font-medium text-[#F8FAFC]">
                    Historical Timeline Window
                  </label>
                  <span className="font-mono text-[#22D3EE] tabular-nums">Last {timelineDaysLimit} day(s)</span>
                </div>
                <input
                  id="history-slider"
                  type="range"
                  min={1}
                  max={90}
                  value={timelineDaysLimit}
                  onChange={(e) => setTimelineDaysLimit(Number(e.target.value))}
                  className="w-full accent-[#3B82F6]"
                />
              </div>
              <p className="text-[11px] text-[#94A3B8] sm:max-w-xs">{stats.scopeNote}</p>
            </div>
          </div>

          {/* Live Threat Intelligence Feed Sidebar */}
          <aside className="xl:col-span-4 rounded-xl border border-slate-800 bg-[#111C2E] flex flex-col h-[580px]">
            <div className="px-4 py-3.5 border-b border-slate-800 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <h2 className="font-display text-sm font-semibold text-[#F8FAFC]">Intelligence Feed</h2>
                <p className="text-[11px] text-[#94A3B8] tabular-nums whitespace-nowrap">
                  {filteredIncidents.length} shown · {liveVisibleCount} live, {demoVisibleCount} demo
                </p>
              </div>
              <select
                aria-label="Sort threat feed"
                value={filters.sortBy}
                onChange={(e) =>
                  setFilters((f) => ({ ...f, sortBy: e.target.value as ThreatFilterState['sortBy'] }))
                }
                className="px-2.5 py-1 rounded border border-slate-700 bg-[#080D18] text-xs text-[#F8FAFC]"
              >
                <option value="latest">Sort: Latest</option>
                <option value="severity">Sort: Severity</option>
                <option value="category">Sort: Category</option>
              </select>
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-slate-800/80">
              {loading ? (
                <div className="p-4 space-y-3">
                  {[1, 2, 3, 4].map((n) => (
                    <div key={n} className="h-20 rounded-lg bg-slate-800/50 animate-pulse" />
                  ))}
                </div>
              ) : filteredIncidents.length === 0 ? (
                <div className="p-8 text-center text-sm text-[#94A3B8]">
                  <p className="mb-3">No threat records match your active filters.</p>
                  <button
                    type="button"
                    onClick={handleResetFilters}
                    className="px-3 py-1.5 rounded-lg bg-[#3B82F6] text-xs font-medium text-white"
                  >
                    Reset Filters
                  </button>
                </div>
              ) : (
                filteredIncidents.map((item) => {
                  const catStyle = CATEGORY_COLOR_MAP[item.category];
                  const selected = selectedIncident?.id === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setSelectedIncident(item)}
                      className={`w-full text-left p-4 hover:bg-slate-800/40 transition-colors ${
                        selected ? 'bg-[#3B82F6]/10' : ''
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs mb-1">
                        <span className={catStyle?.textClass}>{item.category}</span>
                        <SeverityLabel severity={item.severity} />
                      </div>
                      <p className="text-sm font-medium text-[#F8FAFC] leading-snug mb-1.5">{item.title}</p>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-[#94A3B8] tabular-nums">
                        <span>{item.country}</span>
                        <span>·</span>
                        <span>{item.sourceName}</span>
                        <span>·</span>
                        <span>{item.verificationStatus}</span>
                        <span>·</span>
                        <span>{item.dataMode === 'live' ? 'Live' : 'Demo'}</span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </aside>
        </div>

        {/* Historical Analytics Charts */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
            <h2 className="font-display text-base font-semibold text-[#F8FAFC] mb-1">Incident Trend Over Time</h2>
            <p className="text-xs text-[#94A3B8] mb-4">Daily distribution across selected filters</p>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.trendSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0D1525',
                      borderColor: '#334155',
                      color: '#F8FAFC',
                      fontSize: '12px',
                    }}
                  />
                  <Area type="monotone" dataKey="count" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
            <h2 className="font-display text-base font-semibold text-[#F8FAFC] mb-1">Category Distribution</h2>
            <p className="text-xs text-[#94A3B8] mb-4">Counts by threat classification in current selection</p>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.byCategory}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="category" stroke="#94A3B8" fontSize={10} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0D1525',
                      borderColor: '#334155',
                      color: '#F8FAFC',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" fill="#22D3EE" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>

        {/* Source Synchronization Transparency */}
        <section className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Feed Synchronization Status</h2>
            {lastSyncedAt && (
              <span className="text-xs font-mono text-[#94A3B8] tabular-nums">
                Last checked: {new Date(lastSyncedAt).toLocaleString()}
              </span>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {syncLogs.map((log) => (
              <div key={log.id} className="rounded-lg border border-slate-800 bg-[#0D1525] p-3.5 text-xs">
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="font-semibold text-[#F8FAFC]">{log.provider}</span>
                  <SourceHealthIndicator state={log.healthState} />
                </div>
                <p className="text-[11px] font-mono text-slate-400 mb-1">
                  {log.scope ?? 'Global'} · {log.recordsProcessed} rec.
                </p>
                <p className="text-[#94A3B8] leading-snug">{log.message}</p>
              </div>
            ))}
          </div>
        </section>
      </div>

      <IncidentDetailDrawer incident={selectedIncident} onClose={() => setSelectedIncident(null)} />
    </AppShell>
  );
}
