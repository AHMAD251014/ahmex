import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ExternalLink, Eye, RefreshCw, Search } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { IncidentDetailDrawer } from '../components/IncidentDetailDrawer.tsx';
import { CATEGORY_COLOR_MAP, SeverityLabel } from '../components/SeverityText.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { getDemoThreatIncidents } from '../data/demoThreats.ts';
import { apiUrl, fetchWithTimeout, isBackendUnavailableError, readApiJson } from '../utils/safeApi.ts';
import { safeExternalUrl } from '../utils/urlSafety.ts';
import type { ThreatIncident, ThreatSeverity, ThreatSyncLog } from '../types/ahmex.ts';

const SEVERITIES: Array<'All' | ThreatSeverity> = ['All', 'Critical', 'High', 'Medium', 'Low', 'Unknown'];

export default function ThreatsPage() {
  const { showToast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [incidents, setIncidents] = useState<ThreatIncident[]>([]);
  const [syncLogs, setSyncLogs] = useState<ThreatSyncLog[]>([]);
  const [search, setSearch] = useState(() => searchParams.get('q') ?? '');
  const [severityFilter, setSeverityFilter] = useState<'All' | ThreatSeverity>(() => {
    const param = searchParams.get('severity') as ThreatSeverity | null;
    return param && SEVERITIES.includes(param) ? param : 'All';
  });
  const [dataModeFilter, setDataModeFilter] = useState<'all' | 'live' | 'demonstration'>('all');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [usingOfflineFallback, setUsingOfflineFallback] = useState(false);
  const [selected, setSelected] = useState<ThreatIncident | null>(null);

  useEffect(() => {
    const q = searchParams.get('q') ?? '';
    const sev = searchParams.get('severity') as ThreatSeverity | null;
    setSearch(q);
    if (sev && SEVERITIES.includes(sev)) {
      setSeverityFilter(sev);
    }
  }, [searchParams]);

  const loadFeed = useCallback(async (refresh = false) => {
    if (refresh) setRefreshing(true);
    else setLoading(true);
    setError(null);
    try {
      const res = await fetchWithTimeout(apiUrl(`/api/threats${refresh ? '?refresh=true' : ''}`), {}, refresh ? 25_000 : 15_000);
      const data = await readApiJson<{
        incidents?: ThreatIncident[];
        syncLogs?: ThreatSyncLog[];
        error?: string;
      }>(res, 'Failed to load threat intelligence feed.', 'threats');
      setIncidents(data.incidents ?? []);
      setSyncLogs(data.syncLogs ?? []);
      setUsingOfflineFallback(false);
      if (refresh) showToast(`Sources refreshed (${(data.incidents ?? []).length} records).`, 'success');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to load threat feed.';
      if (isBackendUnavailableError(err)) {
        const fallback = getDemoThreatIncidents();
        setIncidents(fallback);
        setSyncLogs([
          {
            id: 'offline-demo-fallback',
            provider: 'AHMEX Advisory',
            status: 'unavailable',
            dataMode: 'demonstration',
            healthState: 'UNVERIFIED',
            configured: false,
            scope: 'Global',
            recordsProcessed: fallback.length,
            syncedAt: new Date().toISOString(),
            message: 'Live API endpoint (/api/threats) unavailable on this host. Showing labeled demonstration records.',
          },
        ]);
        setUsingOfflineFallback(true);
        setError(null);
        if (refresh) showToast('Live API unavailable; showing labeled demonstration records.', 'info');
      } else {
        setError(msg);
        if (refresh) showToast(msg, 'error');
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [showToast]);

  useEffect(() => {
    void loadFeed(false);
  }, [loadFeed]);

  const handleSearchChange = (val: string) => {
    setSearch(val);
    const next = new URLSearchParams(searchParams);
    if (val.trim()) next.set('q', val);
    else next.delete('q');
    setSearchParams(next, { replace: true });
  };

  const handleSeverityChange = (val: 'All' | ThreatSeverity) => {
    setSeverityFilter(val);
    const next = new URLSearchParams(searchParams);
    if (val !== 'All') next.set('severity', val);
    else next.delete('severity');
    setSearchParams(next, { replace: true });
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return incidents.filter((i) => {
      if (severityFilter !== 'All' && i.severity !== severityFilter) return false;
      if (dataModeFilter === 'live' && i.dataMode !== 'live') return false;
      if (dataModeFilter === 'demonstration' && i.dataMode === 'live') return false;
      if (!q) return true;
      return [i.title, i.category, i.country, i.sourceName, i.recordType, i.indicatorValue ?? '']
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [incidents, search, severityFilter, dataModeFilter]);

  return (
    <AppShell
      title="Threat Intelligence Feed"
      subtitle="Normalized advisories, vulnerability intelligence, and reputation indicators"
      breadcrumbs={[{ label: 'Dashboard', to: '/dashboard' }, { label: 'Threat Feed' }]}
    >
      <div className="space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 flex-1">
            <div className="relative flex-1 min-w-[200px] max-w-md">
              <Search className="w-4 h-4 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => handleSearchChange(e.target.value)}
                placeholder="Filter feed by CVE, title, country, or source..."
                aria-label="Filter threat intelligence feed"
                className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-700 bg-[#111C2E] text-sm text-[#F8FAFC]"
              />
            </div>

            <select
              aria-label="Filter feed by severity"
              value={severityFilter}
              onChange={(e) => handleSeverityChange(e.target.value as 'All' | ThreatSeverity)}
              className="px-3 py-2 rounded-lg border border-slate-700 bg-[#111C2E] text-xs text-[#F8FAFC]"
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s === 'All' ? 'All Severities' : s}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter feed by data mode"
              value={dataModeFilter}
              onChange={(e) => setDataModeFilter(e.target.value as 'all' | 'live' | 'demonstration')}
              className="px-3 py-2 rounded-lg border border-slate-700 bg-[#111C2E] text-xs text-[#F8FAFC]"
            >
              <option value="all">All Records</option>
              <option value="live">Live Only</option>
              <option value="demonstration">Demo Only</option>
            </select>
          </div>

          <button
            type="button"
            onClick={() => void loadFeed(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap self-start md:self-auto"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? 'Refreshing...' : 'Refresh Sources'}
          </button>
        </div>

        {usingOfflineFallback && (
          <div
            role="status"
            className="rounded-xl border border-amber-500/40 bg-amber-950/25 px-4 py-3 text-xs text-amber-100 flex flex-wrap items-center justify-between gap-3"
          >
            <span>
              Live threat intelligence backend is currently unreachable — displaying labeled demonstration records.
              Retry once service connectivity is restored.
            </span>
            <button
              type="button"
              onClick={() => void loadFeed(false)}
              className="px-3 py-1.5 rounded-lg border border-amber-400/50 bg-amber-500/15 font-medium text-amber-100 hover:bg-amber-500/25 shrink-0"
            >
              Retry Live API
            </button>
          </div>
        )}

        {error && (
          <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-4 text-xs text-red-200 flex items-center justify-between gap-3">
            <span>{error}</span>
            <button
              type="button"
              onClick={() => void loadFeed(false)}
              className="px-3 py-1.5 rounded bg-red-600 font-medium text-white shrink-0"
            >
              Retry
            </button>
          </div>
        )}

        <div className="rounded-xl border border-slate-800 bg-[#111C2E] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#0D1525] border-b border-slate-800 text-xs text-[#94A3B8]">
                <tr>
                  <th className="py-3 px-4 font-medium">Title</th>
                  <th className="py-3 px-4 font-medium">Classification</th>
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium">Location</th>
                  <th className="py-3 px-4 font-medium">Source & Mode</th>
                  <th className="py-3 px-4 font-medium text-right">Published</th>
                  <th className="py-3 px-4 font-medium text-right">Quick View</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={7} className="py-10 px-4 text-center text-[#94A3B8]">
                      Loading intelligence records...
                    </td>
                  </tr>
                ) : filtered.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-10 px-4 text-center text-[#94A3B8]">
                      No matching intelligence records found.
                    </td>
                  </tr>
                ) : (
                  filtered.map((item) => {
                    const safeHref = safeExternalUrl(item.sourceUrl);
                    return (
                      <tr key={item.id} className="hover:bg-slate-800/30 transition-colors">
                        <td className="py-3 px-4 font-medium text-[#F8FAFC] max-w-md">
                          <Link
                            to={`/threats/${encodeURIComponent(item.id)}`}
                            className="hover:text-[#22D3EE] transition-colors"
                          >
                            {item.title}
                          </Link>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap text-xs">
                          <span className={CATEGORY_COLOR_MAP[item.category]?.textClass}>{item.category}</span>
                          <span className="text-[#94A3B8]"> · {item.recordType}</span>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <SeverityLabel severity={item.severity} />
                        </td>
                        <td className="py-3 px-4 text-[#94A3B8] whitespace-nowrap">{item.country}</td>
                        <td className="py-3 px-4 whitespace-nowrap text-xs">
                          {safeHref ? (
                            <a
                              href={safeHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-[#22D3EE] hover:underline"
                            >
                              {item.sourceName}
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          ) : (
                            <span className="text-[#94A3B8]">{item.sourceName}</span>
                          )}
                          <span className="text-[#94A3B8]"> · {item.dataMode === 'live' ? 'Live' : 'Demo'}</span>
                        </td>
                        <td className="py-3 px-4 text-right text-xs text-[#94A3B8] tabular-nums whitespace-nowrap">
                          {new Date(item.sourcePublishedAt).toLocaleDateString()}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setSelected(item)}
                            aria-label={`Quick view ${item.title}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-700 text-xs text-[#94A3B8] hover:text-white hover:border-slate-500"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            Inspect
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {syncLogs.map((log) => (
            <div key={log.id} className="rounded-xl border border-slate-800 bg-[#111C2E] p-4 text-xs">
              <div className="flex items-center justify-between gap-2">
                <p className="font-semibold text-[#F8FAFC]">{log.provider}</p>
                <span className={log.dataMode === 'live' ? 'text-[#22C55E]' : 'text-[#F97316]'}>
                  {log.dataMode === 'live' ? 'Live' : 'Demo'}
                </span>
              </div>
              <p className="text-[#94A3B8] mt-1">{log.message}</p>
            </div>
          ))}
        </div>
      </div>

      <IncidentDetailDrawer incident={selected} onClose={() => setSelected(null)} />
    </AppShell>
  );
}
