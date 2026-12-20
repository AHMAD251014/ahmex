import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ArrowRight, Fingerprint, Globe, GraduationCap, RefreshCw, ShieldAlert } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { SeverityLabel } from '../components/SeverityText.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { ACADEMY_COURSES } from '../data/academyData.ts';
import { getDemoThreatIncidents } from '../data/demoThreats.ts';
import { apiUrl, fetchWithTimeout, isBackendUnavailableError, readApiJson, tryReadApiJson } from '../utils/safeApi.ts';
import { computeThreatStatistics } from '../utils/threatFilter.ts';
import type { AcademyProgressState, ThreatIncident, ThreatStatistics } from '../types/ahmex.ts';

interface AssessmentSummary {
  id: string;
  assetType: string;
  assetIdentifier: string;
  exposureScore: number;
  summary: string;
  createdAt: string;
}

export default function DashboardPage() {
  const { isAuthenticated, isDemo, authFetch } = useAuth();
  const [incidents, setIncidents] = useState<ThreatIncident[]>([]);
  const [stats, setStats] = useState<ThreatStatistics | null>(null);
  const [assessments, setAssessments] = useState<AssessmentSummary[]>([]);
  const [progress, setProgress] = useState<AcademyProgressState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [usingOfflineFallback, setUsingOfflineFallback] = useState(false);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const threatsRes = await fetchWithTimeout(apiUrl('/api/threats'));
      const data = await readApiJson<{
        incidents?: ThreatIncident[];
        statistics?: ThreatStatistics;
      }>(threatsRes, 'Unable to load threat intelligence overview.', 'threats');
      setIncidents((data.incidents ?? []).slice(0, 5));
      setStats(data.statistics ?? null);
      setUsingOfflineFallback(false);

      if (isAuthenticated && !isDemo) {
        const [repRes, progRes] = await Promise.all([
          authFetch('/api/reports'),
          authFetch('/api/academy/progress'),
        ]);
        if (repRes.ok) {
          const repData = await tryReadApiJson<{ assessments?: AssessmentSummary[] }>(repRes);
          setAssessments((repData?.assessments ?? []).slice(0, 4));
        }
        if (progRes.ok) {
          const progData = await tryReadApiJson<{ progress?: AcademyProgressState }>(progRes);
          if (progData?.progress) setProgress(progData.progress);
        }
      } else {
        setAssessments([]);
        setProgress(null);
      }
    } catch (err) {
      if (isBackendUnavailableError(err)) {
        const fallback = getDemoThreatIncidents();
        setIncidents(fallback.slice(0, 5));
        setStats(computeThreatStatistics(fallback));
        setUsingOfflineFallback(true);
        setError(null);
      } else {
        setError(err instanceof Error ? err.message : 'Unable to load dashboard data.');
      }
    } finally {
      setLoading(false);
    }
  }, [isAuthenticated, isDemo, authFetch]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const latestAssessment = assessments[0];
  const completedCount = progress?.completedLessons.length ?? 0;

  return (
    <AppShell
      title="Intelligence Overview"
      subtitle="Unified view across Global ThreatMap, Digital Footprint Intelligence, and SafeClick Academy"
    >
      <div className="space-y-6">
        {usingOfflineFallback && (
          <div
            role="status"
            className="rounded-xl border border-amber-500/40 bg-amber-950/25 px-4 py-3 text-xs text-amber-100 flex flex-wrap items-center justify-between gap-3"
          >
            <span>
              Live intelligence backend is currently unreachable — displaying labeled demonstration overview metrics.
              Retry once service connectivity is restored.
            </span>
            <button
              type="button"
              onClick={loadDashboard}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-400/50 bg-amber-500/15 font-medium text-amber-100 hover:bg-amber-500/25 shrink-0"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Retry Live API
            </button>
          </div>
        )}

        {error && (
          <div className="rounded-xl border border-red-500/40 bg-red-950/30 p-4 text-xs text-red-200 flex items-center justify-between gap-3">
            <span>{error}</span>
            <button
              type="button"
              onClick={loadDashboard}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-red-600 font-medium text-white shrink-0"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Retry
            </button>
          </div>
        )}

        {/* 4 Clickable Overview KPI Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <Link
            to="/threatmap"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 hover:border-[#3B82F6] transition-colors block"
          >
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Reported Feed Records</span>
              <Globe className="w-4 h-4 text-[#22D3EE]" />
            </div>
            <p className="font-mono text-2xl font-bold text-[#F8FAFC] mt-2 tabular-nums">
              {loading ? '…' : (stats?.totalInPeriod ?? '—')}
            </p>
            <p className="text-xs text-[#94A3B8] mt-1">Open interactive ThreatMap →</p>
          </Link>

          <Link
            to="/threats?severity=Critical"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 hover:border-[#EF4444]/60 transition-colors block"
          >
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Critical Indicators</span>
              <ShieldAlert className="w-4 h-4 text-[#EF4444]" />
            </div>
            <p className="font-mono text-2xl font-bold text-[#EF4444] mt-2 tabular-nums">
              {loading ? '…' : (stats?.criticalCount ?? '—')}
            </p>
            <p className="text-xs text-[#94A3B8] mt-1">Filter critical advisories →</p>
          </Link>

          <Link
            to="/footprint"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 hover:border-[#3B82F6] transition-colors block"
          >
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Digital Footprint Score</span>
              <Fingerprint className="w-4 h-4 text-[#3B82F6]" />
            </div>
            {latestAssessment ? (
              <>
                <p className="font-mono text-2xl font-bold text-[#F8FAFC] mt-2 tabular-nums">
                  {latestAssessment.exposureScore}/100
                </p>
                <p className="text-xs text-[#94A3B8] mt-1 truncate">{latestAssessment.assetIdentifier}</p>
              </>
            ) : (
              <>
                <p className="font-display text-base font-semibold text-[#F8FAFC] mt-2">Not yet assessed</p>
                <p className="text-xs text-[#22D3EE] mt-1">Run first domain or IP check →</p>
              </>
            )}
          </Link>

          <Link
            to="/academy"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 hover:border-[#22C55E]/60 transition-colors block"
          >
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Academy Progress</span>
              <GraduationCap className="w-4 h-4 text-[#22C55E]" />
            </div>
            <p className="font-mono text-2xl font-bold text-[#F8FAFC] mt-2 tabular-nums">
              {completedCount}/{ACADEMY_COURSES.length}
            </p>
            <p className="text-xs text-[#94A3B8] mt-1">
              {isAuthenticated ? `${progress?.points ?? 0} awareness points →` : 'Open SafeClick Academy →'}
            </p>
          </Link>
        </div>

        {/* Threat Preview Chart & Regional Distribution */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#111C2E] p-5">
            <div className="flex items-center justify-between gap-4 mb-4">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Global Threat Activity Preview</h2>
                <p className="text-xs text-[#94A3B8]">Observed records by publication date</p>
              </div>
              <Link to="/threatmap" className="text-xs font-medium text-[#22D3EE] hover:underline whitespace-nowrap">
                Open ThreatMap
              </Link>
            </div>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats?.trendSeries ?? []}>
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
                  <Area type="monotone" dataKey="count" stroke="#22D3EE" fill="#22D3EE" fillOpacity={0.18} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#111C2E] p-5">
            <div className="flex items-center justify-between gap-4 mb-4">
              <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Regional Distribution</h2>
              <Link to="/threats" className="text-xs font-medium text-[#22D3EE] hover:underline">
                Full Feed
              </Link>
            </div>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats?.byRegion ?? []} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis type="number" stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <YAxis dataKey="region" type="category" stroke="#94A3B8" fontSize={11} width={92} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0D1525',
                      borderColor: '#334155',
                      color: '#F8FAFC',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" fill="#3B82F6" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Latest Incidents + Footprint / Academy */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#111C2E] p-5">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Latest Intelligence Records</h2>
              <Link to="/threats" className="text-xs text-[#22D3EE] hover:underline">
                Browse feed
              </Link>
            </div>
            <div className="divide-y divide-slate-800/80">
              {incidents.map((item) => (
                <Link
                  key={item.id}
                  to={`/threats/${encodeURIComponent(item.id)}`}
                  className="py-3 flex items-start justify-between gap-4 hover:bg-slate-800/30 -mx-2 px-2 rounded-lg transition-colors"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-[#F8FAFC] truncate">{item.title}</p>
                    <p className="text-xs text-[#94A3B8] mt-0.5">
                      {item.category} · {item.country} · {item.sourceName} ·{' '}
                      {item.dataMode === 'live' ? 'Live' : 'Demo'}
                    </p>
                  </div>
                  <SeverityLabel severity={item.severity} />
                </Link>
              ))}
              {!loading && incidents.length === 0 && (
                <p className="py-6 text-xs text-[#94A3B8]">No intelligence records available right now.</p>
              )}
            </div>
          </div>

          <div className="lg:col-span-5 space-y-6">
            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
              <div className="flex items-center justify-between mb-2">
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                  {assessments.length > 0 ? 'Recent Assessments' : 'Get Started with Digital Footprint'}
                </h2>
                {assessments.length > 0 && (
                  <Link to="/footprint?tab=history" className="text-xs text-[#22D3EE] hover:underline">
                    Full history
                  </Link>
                )}
              </div>
              {assessments.length > 0 ? (
                <div className="divide-y divide-slate-800/80 text-sm">
                  {assessments.map((a) => (
                    <Link
                      key={a.id}
                      to="/footprint?tab=history"
                      className="py-2.5 flex items-center justify-between gap-3 hover:bg-slate-800/30 -mx-2 px-2 rounded-lg transition-colors"
                    >
                      <div className="min-w-0">
                        <p className="font-medium text-[#F8FAFC] truncate">{a.assetIdentifier}</p>
                        <p className="text-xs text-[#94A3B8] truncate">{a.summary}</p>
                      </div>
                      <span className="font-mono text-xs text-[#22D3EE] tabular-nums shrink-0">
                        {a.exposureScore}/100
                      </span>
                    </Link>
                  ))}
                </div>
              ) : (
                <div className="text-sm text-[#94A3B8] space-y-3">
                  <p>
                    Run an authorized domain inspection, public IP lookup, username check, or privacy posture
                    questionnaire to see your first assessment here.
                  </p>
                  <Link
                    to="/footprint"
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#22D3EE] hover:underline"
                  >
                    Launch Digital Footprint
                    <ArrowRight className="w-3.5 h-3.5" />
                  </Link>
                </div>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
              <h2 className="font-display text-base font-semibold text-[#F8FAFC] mb-3">Recommended Lessons</h2>
              <div className="space-y-2.5">
                {ACADEMY_COURSES.slice(0, 3).map((c) => (
                  <Link
                    key={c.id}
                    to={`/academy/learn?lesson=${encodeURIComponent(c.id)}`}
                    className="block rounded-lg border border-slate-800 bg-[#0D1525] p-3 hover:border-slate-600 transition-colors"
                  >
                    <p className="text-sm font-medium text-[#F8FAFC]">{c.title}</p>
                    <p className="text-xs text-[#94A3B8] mt-0.5">
                      {c.difficulty} · {c.estimatedMinutes} min
                    </p>
                  </Link>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
