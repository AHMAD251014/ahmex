import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { AlertCircle, ArrowLeft, ExternalLink, RefreshCw, Shield, Sparkles } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { CATEGORY_COLOR_MAP, SeverityLabel } from '../components/SeverityText.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { safeExternalUrl } from '../utils/urlSafety.ts';
import { apiUrl, fetchWithTimeout, parseApiResponse } from '../utils/safeApi.ts';
import { LOCATION_CATEGORY_META } from '../utils/regionalIntel.ts';
import type { ThreatIncident } from '../types/ahmex.ts';

export default function ThreatDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { preferences } = useAuth();
  const aiEnabled = preferences.aiExplanationsEnabled;

  const [incident, setIncident] = useState<ThreatIncident | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [aiLoading, setAiLoading] = useState(false);
  const [aiOutput, setAiOutput] = useState<{
    text: string;
    aiAvailable: boolean;
    notice?: string;
  } | null>(null);

  const loadIncident = useCallback(async () => {
    if (!id) {
      setError('Missing threat record identifier.');
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    setAiOutput(null);
    try {
      const res = await fetchWithTimeout(apiUrl(`/api/threats/${encodeURIComponent(id)}`), {}, 15_000);
      const parsed = await parseApiResponse<{ incident?: ThreatIncident; error?: string }>(
        res,
        res.status === 404 ? 'Threat intelligence record not found.' : 'Unable to load threat record.',
      );
      if (!parsed.ok || !parsed.data.incident) {
        setIncident(null);
        setError(!parsed.ok ? parsed.error : 'Threat intelligence record not found.');
        return;
      }
      setIncident(parsed.data.incident);
    } catch {
      setIncident(null);
      setError('Network error while loading threat intelligence record.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void loadIncident();
  }, [loadIncident]);

  const handleExplain = async () => {
    if (!incident || !aiEnabled) return;
    setAiLoading(true);
    try {
      const res = await fetchWithTimeout(
        apiUrl('/api/ai/explain-threat'),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            title: incident.title,
            category: incident.category,
            severity: incident.severity,
            sourceName: incident.sourceName,
            sourceUrl: incident.sourceUrl,
            verificationStatus: incident.verificationStatus,
            recordType: incident.recordType,
            description: incident.description,
            potentialImpact: incident.potentialImpact,
          }),
        },
        25_000,
      );
      const parsed = await parseApiResponse<{
        explanation?: string;
        aiAvailable?: boolean;
        notice?: string;
        error?: string;
      }>(res, 'Unable to generate explanation.');
      if (!parsed.ok) {
        setAiOutput({
          text: parsed.error,
          aiAvailable: false,
        });
        return;
      }
      const data = parsed.data;
      setAiOutput({
        text: data.explanation || data.error || 'Unable to generate explanation.',
        aiAvailable: Boolean(data.aiAvailable),
        notice: data.notice,
      });
    } catch {
      setAiOutput({
        text: 'Network error requesting intelligence summary.',
        aiAvailable: false,
      });
    } finally {
      setAiLoading(false);
    }
  };

  const verifiedSourceHref = safeExternalUrl(incident?.sourceUrl);
  const catStyle = incident ? CATEGORY_COLOR_MAP[incident.category] : null;

  return (
    <AppShell
      title={incident ? 'Threat Record Detail' : 'Threat Intelligence Detail'}
      subtitle="Full record provenance, classification, impact, and defensive guidance."
      breadcrumbs={[
        { label: 'Dashboard', to: '/dashboard' },
        { label: 'Threat Feed', to: '/threats' },
        { label: incident ? incident.id : id || 'Record' },
      ]}
    >
      <div className="space-y-5 max-w-4xl">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <Link
              to="/threats"
              className="inline-flex items-center gap-1.5 text-[#94A3B8] hover:text-[#F8FAFC] transition-colors"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Back to Threat Feed
            </Link>
            <span className="text-slate-700">|</span>
            <Link to="/threatmap" className="text-[#22D3EE] hover:text-cyan-300 transition-colors">
              View on ThreatMap
            </Link>
          </div>
          {!loading && incident && verifiedSourceHref && (
            <a
              href={verifiedSourceHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#111C2E] text-xs font-medium text-[#22D3EE] hover:border-slate-500 transition-colors"
            >
              Original Source ({incident.sourceName})
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          )}
        </div>

        {loading && (
          <div className="rounded-xl border border-slate-800 bg-[#0D1525] p-6 space-y-4">
            <div className="h-5 w-40 bg-slate-800/80 rounded animate-pulse" />
            <div className="h-8 w-3/4 bg-slate-800/80 rounded animate-pulse" />
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2">
              {[0, 1, 2, 3, 4, 5].map((i) => (
                <div key={i} className="h-14 rounded-lg bg-slate-800/60 animate-pulse" />
              ))}
            </div>
            <div className="h-24 w-full bg-slate-800/60 rounded animate-pulse" />
          </div>
        )}

        {!loading && error && (
          <div className="rounded-xl border border-[#EF4444]/40 bg-[#0D1525] p-6 text-center space-y-3">
            <AlertCircle className="w-7 h-7 text-[#EF4444] mx-auto" />
            <h2 className="font-display text-lg font-semibold text-[#F8FAFC]">Record Unavailable</h2>
            <p className="text-sm text-[#94A3B8] max-w-md mx-auto">{error}</p>
            <div className="flex items-center justify-center gap-3 pt-2">
              <button
                type="button"
                onClick={loadIncident}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Retry
              </button>
              <Link
                to="/threats"
                className="px-3.5 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
              >
                Browse Threat Feed
              </Link>
            </div>
          </div>
        )}

        {!loading && incident && (
          <div className="space-y-5">
            <section className="rounded-xl border border-slate-800 bg-[#0D1525] p-5 sm:p-6">
              <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8] mb-2">
                <span className={catStyle?.textClass}>{incident.category}</span>
                <span>·</span>
                <SeverityLabel severity={incident.severity} />
                <span>·</span>
                <span
                  className={
                    incident.dataMode === 'live' ? 'text-[#22C55E]' : 'text-[#F97316]'
                  }
                >
                  {incident.dataMode === 'live' ? 'Live Feed Record' : 'Demonstration Record'}
                </span>
                <span>·</span>
                <span className="font-mono text-slate-400">{incident.id}</span>
              </div>
              <h2 className="font-display text-xl sm:text-2xl font-bold text-[#F8FAFC] leading-snug">
                {incident.title}
              </h2>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 mt-5 pt-5 border-t border-slate-800 text-xs">
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">Record Classification</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5">{incident.recordType}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">Verification Status</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
                    {incident.verificationStatus} ({incident.confidence}% confidence)
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">Reported Location</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5">
                    {incident.country} · {incident.region}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">Affected Sector</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5">{incident.affectedSector || 'Cross-sector'}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">Source Published</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
                    {incident.sourceName} · {new Date(incident.sourcePublishedAt).toLocaleDateString()}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">Location Type</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5">
                    {LOCATION_CATEGORY_META[incident.locationCategory ?? 'unknown']?.shortLabel}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">First Seen</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
                    {new Date(incident.firstSeenAt ?? incident.sourcePublishedAt).toLocaleString()}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                  <p className="text-[#94A3B8]">Last Seen</p>
                  <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
                    {new Date(incident.lastSeenAt ?? incident.lastUpdatedAt).toLocaleString()}
                  </p>
                </div>
                {incident.ingestedAt && (
                  <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3">
                    <p className="text-[#94A3B8]">Ingested by AHMEX</p>
                    <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
                      {new Date(incident.ingestedAt).toLocaleString()}
                    </p>
                  </div>
                )}
              </div>

              {incident.locationNote && (
                <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-950/20 p-3.5 text-xs text-amber-200 leading-relaxed">
                  <span className="font-semibold">Geolocation Context:</span> {incident.locationNote}
                </div>
              )}

              {(incident.threatActor || incident.campaign) && (
                <div className="mt-3 rounded-lg border border-slate-800 bg-[#111C2E] p-3.5 text-xs space-y-1">
                  {incident.threatActor && (
                    <p className="text-[#F8FAFC]">
                      <span className="text-[#94A3B8]">Reported Threat Actor:</span> {incident.threatActor}
                    </p>
                  )}
                  {incident.campaign && (
                    <p className="text-[#F8FAFC]">
                      <span className="text-[#94A3B8]">Reported Campaign:</span> {incident.campaign}
                    </p>
                  )}
                </div>
              )}

              {incident.indicatorValue && (
                <div className="mt-4 rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
                  <p className="text-xs text-[#94A3B8] mb-1">Observed Indicator (Defanged)</p>
                  <p className="font-mono text-xs text-[#22D3EE] break-all">{incident.indicatorValue}</p>
                </div>
              )}

              {incident.mitreTechniques && incident.mitreTechniques.length > 0 && (
                <div className="mt-3 rounded-lg border border-slate-800 bg-[#111C2E] p-3.5 space-y-2">
                  <p className="text-xs font-medium text-[#F8FAFC]">MITRE ATT&CK Mappings</p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                    {incident.mitreTechniques.map((tech) => (
                      <div key={tech.id} className="rounded border border-slate-800 bg-[#0D1525] px-2.5 py-1.5">
                        <span className="font-mono text-[#22D3EE] mr-1.5">{tech.id}</span>
                        <span className="text-[#F8FAFC]">{tech.name}</span>
                        <p className="text-[10px] text-[#94A3B8] mt-0.5">{tech.tactic}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {incident.connectionMeaning && (
                <div className="mt-3 rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
                  <p className="text-xs text-[#94A3B8] mb-1">Mapped Relationship Meaning</p>
                  <p className="text-xs text-[#F8FAFC]">{incident.connectionMeaning}</p>
                </div>
              )}
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0D1525] p-5 sm:p-6 space-y-5 text-sm">
              <div>
                <h3 className="font-display font-semibold text-[#F8FAFC] mb-1.5">Reported Facts & Description</h3>
                <p className="text-[#94A3B8] leading-relaxed">{incident.description}</p>
              </div>
              {incident.supportingEvidence && incident.supportingEvidence.length > 0 && (
                <div>
                  <h3 className="font-display font-semibold text-[#F8FAFC] mb-1.5">Supporting Evidence</h3>
                  <ul className="space-y-1 text-xs text-[#94A3B8]">
                    {incident.supportingEvidence.map((ev, idx) => (
                      <li key={idx} className="break-all">• {ev}</li>
                    ))}
                  </ul>
                </div>
              )}
              {incident.analystAssessment && (
                <div className="rounded-lg border border-slate-700/80 bg-[#111C2E]/80 p-3.5 text-xs">
                  <p className="font-semibold text-[#F8FAFC] mb-1">Analyst Assessment (Separated from Raw Facts)</p>
                  <p className="text-[#94A3B8] leading-relaxed">{incident.analystAssessment}</p>
                </div>
              )}
              <div>
                <h3 className="font-display font-semibold text-[#F8FAFC] mb-1.5">Potential Impact</h3>
                <p className="text-[#94A3B8] leading-relaxed">{incident.potentialImpact}</p>
              </div>
              <div>
                <h3 className="font-display font-semibold text-[#F8FAFC] mb-2">Recommended Defensive Actions</h3>
                <ul className="space-y-2">
                  {incident.recommendedActions.map((act, idx) => (
                    <li key={idx} className="flex items-start gap-2 text-[#94A3B8]">
                      <Shield className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                      <span>{act}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0D1525] p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-[#22D3EE]" />
                  <h3 className="font-display font-semibold text-[#F8FAFC] text-sm">AI Intelligence Summary</h3>
                </div>
                {aiEnabled ? (
                  <button
                    type="button"
                    onClick={handleExplain}
                    disabled={aiLoading}
                    className="px-3.5 py-1.5 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 transition-colors"
                  >
                    {aiLoading ? 'Summarizing...' : 'Explain Incident'}
                  </button>
                ) : (
                  <Link to="/settings" className="text-xs text-[#22D3EE] hover:text-cyan-300">
                    Disabled in Settings
                  </Link>
                )}
              </div>
              {aiOutput ? (
                <div className="space-y-2 text-xs leading-relaxed">
                  {!aiOutput.aiAvailable && aiOutput.notice && (
                    <p className="text-[#F97316]">{aiOutput.notice}</p>
                  )}
                  <p className="text-[#F8FAFC]">{aiOutput.text}</p>
                </div>
              ) : (
                <p className="text-xs text-[#94A3B8]">
                  {aiEnabled
                    ? 'Generates a grounded summary strictly from this record’s verified metadata without inventing attribution.'
                    : 'Enable AI-assisted explanations in Settings to summarize threat records.'}
                </p>
              )}
            </section>
          </div>
        )}
      </div>
    </AppShell>
  );
}
