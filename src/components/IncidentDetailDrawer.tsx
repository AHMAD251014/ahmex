import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, ExternalLink, Shield, Sparkles, X } from 'lucide-react';
import type { ThreatIncident } from '../types/ahmex.ts';
import { CATEGORY_COLOR_MAP, SeverityLabel } from './SeverityText.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { safeExternalUrl } from '../utils/urlSafety.ts';
import { apiUrl, fetchWithTimeout, parseApiResponse } from '../utils/safeApi.ts';
import { LOCATION_CATEGORY_META } from '../utils/regionalIntel.ts';

export function IncidentDetailDrawer({
  incident,
  onClose,
}: {
  incident: ThreatIncident | null;
  onClose: () => void;
}) {
  const { preferences } = useAuth();
  const aiEnabled = preferences.aiExplanationsEnabled;
  const [aiLoading, setAiLoading] = useState(false);
  const [aiOutput, setAiOutput] = useState<{
    text: string;
    aiAvailable: boolean;
    notice?: string;
    forId: string;
  } | null>(null);

  if (!incident) return null;

  const currentAi = aiOutput?.forId === incident.id ? aiOutput : null;
  const catStyle = CATEGORY_COLOR_MAP[incident.category];
  const verifiedSourceHref = safeExternalUrl(incident.sourceUrl);

  const handleExplainWithAi = async () => {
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
          forId: incident.id,
        });
        return;
      }
      const data = parsed.data;
      setAiOutput({
        text: data.explanation || data.error || 'Unable to generate explanation.',
        aiAvailable: Boolean(data.aiAvailable),
        notice: data.notice,
        forId: incident.id,
      });
    } catch {
      setAiOutput({
        text: 'Network error requesting intelligence summary.',
        aiAvailable: false,
        forId: incident.id,
      });
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-label="Threat Incident Details"
      className="fixed inset-y-0 right-0 z-50 w-full max-w-lg bg-[#0D1525] border-l border-slate-800 shadow-2xl flex flex-col"
    >
      <div className="px-5 py-4 border-b border-slate-800 flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8] mb-1">
            <span className={catStyle?.textClass}>{incident.category}</span>
            <span>·</span>
            <SeverityLabel severity={incident.severity} />
            <span>·</span>
            <span>{incident.dataMode === 'live' ? 'Live Feed' : 'Demonstration Record'}</span>
          </div>
          <h2 className="font-display text-lg font-bold text-[#F8FAFC] leading-snug">{incident.title}</h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close incident details"
          className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 shrink-0"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-5 space-y-5 text-sm">
        <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-[#111C2E] p-4 text-xs">
          <div>
            <p className="text-[#94A3B8]">Record Classification</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5">{incident.recordType}</p>
          </div>
          <div>
            <p className="text-[#94A3B8]">Verification Status</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5">
              {incident.verificationStatus} ({incident.confidence}% confidence)
            </p>
          </div>
          <div>
            <p className="text-[#94A3B8]">Reported Location</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5">
              {incident.country} · {incident.region}
            </p>
          </div>
          <div>
            <p className="text-[#94A3B8]">Location Type</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5">
              {LOCATION_CATEGORY_META[incident.locationCategory ?? 'unknown']?.shortLabel}
            </p>
          </div>
          <div>
            <p className="text-[#94A3B8]">Affected Sector / Target</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5">{incident.affectedSector || 'Cross-sector'}</p>
          </div>
          <div>
            <p className="text-[#94A3B8]">Source & Published</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
              {incident.sourceName} · {new Date(incident.sourcePublishedAt).toLocaleDateString()}
            </p>
          </div>
          <div>
            <p className="text-[#94A3B8]">First Seen</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
              {new Date(incident.firstSeenAt ?? incident.sourcePublishedAt).toLocaleString()}
            </p>
          </div>
          <div>
            <p className="text-[#94A3B8]">Last Seen</p>
            <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
              {new Date(incident.lastSeenAt ?? incident.lastUpdatedAt).toLocaleString()}
            </p>
          </div>
          {incident.ingestedAt && (
            <div className="col-span-2">
              <p className="text-[#94A3B8]">Ingested by AHMEX</p>
              <p className="font-medium text-[#F8FAFC] mt-0.5 tabular-nums">
                {new Date(incident.ingestedAt).toLocaleString()}
              </p>
            </div>
          )}
        </div>

        {incident.locationNote && (
          <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200 leading-relaxed">
            <span className="font-semibold">Geolocation Context:</span> {incident.locationNote}
          </div>
        )}

        {(incident.threatActor || incident.campaign) && (
          <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5 text-xs space-y-1">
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
          <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
            <p className="text-xs text-[#94A3B8] mb-1">Observed Indicator (Defanged)</p>
            <p className="font-mono text-xs text-[#22D3EE] break-all">{incident.indicatorValue}</p>
          </div>
        )}

        {incident.mitreTechniques && incident.mitreTechniques.length > 0 && (
          <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5 space-y-2">
            <p className="text-xs font-medium text-[#F8FAFC]">MITRE ATT&CK Mappings</p>
            <div className="space-y-1.5 text-xs">
              {incident.mitreTechniques.map((tech) => (
                <div key={tech.id} className="flex items-start justify-between gap-2">
                  <span className="text-[#F8FAFC]">
                    <span className="font-mono text-[#22D3EE] mr-1.5">{tech.id}</span>
                    {tech.name}
                  </span>
                  <span className="text-[#94A3B8] text-[11px] shrink-0">{tech.tactic}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {incident.connectionMeaning && (
          <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
            <p className="text-xs text-[#94A3B8] mb-1">Mapped Relationship Meaning</p>
            <p className="text-xs text-[#F8FAFC]">{incident.connectionMeaning}</p>
          </div>
        )}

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

        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4">
          <div className="flex items-center justify-between gap-3 mb-2">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-[#22D3EE]" />
              <h3 className="font-display font-semibold text-[#F8FAFC]">AI Intelligence Summary</h3>
            </div>
            {aiEnabled ? (
              <button
                type="button"
                onClick={handleExplainWithAi}
                disabled={aiLoading}
                className="px-3 py-1.5 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap"
              >
                {aiLoading ? 'Summarizing...' : 'Explain Incident'}
              </button>
            ) : (
              <Link to="/settings" onClick={onClose} className="text-xs text-[#22D3EE] hover:underline">
                Off in Settings
              </Link>
            )}
          </div>
          {currentAi ? (
            <div className="space-y-2 text-xs leading-relaxed">
              {!currentAi.aiAvailable && currentAi.notice && (
                <p className="text-[#F97316]">{currentAi.notice}</p>
              )}
              <p className="text-[#F8FAFC]">{currentAi.text}</p>
            </div>
          ) : (
            <p className="text-xs text-[#94A3B8]">
              {aiEnabled
                ? 'Generates a grounded summary strictly from this record’s verified facts and flags uncertainty without inventing attribution.'
                : 'Enable AI-assisted explanations in Settings to summarize threat records.'}
            </p>
          )}
        </div>
      </div>

      <div className="px-5 py-3.5 border-t border-slate-800 bg-[#080D18] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Link
            to={`/threats/${encodeURIComponent(incident.id)}`}
            onClick={onClose}
            className="inline-flex items-center gap-1 text-xs font-medium text-[#F8FAFC] hover:text-[#22D3EE]"
          >
            Open Full Details
            <ArrowUpRight className="w-3.5 h-3.5" />
          </Link>
          {verifiedSourceHref && (
            <a
              href={verifiedSourceHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-medium text-[#22D3EE] hover:text-cyan-300"
            >
              Source ({incident.sourceName})
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          )}
        </div>
        <button
          type="button"
          onClick={onClose}
          className="px-3 py-1.5 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
        >
          Close
        </button>
      </div>
    </div>
  );
}
