import { AlertTriangle, CheckCircle2, ExternalLink, Info, MinusCircle, ShieldAlert } from 'lucide-react';
import { safeExternalUrl } from '../utils/urlSafety.ts';
import type { EvidenceStatus, SourceEvidenceEntry, ThreatIntelMatch } from '../types/ahmex.ts';

const STATUS_META: Record<EvidenceStatus, { label: string; colorClass: string; Icon: typeof CheckCircle2 }> = {
  VERIFIED: { label: 'VERIFIED', colorClass: 'text-[#10B981]', Icon: CheckCircle2 },
  CORROBORATED: { label: 'CORROBORATED', colorClass: 'text-[#22D3EE]', Icon: CheckCircle2 },
  REPORTED: { label: 'REPORTED', colorClass: 'text-[#F59E0B]', Icon: AlertTriangle },
  UNVERIFIED: { label: 'UNVERIFIED', colorClass: 'text-[#94A3B8]', Icon: Info },
  'NO MATCH': { label: 'NO MATCH', colorClass: 'text-[#94A3B8]', Icon: MinusCircle },
  UNAVAILABLE: { label: 'UNAVAILABLE', colorClass: 'text-[#EF4444]', Icon: ShieldAlert },
};

export function EvidenceStatusTag({ status }: { status: EvidenceStatus }) {
  const meta = STATUS_META[status] ?? STATUS_META.UNVERIFIED;
  const Icon = meta.Icon;
  return (
    <span className={`inline-flex items-center gap-1 text-[11px] font-mono font-semibold whitespace-nowrap ${meta.colorClass}`}>
      <Icon className="w-3 h-3 shrink-0" />
      {meta.label}
    </span>
  );
}

export function EvidenceLedgerCard({
  sourcesChecked,
  threatIntelMatches = [],
  limitations = [],
}: {
  sourcesChecked: SourceEvidenceEntry[];
  threatIntelMatches?: ThreatIntelMatch[];
  limitations?: string[];
}) {
  return (
    <div className="space-y-4">
      {threatIntelMatches.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-[#111C2E] p-5 space-y-3">
          <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">
            Matched Threat Intelligence ({threatIntelMatches.length})
          </h3>
          <div className="divide-y divide-slate-800/80">
            {threatIntelMatches.map((m, idx) => {
              const safeHref = safeExternalUrl(m.url);
              return (
                <div key={`${m.source}-${idx}`} className="py-3 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-start justify-between gap-2 text-xs">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-[#22D3EE]">{m.source}</span>
                      <span className="text-slate-600">·</span>
                      <EvidenceStatusTag status={m.evidenceStatus} />
                      <span className="text-slate-600">·</span>
                      <span className="text-[#94A3B8]">{m.severity}</span>
                      {m.publishedAt && (
                        <>
                          <span className="text-slate-600">·</span>
                          <span className="text-[#94A3B8] tabular-nums">
                            {new Date(m.publishedAt).toLocaleDateString()}
                          </span>
                        </>
                      )}
                    </div>
                    <p className="text-[#F8FAFC] font-medium break-words">{m.title}</p>
                    <p className="font-mono text-[11px] text-[#94A3B8] break-all">Indicator: {m.indicator}</p>
                  </div>
                  {safeHref && (
                    <a
                      href={safeHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-[#3B82F6] hover:text-cyan-300 whitespace-nowrap shrink-0"
                    >
                      Source
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">
            Sources Checked &amp; Evidence Ledger ({sourcesChecked.length})
          </h3>
          <span className="text-[11px] text-[#94A3B8]">
            Verified · Reported · No Match · Unavailable
          </span>
        </div>
        <div className="divide-y divide-slate-800/80 text-xs">
          {sourcesChecked.map((src, idx) => {
            const safeHref = safeExternalUrl(src.url);
            return (
              <div key={`${src.provider}-${idx}`} className="py-2.5 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-[#F8FAFC]">{src.provider}</span>
                    <EvidenceStatusTag status={src.status} />
                  </div>
                  <p className="text-[#94A3B8] break-words">{src.summary}</p>
                  <p className="text-[11px] text-slate-500 tabular-nums">
                    Checked: {new Date(src.checkedAt).toLocaleString()}
                  </p>
                </div>
                {safeHref && (
                  <a
                    href={safeHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[#22D3EE] hover:underline whitespace-nowrap shrink-0"
                  >
                    Verify
                    <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
            );
          })}
        </div>

        {limitations.length > 0 && (
          <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3.5 space-y-1.5 text-xs">
            <p className="font-semibold text-[#F8FAFC]">Investigation Limitations</p>
            <ul className="space-y-1 text-[#94A3B8]">
              {limitations.map((item, idx) => (
                <li key={idx}>• {item}</li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
