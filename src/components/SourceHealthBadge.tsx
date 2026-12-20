import type { SourceHealthState } from '../types/ahmex.ts';

const HEALTH_STYLE: Record<SourceHealthState, { dot: string; text: string; label: string }> = {
  LIVE: { dot: 'bg-[#22C55E]', text: 'text-[#22C55E]', label: 'LIVE' },
  RECENT: { dot: 'bg-[#22D3EE]', text: 'text-[#22D3EE]', label: 'RECENT' },
  STALE: { dot: 'bg-[#F59E0B]', text: 'text-[#F59E0B]', label: 'STALE' },
  OFFLINE: { dot: 'bg-[#EF4444]', text: 'text-[#EF4444]', label: 'OFFLINE' },
  'NO MATCH': { dot: 'bg-[#64748B]', text: 'text-[#CBD5E1]', label: 'NO MATCH' },
  'NOT CONFIGURED': { dot: 'bg-[#475569]', text: 'text-[#94A3B8]', label: 'NOT CONFIGURED' },
  UNVERIFIED: { dot: 'bg-[#94A3B8]', text: 'text-[#94A3B8]', label: 'UNVERIFIED' },
};

export function SourceHealthIndicator({ state }: { state?: SourceHealthState }) {
  const s = HEALTH_STYLE[state ?? 'UNVERIFIED'] ?? HEALTH_STYLE.UNVERIFIED;
  return (
    <span className={`inline-flex items-center gap-1.5 font-mono text-[11px] font-medium whitespace-nowrap ${s.text}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${s.dot} shrink-0`} aria-hidden="true" />
      <span>{s.label}</span>
    </span>
  );
}
