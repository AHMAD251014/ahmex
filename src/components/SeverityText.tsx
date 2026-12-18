import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { ThreatCategory, ThreatSeverity } from '../types/ahmex.ts';

export const CATEGORY_COLOR_MAP: Record<ThreatCategory, { hex: string; textClass: string; lineStyle: string }> = {
  Ransomware: { hex: '#EF4444', textClass: 'text-[#EF4444]', lineStyle: 'Solid line' },
  Phishing: { hex: '#F97316', textClass: 'text-[#F97316]', lineStyle: 'Dashed line' },
  DDoS: { hex: '#A855F7', textClass: 'text-[#A855F7]', lineStyle: 'Animated dashed' },
  Malware: { hex: '#3B82F6', textClass: 'text-[#3B82F6]', lineStyle: 'Solid line' },
  'Data Breach': { hex: '#EAB308', textClass: 'text-[#EAB308]', lineStyle: 'Dotted line' },
  'Vulnerability Exploitation': { hex: '#22D3EE', textClass: 'text-[#22D3EE]', lineStyle: 'Solid line' },
  'Other Incidents': { hex: '#22C55E', textClass: 'text-[#22C55E]', lineStyle: 'Solid line' },
};

export function SeverityLabel({ severity }: { severity: ThreatSeverity | string }) {
  if (severity === 'Critical') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#EF4444] whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Critical
      </span>
    );
  }
  if (severity === 'High') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#F97316] whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        High
      </span>
    );
  }
  if (severity === 'Medium') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#EAB308] whitespace-nowrap">
        <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Medium
      </span>
    );
  }
  if (severity === 'Low') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#22C55E] whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Low
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#94A3B8] whitespace-nowrap">
      <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      {severity}
    </span>
  );
}
