import type {
  FocusCountryCode,
  LocationCategory,
  MitreTechnique,
  RegionalComparisonData,
  RegionalCountrySummary,
  SourceHealthState,
  ThreatCategory,
  ThreatIncident,
  ThreatSeverity,
  ThreatSourceName,
  ThreatSyncLog,
} from '../types/ahmex.ts';

export interface FocusCountryMeta {
  code: FocusCountryCode;
  name: string;
  flagLabel: string;
  certName: string;
  certUrl: string;
  center: [number, number]; // [lng, lat]
  zoom: number;
  capitalLat: number;
  capitalLng: number;
}

export const FOCUS_COUNTRIES: Record<FocusCountryCode, FocusCountryMeta> = {
  PK: {
    code: 'PK',
    name: 'Pakistan',
    flagLabel: 'PK',
    certName: 'PKCERT (National CERT)',
    certUrl: 'https://pkcert.gov.pk/advisories',
    center: [69.3451, 30.3753],
    zoom: 4.1,
    capitalLat: 33.6844,
    capitalLng: 73.0479,
  },
  IN: {
    code: 'IN',
    name: 'India',
    flagLabel: 'IN',
    certName: 'CERT-In',
    certUrl: 'https://www.cert-in.org.in/',
    center: [78.9629, 22.5937],
    zoom: 3.7,
    capitalLat: 28.6139,
    capitalLng: 77.209,
  },
  IL: {
    code: 'IL',
    name: 'Israel',
    flagLabel: 'IL',
    certName: 'INCD / CERT-IL',
    certUrl: 'https://www.gov.il/en/departments/israel_national_cyber_directorate',
    center: [34.95, 31.4],
    zoom: 5.7,
    capitalLat: 32.0853,
    capitalLng: 34.7818,
  },
};

export const FOCUS_COUNTRY_CODES: FocusCountryCode[] = ['PK', 'IN', 'IL'];

export const LOCATION_CATEGORY_META: Record<
  LocationCategory,
  { label: string; shortLabel: string; colorHex: string; description: string }
> = {
  confirmed_incident_location: {
    label: 'Confirmed Incident Location',
    shortLabel: 'Confirmed Location',
    colorHex: '#FFFFFF',
    description: 'Explicitly supported by a reliable primary source report.',
  },
  target_country: {
    label: 'Target / Constituent Country',
    shortLabel: 'Target Country',
    colorHex: '#F59E0B',
    description: 'Country identified as targeted or covered by a national CERT advisory, not attacker location.',
  },
  indicator_infrastructure_location: {
    label: 'Indicator Infrastructure Location',
    shortLabel: 'Hosting / IP Geo',
    colorHex: '#22D3EE',
    description: 'Approximate hosting or IP-associated network location. Does NOT identify physical attacker location.',
  },
  unknown: {
    label: 'Unknown / Global Advisory',
    shortLabel: 'Global / Unknown',
    colorHex: '#94A3B8',
    description: 'Location cannot be reliably established or advisory applies globally across borders.',
  },
};

export function sanitizeFeedText(raw: string | undefined | null, maxLen = 800): string {
  if (!raw) return '';
  let text = String(raw);
  // Remove script/style blocks completely before stripping tags
  text = text.replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  text = text.replace(/<[^>]+>/g, ' ');
  // Decode common safe HTML entities
  text = text
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ');
  // Strip control characters and collapse whitespace
  // eslint-disable-next-line no-control-regex
  text = text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ');
  text = text.replace(/\s+/g, ' ').trim();
  // Neutralize common prompt-injection delimiters from untrusted external feeds
  text = text.replace(/ignore (all )?previous instructions/gi, '[filtered instruction text]');
  text = text.replace(/system\s*prompt\s*:/gi, '[filtered header]:');
  if (text.length > maxLen) {
    text = text.slice(0, Math.max(0, maxLen - 1)).trimEnd() + '…';
  }
  return text;
}

export function extractCveId(text: string): string | undefined {
  const match = text.match(/CVE-\d{4}-\d{4,7}/i);
  return match ? match[0].toUpperCase() : undefined;
}

export function detectFocusCountries(text: string, explicitCountryCode?: string): FocusCountryCode[] {
  const found = new Set<FocusCountryCode>();
  const cc = (explicitCountryCode ?? '').trim().toUpperCase();
  if (cc === 'PK' || cc === 'IN' || cc === 'IL') {
    found.add(cc);
  }
  const haystack = text.toLowerCase();
  if (/\b(pakistan|pakistani|pkcert|nccip|pta\b|nadra|ptcl|islamabad|karachi|lahore)\b/i.test(haystack)) {
    found.add('PK');
  }
  if (/\b(india|indian|cert-in|certin|npci|aadhaar|rbi\b|new delhi|mumbai|bengaluru|bangalore)\b/i.test(haystack)) {
    found.add('IN');
  }
  if (/\b(israel|israeli|incd|cert\.gov\.il|tel aviv|jerusalem|haifa|mossad|shin bet)\b/i.test(haystack)) {
    found.add('IL');
  }
  return Array.from(found);
}

export function classifyThreatCategory(text: string, fallback: ThreatCategory = 'Other Incidents'): ThreatCategory {
  const t = text.toLowerCase();
  if (/\b(ransomware|encryptor|lockbit|akira|clop|blackcat|extortion)\b/.test(t)) return 'Ransomware';
  if (/\b(phishing|spearphishing|credential harvesting|smishing|vishing|spoofing|lookalike)\b/.test(t)) return 'Phishing';
  if (/\b(ddos|denial of service|amplification|botnet flood|rapid reset)\b/.test(t)) return 'DDoS';
  if (/\b(data breach|leaked database|exposed bucket|stolen records|pii exposure|compromised records)\b/.test(t)) {
    return 'Data Breach';
  }
  if (/\b(cve-\d{4}-\d+|vulnerability|remote code execution|\brce\b|zero-day|authentication bypass|injection|overflow|deserialization)\b/.test(t)) {
    return 'Vulnerability Exploitation';
  }
  if (/\b(malware|trojan|infostealer|stealer|spyware|botnet|backdoor|c2|rat\b|emotet|qakbot|loader)\b/.test(t)) {
    return 'Malware';
  }
  return fallback;
}

export function classifyThreatSeverity(text: string, fallback: ThreatSeverity = 'Medium'): ThreatSeverity {
  const t = text.toLowerCase();
  if (/\b(critical|zero-day|actively exploited|cvss\s*(9|10)\b|pre-auth|unauthenticated rce)\b/.test(t)) return 'Critical';
  if (/\b(high|severe|ransomware|remote code execution|spyware|exploit|bypass)\b/.test(t)) return 'High';
  if (/\b(medium|moderate|advisory|patch|multiple vulnerabilities)\b/.test(t)) return 'Medium';
  if (/\b(low|informational|notice)\b/.test(t)) return 'Low';
  return fallback;
}

export function isCriticalInfrastructureText(text: string): boolean {
  return /\b(critical infrastructure|\bot\b|\bics\b|scada|power grid|energy|telecom|banking|financial institution|healthcare|hospital|aviation|water utility|railway|government|defense)\b/i.test(
    text,
  );
}

const MITRE_RULES: Array<{ pattern: RegExp; technique: MitreTechnique }> = [
  { pattern: /\b(cve-\d{4}-\d+|remote code execution|pre-auth|exploit\w*|zero-day|sql injection|ssrf|buffer overflow|deserialization)\b/i, technique: { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' } },
  { pattern: /\b(phish\w*|spearphish\w*|credential harvest\w*|spoof\w*|smish\w*|vish\w*)\b/i, technique: { id: 'T1566', name: 'Phishing', tactic: 'Initial Access' } },
  { pattern: /\b(ransomware|encryptor|file encryption|extortion)\b/i, technique: { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact' } },
  { pattern: /\b(ddos|denial of service|amplification|flood\w*)\b/i, technique: { id: 'T1498', name: 'Network Denial of Service', tactic: 'Impact' } },
  { pattern: /\b(command injection|powershell|bash|script\w*|node\.js.*rce)\b/i, technique: { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution' } },
  { pattern: /\b(botnet|c2|command and control|beacon\w*|emotet|qakbot)\b/i, technique: { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' } },
  { pattern: /\b(brute[- ]?force|credential stuffing|valid account\w*|session hijack\w*|auth.*bypass)\b/i, technique: { id: 'T1078', name: 'Valid Accounts', tactic: 'Defense Evasion / Initial Access' } },
  { pattern: /\b(cloud.*bucket|object storage|s3|data breach|exposed database)\b/i, technique: { id: 'T1530', name: 'Data from Cloud Storage Object', tactic: 'Collection' } },
  { pattern: /\b(infostealer|browser cookie\w*|archive|zip|trojan|malicious url|dropper)\b/i, technique: { id: 'T1204', name: 'User Execution', tactic: 'Execution' } },
  { pattern: /\b(spyware|zero-click|mobile|whatsapp|android|ios)\b/i, technique: { id: 'T1475', name: 'Deliver Malicious App / Exploit', tactic: 'Initial Access (Mobile)' } },
];

export function extractMitreMappings(text: string, category: ThreatCategory): MitreTechnique[] {
  const seen = new Set<string>();
  const out: MitreTechnique[] = [];
  const combined = `${category} ${text}`;
  for (const rule of MITRE_RULES) {
    if (rule.pattern.test(combined) && !seen.has(rule.technique.id)) {
      seen.add(rule.technique.id);
      out.push(rule.technique);
    }
    if (out.length >= 4) break;
  }
  return out;
}

export function buildCanonicalDedupKey(item: ThreatIncident): string {
  const cve = extractCveId(`${item.indicatorValue ?? ''} ${item.title}`);
  if (cve && (item.sourceName === 'CISA' || item.sourceName === 'NVD' || item.sourceName === 'PKCERT')) {
    return `${item.sourceName.toLowerCase()}::${cve}`;
  }
  if (item.indicatorValue) {
    return `${item.sourceName.toLowerCase()}::ioc::${item.indicatorValue.trim().toLowerCase()}`;
  }
  return `${item.sourceName.toLowerCase()}::title::${item.title.trim().toLowerCase().replace(/\s+/g, ' ').slice(0, 120)}`;
}

export function deduplicateAndMergeIncidents(
  existing: ThreatIncident[],
  incoming: ThreatIncident[],
  nowIso: string,
): { merged: ThreatIncident[]; newCount: number; updatedCount: number; deduplicatedCount: number } {
  const map = new Map<string, ThreatIncident>();
  let deduplicatedCount = 0;

  for (const item of existing) {
    const key = buildCanonicalDedupKey(item);
    if (!map.has(key)) {
      map.set(key, {
        ...item,
        firstSeenAt: item.firstSeenAt ?? item.sourcePublishedAt,
        lastSeenAt: item.lastSeenAt ?? item.lastUpdatedAt,
        ingestedAt: item.ingestedAt ?? item.lastUpdatedAt,
      });
    } else {
      deduplicatedCount += 1;
    }
  }

  let newCount = 0;
  let updatedCount = 0;

  for (const inc of incoming) {
    const key = buildCanonicalDedupKey(inc);
    const prev = map.get(key);
    if (!prev) {
      map.set(key, {
        ...inc,
        firstSeenAt: inc.firstSeenAt ?? inc.sourcePublishedAt ?? nowIso,
        lastSeenAt: inc.lastSeenAt ?? nowIso,
        ingestedAt: inc.ingestedAt ?? nowIso,
      });
      newCount += 1;
    } else {
      const earliestFirstSeen =
        Date.parse(prev.firstSeenAt ?? prev.sourcePublishedAt) <= Date.parse(inc.firstSeenAt ?? inc.sourcePublishedAt)
          ? prev.firstSeenAt ?? prev.sourcePublishedAt
          : inc.firstSeenAt ?? inc.sourcePublishedAt;

      const focusSet = new Set<FocusCountryCode>([...(prev.focusCountries ?? []), ...(inc.focusCountries ?? [])]);
      const mergedItem: ThreatIncident = {
        ...prev,
        ...inc,
        id: prev.id, // Preserve stable ID for deep links
        firstSeenAt: earliestFirstSeen,
        lastSeenAt: inc.lastSeenAt ?? nowIso,
        ingestedAt: prev.ingestedAt ?? nowIso,
        lastUpdatedAt: nowIso,
        focusCountries: focusSet.size > 0 ? Array.from(focusSet) : undefined,
      };
      map.set(key, mergedItem);
      updatedCount += 1;
      deduplicatedCount += 1;
    }
  }

  const merged = Array.from(map.values()).sort(
    (a, b) => Date.parse(b.sourcePublishedAt) - Date.parse(a.sourcePublishedAt),
  );

  return { merged, newCount, updatedCount, deduplicatedCount };
}

export function computeSourceHealthState(log: ThreatSyncLog, nowMs: number = Date.now()): SourceHealthState {
  if (log.status === 'unavailable' && !log.configured) {
    return 'NOT CONFIGURED';
  }
  if (log.status === 'degraded' && log.recordsProcessed === 0) {
    return log.lastSuccessAt ? 'STALE' : 'OFFLINE';
  }
  if (log.dataMode === 'demonstration') {
    return 'UNVERIFIED';
  }
  const thresholdMs = (log.freshnessThresholdMinutes ?? 60) * 60 * 1000;
  const referenceIso = log.lastSuccessAt ?? log.syncedAt;
  const ageMs = nowMs - Date.parse(referenceIso);
  if (Number.isNaN(ageMs)) return 'UNVERIFIED';
  if (log.status === 'success' && ageMs <= thresholdMs) {
    return log.recordsProcessed === 0 ? 'NO MATCH' : 'LIVE';
  }
  if (ageMs <= thresholdMs * 4) return 'RECENT';
  return 'STALE';
}

export function incidentMatchesFocusCountry(item: ThreatIncident, code: FocusCountryCode): boolean {
  if (item.countryCode?.toUpperCase() === code) return true;
  if (item.focusCountries?.includes(code)) return true;
  const meta = FOCUS_COUNTRIES[code];
  if (item.country.toLowerCase().includes(meta.name.toLowerCase())) return true;
  return false;
}

const SEVERITY_ORDER: ThreatSeverity[] = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
const ALL_CATEGORIES: ThreatCategory[] = [
  'Ransomware',
  'Phishing',
  'DDoS',
  'Malware',
  'Data Breach',
  'Vulnerability Exploitation',
  'Other Incidents',
];

export function buildRegionalComparison(
  incidents: ThreatIncident[],
  syncLogs: ThreatSyncLog[],
  nowMs: number = Date.now(),
): RegionalComparisonData {
  const logByProvider = new Map<ThreatSourceName, ThreatSyncLog>();
  for (const log of syncLogs) {
    logByProvider.set(log.provider, log);
  }

  const countries: RegionalCountrySummary[] = FOCUS_COUNTRY_CODES.map((code) => {
    const meta = FOCUS_COUNTRIES[code];
    const matching = incidents.filter((item) => incidentMatchesFocusCountry(item, code));
    const certProvider: ThreatSourceName = code === 'PK' ? 'PKCERT' : code === 'IN' ? 'CERT-In' : 'INCD';
    const certLog = logByProvider.get(certProvider);
    const certState: SourceHealthState = certLog ? computeSourceHealthState(certLog, nowMs) : 'OFFLINE';

    const catMap = new Map<string, number>();
    const sevMap = new Map<string, number>();
    const srcMap = new Map<ThreatSourceName, number>();

    let liveRecords = 0;
    let demoRecords = 0;
    let criticalCount = 0;
    let vulnerabilityCount = 0;
    let phishingCount = 0;
    let malwareCount = 0;
    let ransomwareCount = 0;
    let ddosCount = 0;
    let dataBreachCount = 0;
    let criticalInfraCount = 0;
    let actorCampaignCount = 0;

    for (const item of matching) {
      if (item.dataMode === 'live') liveRecords += 1;
      else demoRecords += 1;
      if (item.severity === 'Critical') criticalCount += 1;
      if (item.category === 'Vulnerability Exploitation') vulnerabilityCount += 1;
      if (item.category === 'Phishing') phishingCount += 1;
      if (item.category === 'Malware') malwareCount += 1;
      if (item.category === 'Ransomware') ransomwareCount += 1;
      if (item.category === 'DDoS') ddosCount += 1;
      if (item.category === 'Data Breach') dataBreachCount += 1;
      if (item.isCriticalInfrastructure) criticalInfraCount += 1;
      if (item.threatActor || item.campaign) actorCampaignCount += 1;

      catMap.set(item.category, (catMap.get(item.category) ?? 0) + 1);
      sevMap.set(item.severity, (sevMap.get(item.severity) ?? 0) + 1);
      srcMap.set(item.sourceName, (srcMap.get(item.sourceName) ?? 0) + 1);
    }

    const byCategory = Array.from(catMap.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count);

    const bySeverity = Array.from(sevMap.entries())
      .map(([severity, count]) => ({ severity, count }))
      .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity as ThreatSeverity) - SEVERITY_ORDER.indexOf(b.severity as ThreatSeverity));

    const sourcesPresent = Array.from(srcMap.entries())
      .map(([source, count]) => {
        const log = logByProvider.get(source);
        return { source, count, state: log ? computeSourceHealthState(log, nowMs) : 'UNVERIFIED' };
      })
      .sort((a, b) => b.count - a.count);

    const coverageNote =
      certState === 'LIVE' || certState === 'RECENT'
        ? `${meta.certName} is reachable (${certState}). Counts reflect published advisories plus corroborating OSINT feeds mentioning ${meta.name}.`
        : `${meta.certName} is currently ${certState} from this server environment. Counts reflect only reachable corroborating OSINT feeds mentioning ${meta.name}.`;

    return {
      code,
      name: meta.name,
      certName: meta.certName,
      certUrl: meta.certUrl,
      totalRecords: matching.length,
      liveRecords,
      demoRecords,
      criticalCount,
      vulnerabilityCount,
      phishingCount,
      malwareCount,
      ransomwareCount,
      ddosCount,
      dataBreachCount,
      criticalInfraCount,
      actorCampaignCount,
      lastSyncedAt: certLog?.lastSuccessAt ?? certLog?.syncedAt,
      primarySourceState: certState,
      byCategory,
      bySeverity,
      sourcesPresent,
      recentIncidents: matching.slice(0, 12),
      coverageNote,
    };
  });

  // Build daily trend series for PK / IN / IL
  const dateMap = new Map<string, { PK: number; IN: number; IL: number }>();
  for (const code of FOCUS_COUNTRY_CODES) {
    for (const item of incidents) {
      if (!incidentMatchesFocusCountry(item, code)) continue;
      const dateKey = (item.sourcePublishedAt || item.lastUpdatedAt).slice(0, 10);
      if (!dateKey || dateKey.length < 10) continue;
      const row = dateMap.get(dateKey) ?? { PK: 0, IN: 0, IL: 0 };
      row[code] += 1;
      dateMap.set(dateKey, row);
    }
  }
  const trendSeries = Array.from(dateMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, counts]) => ({ date, ...counts }));

  const categoryComparison = ALL_CATEGORIES.map((category) => ({
    category: category === 'Vulnerability Exploitation' ? 'Vulns' : category,
    PK: countries[0].byCategory.find((c) => c.category === category)?.count ?? 0,
    IN: countries[1].byCategory.find((c) => c.category === category)?.count ?? 0,
    IL: countries[2].byCategory.find((c) => c.category === category)?.count ?? 0,
  }));

  const severityComparison = SEVERITY_ORDER.filter((s) => s !== 'Unknown').map((severity) => ({
    severity,
    PK: countries[0].bySeverity.find((s) => s.severity === severity)?.count ?? 0,
    IN: countries[1].bySeverity.find((s) => s.severity === severity)?.count ?? 0,
    IL: countries[2].bySeverity.find((s) => s.severity === severity)?.count ?? 0,
  }));

  return {
    countries,
    trendSeries,
    categoryComparison,
    severityComparison,
    disclaimer:
      'Reported counts reflect available source coverage, national CERT reachability, and public reporting practices — NOT total cyberattacks occurring in any country. Do not use these counts to rank national cybersecurity posture.',
  };
}
