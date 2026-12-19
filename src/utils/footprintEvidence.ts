import type { EmailBreachRecord, EvidenceStatus, SourceEvidenceEntry } from '../types/ahmex.ts';

const SUSPICIOUS_URL_KEYWORDS = [
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'account',
  'secure',
  'update',
  'password',
  'wallet',
  'banking',
  'invoice',
  'confirm',
  'suspended',
  'webmail',
  'oauth',
  'gift',
  'claim',
  'redeliver',
];

const HIGH_ABUSE_TLDS = new Set([
  'zip',
  'mov',
  'top',
  'xyz',
  'click',
  'link',
  'rest',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'work',
  'buzz',
]);

export interface UrlHeuristicAnalysis {
  valid: boolean;
  error?: string;
  normalizedUrl?: string;
  protocol?: string;
  hostname?: string;
  port?: string;
  pathname?: string;
  isHttps: boolean;
  hasIpHost: boolean;
  hasAtSymbol: boolean;
  hasPunycode: boolean;
  hasSuspiciousTld: boolean;
  subdomainDepth: number;
  urlLength: number;
  suspiciousKeywords: string[];
  heuristicScore: number;
  heuristicFlags: string[];
}

export function isValidEmailAddress(raw: string): boolean {
  const email = raw.trim();
  if (!email || email.length > 254) return false;
  return /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(
    email,
  );
}

export function analyzeUrlHeuristics(rawInput: string): UrlHeuristicAnalysis {
  const trimmed = rawInput.trim();
  const baseFail = (error: string): UrlHeuristicAnalysis => ({
    valid: false,
    error,
    isHttps: false,
    hasIpHost: false,
    hasAtSymbol: false,
    hasPunycode: false,
    hasSuspiciousTld: false,
    subdomainDepth: 0,
    urlLength: trimmed.length,
    suspiciousKeywords: [],
    heuristicScore: 0,
    heuristicFlags: [],
  });

  if (!trimmed || trimmed.length > 2048) {
    return baseFail('Enter a valid http:// or https:// URL (maximum 2048 characters).');
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    return baseFail('Include an explicit http:// or https:// scheme so URL syntax can be validated accurately.');
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return baseFail('Invalid URL syntax. Example: https://example.com/login');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return baseFail(`Unsupported URL scheme "${parsed.protocol}". Only http:// and https:// URLs are permitted.`);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    return baseFail('URL does not contain a valid hostname.');
  }

  const isHttps = parsed.protocol === 'https:';
  const hasIpHost =
    /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || (hostname.startsWith('[') && hostname.endsWith(']'));
  const hasAtSymbol = Boolean(parsed.username || parsed.password) || trimmed.includes('@');
  const hasPunycode = hostname.includes('xn--');
  const labels = hostname.replace(/^\[|\]$/g, '').split('.').filter(Boolean);
  const tld = labels.length >= 2 ? labels[labels.length - 1] : '';
  const hasSuspiciousTld = !hasIpHost && HIGH_ABUSE_TLDS.has(tld);
  const subdomainDepth = hasIpHost ? 0 : Math.max(0, labels.length - 2);

  const lowerFull = `${hostname}${parsed.pathname}${parsed.search}`.toLowerCase();
  const suspiciousKeywords = SUSPICIOUS_URL_KEYWORDS.filter((kw) => lowerFull.includes(kw));

  const flags: string[] = [];
  let score = 0;

  if (!isHttps) {
    score += 18;
    flags.push('Uses unencrypted HTTP instead of HTTPS.');
  }
  if (hasIpHost) {
    score += 28;
    flags.push('Uses a raw IP address instead of a registered domain name.');
  }
  if (hasAtSymbol) {
    score += 28;
    flags.push('Contains userinfo "@" notation, which is commonly abused to disguise destination hosts.');
  }
  if (hasPunycode) {
    score += 20;
    flags.push('Contains punycode ("xn--") internationalized domain labels; verify visually for lookalike characters.');
  }
  if (hasSuspiciousTld) {
    score += 12;
    flags.push(`Uses top-level domain ".${tld}", which appears frequently in short-lived phishing/spam campaigns (not proof of malice).`);
  }
  if (subdomainDepth >= 3) {
    score += 14;
    flags.push(`Deep subdomain nesting (${subdomainDepth} levels) may hide the actual registered domain.`);
  }
  if (trimmed.length > 140) {
    score += 8;
    flags.push(`Unusually long URL (${trimmed.length} characters) can obscure destination parameters.`);
  }
  if (suspiciousKeywords.length >= 2) {
    score += Math.min(20, suspiciousKeywords.length * 6);
    flags.push(`Contains credential/urgency keywords: ${suspiciousKeywords.slice(0, 5).join(', ')}.`);
  } else if (suspiciousKeywords.length === 1) {
    score += 4;
  }

  return {
    valid: true,
    normalizedUrl: parsed.toString(),
    protocol: parsed.protocol,
    hostname,
    port: parsed.port || undefined,
    pathname: parsed.pathname,
    isHttps,
    hasIpHost,
    hasAtSymbol,
    hasPunycode,
    hasSuspiciousTld,
    subdomainDepth,
    urlLength: trimmed.length,
    suspiciousKeywords,
    heuristicScore: Math.min(100, score),
    heuristicFlags: flags,
  };
}

export function sanitizeUntrustedForPrompt(input: string, maxLength = 2000): string {
  const cleaned = String(input ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ')
    .replace(/<\/?untrusted_data>/gi, '[delimiter-removed]')
    .replace(/(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)/gi, '[instruction-filtered]')
    .replace(/(system\s*prompt|developer\s*message)\s*:/gi, '[role-filtered]:')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.slice(0, maxLength);
}

export function summarizeEvidenceStatus(entries: SourceEvidenceEntry[]): {
  verifiedCount: number;
  corroboratedCount: number;
  reportedCount: number;
  noMatchCount: number;
  unavailableCount: number;
  overallStatus: EvidenceStatus;
} {
  let verifiedCount = 0;
  let corroboratedCount = 0;
  let reportedCount = 0;
  let noMatchCount = 0;
  let unavailableCount = 0;

  for (const e of entries) {
    if (e.status === 'VERIFIED') verifiedCount += 1;
    else if (e.status === 'CORROBORATED') corroboratedCount += 1;
    else if (e.status === 'REPORTED') reportedCount += 1;
    else if (e.status === 'NO MATCH') noMatchCount += 1;
    else if (e.status === 'UNAVAILABLE') unavailableCount += 1;
  }

  let overallStatus: EvidenceStatus = 'UNVERIFIED';
  if (corroboratedCount > 0) overallStatus = 'CORROBORATED';
  else if (verifiedCount > 0) overallStatus = 'VERIFIED';
  else if (reportedCount > 0) overallStatus = 'REPORTED';
  else if (noMatchCount > 0 && unavailableCount < entries.length) overallStatus = 'NO MATCH';
  else if (unavailableCount === entries.length && entries.length > 0) overallStatus = 'UNAVAILABLE';

  return { verifiedCount, corroboratedCount, reportedCount, noMatchCount, unavailableCount, overallStatus };
}

function cleanTextField(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const cleaned = value
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/<[^>]*>/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return undefined;
  if (cleaned.length <= maxLen) return cleaned;
  const sliced = cleaned.slice(0, Math.max(1, maxLen - 1));
  const lastSpace = sliced.lastIndexOf(' ');
  const boundary = lastSpace >= Math.floor(maxLen * 0.6) ? sliced.slice(0, lastSpace) : sliced;
  return `${boundary.trimEnd()}…`;
}

export function parseRetryAfterSeconds(headerValue: string | null | undefined, body?: unknown): number | undefined {
  if (headerValue) {
    const asNum = Number(headerValue.trim());
    if (Number.isFinite(asNum) && asNum > 0) return Math.ceil(asNum);
    const asDate = Date.parse(headerValue);
    if (Number.isFinite(asDate)) {
      const diff = Math.ceil((asDate - Date.now()) / 1000);
      if (diff > 0) return diff;
    }
  }
  if (body && typeof body === 'object') {
    const retryField = (body as { retry_after?: unknown }).retry_after;
    const num = Number(retryField);
    if (Number.isFinite(num) && num > 0) return Math.ceil(num);
  }
  return undefined;
}

export function parseXposedOrNotCheckEmail(
  payload: unknown,
): { status: 'matches_found'; breachNames: string[] } | { status: 'no_matches'; breachNames: [] } | { status: 'invalid_response'; breachNames: [] } {
  if (!payload || typeof payload !== 'object') {
    return { status: 'invalid_response', breachNames: [] };
  }
  const data = payload as { breaches?: unknown; Error?: unknown };
  if (typeof data.Error === 'string' && /not found/i.test(data.Error)) {
    return { status: 'no_matches', breachNames: [] };
  }
  if (Array.isArray(data.breaches)) {
    const flat: string[] = [];
    for (const entry of data.breaches) {
      if (Array.isArray(entry)) {
        for (const item of entry) {
          const clean = cleanTextField(item, 120);
          if (clean) flat.push(clean);
        }
      } else {
        const clean = cleanTextField(entry, 120);
        if (clean) flat.push(clean);
      }
    }
    const deduped = Array.from(new Set(flat));
    return deduped.length > 0
      ? { status: 'matches_found', breachNames: deduped }
      : { status: 'no_matches', breachNames: [] };
  }
  return { status: 'invalid_response', breachNames: [] };
}

export function parseXposedOrNotAnalytics(payload: unknown): {
  status: 'matches_found' | 'no_matches' | 'invalid_response';
  breaches: EmailBreachRecord[];
  totalCount: number;
  riskSummary?: { label: string; score: number };
} {
  if (!payload || typeof payload !== 'object') {
    return { status: 'invalid_response', breaches: [], totalCount: 0 };
  }
  const data = payload as {
    Error?: unknown;
    BreachMetrics?: { risk?: Array<{ risk_label?: unknown; risk_score?: unknown }> } | null;
    BreachesSummary?: { site?: unknown } | null;
    ExposedBreaches?: { breaches_details?: unknown } | null;
  };

  if (typeof data.Error === 'string' && /not found/i.test(data.Error)) {
    return { status: 'no_matches', breaches: [], totalCount: 0 };
  }

  let riskSummary: { label: string; score: number } | undefined;
  const rawRisk = data.BreachMetrics?.risk?.[0];
  if (rawRisk && typeof rawRisk.risk_score === 'number' && Number.isFinite(rawRisk.risk_score)) {
    riskSummary = {
      label: cleanTextField(rawRisk.risk_label, 40) || 'Reported',
      score: Math.max(0, Math.min(100, Math.round(rawRisk.risk_score))),
    };
  }

  const rawDetails = data.ExposedBreaches?.breaches_details;
  if (Array.isArray(rawDetails) && rawDetails.length > 0) {
    const mapped: EmailBreachRecord[] = [];
    for (const item of rawDetails) {
      if (!item || typeof item !== 'object') continue;
      const b = item as Record<string, unknown>;
      const name = cleanTextField(b.breach, 120);
      if (!name) continue;
      const rawDataClasses = typeof b.xposed_data === 'string' ? b.xposed_data : '';
      const dataClasses = rawDataClasses
        .split(';')
        .map((c) => cleanTextField(c, 80))
        .filter((c): c is string => Boolean(c))
        .slice(0, 16);
      const exposedRecordsNum =
        typeof b.xposed_records === 'number' && Number.isFinite(b.xposed_records) && b.xposed_records > 0
          ? Math.floor(b.xposed_records)
          : undefined;
      const refs = cleanTextField(b.references, 300);
      const safeRef = refs && /^https?:\/\//i.test(refs) ? refs : undefined;
      const verifiedRaw = typeof b.verified === 'string' ? b.verified.toLowerCase() : '';
      mapped.push({
        name,
        domain: cleanTextField(b.domain, 120),
        breachDate: cleanTextField(b.xposed_date, 40),
        addedDate: cleanTextField(b.added, 40),
        dataClasses,
        isVerified: verifiedRaw === 'yes' || b.verified === true,
        description: cleanTextField(b.details, 520),
        industry: cleanTextField(b.industry, 60),
        exposedRecords: exposedRecordsNum,
        passwordRisk: cleanTextField(b.password_risk, 40),
        references: safeRef,
        sourceName: 'XposedOrNot',
        sourceUrl: 'https://xposedornot.com/',
      });
    }
    // Sort most recent breach date or added date first when available
    mapped.sort((a, b) => {
      const aKey = a.breachDate || a.addedDate || '';
      const bKey = b.breachDate || b.addedDate || '';
      return bKey.localeCompare(aKey);
    });
    return {
      status: mapped.length > 0 ? 'matches_found' : 'no_matches',
      breaches: mapped,
      totalCount: mapped.length,
      riskSummary,
    };
  }

  // Explicitly empty analytics response
  const summarySite = typeof data.BreachesSummary?.site === 'string' ? data.BreachesSummary.site.trim() : '';
  if ((data.ExposedBreaches === null || data.ExposedBreaches === undefined) && !summarySite) {
    return { status: 'no_matches', breaches: [], totalCount: 0, riskSummary };
  }

  // Summary site string exists even when details array was absent
  if (summarySite) {
    const names = Array.from(
      new Set(
        summarySite
          .split(';')
          .map((s) => cleanTextField(s, 120))
          .filter((s): s is string => Boolean(s)),
      ),
    );
    if (names.length > 0) {
      return {
        status: 'matches_found',
        breaches: names.map((name) => ({
          name,
          dataClasses: [],
          isVerified: false,
          sourceName: 'XposedOrNot',
          sourceUrl: 'https://xposedornot.com/',
        })),
        totalCount: names.length,
        riskSummary,
      };
    }
  }

  return { status: 'no_matches', breaches: [], totalCount: 0, riskSummary };
}

export function mergeEmailBreachRecords(primary: EmailBreachRecord[], secondary: EmailBreachRecord[]): EmailBreachRecord[] {
  const map = new Map<string, EmailBreachRecord>();
  const keyOf = (name: string) => name.toLowerCase().replace(/[^a-z0-9]/g, '');

  for (const rec of primary) {
    const k = keyOf(rec.name) || rec.name.toLowerCase();
    if (!map.has(k)) map.set(k, { ...rec, dataClasses: [...rec.dataClasses] });
  }
  for (const rec of secondary) {
    const k = keyOf(rec.name) || rec.name.toLowerCase();
    const existing = map.get(k);
    if (!existing) {
      map.set(k, { ...rec, dataClasses: [...rec.dataClasses] });
    } else {
      const mergedClasses = Array.from(new Set([...existing.dataClasses, ...rec.dataClasses]));
      const sources = existing.sourceName.includes(rec.sourceName)
        ? existing.sourceName
        : `${existing.sourceName} + ${rec.sourceName}`;
      map.set(k, {
        ...existing,
        domain: existing.domain || rec.domain,
        breachDate: existing.breachDate || rec.breachDate,
        addedDate: existing.addedDate || rec.addedDate,
        description: existing.description || rec.description,
        isVerified: existing.isVerified || rec.isVerified,
        dataClasses: mergedClasses,
        sourceName: sources,
      });
    }
  }
  return Array.from(map.values());
}
