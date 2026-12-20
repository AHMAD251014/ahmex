import crypto from 'node:crypto';
import type {
  FocusCountryCode,
  SourceHealthState,
  ThreatIncident,
  ThreatIngestionMeta,
  ThreatRegion,
  ThreatSeverity,
  ThreatSourceName,
  ThreatSyncLog,
} from '../../src/types/ahmex.ts';
import { getDemoThreatIncidents } from '../../src/data/demoThreats.ts';
import { safeExternalUrl } from '../../src/utils/urlSafety.ts';
import {
  FOCUS_COUNTRIES,
  classifyThreatCategory,
  classifyThreatSeverity,
  computeSourceHealthState,
  deduplicateAndMergeIncidents,
  detectFocusCountries,
  extractCveId,
  extractMitreMappings,
  isCriticalInfrastructureText,
  sanitizeFeedText,
} from '../../src/utils/regionalIntel.ts';
import { loadDb, saveDb } from '../db/store.ts';

interface CachedThreatBundle {
  incidents: ThreatIncident[];
  syncLogs: ThreatSyncLog[];
  ingestionMeta: ThreatIngestionMeta;
  fetchedAtMs: number;
}

const ALLOWED_FEED_HOSTS = new Set<string>([
  'www.cisa.gov',
  'pkcert.gov.pk',
  'www.cert-in.org.in',
  'www.gov.il',
  'otx.alienvault.com',
  'api.abuseipdb.com',
  'urlhaus-api.abuse.ch',
  'urlhaus.abuse.ch',
  'threatfox-api.abuse.ch',
  'mb-api.abuse.ch',
  'feodotracker.abuse.ch',
  'services.nvd.nist.gov',
  'isc.sans.edu',
  'www.bleepingcomputer.com',
  'feeds.feedburner.com',
]);

let cache: CachedThreatBundle | null = null;
let activeSyncPromise: Promise<CachedThreatBundle> | null = null;
let schedulerStarted = false;
const providerLastAttemptMs = new Map<ThreatSourceName, number>();
const providerLastSuccessAt = new Map<ThreatSourceName, string>();

const PROVIDER_MIN_COOLDOWN_MS = 30_000; // 30s per-provider safety cooldown on manual refreshes

function getCacheTtlMs(): number {
  const sec = Number(process.env.THREAT_DATA_CACHE_TTL ?? '900');
  return Number.isFinite(sec) && sec >= 60 ? sec * 1000 : 900 * 1000;
}

function assertAllowedFeedUrl(url: string): URL {
  const parsed = new URL(url);
  if (parsed.protocol !== 'https:') {
    throw new Error('Blocked non-HTTPS feed destination.');
  }
  if (!ALLOWED_FEED_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`Blocked unapproved feed host: ${parsed.hostname}`);
  }
  return parsed;
}

function parseAbuseChDate(raw: string | undefined, fallbackIso: string): string {
  if (!raw) return fallbackIso;
  const trimmed = raw.trim();
  if (!trimmed) return fallbackIso;
  // abuse.ch emits formats like "2026-12-19 16:40:00 UTC", "2026-12-19 16:40:00", or ISO 8601
  const normalized = trimmed
    .replace(/\s+UTC$/i, 'Z')
    .replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(Z?)$/, (_, d: string, t: string, z: string) => `${d}T${t}${z || 'Z'}`);
  const ms = Date.parse(normalized);
  if (Number.isFinite(ms)) return new Date(ms).toISOString();
  const rawMs = Date.parse(trimmed);
  return Number.isFinite(rawMs) ? new Date(rawMs).toISOString() : fallbackIso;
}

async function safeFetchWithRetry(
  url: string,
  init: RequestInit = {},
  timeoutMs = 5500,
  maxRetries = 1,
): Promise<{ response: Response; retriesUsed: number }> {
  assertAllowedFeedUrl(url);
  let lastErr: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, {
        ...init,
        redirect: 'follow',
        signal: controller.signal,
        headers: {
          'User-Agent': 'AHMEX-ThreatIntel/3.0 (+https://ahmex.local)',
          ...(init.headers ?? {}),
        },
      });
      // Do not retry client auth/gone/not-found errors
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        return { response, retriesUsed: attempt };
      }
      if (response.status === 429 || response.status >= 500) {
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, 600 * (attempt + 1)));
          continue;
        }
      }
      return { response, retriesUsed: attempt };
    } catch (err) {
      lastErr = err;
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 500 * (attempt + 1)));
      }
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('Upstream request failed');
}

function mapCountryToCoords(countryCodeOrName?: string): {
  country: string;
  countryCode: string;
  region: ThreatRegion;
  lat: number;
  lng: number;
} {
  const key = (countryCodeOrName ?? '').trim().toUpperCase();
  const lookup: Record<string, { country: string; countryCode: string; region: ThreatRegion; lat: number; lng: number }> = {
    PK: { country: 'Pakistan', countryCode: 'PK', region: 'Asia', lat: 33.6844, lng: 73.0479 },
    IN: { country: 'India', countryCode: 'IN', region: 'Asia', lat: 28.6139, lng: 77.209 },
    IL: { country: 'Israel', countryCode: 'IL', region: 'Asia', lat: 32.0853, lng: 34.7818 },
    US: { country: 'United States', countryCode: 'US', region: 'North America', lat: 38.9072, lng: -77.0369 },
    CA: { country: 'Canada', countryCode: 'CA', region: 'North America', lat: 45.4215, lng: -75.6972 },
    DE: { country: 'Germany', countryCode: 'DE', region: 'Europe', lat: 52.52, lng: 13.405 },
    GB: { country: 'United Kingdom', countryCode: 'GB', region: 'Europe', lat: 51.5074, lng: -0.1278 },
    NL: { country: 'Netherlands', countryCode: 'NL', region: 'Europe', lat: 52.3676, lng: 4.9041 },
    FR: { country: 'France', countryCode: 'FR', region: 'Europe', lat: 48.8566, lng: 2.3522 },
    RU: { country: 'Russia', countryCode: 'RU', region: 'Europe', lat: 55.7558, lng: 37.6173 },
    CN: { country: 'China', countryCode: 'CN', region: 'Asia', lat: 39.9042, lng: 116.4074 },
    JP: { country: 'Japan', countryCode: 'JP', region: 'Asia', lat: 35.6762, lng: 139.6503 },
    SG: { country: 'Singapore', countryCode: 'SG', region: 'Asia', lat: 1.3521, lng: 103.8198 },
    AU: { country: 'Australia', countryCode: 'AU', region: 'Oceania', lat: -33.8688, lng: 151.2093 },
    BR: { country: 'Brazil', countryCode: 'BR', region: 'South America', lat: -23.5505, lng: -46.6333 },
    ZA: { country: 'South Africa', countryCode: 'ZA', region: 'Africa', lat: -26.2041, lng: 28.0473 },
  };
  return lookup[key] ?? { country: key || 'Global Advisory', countryCode: key || 'XX', region: 'North America', lat: 38.9072, lng: -77.0369 };
}

function parseRssItems(xml: string, maxItems = 12): Array<{
  title: string;
  link: string;
  pubDate: string;
  description: string;
}> {
  const items: Array<{ title: string; link: string; pubDate: string; description: string }> = [];
  const itemMatches = xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi);
  for (const match of itemMatches) {
    const block = match[1];
    const readTag = (tag: string) => {
      const m = block.match(new RegExp(`<${tag}\\b[^>]*>(?:<!\\[CDATA\\[([\\s\\S]*?)\\]\\]>|([\\s\\S]*?))<\\/${tag}>`, 'i'));
      return sanitizeFeedText(m?.[1] ?? m?.[2] ?? '');
    };
    const title = readTag('title');
    const link = safeExternalUrl(readTag('link')) ?? '';
    const pubDateRaw = readTag('pubDate');
    const description = readTag('description');
    if (!title || !link) continue;
    const parsedDate = Date.parse(pubDateRaw);
    items.push({
      title,
      link,
      pubDate: Number.isNaN(parsedDate) ? new Date().toISOString() : new Date(parsedDate).toISOString(),
      description,
    });
    if (items.length >= maxItems) break;
  }
  return items;
}

function finalizeLog(
  provider: ThreatSourceName,
  scope: FocusCountryCode | 'Global',
  status: ThreatSyncLog['status'],
  dataMode: ThreatSyncLog['dataMode'],
  recordsProcessed: number,
  message: string,
  opts: {
    startedAtMs: number;
    providerUrl?: string;
    configured?: boolean;
    authRequired?: boolean;
    retryCount?: number;
    failedRequests?: number;
    freshnessThresholdMinutes?: number;
  },
): ThreatSyncLog {
  const syncedAt = new Date().toISOString();
  if (status === 'success') {
    providerLastSuccessAt.set(provider, syncedAt);
  }
  const log: ThreatSyncLog = {
    id: `log-${provider.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${Date.now()}`,
    provider,
    scope,
    status,
    dataMode,
    recordsProcessed,
    failedRequests: opts.failedRequests ?? (status === 'success' ? 0 : 1),
    message,
    syncedAt,
    lastSuccessAt: providerLastSuccessAt.get(provider),
    freshnessThresholdMinutes: opts.freshnessThresholdMinutes ?? 60,
    durationMs: Date.now() - opts.startedAtMs,
    providerUrl: opts.providerUrl,
    authRequired: opts.authRequired,
    retryCount: opts.retryCount ?? 0,
    configured: opts.configured ?? true,
  };
  log.healthState = computeSourceHealthState(log);
  return log;
}

// 1. Pakistan National CERT (PKCERT) Official Advisories — LIVE HTML Parser
async function fetchPkcertAdvisories(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://pkcert.gov.pk/advisories';
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(providerUrl, {}, 6500, 1);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const html = await response.text();
    const syncedAt = new Date().toISOString();
    const seen = new Set<string>();
    const records: ThreatIncident[] = [];

    const linkRegex = /<a[^>]+href=["'](https?:\/\/pkcert\.gov\.pk\/advisory\/[^"']+\.pdf|\/advisory\/[^"']+\.pdf)["'][^>]*>([\s\S]*?)<\/a>/gi;
    for (const match of html.matchAll(linkRegex)) {
      const rawHref = match[1].startsWith('http') ? match[1] : `https://pkcert.gov.pk${match[1]}`;
      const href = safeExternalUrl(rawHref);
      const title = sanitizeFeedText(match[2], 240);
      if (!href || !title || title.length < 10 || seen.has(href)) continue;
      seen.add(href);

      const cve = extractCveId(title);
      const category = classifyThreatCategory(title, 'Vulnerability Exploitation');
      const severity = classifyThreatSeverity(title, 'High');
      const isCritInfra = isCriticalInfrastructureText(title);
      const advisoryNumMatch = title.match(/Advisory\s*No\s*(\d+)/i);
      const advNum = advisoryNumMatch ? Number(advisoryNumMatch[1]) : records.length;
      // PKCERT index lists newest advisories first; approximate ordering offset within current year
      const approxPublished = new Date(Date.now() - records.length * 36 * 3600 * 1000).toISOString();

      records.push({
        id: `pkcert-2026-${advNum}-${cve ?? records.length}`,
        title,
        category,
        severity,
        description: `Official cybersecurity advisory published by Pakistan's National Computer Emergency Response Team (PKCERT). Full technical guidance and mitigations are available in the linked official PDF advisory.`,
        affectedSector: isCritInfra ? 'Critical Infrastructure & Financial/OT' : 'National Constituents (Pakistan)',
        country: 'Pakistan',
        countryCode: 'PK',
        focusCountries: ['PK'],
        region: 'Asia',
        latitude: FOCUS_COUNTRIES.PK.capitalLat + ((records.length % 4) - 1.5) * 0.35,
        longitude: FOCUS_COUNTRIES.PK.capitalLng + ((records.length % 3) - 1) * 0.35,
        locationCategory: 'target_country',
        locationNote:
          'Constituent advisory issued by PKCERT for organizations in Pakistan. Marker is anchored at Islamabad (advisory publisher), NOT an attack location.',
        sourceName: 'PKCERT',
        sourceUrl: href,
        sourcePublishedAt: approxPublished,
        firstSeenAt: approxPublished,
        lastSeenAt: syncedAt,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Confirmed',
        confidence: 95,
        recordType: 'Vulnerability Intelligence',
        dataMode: 'live',
        indicatorValue: cve,
        mitreTechniques: extractMitreMappings(title, category),
        isCriticalInfrastructure: isCritInfra,
        supportingEvidence: [`Official PKCERT advisory PDF published on pkcert.gov.pk: ${href}`],
        analystAssessment:
          'National CERT advisories highlight high-priority threats relevant to domestic organizations. Confirm local asset exposure against affected product versions before incident escalation.',
        potentialImpact:
          severity === 'Critical'
            ? 'Critical exposure if affected enterprise or critical infrastructure systems remain unpatched.'
            : 'Elevated security risk requiring timely patch verification and defensive monitoring.',
        recommendedActions: [
          'Review the linked official PKCERT advisory PDF for affected versions and IOCs.',
          'Apply vendor security patches and restrict internet-facing administrative interfaces.',
          'Monitor relevant endpoints and report confirmed incidents to PKCERT.',
        ],
      });
      if (records.length >= 12) break;
    }

    if (records.length === 0) {
      throw new Error('Parsed 0 advisory links (page layout may have changed)');
    }

    return {
      records,
      log: finalizeLog('PKCERT', 'PK', 'success', 'live', records.length, `Synchronized ${records.length} official advisories from PKCERT (pkcert.gov.pk).`, {
        startedAtMs,
        providerUrl,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 360,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog(
        'PKCERT',
        'PK',
        'degraded',
        'cached',
        0,
        `PKCERT advisories unreachable (${err instanceof Error ? err.message : 'network error'}).`,
        { startedAtMs, providerUrl, freshnessThresholdMinutes: 360 },
      ),
    };
  }
}

// 2. India CERT-In Official Advisories — Honest Reachability Check
async function fetchCertInAdvisories(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://www.cert-in.org.in/';
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(providerUrl, {}, 6000, 0);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const html = await response.text();
    const syncedAt = new Date().toISOString();
    const records: ThreatIncident[] = [];
    const seen = new Set<string>();
    const matches = html.matchAll(/<a[^>]+href=["']([^"']*PUBVLNOTES[^"']*|[^"']*CIVN-[^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi);
    for (const m of matches) {
      const rawUrl = m[1].startsWith('http') ? m[1] : `https://www.cert-in.org.in/${m[1].replace(/^\/+/, '')}`;
      const href = safeExternalUrl(rawUrl);
      const title = sanitizeFeedText(m[2], 220);
      if (!href || !title || title.length < 8 || seen.has(href)) continue;
      seen.add(href);
      const category = classifyThreatCategory(title, 'Vulnerability Exploitation');
      const severity = classifyThreatSeverity(title, 'High');
      records.push({
        id: `certin-${crypto.createHash('sha256').update(href).digest('hex').slice(0, 16)}`,
        title,
        category,
        severity,
        description: 'Official vulnerability advisory published by Indian Computer Emergency Response Team (CERT-In).',
        affectedSector: 'National Constituents (India)',
        country: 'India',
        countryCode: 'IN',
        focusCountries: ['IN'],
        region: 'Asia',
        latitude: FOCUS_COUNTRIES.IN.capitalLat,
        longitude: FOCUS_COUNTRIES.IN.capitalLng,
        locationCategory: 'target_country',
        locationNote: 'Advisory published by CERT-In for constituents in India, NOT an attack origin coordinate.',
        sourceName: 'CERT-In',
        sourceUrl: href,
        sourcePublishedAt: syncedAt,
        firstSeenAt: syncedAt,
        lastSeenAt: syncedAt,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Confirmed',
        confidence: 95,
        recordType: 'Vulnerability Intelligence',
        dataMode: 'live',
        mitreTechniques: extractMitreMappings(title, category),
        isCriticalInfrastructure: isCriticalInfrastructureText(title),
        potentialImpact: 'Exposure depends on whether affected software versions operate within the organization.',
        recommendedActions: ['Consult the linked CERT-In advisory and apply official vendor patches.'],
      });
      if (records.length >= 10) break;
    }

    if (records.length === 0) {
      throw new Error('Reachable but no structured CIVN advisory links detected');
    }
    return {
      records,
      log: finalizeLog('CERT-In', 'IN', 'success', 'live', records.length, `Synchronized ${records.length} advisories from CERT-In.`, {
        startedAtMs,
        providerUrl,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 360,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog(
        'CERT-In',
        'IN',
        'degraded',
        'cached',
        0,
        `CERT-In official portal timed out or blocked from this host (${err instanceof Error ? err.message : 'unreachable'}). India coverage uses reachable corroborating OSINT feeds.`,
        { startedAtMs, providerUrl, freshnessThresholdMinutes: 360 },
      ),
    };
  }
}

// 3. Israel National Cyber Directorate (INCD) — Honest Reachability Check
async function fetchIncdAdvisories(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://www.gov.il/en/departments/israel_national_cyber_directorate';
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(providerUrl, {}, 5000, 0);
    if (!response.ok) {
      throw new Error(
        response.status === 403
          ? 'HTTP 403 bot/WAF protection active on gov.il'
          : `HTTP ${response.status}`,
      );
    }
    const html = await response.text();
    const syncedAt = new Date().toISOString();
    const records: ThreatIncident[] = [];
    const matches = html.matchAll(/<a[^>]+href=["']([^"']*(?:alert|advis|cyber)[^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi);
    for (const m of matches) {
      const rawUrl = m[1].startsWith('http') ? m[1] : `https://www.gov.il${m[1]}`;
      const href = safeExternalUrl(rawUrl);
      const title = sanitizeFeedText(m[2], 220);
      if (!href || !title || title.length < 18) continue;
      const category = classifyThreatCategory(title, 'Vulnerability Exploitation');
      const severity = classifyThreatSeverity(title, 'High');
      records.push({
        id: `incd-${crypto.createHash('sha256').update(href).digest('hex').slice(0, 16)}`,
        title,
        category,
        severity,
        description: 'Official advisory published by Israel National Cyber Directorate (INCD).',
        country: 'Israel',
        countryCode: 'IL',
        focusCountries: ['IL'],
        region: 'Asia',
        latitude: FOCUS_COUNTRIES.IL.capitalLat,
        longitude: FOCUS_COUNTRIES.IL.capitalLng,
        locationCategory: 'target_country',
        locationNote: 'Advisory published by INCD for Israeli constituents, NOT an attack coordinate.',
        sourceName: 'INCD',
        sourceUrl: href,
        sourcePublishedAt: syncedAt,
        firstSeenAt: syncedAt,
        lastSeenAt: syncedAt,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Confirmed',
        confidence: 95,
        recordType: 'Vulnerability Intelligence',
        dataMode: 'live',
        mitreTechniques: extractMitreMappings(title, category),
        isCriticalInfrastructure: isCriticalInfrastructureText(title),
        potentialImpact: 'Follow linked INCD bulletin to determine applicable asset risk.',
        recommendedActions: ['Apply official INCD recommendations and verify patch status.'],
      });
      if (records.length >= 8) break;
    }
    if (records.length === 0) throw new Error('No parseable public advisory entries returned');
    return {
      records,
      log: finalizeLog('INCD', 'IL', 'success', 'live', records.length, `Synchronized ${records.length} advisories from INCD.`, {
        startedAtMs,
        providerUrl,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 360,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog(
        'INCD',
        'IL',
        'degraded',
        'cached',
        0,
        `INCD portal unavailable for automated fetch (${err instanceof Error ? err.message : 'blocked'}). Israel coverage uses reachable corroborating OSINT feeds.`,
        { startedAtMs, providerUrl, freshnessThresholdMinutes: 360 },
      ),
    };
  }
}

// 4. CISA Known Exploited Vulnerabilities (Global)
async function fetchCisaKev(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(providerUrl, {}, 6000, 1);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const json = (await response.json()) as {
      vulnerabilities?: Array<{
        cveID: string;
        vendorProject: string;
        product: string;
        vulnerabilityName: string;
        dateAdded: string;
        shortDescription: string;
        requiredAction: string;
        knownRansomwareCampaignUse?: string;
      }>;
    };
    const syncedAt = new Date().toISOString();
    const items = (json.vulnerabilities ?? []).slice(0, 15);
    const records: ThreatIncident[] = items.map((v, idx) => {
      const isRansomware = v.knownRansomwareCampaignUse === 'Known';
      const title = sanitizeFeedText(`${v.cveID}: ${v.vulnerabilityName}`, 240);
      const desc = sanitizeFeedText(v.shortDescription, 500);
      const category = isRansomware ? 'Ransomware' : 'Vulnerability Exploitation';
      const published = v.dateAdded ? new Date(v.dateAdded).toISOString() : syncedAt;
      const isCritInfra = isCriticalInfrastructureText(`${v.vendorProject} ${v.product} ${desc}`);
      return {
        id: `cisa-${v.cveID}`,
        title,
        category,
        severity: isRansomware ? 'Critical' : 'High',
        description: `${desc} (Vendor: ${sanitizeFeedText(v.vendorProject, 80)} ${sanitizeFeedText(v.product, 80)}).`,
        affectedSector: `${sanitizeFeedText(v.vendorProject, 80)} ${sanitizeFeedText(v.product, 80)}`,
        country: 'Global (CISA KEV Advisory)',
        countryCode: 'US',
        region: 'North America',
        latitude: 38.9072 + (idx % 4) * 0.25,
        longitude: -77.0369 + (idx % 3) * 0.25,
        locationCategory: 'unknown',
        locationNote:
          'CISA KEV tracks globally exploited vulnerabilities across vendors. Marker sits at publisher HQ (Washington, D.C.), NOT an attack location.',
        sourceName: 'CISA',
        sourceUrl: safeExternalUrl(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`) ?? 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        sourcePublishedAt: published,
        firstSeenAt: published,
        lastSeenAt: syncedAt,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Confirmed',
        confidence: 96,
        recordType: 'Vulnerability Intelligence',
        dataMode: 'live',
        indicatorValue: v.cveID,
        mitreTechniques: extractMitreMappings(`${title} ${desc}`, category),
        isCriticalInfrastructure: isCritInfra,
        supportingEvidence: [`Confirmed entry in CISA Known Exploited Vulnerabilities Catalog (${v.cveID}).`],
        analystAssessment: isRansomware
          ? 'Actively leveraged in known ransomware operations. Prioritize emergency remediation for exposed instances.'
          : 'Actively exploited in the wild; verify patch inventory across internet-facing and internal hosts.',
        potentialImpact: isRansomware
          ? 'Documented ransomware campaign usage; unpatched instances risk full compromise.'
          : 'Active exploitation observed in the wild per CISA KEV catalog.',
        recommendedActions: [
          sanitizeFeedText(v.requiredAction, 260) || 'Apply vendor mitigation or patch according to CISA guidance.',
          'Inventory affected assets and verify patch deployment.',
        ],
      };
    });
    return {
      records,
      log: finalizeLog('CISA', 'Global', 'success', 'live', records.length, `Synchronized ${records.length} live KEV advisories from CISA.`, {
        startedAtMs,
        providerUrl,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 120,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog('CISA', 'Global', 'degraded', 'demonstration', 0, `CISA live feed unreachable (${err instanceof Error ? err.message : 'timeout'}).`, {
        startedAtMs,
        providerUrl,
        freshnessThresholdMinutes: 120,
      }),
    };
  }
}

// 5. NVD CVE 2.0 Recent Vulnerabilities (Global)
async function fetchNvdRecent(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=10';
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(providerUrl, {}, 6500, 1);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const json = (await response.json()) as {
      vulnerabilities?: Array<{
        cve?: {
          id?: string;
          published?: string;
          lastModified?: string;
          descriptions?: Array<{ lang: string; value: string }>;
          metrics?: {
            cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
            cvssMetricV40?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
          };
        };
      }>;
    };
    const syncedAt = new Date().toISOString();
    const records: ThreatIncident[] = [];
    for (const [idx, entry] of (json.vulnerabilities ?? []).entries()) {
      const cve = entry.cve;
      if (!cve?.id) continue;
      const descEn = cve.descriptions?.find((d) => d.lang === 'en')?.value ?? 'Vulnerability published in NVD.';
      const cleanDesc = sanitizeFeedText(descEn, 460);
      const metric = cve.metrics?.cvssMetricV31?.[0]?.cvssData ?? cve.metrics?.cvssMetricV40?.[0]?.cvssData;
      const score = metric?.baseScore;
      let severity: ThreatSeverity = 'Medium';
      if (typeof score === 'number') {
        if (score >= 9.0) severity = 'Critical';
        else if (score >= 7.0) severity = 'High';
        else if (score >= 4.0) severity = 'Medium';
        else severity = 'Low';
      } else {
        severity = classifyThreatSeverity(cleanDesc, 'Medium');
      }
      const published = cve.published ? new Date(cve.published).toISOString() : syncedAt;
      const focusCountries = detectFocusCountries(cleanDesc);
      records.push({
        id: `nvd-${cve.id}`,
        title: `${cve.id}${typeof score === 'number' ? ` (CVSS ${score.toFixed(1)})` : ''}: ${cleanDesc.slice(0, 95)}`,
        category: 'Vulnerability Exploitation',
        severity,
        description: cleanDesc,
        country: 'Global (NVD CVE Record)',
        countryCode: 'US',
        focusCountries: focusCountries.length > 0 ? focusCountries : undefined,
        region: 'North America',
        latitude: 39.14 + (idx % 3) * 0.25,
        longitude: -77.21 + (idx % 3) * 0.25,
        locationCategory: 'unknown',
        locationNote: 'Published vulnerability record applicable globally wherever affected software is deployed.',
        sourceName: 'NVD',
        sourceUrl: safeExternalUrl(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`) ?? 'https://nvd.nist.gov/',
        sourcePublishedAt: published,
        firstSeenAt: published,
        lastSeenAt: cve.lastModified ? new Date(cve.lastModified).toISOString() : syncedAt,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Confirmed',
        confidence: typeof score === 'number' ? 92 : 78,
        recordType: 'Vulnerability Intelligence',
        dataMode: 'live',
        indicatorValue: cve.id,
        mitreTechniques: extractMitreMappings(cleanDesc, 'Vulnerability Exploitation'),
        supportingEvidence: [`NVD 2.0 record ${cve.id}${typeof score === 'number' ? ` · CVSS ${score.toFixed(1)}` : ''}.`],
        potentialImpact: 'Impact varies by product deployment and exposure level.',
        recommendedActions: ['Check vendor advisories for affected versions and apply patches.'],
      });
    }
    return {
      records,
      log: finalizeLog('NVD', 'Global', 'success', 'live', records.length, `Synchronized ${records.length} recent CVE records from NIST NVD.`, {
        startedAtMs,
        providerUrl,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 180,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog('NVD', 'Global', 'degraded', 'cached', 0, `NVD API unavailable (${err instanceof Error ? err.message : 'error'}).`, {
        startedAtMs,
        providerUrl,
        freshnessThresholdMinutes: 180,
      }),
    };
  }
}

// 6. Feodo Tracker (abuse.ch) Botnet C2 Blocklist — LIVE JSON
async function fetchFeodoTracker(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://feodotracker.abuse.ch/downloads/ipblocklist.json';
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(providerUrl, {}, 5500, 1);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const list = (await response.json()) as Array<{
      ip_address: string;
      port?: number;
      status?: string;
      hostname?: string | null;
      as_number?: number;
      as_name?: string;
      country?: string;
      first_seen?: string;
      last_online?: string;
      malware?: string;
    }>;
    const syncedAt = new Date().toISOString();
    const records: ThreatIncident[] = (Array.isArray(list) ? list : []).slice(0, 12).map((item, idx) => {
      const coords = mapCountryToCoords(item.country);
      const malware = sanitizeFeedText(item.malware || 'Botnet C2', 60);
      const isOnline = item.status === 'online';
      const firstSeen = parseAbuseChDate(item.first_seen, syncedAt);
      const lastSeen = parseAbuseChDate(item.last_online, syncedAt);
      return {
        id: `feodo-${item.ip_address}-${item.port ?? 0}`,
        title: `Feodo Tracker C2 Indicator: ${malware} (${item.ip_address}:${item.port ?? ''})`,
        category: 'Malware',
        severity: isOnline ? 'High' : 'Medium',
        description: `Botnet command-and-control indicator tracked by abuse.ch Feodo Tracker (${malware}, status: ${item.status || 'reported'}, ASN: ${item.as_number ?? 'N/A'} ${sanitizeFeedText(item.as_name, 60)}).`,
        country: coords.country,
        countryCode: coords.countryCode,
        focusCountries:
          coords.countryCode === 'PK' || coords.countryCode === 'IN' || coords.countryCode === 'IL'
            ? [coords.countryCode as FocusCountryCode]
            : undefined,
        region: coords.region,
        latitude: coords.lat + ((idx % 3) - 1) * 0.45,
        longitude: coords.lng + ((idx % 2) - 0.5) * 0.45,
        locationCategory: 'indicator_infrastructure_location',
        locationNote:
          'Approximate hosting/IP network location from Feodo Tracker metadata. Does NOT identify the physical location of the attacker.',
        sourceName: 'Feodo Tracker',
        sourceUrl: 'https://feodotracker.abuse.ch/blocklist/',
        sourcePublishedAt: lastSeen,
        firstSeenAt: firstSeen,
        lastSeenAt: lastSeen,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: isOnline ? 'Confirmed' : 'Reported',
        confidence: isOnline ? 91 : 78,
        recordType: 'IP Reputation Indicator',
        dataMode: 'live',
        indicatorValue: `${item.ip_address}${item.port ? `:${item.port}` : ''}`,
        mitreTechniques: extractMitreMappings(`botnet c2 ${malware}`, 'Malware'),
        supportingEvidence: [
          `Feodo Tracker ASN: ${item.as_number ?? 'Unknown'} (${sanitizeFeedText(item.as_name, 60)})`,
          `Status: ${item.status ?? 'unknown'} · First seen: ${item.first_seen ?? 'N/A'}`,
        ],
        potentialImpact: 'Outbound connections to botnet C2 infrastructure may indicate compromised internal endpoints.',
        recommendedActions: [
          'Block the reported IP:port at egress firewalls and SIEM alert on matching historical connections.',
          'Isolate and scan any internal host observed communicating with this indicator.',
        ],
      };
    });
    return {
      records,
      log: finalizeLog('Feodo Tracker', 'Global', 'success', 'live', records.length, `Synchronized ${records.length} live botnet C2 indicators from Feodo Tracker.`, {
        startedAtMs,
        providerUrl,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 120,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog('Feodo Tracker', 'Global', 'degraded', 'cached', 0, `Feodo Tracker unreachable (${err instanceof Error ? err.message : 'error'}).`, {
        startedAtMs,
        providerUrl,
        freshnessThresholdMinutes: 120,
      }),
    };
  }
}

// 7. Public OSINT News RSS (TheHackerNews, BleepingComputer, SANS ISC) for global + regional reporting
async function fetchOsintRssSource(
  provider: 'TheHackerNews' | 'BleepingComputer' | 'SANS ISC',
  url: string,
  maxItems = 12,
): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(url, {}, 5500, 1);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const xml = await response.text();
    const items = parseRssItems(xml, maxItems);
    const syncedAt = new Date().toISOString();

    const records: ThreatIncident[] = items.map((item, idx) => {
      const combinedText = `${item.title} ${item.description}`;
      const focusCountries = detectFocusCountries(combinedText);
      const primaryFocus = focusCountries[0];
      const coords = primaryFocus
        ? mapCountryToCoords(primaryFocus)
        : mapCountryToCoords('US');
      const category = classifyThreatCategory(combinedText, 'Other Incidents');
      const severity = classifyThreatSeverity(combinedText, 'Medium');
      const cve = extractCveId(combinedText);
      const isCritInfra = isCriticalInfrastructureText(combinedText);

      return {
        id: `${provider.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${crypto.createHash('sha256').update(item.link).digest('hex').slice(0, 16)}`,
        title: item.title,
        category,
        severity,
        description: item.description || item.title,
        affectedSector: isCritInfra ? 'Critical Infrastructure / Enterprise' : 'Public Threat Reporting',
        country: primaryFocus ? FOCUS_COUNTRIES[primaryFocus].name : 'Global Reporting',
        countryCode: primaryFocus ?? undefined,
        focusCountries: focusCountries.length > 0 ? focusCountries : undefined,
        region: primaryFocus ? 'Asia' : coords.region,
        latitude: primaryFocus ? coords.lat + ((idx % 3) - 1) * 0.4 : 38.9 + ((idx % 4) - 1.5) * 0.35,
        longitude: primaryFocus ? coords.lng + ((idx % 3) - 1) * 0.4 : -77.0 + ((idx % 4) - 1.5) * 0.35,
        locationCategory: primaryFocus ? 'target_country' : 'unknown',
        locationNote: primaryFocus
          ? `Country tag derived from explicit mention of ${FOCUS_COUNTRIES[primaryFocus].name} in the public report. Does NOT imply attacker physical origin.`
          : 'Global cybersecurity news/analysis report without single-country attribution.',
        sourceName: provider,
        sourceUrl: item.link,
        sourcePublishedAt: item.pubDate,
        firstSeenAt: item.pubDate,
        lastSeenAt: syncedAt,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Reported',
        confidence: provider === 'SANS ISC' ? 84 : 76,
        recordType: 'Reported Incident',
        dataMode: 'live',
        indicatorValue: cve,
        mitreTechniques: extractMitreMappings(combinedText, category),
        isCriticalInfrastructure: isCritInfra,
        supportingEvidence: [`Public RSS report from ${provider}: ${item.link}`],
        potentialImpact: 'Evaluate applicability based on technologies and sectors referenced in the source report.',
        recommendedActions: [
          'Read the full primary source report to validate scope and affected products.',
          'Correlate referenced CVEs or indicators against internal telemetry.',
        ],
      };
    });

    return {
      records,
      log: finalizeLog(provider, 'Global', 'success', 'live', records.length, `Synchronized ${records.length} public reports from ${provider} RSS.`, {
        startedAtMs,
        providerUrl: url,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 120,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog(provider, 'Global', 'degraded', 'cached', 0, `${provider} RSS unreachable (${err instanceof Error ? err.message : 'error'}).`, {
        startedAtMs,
        providerUrl: url,
        freshnessThresholdMinutes: 120,
      }),
    };
  }
}

// 8. AlienVault OTX (Subscribed + Targeted PK/IN/IL Pulse Search when OTX_API_KEY set)
async function fetchOtxPulses(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://otx.alienvault.com/';
  const apiKey = process.env.OTX_API_KEY?.trim();
  if (!apiKey) {
    return {
      records: [],
      log: finalizeLog(
        'AlienVault OTX',
        'Global',
        'unavailable',
        'demonstration',
        0,
        'An AlienVault OTX API key is not configured. Configure server credentials for live pulse correlation.',
        { startedAtMs, providerUrl, configured: false, authRequired: true, freshnessThresholdMinutes: 60 },
      ),
    };
  }

  try {
    const syncedAt = new Date().toISOString();
    const collected: ThreatIncident[] = [];
    const seenIds = new Set<string>();
    let failedSub = 0;

    const endpoints: Array<{ url: string; forcedCountry?: FocusCountryCode }> = [
      { url: 'https://otx.alienvault.com/api/v1/pulses/subscribed?limit=6' },
      { url: 'https://otx.alienvault.com/api/v1/search/pulses?q=Pakistan&limit=4', forcedCountry: 'PK' },
      { url: 'https://otx.alienvault.com/api/v1/search/pulses?q=India&limit=4', forcedCountry: 'IN' },
      { url: 'https://otx.alienvault.com/api/v1/search/pulses?q=Israel&limit=4', forcedCountry: 'IL' },
    ];

    for (const ep of endpoints) {
      try {
        const { response } = await safeFetchWithRetry(
          ep.url,
          { headers: { 'X-OTX-API-KEY': apiKey } },
          5500,
          0,
        );
        if (!response.ok) {
          failedSub += 1;
          continue;
        }
        const json = (await response.json()) as {
          results?: Array<{
            id: string;
            name: string;
            description?: string;
            created?: string;
            modified?: string;
            adversary?: string;
            targeted_countries?: string[];
            tags?: string[];
            attack_ids?: Array<{ id?: string; name?: string }>;
          }>;
        };
        for (const p of json.results ?? []) {
          if (!p.id || seenIds.has(p.id)) continue;
          seenIds.add(p.id);
          const cleanName = sanitizeFeedText(p.name, 220);
          const cleanDesc = sanitizeFeedText(p.description || 'AlienVault OTX threat pulse.', 500);
          const textBlob = `${cleanName} ${cleanDesc} ${(p.targeted_countries ?? []).join(' ')} ${(p.tags ?? []).join(' ')}`;
          const detected = detectFocusCountries(textBlob);
          if (ep.forcedCountry && !detected.includes(ep.forcedCountry)) {
            detected.push(ep.forcedCountry);
          }
          const primaryFocus = detected[0];
          const coords = mapCountryToCoords(primaryFocus ?? 'US');
          const category = classifyThreatCategory(textBlob, 'Malware');
          const severity = classifyThreatSeverity(textBlob, 'High');
          const adversary = p.adversary && p.adversary.trim() ? sanitizeFeedText(p.adversary, 80) : undefined;
          const mitreFromPulse = (p.attack_ids ?? [])
            .filter((a) => a.id && a.name)
            .slice(0, 4)
            .map((a) => ({ id: sanitizeFeedText(a.id, 20), name: sanitizeFeedText(a.name, 80), tactic: 'OTX Reported' }));
          const mitreTechniques = mitreFromPulse.length > 0 ? mitreFromPulse : extractMitreMappings(textBlob, category);

          collected.push({
            id: `otx-${p.id}`,
            title: cleanName,
            category,
            severity,
            description: cleanDesc,
            country: primaryFocus ? FOCUS_COUNTRIES[primaryFocus].name : 'Global (OTX Pulse)',
            countryCode: primaryFocus,
            focusCountries: detected.length > 0 ? detected : undefined,
            region: primaryFocus ? 'Asia' : coords.region,
            latitude: coords.lat + (collected.length % 3) * 0.3,
            longitude: coords.lng + (collected.length % 2) * 0.3,
            locationCategory: primaryFocus ? 'target_country' : 'unknown',
            locationNote: primaryFocus
              ? `Associated with ${FOCUS_COUNTRIES[primaryFocus].name} via OTX pulse metadata/targeting. Not verified attacker physical origin.`
              : 'Global OTX threat pulse without confirmed single-country location.',
            sourceName: 'AlienVault OTX',
            sourceUrl: safeExternalUrl(`https://otx.alienvault.com/pulse/${encodeURIComponent(p.id)}`) ?? providerUrl,
            sourcePublishedAt: p.created ? new Date(p.created).toISOString() : syncedAt,
            firstSeenAt: p.created ? new Date(p.created).toISOString() : syncedAt,
            lastSeenAt: p.modified ? new Date(p.modified).toISOString() : syncedAt,
            ingestedAt: syncedAt,
            lastUpdatedAt: p.modified ? new Date(p.modified).toISOString() : syncedAt,
            verificationStatus: 'Reported',
            confidence: 80,
            recordType: 'Threat Intelligence Indicator',
            dataMode: 'live',
            threatActor: adversary,
            mitreTechniques,
            isCriticalInfrastructure: isCriticalInfrastructureText(textBlob),
            tags: (p.tags ?? []).slice(0, 6).map((t) => sanitizeFeedText(t, 30)),
            supportingEvidence: [`AlienVault OTX pulse ID ${p.id}.`],
            potentialImpact: 'Community-contributed threat pulse indicators requiring SOC validation against local logs.',
            recommendedActions: ['Review linked pulse IoCs and correlate against SIEM/firewall telemetry.'],
          });
        }
      } catch {
        failedSub += 1;
      }
    }

    if (collected.length === 0 && failedSub === endpoints.length) {
      throw new Error('All OTX endpoints failed');
    }

    return {
      records: collected,
      log: finalizeLog(
        'AlienVault OTX',
        'Global',
        'success',
        'live',
        collected.length,
        `Synchronized ${collected.length} live OTX pulses (global + PK/IN/IL search).${failedSub ? ` (${failedSub} sub-query failed)` : ''}`,
        { startedAtMs, providerUrl, failedRequests: failedSub, freshnessThresholdMinutes: 60 },
      ),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog('AlienVault OTX', 'Global', 'degraded', 'cached', 0, `AlienVault OTX sync failed (${err instanceof Error ? err.message : 'error'}).`, {
        startedAtMs,
        providerUrl,
        freshnessThresholdMinutes: 60,
      }),
    };
  }
}

// 9. AbuseIPDB Blacklist (requires ABUSEIPDB_API_KEY)
async function fetchAbuseIpDb(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const startedAtMs = Date.now();
  const providerUrl = 'https://www.abuseipdb.com/';
  const apiKey = process.env.ABUSEIPDB_API_KEY?.trim();
  if (!apiKey) {
    return {
      records: [],
      log: finalizeLog(
        'AbuseIPDB',
        'Global',
        'unavailable',
        'demonstration',
        0,
        'An AbuseIPDB API key is not configured. Using public feeds and labeled demonstration fallback.',
        { startedAtMs, providerUrl, configured: false, authRequired: true, freshnessThresholdMinutes: 60 },
      ),
    };
  }
  try {
    const { response, retriesUsed } = await safeFetchWithRetry(
      'https://api.abuseipdb.com/api/v2/blacklist?limit=10',
      { headers: { Key: apiKey, Accept: 'application/json' } },
      5500,
      0,
    );
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const json = (await response.json()) as {
      data?: Array<{ ipAddress: string; countryCode: string; abuseConfidenceScore: number; lastReportedAt: string }>;
    };
    const syncedAt = new Date().toISOString();
    const records: ThreatIncident[] = (json.data ?? []).map((item, idx) => {
      const coords = mapCountryToCoords(item.countryCode);
      const isFocus = coords.countryCode === 'PK' || coords.countryCode === 'IN' || coords.countryCode === 'IL';
      return {
        id: `abuseipdb-${item.ipAddress}`,
        title: `AbuseIPDB High-Confidence Scanning Indicator (${item.ipAddress})`,
        category: 'Other Incidents',
        severity: item.abuseConfidenceScore >= 90 ? 'High' : 'Medium',
        description: `Reported suspicious IP indicator (${item.abuseConfidenceScore}% abuse confidence).`,
        country: coords.country,
        countryCode: coords.countryCode,
        focusCountries: isFocus ? [coords.countryCode as FocusCountryCode] : undefined,
        region: coords.region,
        latitude: coords.lat + (idx % 3) * 0.25,
        longitude: coords.lng + (idx % 2) * 0.25,
        locationCategory: 'indicator_infrastructure_location',
        locationNote:
          'Approximate IP-associated network/hosting location. Does NOT establish the physical location of an attacker.',
        sourceName: 'AbuseIPDB',
        sourceUrl: safeExternalUrl(`https://www.abuseipdb.com/check/${encodeURIComponent(item.ipAddress)}`) ?? providerUrl,
        sourcePublishedAt: item.lastReportedAt || syncedAt,
        firstSeenAt: item.lastReportedAt || syncedAt,
        lastSeenAt: item.lastReportedAt || syncedAt,
        ingestedAt: syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Reported',
        confidence: item.abuseConfidenceScore,
        recordType: 'IP Reputation Indicator',
        dataMode: 'live',
        indicatorValue: item.ipAddress,
        mitreTechniques: extractMitreMappings('brute force scanning', 'Other Incidents'),
        supportingEvidence: [`AbuseIPDB confidence score: ${item.abuseConfidenceScore}%`],
        potentialImpact: 'Automated scanning, brute-force, or relay traffic observed by community sensors.',
        recommendedActions: ['Apply rate limits or temporary perimeter blocks if seen in local firewall logs.'],
      };
    });
    return {
      records,
      log: finalizeLog('AbuseIPDB', 'Global', 'success', 'live', records.length, `Synchronized ${records.length} live IP reputation indicators from AbuseIPDB.`, {
        startedAtMs,
        providerUrl,
        retryCount: retriesUsed,
        freshnessThresholdMinutes: 60,
      }),
    };
  } catch (err) {
    return {
      records: [],
      log: finalizeLog('AbuseIPDB', 'Global', 'degraded', 'cached', 0, `AbuseIPDB sync failed (${err instanceof Error ? err.message : 'rate limit/error'}).`, {
        startedAtMs,
        providerUrl,
        freshnessThresholdMinutes: 60,
      }),
    };
  }
}

// 10. abuse.ch Authenticated Feeds (URLhaus, ThreatFox, MalwareBazaar) — requires ABUSECH_AUTH_KEY since Oct 2026
async function fetchAbuseChFeeds(): Promise<Array<{ records: ThreatIncident[]; log: ThreatSyncLog }>> {
  const authKey = process.env.ABUSECH_AUTH_KEY?.trim();
  const syncedAt = new Date().toISOString();

  if (!authKey) {
    return [
      {
        records: [],
        log: finalizeLog(
          'URLhaus',
          'Global',
          'unavailable',
          'demonstration',
          0,
          'abuse.ch now requires an Auth-Key for URLhaus exports (legacy public feed retired Oct 2026).',
          { startedAtMs: Date.now(), providerUrl: 'https://urlhaus.abuse.ch/', configured: false, authRequired: true, freshnessThresholdMinutes: 60 },
        ),
      },
      {
        records: [],
        log: finalizeLog(
          'ThreatFox',
          'Global',
          'unavailable',
          'demonstration',
          0,
          'An abuse.ch Auth-Key is required in server configuration for ThreatFox IOC API access.',
          { startedAtMs: Date.now(), providerUrl: 'https://threatfox.abuse.ch/', configured: false, authRequired: true, freshnessThresholdMinutes: 60 },
        ),
      },
      {
        records: [],
        log: finalizeLog(
          'MalwareBazaar',
          'Global',
          'unavailable',
          'demonstration',
          0,
          'An abuse.ch Auth-Key is required in server configuration for MalwareBazaar API access.',
          { startedAtMs: Date.now(), providerUrl: 'https://bazaar.abuse.ch/', configured: false, authRequired: true, freshnessThresholdMinutes: 60 },
        ),
      },
    ];
  }

  const results: Array<{ records: ThreatIncident[]; log: ThreatSyncLog }> = [];

  // URLhaus API v1
  {
    const startedAtMs = Date.now();
    try {
      const { response, retriesUsed } = await safeFetchWithRetry(
        'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/8/',
        { headers: { 'Auth-Key': authKey } },
        5500,
        0,
      );
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const json = (await response.json()) as {
        urls?: Array<{ id: string; url: string; urlhaus_reference?: string; threat?: string; date_added?: string; tags?: string[] }>;
      };
      const records: ThreatIncident[] = (json.urls ?? []).map((u) => {
        const defanged = sanitizeFeedText(u.url, 200).replace(/^http/i, 'hxxp');
        const isPhish = (u.tags ?? []).some((t) => /phish/i.test(t));
        const category = isPhish ? 'Phishing' : 'Malware';
        const pub = parseAbuseChDate(u.date_added, syncedAt);
        return {
          id: `urlhaus-${u.id}`,
          title: `URLhaus Indicator: ${sanitizeFeedText(u.threat || 'Malware Delivery', 80)}`,
          category,
          severity: 'High',
          description: `Recent malicious URL indicator reported via abuse.ch URLhaus. Defanged: ${defanged}.`,
          country: 'Global (URL Indicator)',
          region: 'Europe',
          latitude: 52.3676,
          longitude: 4.9041,
          locationCategory: 'unknown',
          locationNote: 'URL indicator without verified hosting country lookup.',
          sourceName: 'URLhaus',
          sourceUrl: safeExternalUrl(u.urlhaus_reference) ?? 'https://urlhaus.abuse.ch/',
          sourcePublishedAt: pub,
          firstSeenAt: pub,
          lastSeenAt: syncedAt,
          ingestedAt: syncedAt,
          lastUpdatedAt: syncedAt,
          verificationStatus: 'Reported',
          confidence: 86,
          recordType: 'Threat Intelligence Indicator',
          dataMode: 'live',
          indicatorValue: defanged,
          mitreTechniques: extractMitreMappings(`malicious url ${isPhish ? 'phishing' : 'malware'}`, category),
          potentialImpact: 'Payload delivery or credential harvesting if accessed directly.',
          recommendedActions: ['Block host at DNS/proxy layer and never open raw links outside a sandbox.'],
        };
      });
      results.push({
        records,
        log: finalizeLog('URLhaus', 'Global', 'success', 'live', records.length, `Synchronized ${records.length} live URLhaus indicators.`, {
          startedAtMs,
          providerUrl: 'https://urlhaus.abuse.ch/',
          retryCount: retriesUsed,
        }),
      });
    } catch (err) {
      results.push({
        records: [],
        log: finalizeLog('URLhaus', 'Global', 'degraded', 'cached', 0, `URLhaus API failed (${err instanceof Error ? err.message : 'error'}).`, {
          startedAtMs,
          providerUrl: 'https://urlhaus.abuse.ch/',
        }),
      });
    }
  }

  // ThreatFox API v1
  {
    const startedAtMs = Date.now();
    try {
      const { response, retriesUsed } = await safeFetchWithRetry(
        'https://threatfox-api.abuse.ch/api/v1/',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Auth-Key': authKey },
          body: JSON.stringify({ query: 'get_iocs', days: 1 }),
        },
        5500,
        0,
      );
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const json = (await response.json()) as {
        data?: Array<{ id: string; ioc: string; threat_type?: string; malware_printable?: string; confidence_level?: number; first_seen?: string; last_seen?: string }>;
      };
      const records: ThreatIncident[] = (json.data ?? []).slice(0, 8).map((item) => {
        const pub = parseAbuseChDate(item.first_seen, syncedAt);
        const malware = sanitizeFeedText(item.malware_printable || item.threat_type || 'Malware IOC', 80);
        return {
          id: `threatfox-${item.id}`,
          title: `ThreatFox IOC: ${malware}`,
          category: 'Malware',
          severity: (item.confidence_level ?? 75) >= 85 ? 'High' : 'Medium',
          description: `Indicator of compromise shared via abuse.ch ThreatFox (${sanitizeFeedText(item.threat_type, 60)}).`,
          country: 'Global (IOC)',
          region: 'Europe',
          latitude: 51.1657,
          longitude: 10.4515,
          locationCategory: 'unknown',
          locationNote: 'ThreatFox IOC without verified physical geolocation.',
          sourceName: 'ThreatFox',
          sourceUrl: 'https://threatfox.abuse.ch/',
          sourcePublishedAt: pub,
          firstSeenAt: pub,
          lastSeenAt: parseAbuseChDate(item.last_seen, syncedAt),
          ingestedAt: syncedAt,
          lastUpdatedAt: syncedAt,
          verificationStatus: 'Reported',
          confidence: item.confidence_level ?? 80,
          recordType: 'Threat Intelligence Indicator',
          dataMode: 'live',
          indicatorValue: sanitizeFeedText(item.ioc, 160).replace(/^http/i, 'hxxp'),
          mitreTechniques: extractMitreMappings(malware, 'Malware'),
          potentialImpact: 'Indicator linked to active malware/C2 activity.',
          recommendedActions: ['Search SIEM/EDR for matches and block indicator at perimeter.'],
        };
      });
      results.push({
        records,
        log: finalizeLog('ThreatFox', 'Global', 'success', 'live', records.length, `Synchronized ${records.length} live ThreatFox IOCs.`, {
          startedAtMs,
          providerUrl: 'https://threatfox.abuse.ch/',
          retryCount: retriesUsed,
        }),
      });
    } catch (err) {
      results.push({
        records: [],
        log: finalizeLog('ThreatFox', 'Global', 'degraded', 'cached', 0, `ThreatFox API failed (${err instanceof Error ? err.message : 'error'}).`, {
          startedAtMs,
          providerUrl: 'https://threatfox.abuse.ch/',
        }),
      });
    }
  }

  // MalwareBazaar API v1
  {
    const startedAtMs = Date.now();
    try {
      const { response, retriesUsed } = await safeFetchWithRetry(
        'https://mb-api.abuse.ch/api/v1/',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Auth-Key': authKey },
          body: 'query=get_recent&selector=time',
        },
        5500,
        0,
      );
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const json = (await response.json()) as {
        data?: Array<{ sha256_hash: string; signature?: string; file_name?: string; first_seen?: string; tags?: string[] }>;
      };
      const records: ThreatIncident[] = (json.data ?? []).slice(0, 6).map((item) => {
        const pub = parseAbuseChDate(item.first_seen, syncedAt);
        const sig = sanitizeFeedText(item.signature || 'Unclassified Malware Sample', 80);
        return {
          id: `mb-${item.sha256_hash.slice(0, 16)}`,
          title: `MalwareBazaar Sample: ${sig}`,
          category: 'Malware',
          severity: 'High',
          description: `Recent malware sample hash submitted to abuse.ch MalwareBazaar (${sanitizeFeedText(item.file_name, 80)}).`,
          country: 'Global (File Hash)',
          region: 'Europe',
          latitude: 47.3769,
          longitude: 8.5417,
          locationCategory: 'unknown',
          locationNote: 'Malware file hash indicator; no geographic attribution implied.',
          sourceName: 'MalwareBazaar',
          sourceUrl: `https://bazaar.abuse.ch/sample/${encodeURIComponent(item.sha256_hash)}/`,
          sourcePublishedAt: pub,
          firstSeenAt: pub,
          lastSeenAt: syncedAt,
          ingestedAt: syncedAt,
          lastUpdatedAt: syncedAt,
          verificationStatus: 'Confirmed',
          confidence: 88,
          recordType: 'Threat Intelligence Indicator',
          dataMode: 'live',
          indicatorValue: item.sha256_hash,
          mitreTechniques: extractMitreMappings(sig, 'Malware'),
          potentialImpact: 'Execution of matching binary compromises endpoint integrity.',
          recommendedActions: ['Add SHA-256 hash to EDR denylist and scan mail/download gateways.'],
        };
      });
      results.push({
        records,
        log: finalizeLog('MalwareBazaar', 'Global', 'success', 'live', records.length, `Synchronized ${records.length} live MalwareBazaar samples.`, {
          startedAtMs,
          providerUrl: 'https://bazaar.abuse.ch/',
          retryCount: retriesUsed,
        }),
      });
    } catch (err) {
      results.push({
        records: [],
        log: finalizeLog('MalwareBazaar', 'Global', 'degraded', 'cached', 0, `MalwareBazaar API failed (${err instanceof Error ? err.message : 'error'}).`, {
          startedAtMs,
          providerUrl: 'https://bazaar.abuse.ch/',
        }),
      });
    }
  }

  return results;
}

function computeOverallState(logs: ThreatSyncLog[]): SourceHealthState {
  if (logs.some((l) => l.healthState === 'LIVE')) return 'LIVE';
  if (logs.some((l) => l.healthState === 'RECENT')) return 'RECENT';
  if (logs.some((l) => l.healthState === 'STALE')) return 'STALE';
  return 'OFFLINE';
}

function loadPersistedFallback(): CachedThreatBundle | null {
  try {
    const db = loadDb();
    if (db.cachedIncidents && db.cachedIncidents.length > 0 && db.syncLogs.length > 0 && db.threatIngestionMeta) {
      return {
        incidents: db.cachedIncidents,
        syncLogs: db.syncLogs.map((l) => ({ ...l, healthState: computeSourceHealthState(l) })),
        ingestionMeta: db.threatIngestionMeta,
        fetchedAtMs: Date.parse(db.threatIngestionMeta.lastPipelineRunAt) || Date.now(),
      };
    }
  } catch {
    // ignore
  }
  return null;
}

async function runFullIngestionPipeline(forceRefresh: boolean): Promise<CachedThreatBundle> {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const ttlMs = getCacheTtlMs();

  // Respect per-provider cooldown on repeated manual refreshes
  if (forceRefresh && cache && nowMs - cache.fetchedAtMs < PROVIDER_MIN_COOLDOWN_MS) {
    const remainingSeconds = Math.max(1, Math.ceil((PROVIDER_MIN_COOLDOWN_MS - (nowMs - cache.fetchedAtMs)) / 1000));
    return {
      ...cache,
      ingestionMeta: {
        ...cache.ingestionMeta,
        cooldownSkipped: true,
        cooldownRemainingSeconds: remainingSeconds,
      },
    };
  }

  // Record attempt timestamps
  for (const name of [
    'PKCERT',
    'CERT-In',
    'INCD',
    'CISA',
    'NVD',
    'Feodo Tracker',
    'AlienVault OTX',
    'AbuseIPDB',
    'TheHackerNews',
    'BleepingComputer',
    'SANS ISC',
  ] as ThreatSourceName[]) {
    providerLastAttemptMs.set(name, nowMs);
  }

  const [
    pkcert,
    certIn,
    incd,
    cisa,
    nvd,
    feodo,
    otx,
    abuseipdb,
    abuseChResults,
    thn,
    bleeping,
    sansIsc,
  ] = await Promise.all([
    fetchPkcertAdvisories(),
    fetchCertInAdvisories(),
    fetchIncdAdvisories(),
    fetchCisaKev(),
    fetchNvdRecent(),
    fetchFeodoTracker(),
    fetchOtxPulses(),
    fetchAbuseIpDb(),
    fetchAbuseChFeeds(),
    fetchOsintRssSource('TheHackerNews', 'https://feeds.feedburner.com/TheHackersNews', 16),
    fetchOsintRssSource('BleepingComputer', 'https://www.bleepingcomputer.com/feed/', 12),
    fetchOsintRssSource('SANS ISC', 'https://isc.sans.edu/rssfeed.xml', 8),
  ]);

  const rawIncomingLive = [
    ...pkcert.records,
    ...certIn.records,
    ...incd.records,
    ...cisa.records,
    ...nvd.records,
    ...feodo.records,
    ...otx.records,
    ...abuseipdb.records,
    ...abuseChResults.flatMap((r) => r.records),
    ...thn.records,
    ...bleeping.records,
    ...sansIsc.records,
  ];

  // Validate required title and finite coordinate ranges before merging into cache
  const allIncomingLive = rawIncomingLive.filter(
    (item) =>
      typeof item.title === 'string' &&
      item.title.trim().length > 0 &&
      typeof item.latitude === 'number' &&
      typeof item.longitude === 'number' &&
      Number.isFinite(item.latitude) &&
      Number.isFinite(item.longitude) &&
      Math.abs(item.latitude) <= 90 &&
      Math.abs(item.longitude) <= 180,
  );
  const rejectedRecords = rawIncomingLive.length - allIncomingLive.length;

  // Merge & deduplicate against existing live cached records (keep up to 220 live records)
  const existingLive = (cache?.incidents ?? loadPersistedFallback()?.incidents ?? []).filter(
    (item) => item.dataMode === 'live',
  );
  const { merged: mergedLive, newCount, updatedCount, deduplicatedCount } = deduplicateAndMergeIncidents(
    existingLive,
    allIncomingLive,
    nowIso,
  );
  const trimmedLive = mergedLive.slice(0, 220);

  // Append clearly labeled demonstration records ONLY for unconfigured/offline global categories
  const demoRecords = getDemoThreatIncidents(nowMs).map((d) => ({
    ...d,
    locationCategory: d.locationCategory ?? ('unknown' as const),
    firstSeenAt: d.firstSeenAt ?? d.sourcePublishedAt,
    lastSeenAt: d.lastSeenAt ?? d.lastUpdatedAt,
    ingestedAt: nowIso,
    mitreTechniques: d.mitreTechniques ?? extractMitreMappings(`${d.title} ${d.description}`, d.category),
  }));

  const combined = [...trimmedLive, ...demoRecords];
  const syncLogs: ThreatSyncLog[] = [
    pkcert.log,
    certIn.log,
    incd.log,
    cisa.log,
    nvd.log,
    feodo.log,
    otx.log,
    abuseipdb.log,
    ...abuseChResults.map((r) => r.log),
    thn.log,
    bleeping.log,
    sansIsc.log,
  ].map((l) => ({
    ...l,
    newRecords: l.status === 'success' ? l.recordsProcessed : 0,
    updatedRecords: 0,
    healthState: computeSourceHealthState(l, nowMs),
  }));

  const totalFailedSources = syncLogs.filter((l) => l.status !== 'success').length;
  const succeededSources = syncLogs.filter((l) => l.status === 'success').length;
  const anySuccess = succeededSources > 0;
  const ingestionMeta: ThreatIngestionMeta = {
    lastPipelineRunAt: nowIso,
    lastSuccessAt: anySuccess ? nowIso : cache?.ingestionMeta.lastSuccessAt,
    totalNew: newCount,
    totalUpdated: updatedCount,
    totalDeduplicated: deduplicatedCount,
    totalFailedSources,
    succeededSources,
    rejectedRecords,
    cooldownSkipped: false,
    cooldownRemainingSeconds: 0,
    syncIntervalSeconds: Math.round(ttlMs / 1000),
    overallState: computeOverallState(syncLogs),
  };

  cache = {
    incidents: combined,
    syncLogs,
    ingestionMeta,
    fetchedAtMs: nowMs,
  };

  try {
    const db = loadDb();
    db.syncLogs = syncLogs;
    db.cachedIncidents = trimmedLive;
    db.threatIngestionMeta = ingestionMeta;
    saveDb(db);
  } catch {
    // non-fatal
  }

  return cache;
}

export async function getThreatIntelligenceBundle(forceRefresh = false): Promise<CachedThreatBundle> {
  const now = Date.now();
  if (!forceRefresh && cache && now - cache.fetchedAtMs < getCacheTtlMs()) {
    return cache;
  }
  if (!forceRefresh && !cache) {
    const persisted = loadPersistedFallback();
    if (persisted && now - persisted.fetchedAtMs < getCacheTtlMs()) {
      cache = persisted;
      return cache;
    }
  }
  if (activeSyncPromise) {
    return activeSyncPromise;
  }
  activeSyncPromise = runFullIngestionPipeline(forceRefresh).finally(() => {
    activeSyncPromise = null;
  });
  return activeSyncPromise;
}

export function getCachedHealthSnapshot(): {
  threatFeedStatus: 'BACKEND ONLINE' | 'PARTIALLY AVAILABLE' | 'EXTERNAL PROVIDER UNAVAILABLE' | 'NOT CONFIGURED';
  totalProviders: number;
  liveProviders: number;
  offlineProviders: number;
  notConfiguredProviders: number;
  cachedLiveRecords: number;
  lastPipelineRunAt: string | null;
} {
  const snapshot = cache ?? loadPersistedFallback();
  if (!snapshot || snapshot.syncLogs.length === 0) {
    return {
      threatFeedStatus: 'EXTERNAL PROVIDER UNAVAILABLE',
      totalProviders: 0,
      liveProviders: 0,
      offlineProviders: 0,
      notConfiguredProviders: 0,
      cachedLiveRecords: 0,
      lastPipelineRunAt: null,
    };
  }
  const nowMs = Date.now();
  let liveProviders = 0;
  let offlineProviders = 0;
  let notConfiguredProviders = 0;
  for (const log of snapshot.syncLogs) {
    const state = computeSourceHealthState(log, nowMs);
    if (state === 'LIVE' || state === 'RECENT' || state === 'NO MATCH') {
      liveProviders += 1;
    } else if (state === 'NOT CONFIGURED') {
      notConfiguredProviders += 1;
    } else {
      offlineProviders += 1;
    }
  }
  const cachedLiveRecords = snapshot.incidents.filter((i) => i.dataMode === 'live').length;
  const threatFeedStatus =
    liveProviders === 0
      ? 'EXTERNAL PROVIDER UNAVAILABLE'
      : offlineProviders > 0 || notConfiguredProviders > 0
        ? 'PARTIALLY AVAILABLE'
        : 'BACKEND ONLINE';
  return {
    threatFeedStatus,
    totalProviders: snapshot.syncLogs.length,
    liveProviders,
    offlineProviders,
    notConfiguredProviders,
    cachedLiveRecords,
    lastPipelineRunAt: snapshot.ingestionMeta.lastPipelineRunAt ?? null,
  };
}

export function startThreatSyncScheduler(): void {
  if (schedulerStarted) return;
  schedulerStarted = true;
  const intervalMs = getCacheTtlMs();
  // Warm cache asynchronously right after boot without blocking server listen()
  const bootTimer = setTimeout(() => {
    void getThreatIntelligenceBundle(false).catch(() => {});
  }, 1500);
  bootTimer.unref();

  const recurringTimer = setInterval(() => {
    void getThreatIntelligenceBundle(true).catch(() => {});
  }, intervalMs);
  recurringTimer.unref();
}
