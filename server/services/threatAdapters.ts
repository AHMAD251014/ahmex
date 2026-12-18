import type { ThreatIncident, ThreatRegion, ThreatSyncLog } from '../../src/types/ahmex.ts';
import { getDemoThreatIncidents } from '../../src/data/demoThreats.ts';
import { loadDb, saveDb } from '../db/store.ts';

interface CachedThreatBundle {
  incidents: ThreatIncident[];
  syncLogs: ThreatSyncLog[];
  fetchedAtMs: number;
}

let cache: CachedThreatBundle | null = null;

function getCacheTtlMs(): number {
  const sec = Number(process.env.THREAT_DATA_CACHE_TTL ?? '900');
  return Number.isFinite(sec) && sec > 30 ? sec * 1000 : 900 * 1000;
}

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs = 4500): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function mapCountryToCoords(countryCodeOrName?: string): {
  country: string;
  region: ThreatRegion;
  lat: number;
  lng: number;
} {
  const key = (countryCodeOrName ?? '').trim().toUpperCase();
  const lookup: Record<string, { country: string; region: ThreatRegion; lat: number; lng: number }> = {
    US: { country: 'United States', region: 'North America', lat: 38.9072, lng: -77.0369 },
    CA: { country: 'Canada', region: 'North America', lat: 45.4215, lng: -75.6972 },
    DE: { country: 'Germany', region: 'Europe', lat: 52.52, lng: 13.405 },
    GB: { country: 'United Kingdom', region: 'Europe', lat: 51.5074, lng: -0.1278 },
    NL: { country: 'Netherlands', region: 'Europe', lat: 52.3676, lng: 4.9041 },
    FR: { country: 'France', region: 'Europe', lat: 48.8566, lng: 2.3522 },
    JP: { country: 'Japan', region: 'Asia', lat: 35.6762, lng: 139.6503 },
    SG: { country: 'Singapore', region: 'Asia', lat: 1.3521, lng: 103.8198 },
    IN: { country: 'India', region: 'Asia', lat: 28.6139, lng: 77.209 },
    AU: { country: 'Australia', region: 'Oceania', lat: -33.8688, lng: 151.2093 },
    BR: { country: 'Brazil', region: 'South America', lat: -23.5505, lng: -46.6333 },
    ZA: { country: 'South Africa', region: 'Africa', lat: -26.2041, lng: 28.0473 },
  };
  return lookup[key] ?? { country: 'United States (Global Advisory)', region: 'North America', lat: 38.9072, lng: -77.0369 };
}

async function fetchCisaKev(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const syncedAt = new Date().toISOString();
  try {
    const res = await fetchWithTimeout(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { headers: { 'User-Agent': 'AHMEX-ThreatIntel/1.0' } },
      5000,
    );
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const json = (await res.json()) as {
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
    const items = (json.vulnerabilities ?? []).slice(0, 12);
    const records: ThreatIncident[] = items.map((v, idx) => {
      const isRansomware = v.knownRansomwareCampaignUse === 'Known';
      const coords = mapCountryToCoords(idx % 3 === 0 ? 'US' : idx % 3 === 1 ? 'DE' : 'GB');
      return {
        id: `cisa-${v.cveID}`,
        title: `${v.cveID}: ${v.vulnerabilityName}`,
        category: isRansomware ? 'Ransomware' : 'Vulnerability Exploitation',
        severity: isRansomware ? 'Critical' : 'High',
        description: `${v.shortDescription} (Vendor: ${v.vendorProject} ${v.product}). Note: KEV entries represent known exploited vulnerabilities tracked by CISA, not localized attacks in a single city.`,
        affectedSector: `${v.vendorProject} ${v.product}`,
        country: coords.country,
        region: coords.region,
        latitude: coords.lat + (idx % 4) * 0.6,
        longitude: coords.lng + (idx % 3) * 0.6,
        sourceName: 'CISA',
        sourceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
        sourcePublishedAt: new Date(v.dateAdded || syncedAt).toISOString(),
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Confirmed',
        confidence: 96,
        recordType: 'Vulnerability Intelligence',
        dataMode: 'live',
        indicatorValue: v.cveID,
        potentialImpact: isRansomware
          ? 'Documented ransomware campaign usage; unpatched internet-facing instances risk full system compromise.'
          : 'Active exploitation observed in the wild per CISA KEV catalog.',
        recommendedActions: [
          v.requiredAction || 'Apply vendor mitigation or patch according to CISA guidance.',
          'Inventory affected assets and verify patch deployment.',
        ],
      };
    });
    return {
      records,
      log: {
        id: `log-cisa-${Date.now()}`,
        provider: 'CISA',
        status: 'success',
        dataMode: 'live',
        recordsProcessed: records.length,
        message: `Synchronized ${records.length} live KEV advisories from CISA.`,
        syncedAt,
        configured: true,
      },
    };
  } catch (err) {
    return {
      records: [],
      log: {
        id: `log-cisa-${Date.now()}`,
        provider: 'CISA',
        status: 'degraded',
        dataMode: 'demonstration',
        recordsProcessed: 0,
        message: `CISA live feed unreachable (${err instanceof Error ? err.message : 'network timeout'}). Showing labeled demonstration advisories.`,
        syncedAt,
        configured: true,
      },
    };
  }
}

async function fetchUrlhausRecent(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const syncedAt = new Date().toISOString();
  try {
    const res = await fetchWithTimeout(
      'https://urlhaus.abuse.ch/downloads/json_recent/',
      { headers: { 'User-Agent': 'AHMEX-ThreatIntel/1.0' } },
      5500,
    );
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const rawMap = (await res.json()) as Record<
      string,
      Array<{
        url: string;
        dateadded: string;
        threat: string;
        tags?: string[] | null;
        urlhaus_link?: string;
      }>
    >;
    const items = Object.entries(rawMap).slice(0, 8);
    const countryCodes = ['NL', 'DE', 'US', 'SG', 'JP', 'FR', 'BR', 'AU'];
    const records: ThreatIncident[] = items.map(([id, arr], idx) => {
      const entry = arr[0];
      const coords = mapCountryToCoords(countryCodes[idx % countryCodes.length]);
      const defanged = (entry?.url ?? '').replace(/^http/i, 'hxxp');
      let host = 'reported-host';
      try {
        host = new URL(entry?.url ?? 'https://example.invalid').hostname;
      } catch {
        // ignore
      }
      const isPhishing =
        (entry?.tags ?? []).some((t) => /phish/i.test(t)) || /phish/i.test(entry?.threat ?? '');
      return {
        id: `urlhaus-${id}`,
        title: `URLhaus Indicator: ${entry?.threat || 'Malware Distribution'} (${host})`,
        category: isPhishing ? 'Phishing' : 'Malware',
        severity: 'High',
        description: `Publicly submitted malicious URL indicator observed by abuse.ch URLhaus. Defanged indicator: ${defanged}.`,
        affectedSector: 'Web & Endpoint Security',
        country: coords.country,
        region: coords.region,
        latitude: coords.lat + ((idx % 3) - 1) * 1.1,
        longitude: coords.lng + ((idx % 2) - 0.5) * 1.2,
        sourceName: 'URLhaus',
        sourceUrl: entry?.urlhaus_link || 'https://urlhaus.abuse.ch/',
        sourcePublishedAt: entry?.dateadded
          ? new Date(entry.dateadded.replace(' ', 'T') + 'Z').toISOString()
          : syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Reported',
        confidence: 85,
        recordType: 'Threat Intelligence Indicator',
        dataMode: 'live',
        indicatorValue: defanged,
        potentialImpact: 'Payload delivery or credential harvesting if accessed by unprotected endpoints.',
        recommendedActions: [
          'Block indicator host at DNS and web proxy layers.',
          'Do not visit raw indicator URLs outside isolated sandboxes.',
        ],
      };
    });
    return {
      records,
      log: {
        id: `log-urlhaus-${Date.now()}`,
        provider: 'URLhaus',
        status: 'success',
        dataMode: 'live',
        recordsProcessed: records.length,
        message: `Synchronized ${records.length} recent malicious URL indicators from abuse.ch URLhaus.`,
        syncedAt,
        configured: true,
      },
    };
  } catch (err) {
    return {
      records: [],
      log: {
        id: `log-urlhaus-${Date.now()}`,
        provider: 'URLhaus',
        status: 'degraded',
        dataMode: 'demonstration',
        recordsProcessed: 0,
        message: `URLhaus feed unreachable (${err instanceof Error ? err.message : 'network timeout'}). Showing labeled demonstration indicators.`,
        syncedAt,
        configured: true,
      },
    };
  }
}

async function fetchOtxPulses(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const syncedAt = new Date().toISOString();
  const apiKey = process.env.OTX_API_KEY?.trim();
  if (!apiKey) {
    return {
      records: [],
      log: {
        id: `log-otx-${Date.now()}`,
        provider: 'AlienVault OTX',
        status: 'unavailable',
        dataMode: 'demonstration',
        recordsProcessed: 0,
        message: 'OTX_API_KEY is not configured. Using clearly labeled demonstration pulses.',
        syncedAt,
        configured: false,
      },
    };
  }
  try {
    const res = await fetchWithTimeout(
      'https://otx.alienvault.com/api/v1/pulses/subscribed?limit=6',
      { headers: { 'X-OTX-API-KEY': apiKey } },
      5000,
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = (await res.json()) as {
      results?: Array<{ id: string; name: string; description: string; created: string; modified: string }>;
    };
    const records: ThreatIncident[] = (json.results ?? []).map((p, idx) => {
      const coords = mapCountryToCoords(idx % 2 === 0 ? 'US' : 'DE');
      return {
        id: `otx-${p.id}`,
        title: p.name,
        category: 'Malware',
        severity: 'High',
        description: p.description || 'Subscribed AlienVault OTX threat pulse.',
        country: coords.country,
        region: coords.region,
        latitude: coords.lat,
        longitude: coords.lng,
        sourceName: 'AlienVault OTX',
        sourceUrl: `https://otx.alienvault.com/pulse/${p.id}`,
        sourcePublishedAt: p.created || syncedAt,
        lastUpdatedAt: p.modified || syncedAt,
        verificationStatus: 'Reported',
        confidence: 80,
        recordType: 'Threat Intelligence Indicator',
        dataMode: 'live',
        potentialImpact: 'Open threat intelligence pulse indicators requiring SOC correlation.',
        recommendedActions: ['Review pulse IoCs against SIEM telemetry.'],
      };
    });
    return {
      records,
      log: {
        id: `log-otx-${Date.now()}`,
        provider: 'AlienVault OTX',
        status: 'success',
        dataMode: 'live',
        recordsProcessed: records.length,
        message: `Synchronized ${records.length} live pulses from AlienVault OTX.`,
        syncedAt,
        configured: true,
      },
    };
  } catch (err) {
    return {
      records: [],
      log: {
        id: `log-otx-${Date.now()}`,
        provider: 'AlienVault OTX',
        status: 'degraded',
        dataMode: 'demonstration',
        recordsProcessed: 0,
        message: `AlienVault OTX sync failed (${err instanceof Error ? err.message : 'error'}).`,
        syncedAt,
        configured: true,
      },
    };
  }
}

async function fetchAbuseIpDb(): Promise<{ records: ThreatIncident[]; log: ThreatSyncLog }> {
  const syncedAt = new Date().toISOString();
  const apiKey = process.env.ABUSEIPDB_API_KEY?.trim();
  if (!apiKey) {
    return {
      records: [],
      log: {
        id: `log-abuseipdb-${Date.now()}`,
        provider: 'AbuseIPDB',
        status: 'unavailable',
        dataMode: 'demonstration',
        recordsProcessed: 0,
        message: 'ABUSEIPDB_API_KEY is not configured. Using labeled demonstration reputation indicators.',
        syncedAt,
        configured: false,
      },
    };
  }
  try {
    const res = await fetchWithTimeout(
      'https://api.abuseipdb.com/api/v2/blacklist?limit=6',
      { headers: { Key: apiKey, Accept: 'application/json' } },
      5000,
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = (await res.json()) as {
      data?: Array<{ ipAddress: string; countryCode: string; abuseConfidenceScore: number; lastReportedAt: string }>;
    };
    const records: ThreatIncident[] = (json.data ?? []).map((item) => {
      const coords = mapCountryToCoords(item.countryCode);
      return {
        id: `abuseipdb-${item.ipAddress}`,
        title: `AbuseIPDB High-Confidence Scanning Indicator (${item.ipAddress})`,
        category: 'Other Incidents',
        severity: item.abuseConfidenceScore >= 90 ? 'High' : 'Medium',
        description: `Reported suspicious IP indicator (${item.abuseConfidenceScore}% abuse confidence). Geolocated IP reflects reported host location, not verified attacker attribution.`,
        country: coords.country,
        region: coords.region,
        latitude: coords.lat,
        longitude: coords.lng,
        sourceName: 'AbuseIPDB',
        sourceUrl: `https://www.abuseipdb.com/check/${encodeURIComponent(item.ipAddress)}`,
        sourcePublishedAt: item.lastReportedAt || syncedAt,
        lastUpdatedAt: syncedAt,
        verificationStatus: 'Reported',
        confidence: item.abuseConfidenceScore,
        recordType: 'IP Reputation Indicator',
        dataMode: 'live',
        indicatorValue: item.ipAddress,
        potentialImpact: 'Automated scanning, brute-force, or relay traffic observed by community sensors.',
        recommendedActions: ['Apply rate limits or temporary perimeter blocklists if observed in local firewall logs.'],
      };
    });
    return {
      records,
      log: {
        id: `log-abuseipdb-${Date.now()}`,
        provider: 'AbuseIPDB',
        status: 'success',
        dataMode: 'live',
        recordsProcessed: records.length,
        message: `Synchronized ${records.length} IP reputation indicators from AbuseIPDB.`,
        syncedAt,
        configured: true,
      },
    };
  } catch (err) {
    return {
      records: [],
      log: {
        id: `log-abuseipdb-${Date.now()}`,
        provider: 'AbuseIPDB',
        status: 'degraded',
        dataMode: 'demonstration',
        recordsProcessed: 0,
        message: `AbuseIPDB sync failed (${err instanceof Error ? err.message : 'error'}).`,
        syncedAt,
        configured: true,
      },
    };
  }
}

export async function getThreatIntelligenceBundle(forceRefresh = false): Promise<CachedThreatBundle> {
  const now = Date.now();
  if (!forceRefresh && cache && now - cache.fetchedAtMs < getCacheTtlMs()) {
    return cache;
  }

  const [cisa, urlhaus, otx, abuseipdb] = await Promise.all([
    fetchCisaKev(),
    fetchUrlhausRecent(),
    fetchOtxPulses(),
    fetchAbuseIpDb(),
  ]);

  const liveRecords = [...cisa.records, ...urlhaus.records, ...otx.records, ...abuseipdb.records];
  const demoRecords = getDemoThreatIncidents(now);

  // Merge live feeds with demonstration records for categories/providers not configured, keeping explicit dataMode flags.
  const combined = [...liveRecords, ...demoRecords];
  const syncLogs = [cisa.log, urlhaus.log, otx.log, abuseipdb.log];

  cache = {
    incidents: combined,
    syncLogs,
    fetchedAtMs: now,
  };

  // Persist latest sync logs to DB
  try {
    const db = loadDb();
    db.syncLogs = syncLogs;
    saveDb(db);
  } catch {
    // non-fatal
  }

  return cache;
}
