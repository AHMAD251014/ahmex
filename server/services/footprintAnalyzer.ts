import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type {
  DomainAnalysisResult,
  DomainFinding,
  EmailBreachCheckOutcome,
  EmailBreachRecord,
  EmailInvestigationResult,
  EvidenceStatus,
  IpAnalysisResult,
  SourceEvidenceEntry,
  ThreatIntelMatch,
  UrlAnalysisResult,
  UsernameCheckResult,
} from '../../src/types/ahmex.ts';
import { isPrivateOrReservedIp, validateAuthorizedDomain } from '../../src/utils/ssrfGuard.ts';
import { buildDomainFindings, calculateDomainExposureScore } from '../../src/utils/exposureScoring.ts';
import {
  analyzeUrlHeuristics,
  isValidEmailAddress,
  mergeEmailBreachRecords,
  parseRetryAfterSeconds,
  parseXposedOrNotAnalytics,
  parseXposedOrNotCheckEmail,
} from '../../src/utils/footprintEvidence.ts';
import { sanitizeFeedText } from '../../src/utils/regionalIntel.ts';
import { getThreatIntelligenceBundle } from './threatAdapters.ts';

const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
];

async function inspectTlsCertificate(
  hostname: string,
  pinnedIp?: string,
): Promise<DomainAnalysisResult['tls']> {
  return new Promise((resolve) => {
    const connectOpts: tls.ConnectionOptions = {
      host: pinnedIp || hostname,
      port: 443,
      servername: hostname,
      rejectUnauthorized: false,
      timeout: 4500,
    };

    const socket = tls.connect(connectOpts, () => {
      try {
        const cert = socket.getPeerCertificate();
        const authorized = socket.authorized;
        const protocol = socket.getProtocol() ?? undefined;
        socket.end();

        if (!cert || !cert.valid_to) {
          resolve({ available: true, valid: false, error: 'No peer certificate presented.' });
          return;
        }

        const validToMs = Date.parse(cert.valid_to);
        const daysRemaining = Number.isNaN(validToMs)
          ? undefined
          : Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24));

        const pickStr = (v?: string | string[]) => (Array.isArray(v) ? v[0] : v);
        const issuerName =
          typeof cert.issuer === 'object' && cert.issuer
            ? pickStr(cert.issuer.O) || pickStr(cert.issuer.CN) || 'Unknown Issuer'
            : 'Unknown Issuer';
        const subjectName =
          typeof cert.subject === 'object' && cert.subject
            ? pickStr(cert.subject.CN) || hostname
            : hostname;

        resolve({
          available: true,
          valid: authorized && (daysRemaining === undefined || daysRemaining >= 0),
          issuer: issuerName,
          subject: subjectName,
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining,
          protocol,
        });
      } catch (err) {
        socket.destroy();
        resolve({
          available: false,
          valid: false,
          error: err instanceof Error ? err.message : 'TLS inspection failed.',
        });
      }
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ available: false, valid: false, error: 'TLS handshake timed out.' });
    });

    socket.on('error', (err) => {
      socket.destroy();
      resolve({ available: false, valid: false, error: err.message });
    });
  });
}

async function inspectHttpHeaders(domain: string, pinnedIp?: string): Promise<DomainAnalysisResult['headers']> {
  if (!pinnedIp || isPrivateOrReservedIp(pinnedIp)) {
    return {
      httpsReachable: false,
      present: {},
      missing: [...SECURITY_HEADERS],
    };
  }

  return new Promise((resolve) => {
    const req = https.request(
      {
        host: pinnedIp,
        port: 443,
        path: '/',
        method: 'HEAD',
        servername: domain,
        timeout: 5000,
        headers: {
          Host: domain,
          'User-Agent': 'AHMEX-Footprint-Inspector/1.0',
          Connection: 'close',
        },
      },
      (res) => {
        const present: Record<string, string> = {};
        const missing: string[] = [];

        for (const h of SECURITY_HEADERS) {
          const val = res.headers[h];
          if (typeof val === 'string' && val.trim()) {
            present[h] = val;
          } else if (Array.isArray(val) && val.length > 0) {
            present[h] = val.join(', ');
          } else {
            missing.push(h);
          }
        }
        res.destroy();
        resolve({
          httpsReachable: true,
          statusCode: res.statusCode,
          present,
          missing,
        });
      },
    );

    req.on('timeout', () => {
      req.destroy();
      resolve({
        httpsReachable: false,
        present: {},
        missing: [...SECURITY_HEADERS],
      });
    });

    req.on('error', () => {
      req.destroy();
      resolve({
        httpsReachable: false,
        present: {},
        missing: [...SECURITY_HEADERS],
      });
    });

    req.end();
  });
}

async function inspectCertificateTransparency(domain: string): Promise<DomainAnalysisResult['subdomains']> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4500);
  try {
    const res = await fetch(`https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`, {
      signal: controller.signal,
      headers: { 'User-Agent': 'AHMEX-Footprint-Inspector/1.0' },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const rows = (await res.json()) as Array<{ name_value?: string }>;
    const unique = new Set<string>();
    for (const row of rows.slice(0, 120)) {
      if (!row.name_value) continue;
      for (const name of row.name_value.split('\n')) {
        const clean = name.trim().toLowerCase().replace(/^\*\./, '');
        if (clean.endsWith(`.${domain}`) && clean !== domain) {
          unique.add(clean);
        }
      }
    }
    const entries = Array.from(unique).sort().slice(0, 30);
    return {
      source: 'crt.sh Certificate Transparency Logs',
      available: true,
      entries,
      note:
        entries.length > 0
          ? `Observed ${unique.size} distinct hostname(s) in public CT logs (showing up to 30).`
          : 'No additional subdomains returned by public CT logs.',
    };
  } catch {
    return {
      source: 'crt.sh Certificate Transparency Logs',
      available: false,
      entries: [],
      note: 'Public CT log lookup timed out or was rate-limited. DNS and TLS checks remain complete.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function inspectRdapRegistration(domain: string): Promise<NonNullable<DomainAnalysisResult['registration']>> {
  const sourceUrl = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4500);
  try {
    const res = await fetch(sourceUrl, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json', 'User-Agent': 'AHMEX-Footprint-Inspector/1.0' },
    });
    if (res.status === 404) {
      return {
        available: false,
        sourceUrl,
        note: 'RDAP registry did not return a registration record for this domain.',
      };
    }
    if (!res.ok) {
      return {
        available: false,
        sourceUrl,
        note: `RDAP registration lookup returned HTTP ${res.status}.`,
      };
    }
    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      status?: string[];
      nameservers?: Array<{ ldhName?: string }>;
      entities?: Array<{ roles?: string[]; vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>] }>;
    };

    const getEvent = (action: string) =>
      data.events?.find((e) => e.eventAction?.toLowerCase() === action.toLowerCase())?.eventDate;

    let registrar: string | undefined;
    const regEntity = data.entities?.find((e) => e.roles?.includes('registrar'));
    if (regEntity?.vcardArray && Array.isArray(regEntity.vcardArray[1])) {
      const fn = regEntity.vcardArray[1].find((item) => item[0] === 'fn');
      if (fn && typeof fn[3] === 'string') {
        registrar = sanitizeFeedText(fn[3], 120);
      }
    }

    const nameservers = (data.nameservers ?? [])
      .map((ns) => ns.ldhName?.toLowerCase())
      .filter((ns): ns is string => Boolean(ns))
      .slice(0, 8);

    return {
      available: true,
      registrar,
      createdAt: getEvent('registration'),
      expiresAt: getEvent('expiration'),
      updatedAt: getEvent('last changed'),
      statuses: (data.status ?? []).slice(0, 6),
      nameservers,
      sourceUrl,
      note: 'Public domain registration metadata retrieved from RDAP.',
    };
  } catch {
    return {
      available: false,
      sourceUrl,
      note: 'Public RDAP lookup timed out or was unavailable.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function queryOtxIndicator(
  type: 'domain' | 'IPv4' | 'IPv6',
  indicator: string,
  checkedAt: string,
): Promise<{ entry: SourceEvidenceEntry; matches: ThreatIntelMatch[] }> {
  const apiKey = process.env.OTX_API_KEY?.trim();
  const providerUrl = `https://otx.alienvault.com/indicator/${type.toLowerCase()}/${encodeURIComponent(indicator)}`;
  if (!apiKey) {
    return {
      entry: {
        provider: 'AlienVault OTX',
        url: 'https://otx.alienvault.com/',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: 'AlienVault OTX credentials are not configured on the server.',
      },
      matches: [],
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(
      `https://otx.alienvault.com/api/v1/indicators/${type}/${encodeURIComponent(indicator)}/general`,
      {
        signal: controller.signal,
        headers: { 'X-OTX-API-KEY': apiKey, Accept: 'application/json' },
      },
    );
    if (!res.ok) {
      return {
        entry: {
          provider: 'AlienVault OTX',
          url: providerUrl,
          status: 'UNAVAILABLE',
          checkedAt,
          summary: `AlienVault OTX returned HTTP ${res.status}.`,
        },
        matches: [],
      };
    }

    const data = (await res.json()) as {
      pulse_info?: {
        count?: number;
        pulses?: Array<{ id?: string; name?: string; created?: string; modified?: string; tags?: string[] }>;
      };
      reputation?: number;
    };

    const pulseCount = data.pulse_info?.count ?? 0;
    const pulses = (data.pulse_info?.pulses ?? []).slice(0, 5);
    const matches: ThreatIntelMatch[] = pulses.map((p) => ({
      source: 'AlienVault OTX',
      title: sanitizeFeedText(p.name || 'Reported OTX Pulse', 160),
      indicator,
      severity: pulseCount >= 5 ? 'High' : 'Medium',
      url: p.id ? `https://otx.alienvault.com/pulse/${encodeURIComponent(p.id)}` : providerUrl,
      publishedAt: p.modified || p.created,
      evidenceStatus: 'REPORTED',
    }));

    return {
      entry: {
        provider: 'AlienVault OTX',
        url: providerUrl,
        status: pulseCount > 0 ? 'REPORTED' : 'NO MATCH',
        checkedAt,
        summary:
          pulseCount > 0
            ? `Indicator appears in ${pulseCount} community OTX threat pulse(s). Community pulses represent reported indicators and should be corroborated.`
            : 'No community threat pulses matched this indicator in AlienVault OTX.',
      },
      matches,
    };
  } catch {
    return {
      entry: {
        provider: 'AlienVault OTX',
        url: providerUrl,
        status: 'UNAVAILABLE',
        checkedAt,
        summary: 'AlienVault OTX query timed out or failed.',
      },
      matches: [],
    };
  } finally {
    clearTimeout(timer);
  }
}

async function queryUrlhausLookup(
  kind: 'url' | 'host',
  value: string,
  checkedAt: string,
): Promise<{
  entry: SourceEvidenceEntry;
  matches: ThreatIntelMatch[];
  available: boolean;
  matchCount: number;
  note: string;
}> {
  const authKey = process.env.ABUSECH_AUTH_KEY?.trim();
  const baseUrl = 'https://urlhaus.abuse.ch/';
  if (!authKey) {
    const note = 'URLhaus API requires an abuse.ch Auth-Key in server configuration. Lookup was not performed.';
    return {
      available: false,
      matchCount: 0,
      note,
      entry: {
        provider: 'URLhaus (abuse.ch)',
        url: baseUrl,
        status: 'UNAVAILABLE',
        checkedAt,
        summary: note,
      },
      matches: [],
    };
  }

  const endpoint = kind === 'url' ? 'https://urlhaus-api.abuse.ch/v1/url/' : 'https://urlhaus-api.abuse.ch/v1/host/';
  const body = new URLSearchParams(kind === 'url' ? { url: value } : { host: value });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Auth-Key': authKey,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
    });
    if (!res.ok) {
      const note = `URLhaus returned HTTP ${res.status}.`;
      return {
        available: false,
        matchCount: 0,
        note,
        entry: { provider: 'URLhaus (abuse.ch)', url: baseUrl, status: 'UNAVAILABLE', checkedAt, summary: note },
        matches: [],
      };
    }

    const data = (await res.json()) as {
      query_status?: string;
      url_status?: string;
      threat?: string;
      date_added?: string;
      urlhaus_reference?: string;
      urls?: Array<{ url?: string; url_status?: string; threat?: string; date_added?: string; urlhaus_reference?: string }>;
    };

    if (data.query_status === 'no_results') {
      const note = 'No matching malicious URL entries returned by URLhaus.';
      return {
        available: true,
        matchCount: 0,
        note,
        entry: { provider: 'URLhaus (abuse.ch)', url: baseUrl, status: 'NO MATCH', checkedAt, summary: note },
        matches: [],
      };
    }

    if (kind === 'url' && data.query_status === 'ok') {
      const match: ThreatIntelMatch = {
        source: 'URLhaus',
        title: sanitizeFeedText(`URLhaus listed (${data.threat || 'malware_download'} · ${data.url_status || 'reported'})`, 160),
        indicator: value,
        severity: 'High',
        url: data.urlhaus_reference || baseUrl,
        publishedAt: data.date_added,
        evidenceStatus: 'VERIFIED',
      };
      const note = `Exact URL matched an active/historical URLhaus entry (${data.threat || 'malware distribution'}).`;
      return {
        available: true,
        matchCount: 1,
        note,
        entry: { provider: 'URLhaus (abuse.ch)', url: match.url, status: 'VERIFIED', checkedAt, publishedAt: data.date_added, summary: note },
        matches: [match],
      };
    }

    const hostUrls = (data.urls ?? []).slice(0, 5);
    const matches: ThreatIntelMatch[] = hostUrls.map((u) => ({
      source: 'URLhaus',
      title: sanitizeFeedText(`Malicious URL observed: ${u.threat || 'malware_download'} (${u.url_status || 'unknown'})`, 160),
      indicator: u.url || value,
      severity: u.url_status === 'online' ? 'High' : 'Medium',
      url: u.urlhaus_reference || baseUrl,
      publishedAt: u.date_added,
      evidenceStatus: 'VERIFIED',
    }));
    const note =
      matches.length > 0
        ? `URLhaus returned ${data.urls?.length ?? matches.length} URL entry(ies) associated with this host.`
        : 'No matching malicious host entries returned by URLhaus.';

    return {
      available: true,
      matchCount: data.urls?.length ?? matches.length,
      note,
      entry: {
        provider: 'URLhaus (abuse.ch)',
        url: baseUrl,
        status: matches.length > 0 ? 'VERIFIED' : 'NO MATCH',
        checkedAt,
        summary: note,
      },
      matches,
    };
  } catch {
    const note = 'URLhaus lookup timed out or failed.';
    return {
      available: false,
      matchCount: 0,
      note,
      entry: { provider: 'URLhaus (abuse.ch)', url: baseUrl, status: 'UNAVAILABLE', checkedAt, summary: note },
      matches: [],
    };
  } finally {
    clearTimeout(timer);
  }
}

async function matchCachedThreatIntel(
  indicator: string,
  checkedAt: string,
): Promise<{ entry: SourceEvidenceEntry; matches: ThreatIntelMatch[] }> {
  const needle = indicator.trim().toLowerCase();
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const matched = bundle.incidents
      .filter((item) => {
        if (item.dataMode !== 'live') return false;
        const ioc = (item.indicatorValue ?? '').toLowerCase();
        const title = item.title.toLowerCase();
        const desc = item.description.toLowerCase();
        return (
          (ioc && (ioc === needle || ioc.includes(needle))) ||
          (needle.length >= 5 && (title.includes(needle) || desc.includes(needle)))
        );
      })
      .slice(0, 5);

    const matches: ThreatIntelMatch[] = matched.map((m) => ({
      source: m.sourceName,
      title: m.title,
      indicator: m.indicatorValue || indicator,
      severity: m.severity,
      url: m.sourceUrl,
      publishedAt: m.sourcePublishedAt,
      evidenceStatus: m.verificationStatus === 'Confirmed' ? 'VERIFIED' : 'REPORTED',
    }));

    return {
      entry: {
        provider: 'AHMEX Live Feed Cache (CISA/NVD/PKCERT/Feodo/OTX/RSS)',
        status: matches.length > 0 ? 'REPORTED' : 'NO MATCH',
        checkedAt,
        summary:
          matches.length > 0
            ? `Found ${matches.length} matching live record(s) across ${bundle.incidents.length} cached feed entries.`
            : `No match found among ${bundle.incidents.filter((i) => i.dataMode === 'live').length} currently cached live threat records.`,
      },
      matches,
    };
  } catch {
    return {
      entry: {
        provider: 'AHMEX Live Feed Cache',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: 'Local threat intelligence cache could not be queried.',
      },
      matches: [],
    };
  }
}

export async function analyzeDomainExposure(rawDomain: string): Promise<DomainAnalysisResult> {
  const check = validateAuthorizedDomain(rawDomain);
  if (!check.valid) {
    throw new Error(check.error);
  }
  const domain = check.domain;
  const assessedAt = new Date().toISOString();

  // Resolve DNS first and enforce SSRF protection on all resolved IPs
  const [aRecords, aaaaRecords, mxRecords, txtChunks, nsRecords, caaRaw, dmarcTxt] = await Promise.all([
    dns.resolve4(domain).catch(() => [] as string[]),
    dns.resolve6(domain).catch(() => [] as string[]),
    dns.resolveMx(domain).catch(() => []),
    dns.resolveTxt(domain).catch(() => [] as string[][]),
    dns.resolveNs(domain).catch(() => [] as string[]),
    dns.resolveCaa(domain).catch(() => []),
    dns.resolveTxt(`_dmarc.${domain}`).catch(() => [] as string[][]),
  ]);

  const resolvedIps = [...aRecords, ...aaaaRecords];
  if (resolvedIps.some((ip) => isPrivateOrReservedIp(ip))) {
    throw new Error('Domain resolves to a private, loopback, or reserved IP address and cannot be analyzed.');
  }

  const txtRecords = txtChunks.map((chunks) => chunks.join(''));
  const dmarcRecords = dmarcTxt.map((chunks) => chunks.join(''));
  const hasSpf = txtRecords.some((t) => t.toLowerCase().startsWith('v=spf1'));
  const hasDmarc = dmarcRecords.some((t) => t.toLowerCase().startsWith('v=dmarc1'));
  const caaRecords = caaRaw.map((c) => `${c.critical ? 'critical ' : ''}${c.issue || c.issuewild || c.iodef || ''}`.trim());

  const pinnedIp = aRecords[0] || aaaaRecords[0];

  const [tlsResult, headersResult, ctResult, rdapResult, otxResult, urlhausResult, cacheResult] = await Promise.all([
    inspectTlsCertificate(domain, pinnedIp),
    inspectHttpHeaders(domain, pinnedIp),
    inspectCertificateTransparency(domain),
    inspectRdapRegistration(domain),
    queryOtxIndicator('domain', domain, assessedAt),
    queryUrlhausLookup('host', domain, assessedAt),
    matchCachedThreatIntel(domain, assessedAt),
  ]);

  const scoring = calculateDomainExposureScore({
    httpsReachable: headersResult.httpsReachable,
    tlsValid: tlsResult.valid,
    tlsDaysRemaining: tlsResult.daysRemaining,
    hasSpf,
    hasDmarc,
    missingHeaders: headersResult.missing,
    subdomainCount: ctResult.entries.length,
  });

  const findings = buildDomainFindings({
    domain,
    httpsReachable: headersResult.httpsReachable,
    tlsValid: tlsResult.valid,
    tlsDaysRemaining: tlsResult.daysRemaining,
    hasSpf,
    hasDmarc,
    missingHeaders: headersResult.missing,
    subdomainCount: ctResult.entries.length,
  });

  const threatIntelMatches = [...otxResult.matches, ...urlhausResult.matches, ...cacheResult.matches];
  let exposureScore = scoring.exposureScore;

  if (urlhausResult.matchCount > 0) {
    exposureScore = Math.min(100, exposureScore + 35);
    findings.unshift({
      id: 'domain-urlhaus-match',
      category: 'Configuration',
      title: 'Domain Flagged in URLhaus Malware Feed',
      severity: 'High',
      evidence: urlhausResult.note,
      explanation: 'URLhaus tracks hosts observed distributing malicious payloads.',
      recommendation: 'Audit server files, outbound traffic, and compromised web pages immediately.',
      scoreImpact: 35,
    });
  }

  if (otxResult.matches.length > 0) {
    exposureScore = Math.min(100, exposureScore + 15);
    findings.push({
      id: 'domain-otx-pulses',
      category: 'Configuration',
      title: 'Referenced in AlienVault OTX Threat Pulses',
      severity: 'Medium',
      evidence: otxResult.entry.summary,
      explanation: 'Community threat intelligence pulses reference this domain. Pulse inclusion does not automatically prove current compromise.',
      recommendation: 'Review the linked OTX pulse details and verify whether the domain context is legitimate or historical.',
      scoreImpact: 15,
    });
  }

  const recommendations =
    findings.length > 0
      ? findings.map((f) => f.recommendation)
      : ['Continue monitoring certificate expiration and DNS record integrity.'];

  let riskTier: DomainAnalysisResult['riskTier'] = scoring.riskTier;
  if (exposureScore >= 70) riskTier = 'High Exposure';
  else if (exposureScore >= 45) riskTier = 'Elevated Exposure';
  else if (exposureScore >= 20) riskTier = 'Moderate Exposure';
  else riskTier = 'Low Exposure';

  const sourcesChecked: SourceEvidenceEntry[] = [
    {
      provider: 'Authoritative Public DNS',
      status: resolvedIps.length > 0 || mxRecords.length > 0 || nsRecords.length > 0 ? 'VERIFIED' : 'NO MATCH',
      checkedAt: assessedAt,
      summary: `Resolved ${aRecords.length} A, ${aaaaRecords.length} AAAA, ${mxRecords.length} MX, ${nsRecords.length} NS, ${txtRecords.length} TXT record(s).`,
    },
    {
      provider: 'TLS Certificate Inspection',
      status: tlsResult.available ? 'VERIFIED' : 'UNAVAILABLE',
      checkedAt: assessedAt,
      summary: tlsResult.available
        ? `Certificate issuer: ${tlsResult.issuer ?? 'Unknown'}, valid: ${tlsResult.valid ? 'Yes' : 'No'}${typeof tlsResult.daysRemaining === 'number' ? ` (${tlsResult.daysRemaining}d remaining)` : ''}.`
        : tlsResult.error || 'TLS handshake unavailable.',
    },
    {
      provider: 'RDAP Registration Lookup',
      url: rdapResult.sourceUrl,
      status: rdapResult.available ? 'VERIFIED' : 'UNAVAILABLE',
      checkedAt: assessedAt,
      summary: rdapResult.available
        ? `Registrar: ${rdapResult.registrar ?? 'Not listed'}${rdapResult.expiresAt ? `, expires ${rdapResult.expiresAt.slice(0, 10)}` : ''}.`
        : rdapResult.note,
    },
    {
      provider: 'crt.sh Certificate Transparency',
      url: `https://crt.sh/?q=${encodeURIComponent(domain)}`,
      status: ctResult.available ? (ctResult.entries.length > 0 ? 'VERIFIED' : 'NO MATCH') : 'UNAVAILABLE',
      checkedAt: assessedAt,
      summary: ctResult.note,
    },
    otxResult.entry,
    urlhausResult.entry,
    cacheResult.entry,
  ];

  const limitations = [
    'Missing HTTP security headers or DNS records (SPF/DMARC) are hardening observations, NOT proof that a domain is vulnerable or compromised.',
    'Subdomain enumeration uses public Certificate Transparency logs only and does not discover internal or non-TLS hosts.',
    'Community threat pulses (e.g. OTX) may include historical, dual-use, or shared-hosting references.',
  ];

  return {
    domain,
    assessedAt,
    exposureScore,
    riskTier,
    scoreBreakdown: scoring.scoreBreakdown,
    dns: {
      aRecords,
      aaaaRecords,
      mxRecords,
      nsRecords,
      txtRecords: txtRecords.slice(0, 10),
      hasSpf,
      hasDmarc,
      caaRecords,
    },
    registration: rdapResult,
    tls: tlsResult,
    headers: headersResult,
    subdomains: ctResult,
    threatIntelMatches,
    findings,
    recommendations,
    sourcesChecked,
    limitations,
  };
}

interface PlatformProbe {
  platform: string;
  checkUrl: (u: string) => string;
  publicUrl: (u: string) => string;
  confidence: 'High' | 'Medium';
}

const PUBLIC_PLATFORMS: PlatformProbe[] = [
  {
    platform: 'GitHub',
    checkUrl: (u) => `https://api.github.com/users/${encodeURIComponent(u)}`,
    publicUrl: (u) => `https://github.com/${encodeURIComponent(u)}`,
    confidence: 'High',
  },
  {
    platform: 'GitLab',
    checkUrl: (u) => `https://gitlab.com/api/v4/users?username=${encodeURIComponent(u)}`,
    publicUrl: (u) => `https://gitlab.com/${encodeURIComponent(u)}`,
    confidence: 'High',
  },
  {
    platform: 'Dev.to',
    checkUrl: (u) => `https://dev.to/api/users/by_username?url=${encodeURIComponent(u)}`,
    publicUrl: (u) => `https://dev.to/${encodeURIComponent(u)}`,
    confidence: 'High',
  },
  {
    platform: 'Hacker News',
    checkUrl: (u) => `https://hacker-news.firebaseio.com/v0/user/${encodeURIComponent(u)}.json`,
    publicUrl: (u) => `https://news.ycombinator.com/user?id=${encodeURIComponent(u)}`,
    confidence: 'High',
  },
  {
    platform: 'npm',
    checkUrl: (u) => `https://registry.npmjs.org/-/user/org.couchdb.user:${encodeURIComponent(u)}`,
    publicUrl: (u) => `https://www.npmjs.com/~${encodeURIComponent(u)}`,
    confidence: 'Medium',
  },
  {
    platform: 'Keybase',
    checkUrl: (u) => `https://keybase.io/_/api/1.0/user/lookup.json?username=${encodeURIComponent(u)}`,
    publicUrl: (u) => `https://keybase.io/${encodeURIComponent(u)}`,
    confidence: 'High',
  },
];

export async function checkUsernameExposure(username: string): Promise<UsernameCheckResult[]> {
  const results = await Promise.all(
    PUBLIC_PLATFORMS.map(async (probe): Promise<UsernameCheckResult> => {
      const verifiedAt = new Date().toISOString();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      try {
        const res = await fetch(probe.checkUrl(username), {
          signal: controller.signal,
          headers: { 'User-Agent': 'AHMEX-Footprint-Check/1.0' },
        });
        if (res.status === 429 || res.status === 403) {
          return {
            platform: probe.platform,
            profileUrl: probe.publicUrl(username),
            status: 'Rate Limited',
            confidence: 'Low',
            verifiedAt,
            note: 'Public API rate limit encountered; check manually.',
          };
        }
        if (res.status === 404) {
          return {
            platform: probe.platform,
            profileUrl: probe.publicUrl(username),
            status: 'Not Found',
            confidence: probe.confidence,
            verifiedAt,
            note: 'No public account returned by endpoint.',
          };
        }
        if (!res.ok) {
          return {
            platform: probe.platform,
            profileUrl: probe.publicUrl(username),
            status: 'Unverified',
            confidence: 'Low',
            verifiedAt,
            note: `Endpoint returned HTTP ${res.status}.`,
          };
        }

        const text = await res.text();
        let found = true;
        if (probe.platform === 'GitLab') {
          const arr = JSON.parse(text) as unknown[];
          found = Array.isArray(arr) && arr.length > 0;
        } else if (probe.platform === 'Hacker News') {
          found = text.trim() !== 'null' && text.includes('"id"');
        } else if (probe.platform === 'Keybase') {
          const data = JSON.parse(text) as { them?: unknown };
          found = Boolean(data.them);
        }

        return {
          platform: probe.platform,
          profileUrl: probe.publicUrl(username),
          status: found ? 'Found' : 'Not Found',
          confidence: probe.confidence,
          verifiedAt,
          note: found
            ? 'Public profile exists via official public lookup API.'
            : 'No matching public profile returned.',
        };
      } catch {
        return {
          platform: probe.platform,
          profileUrl: probe.publicUrl(username),
          status: 'Unverified',
          confidence: 'Low',
          verifiedAt,
          note: 'Network timeout or unavailable endpoint.',
        };
      } finally {
        clearTimeout(timer);
      }
    }),
  );

  return results;
}

export async function analyzeIpExposure(rawIp: string): Promise<IpAnalysisResult> {
  const cleaned = rawIp.trim();
  const version = net.isIP(cleaned);
  if (version !== 4 && version !== 6) {
    throw new Error('Enter a valid IPv4 or IPv6 address (for example, 1.1.1.1 or 8.8.8.8).');
  }
  if (isPrivateOrReservedIp(cleaned)) {
    throw new Error('Private, loopback, link-local, documentation, or reserved IP addresses cannot be queried externally.');
  }

  const assessedAt = new Date().toISOString();

  // Reverse DNS lookup
  const reverseDns = await dns.reverse(cleaned).catch(() => [] as string[]);

  // Public IP metadata lookup (ipwho.is — free, no key required)
  const geoPromise = (async (): Promise<IpAnalysisResult['geolocation']> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const res = await fetch(`https://ipwho.is/${encodeURIComponent(cleaned)}`, {
        signal: controller.signal,
        headers: { 'User-Agent': 'AHMEX-Footprint-Inspector/1.0' },
      });
      if (res.ok) {
        const data = (await res.json()) as {
          success?: boolean;
          country?: string;
          region?: string;
          city?: string;
          connection?: { isp?: string; org?: string; asn?: number };
          message?: string;
        };
        if (data.success !== false) {
          return {
            available: true,
            country: data.country,
            region: data.region,
            city: data.city,
            isp: data.connection?.isp,
            org: data.connection?.org,
            asn: data.connection?.asn ? `AS${data.connection.asn}` : undefined,
            note: 'Approximate network registration/geolocation only — does not identify an individual or prove malicious attribution.',
          };
        }
        return {
          available: false,
          note: data.message || 'Lookup service could not resolve metadata for this IP.',
        };
      }
      return {
        available: false,
        note: `Public IP metadata lookup returned HTTP ${res.status}.`,
      };
    } catch {
      return {
        available: false,
        note: 'Public IP geolocation/ASN service timed out or could not be reached.',
      };
    } finally {
      clearTimeout(timer);
    }
  })();

  // Optional AbuseIPDB reputation check (only when API key is configured server-side)
  const abusePromise = (async (): Promise<IpAnalysisResult['reputation']> => {
    const abuseKey = process.env.ABUSEIPDB_API_KEY?.trim();
    if (!abuseKey) {
      return {
        provider: 'AbuseIPDB',
        available: false,
        note: 'AbuseIPDB credentials are not configured on the server. Reputation score was not checked and is not estimated.',
      };
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const res = await fetch(
        `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(cleaned)}&maxAgeInDays=90`,
        {
          signal: controller.signal,
          headers: { Key: abuseKey, Accept: 'application/json' },
        },
      );
      if (res.ok) {
        const json = (await res.json()) as {
          data?: {
            abuseConfidenceScore?: number;
            totalReports?: number;
            lastReportedAt?: string;
          };
        };
        return {
          provider: 'AbuseIPDB',
          available: true,
          abuseConfidenceScore: json.data?.abuseConfidenceScore ?? 0,
          totalReports: json.data?.totalReports ?? 0,
          lastReportedAt: json.data?.lastReportedAt ?? undefined,
          note: 'Live reputation score returned from AbuseIPDB community reports (last 90 days).',
        };
      }
      return {
        provider: 'AbuseIPDB',
        available: false,
        note: `AbuseIPDB returned HTTP ${res.status}. Reputation could not be verified.`,
      };
    } catch {
      return {
        provider: 'AbuseIPDB',
        available: false,
        note: 'AbuseIPDB reputation check timed out or failed.',
      };
    } finally {
      clearTimeout(timer);
    }
  })();

  const [geolocation, reputation, otxResult, cacheResult] = await Promise.all([
    geoPromise,
    abusePromise,
    queryOtxIndicator(version === 4 ? 'IPv4' : 'IPv6', cleaned, assessedAt),
    matchCachedThreatIntel(cleaned, assessedAt),
  ]);

  const threatIntelMatches = [...otxResult.matches, ...cacheResult.matches];
  const findings: DomainFinding[] = [];
  const recommendations: string[] = [];
  let exposureScore = 10;

  if (reputation.available) {
    const abuseScore = reputation.abuseConfidenceScore ?? 0;
    if (abuseScore >= 50) {
      exposureScore = Math.min(100, Math.max(60, abuseScore));
      findings.push({
        id: 'ip-reputation-high',
        category: 'Configuration',
        title: 'Elevated Abuse Reports Observed',
        severity: abuseScore >= 80 ? 'High' : 'Medium',
        evidence: `AbuseIPDB confidence: ${abuseScore}% across ${reputation.totalReports ?? 0} report(s).`,
        explanation: 'This IP has been reported by community sensors within the past 90 days.',
        recommendation: 'Verify whether this IP belongs to your authorized infrastructure and audit firewall/egress logs for unexpected activity.',
        scoreImpact: abuseScore,
      });
      recommendations.push('Review access logs and apply perimeter rate-limiting or blocks if this address is unauthorized.');
    } else if (abuseScore > 0) {
      exposureScore = Math.min(45, 15 + abuseScore);
      findings.push({
        id: 'ip-reputation-low',
        category: 'Configuration',
        title: 'Minor Abuse History Reported',
        severity: 'Low',
        evidence: `AbuseIPDB confidence: ${abuseScore}% across ${reputation.totalReports ?? 0} report(s).`,
        explanation: 'Low confidence scores can occur on shared hosting, NAT gateways, or dynamic ISP pools.',
        recommendation: 'Correlate with local logs before taking blocking action.',
        scoreImpact: abuseScore,
      });
      recommendations.push('Monitor traffic patterns rather than blocking solely on a low community score.');
    } else {
      exposureScore = 8;
      findings.push({
        id: 'ip-reputation-clean',
        category: 'Configuration',
        title: 'No Recent Abuse Reports (AbuseIPDB)',
        severity: 'Info',
        evidence: '0% abuse confidence across 0 reports in the last 90 days.',
        explanation: 'No abuse reports were found in AbuseIPDB; absence of reports does not guarantee safety.',
        recommendation: 'Continue standard perimeter monitoring and least-privilege firewall rules.',
        scoreImpact: 0,
      });
    }
  } else {
    exposureScore = 15;
    findings.push({
      id: 'ip-reputation-unavailable',
      category: 'Configuration',
      title: 'AbuseIPDB Reputation Unavailable',
      severity: 'Info',
      evidence: reputation.note,
      explanation: 'Score reflects available metadata and other reachable sources only.',
      recommendation: 'Cross-check this IP against multiple reputation providers before allowing or blocking it.',
      scoreImpact: 0,
    });
    recommendations.push('Cross-check this IP against official threat reputation services before trusting or blocking it.');
  }

  if (otxResult.matches.length > 0) {
    exposureScore = Math.min(100, exposureScore + 15);
    findings.push({
      id: 'ip-otx-pulses',
      category: 'Configuration',
      title: 'Referenced in AlienVault OTX Pulses',
      severity: 'Medium',
      evidence: otxResult.entry.summary,
      explanation: 'Community pulses associate this IP with reported campaigns or scanning activity.',
      recommendation: 'Inspect linked OTX pulses and correlate with firewall telemetry.',
      scoreImpact: 15,
    });
  }

  if (cacheResult.matches.length > 0) {
    exposureScore = Math.min(100, exposureScore + 25);
    findings.push({
      id: 'ip-cache-match',
      category: 'Configuration',
      title: 'Matched Active AHMEX Threat Feed Indicator',
      severity: 'High',
      evidence: `Matched ${cacheResult.matches.length} live feed indicator(s) (e.g. ${cacheResult.matches[0].source}).`,
      explanation: 'This IP appears in currently synchronized public threat intelligence feeds.',
      recommendation: 'Verify immediately whether any internal asset is communicating with this address.',
      scoreImpact: 25,
    });
  }

  if (reverseDns.length > 0) {
    findings.push({
      id: 'ip-ptr',
      category: 'DNS',
      title: 'Reverse DNS (PTR) Record Published',
      severity: 'Info',
      evidence: `PTR: ${reverseDns.join(', ')}`,
      explanation: 'Reverse DNS records publicly associate an IP address with a hostname.',
      recommendation: 'Ensure PTR hostnames do not reveal sensitive internal naming conventions.',
      scoreImpact: 5,
    });
    exposureScore = Math.min(100, exposureScore + 5);
  }

  if (recommendations.length === 0) {
    recommendations.push('Keep exposed IP endpoints behind TLS, rate limiting, and minimal open firewall rules.');
  }

  let riskTier: IpAnalysisResult['riskTier'] = 'Low Exposure';
  if (exposureScore >= 70) riskTier = 'High Exposure';
  else if (exposureScore >= 45) riskTier = 'Elevated Exposure';
  else if (exposureScore >= 20) riskTier = 'Moderate Exposure';

  const abuseStatus: EvidenceStatus = reputation.available
    ? (reputation.totalReports ?? 0) > 0
      ? 'REPORTED'
      : 'NO MATCH'
    : 'UNAVAILABLE';

  const sourcesChecked: SourceEvidenceEntry[] = [
    {
      provider: 'Reverse DNS (PTR)',
      status: reverseDns.length > 0 ? 'VERIFIED' : 'NO MATCH',
      checkedAt: assessedAt,
      summary: reverseDns.length > 0 ? `PTR: ${reverseDns.join(', ')}` : 'No PTR record returned.',
    },
    {
      provider: 'ipwho.is Geolocation & ASN',
      url: `https://ipwho.is/${encodeURIComponent(cleaned)}`,
      status: geolocation.available ? 'REPORTED' : 'UNAVAILABLE',
      checkedAt: assessedAt,
      summary: geolocation.available
        ? `${geolocation.country ?? 'Unknown'} (${geolocation.asn ?? 'ASN unknown'}) — ${geolocation.org || geolocation.isp || 'Org unknown'}`
        : geolocation.note,
    },
    {
      provider: 'AbuseIPDB',
      url: `https://www.abuseipdb.com/check/${encodeURIComponent(cleaned)}`,
      status: abuseStatus,
      checkedAt: assessedAt,
      summary: reputation.note,
    },
    otxResult.entry,
    cacheResult.entry,
  ];

  const limitations = [
    'IP geolocation reflects approximate network/ISP registration and NEVER proves an attacker’s physical location or identity.',
    'Dynamic ISP pools, CDNs, and cloud hosting IPs are frequently shared across unrelated organizations.',
    'Absence of abuse reports in checked feeds does not guarantee an IP address is benign.',
  ];

  return {
    ip: cleaned,
    ipVersion: version,
    assessedAt,
    isPublic: true,
    exposureScore,
    riskTier,
    reverseDns,
    geolocation,
    reputation,
    threatIntelMatches,
    findings,
    recommendations,
    sourcesChecked,
    limitations,
  };
}

const XON_CACHE_TTL_MS = 5 * 60_000;
const XON_CACHE_MAX_ENTRIES = 200;
const xonCache = new Map<
  string,
  {
    expiresAtMs: number;
    outcome: EmailBreachCheckOutcome;
    breaches: EmailBreachRecord[];
    totalCount: number;
    riskSummary?: { label: string; score: number };
    retryAfterSeconds?: number;
    summary: string;
    checkedAt: string;
  }
>();

function hashEmailCacheKey(email: string): string {
  return crypto.createHash('sha256').update(email.trim().toLowerCase()).digest('hex');
}

async function queryXposedOrNot(
  email: string,
  checkedAt: string,
): Promise<{
  outcome: EmailBreachCheckOutcome;
  breaches: EmailBreachRecord[];
  totalCount: number;
  riskSummary?: { label: string; score: number };
  retryAfterSeconds?: number;
  entry: SourceEvidenceEntry;
}> {
  const cacheKey = hashEmailCacheKey(email);
  const cached = xonCache.get(cacheKey);
  if (cached && cached.expiresAtMs > Date.now() && (cached.outcome === 'matches_found' || cached.outcome === 'no_matches')) {
    return {
      outcome: cached.outcome,
      breaches: cached.breaches,
      totalCount: cached.totalCount,
      riskSummary: cached.riskSummary,
      entry: {
        provider: 'XposedOrNot (Free Public API)',
        url: 'https://xposedornot.com/',
        status: cached.outcome === 'matches_found' ? 'VERIFIED' : 'NO MATCH',
        checkedAt: cached.checkedAt,
        summary: `${cached.summary} (Cached briefly to respect public rate limits.)`,
      },
    };
  }

  const checkController = new AbortController();
  const checkTimer = setTimeout(() => checkController.abort(), 8000);
  let checkRes: Response;
  try {
    checkRes = await fetch(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`, {
      signal: checkController.signal,
      headers: {
        'User-Agent': 'AHMEX-Digital-Footprint-Inspector/1.0',
        Accept: 'application/json',
      },
    });
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    return {
      outcome: 'unavailable',
      breaches: [],
      totalCount: 0,
      entry: {
        provider: 'XposedOrNot (Free Public API)',
        url: 'https://xposedornot.com/',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: isTimeout
          ? 'XposedOrNot request timed out. Breach exposure could NOT be verified — no findings were fabricated.'
          : 'Unable to reach XposedOrNot right now. Breach exposure could NOT be verified — no findings were fabricated.',
      },
    };
  } finally {
    clearTimeout(checkTimer);
  }

  if (checkRes.status === 429) {
    const body = await checkRes.json().catch(() => null);
    const retryAfterSeconds = parseRetryAfterSeconds(checkRes.headers.get('retry-after'), body);
    const waitNote = retryAfterSeconds ? ` Try again in about ${retryAfterSeconds} second(s).` : ' Please retry shortly.';
    return {
      outcome: 'rate_limited',
      breaches: [],
      totalCount: 0,
      retryAfterSeconds,
      entry: {
        provider: 'XposedOrNot (Free Public API)',
        url: 'https://xposedornot.com/api_doc',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: `XposedOrNot free public API rate limit reached (HTTP 429).${waitNote} Breach exposure was NOT verified.`,
      },
    };
  }

  if (checkRes.status === 404) {
    const summary =
      'No matching breach records returned by XposedOrNot. This does NOT guarantee the email was never exposed in private, unlisted, or unindexed leaks.';
    if (xonCache.size >= XON_CACHE_MAX_ENTRIES) {
      const oldestKey = xonCache.keys().next().value;
      if (oldestKey) xonCache.delete(oldestKey);
    }
    xonCache.set(cacheKey, { expiresAtMs: Date.now() + XON_CACHE_TTL_MS, outcome: 'no_matches', breaches: [], totalCount: 0, summary, checkedAt });
    return {
      outcome: 'no_matches',
      breaches: [],
      totalCount: 0,
      entry: {
        provider: 'XposedOrNot (Free Public API)',
        url: 'https://xposedornot.com/',
        status: 'NO MATCH',
        checkedAt,
        summary,
      },
    };
  }

  if (!checkRes.ok) {
    return {
      outcome: 'unavailable',
      breaches: [],
      totalCount: 0,
      entry: {
        provider: 'XposedOrNot (Free Public API)',
        url: 'https://xposedornot.com/',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: `XposedOrNot returned HTTP ${checkRes.status}. Breach exposure could NOT be verified — no findings were fabricated.`,
      },
    };
  }

  const checkPayload = await checkRes.json().catch(() => null);
  const parsedCheck = parseXposedOrNotCheckEmail(checkPayload);

  if (parsedCheck.status === 'no_matches') {
    const summary =
      'No matching breach records returned by XposedOrNot. This does NOT guarantee the email was never exposed in private, unlisted, or unindexed leaks.';
    if (xonCache.size >= XON_CACHE_MAX_ENTRIES) {
      const oldestKey = xonCache.keys().next().value;
      if (oldestKey) xonCache.delete(oldestKey);
    }
    xonCache.set(cacheKey, { expiresAtMs: Date.now() + XON_CACHE_TTL_MS, outcome: 'no_matches', breaches: [], totalCount: 0, summary, checkedAt });
    return {
      outcome: 'no_matches',
      breaches: [],
      totalCount: 0,
      entry: {
        provider: 'XposedOrNot (Free Public API)',
        url: 'https://xposedornot.com/',
        status: 'NO MATCH',
        checkedAt,
        summary,
      },
    };
  }

  if (parsedCheck.status === 'invalid_response') {
    return {
      outcome: 'unavailable',
      breaches: [],
      totalCount: 0,
      entry: {
        provider: 'XposedOrNot (Free Public API)',
        url: 'https://xposedornot.com/',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: 'XposedOrNot returned an unexpected response format. Breach exposure could NOT be verified.',
      },
    };
  }

  // Enrich matched breaches using documented XposedOrNot breach-analytics endpoint (only called when matches exist)
  const fallbackBreaches: EmailBreachRecord[] = parsedCheck.breachNames.map((name) => ({
    name,
    dataClasses: [],
    isVerified: false,
    sourceName: 'XposedOrNot',
    sourceUrl: 'https://xposedornot.com/',
  }));

  let enrichedBreaches = fallbackBreaches;
  let totalCount = fallbackBreaches.length;
  let riskSummary: { label: string; score: number } | undefined;
  let enrichmentNote = '';

  const analyticsController = new AbortController();
  const analyticsTimer = setTimeout(() => analyticsController.abort(), 8000);
  try {
    const analyticsRes = await fetch(
      `https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(email)}`,
      {
        signal: analyticsController.signal,
        headers: {
          'User-Agent': 'AHMEX-Digital-Footprint-Inspector/1.0',
          Accept: 'application/json',
        },
      },
    );
    if (analyticsRes.status === 429) {
      enrichmentNote = ' Detailed breach metadata was temporarily rate-limited; displaying verified breach names from XposedOrNot.';
    } else if (analyticsRes.ok) {
      const analyticsPayload = await analyticsRes.json().catch(() => null);
      const parsedAnalytics = parseXposedOrNotAnalytics(analyticsPayload);
      if (parsedAnalytics.status === 'matches_found' && parsedAnalytics.breaches.length > 0) {
        enrichedBreaches = mergeEmailBreachRecords(parsedAnalytics.breaches, fallbackBreaches);
        totalCount = Math.max(parsedAnalytics.totalCount, enrichedBreaches.length);
        riskSummary = parsedAnalytics.riskSummary;
      }
    } else {
      enrichmentNote = ` Detailed breach metadata returned HTTP ${analyticsRes.status}; displaying breach names from XposedOrNot.`;
    }
  } catch {
    enrichmentNote = ' Detailed breach metadata timed out; displaying breach names from XposedOrNot.';
  } finally {
    clearTimeout(analyticsTimer);
  }

  const summary = `XposedOrNot reported ${totalCount} data breach record(s) matching this email address.${enrichmentNote} No passwords or raw credential dumps are retrieved.`;
  if (xonCache.size >= XON_CACHE_MAX_ENTRIES) {
    const oldestKey = xonCache.keys().next().value;
    if (oldestKey) xonCache.delete(oldestKey);
  }
  xonCache.set(cacheKey, {
    expiresAtMs: Date.now() + XON_CACHE_TTL_MS,
    outcome: 'matches_found',
    breaches: enrichedBreaches,
    totalCount,
    riskSummary,
    summary,
    checkedAt,
  });

  return {
    outcome: 'matches_found',
    breaches: enrichedBreaches,
    totalCount,
    riskSummary,
    entry: {
      provider: 'XposedOrNot (Free Public API)',
      url: 'https://xposedornot.com/',
      status: 'VERIFIED',
      checkedAt,
      summary,
    },
  };
}

async function queryOptionalHibp(
  email: string,
  checkedAt: string,
): Promise<{
  outcome: EmailBreachCheckOutcome;
  breaches: EmailBreachRecord[];
  entry: SourceEvidenceEntry;
} | null> {
  const hibpKey = process.env.HIBP_API_KEY?.trim();
  if (!hibpKey || /^MY_.*KEY$/i.test(hibpKey) || /^your[-_]/i.test(hibpKey)) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const res = await fetch(
      `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
      {
        signal: controller.signal,
        headers: {
          'hibp-api-key': hibpKey,
          'User-Agent': 'AHMEX-Digital-Footprint-Inspector',
          Accept: 'application/json',
        },
      },
    );
    if (res.status === 404) {
      return {
        outcome: 'no_matches',
        breaches: [],
        entry: {
          provider: 'Have I Been Pwned API v3 (Optional)',
          url: 'https://haveibeenpwned.com/',
          status: 'NO MATCH',
          checkedAt,
          summary:
            'No breach record matched this address in optional Have I Been Pwned API v3. Unlisted or private leaks cannot be ruled out.',
        },
      };
    }
    if (res.status === 429) {
      return {
        outcome: 'rate_limited',
        breaches: [],
        entry: {
          provider: 'Have I Been Pwned API v3 (Optional)',
          url: 'https://haveibeenpwned.com/',
          status: 'UNAVAILABLE',
          checkedAt,
          summary: 'Optional Have I Been Pwned API v3 rate limit reached (HTTP 429).',
        },
      };
    }
    if (res.ok) {
      const rawBreaches = (await res.json()) as Array<{
        Name?: string;
        Title?: string;
        Domain?: string;
        BreachDate?: string;
        AddedDate?: string;
        DataClasses?: string[];
        IsVerified?: boolean;
        Description?: string;
      }>;
      const mapped = rawBreaches.slice(0, 50).map((b) => ({
        name: sanitizeFeedText(b.Title || b.Name || 'Reported Breach', 100),
        domain: b.Domain ? sanitizeFeedText(b.Domain, 100) : undefined,
        breachDate: b.BreachDate,
        addedDate: b.AddedDate,
        dataClasses: Array.isArray(b.DataClasses) ? b.DataClasses.slice(0, 16) : [],
        isVerified: Boolean(b.IsVerified),
        description: b.Description ? sanitizeFeedText(b.Description, 280) : undefined,
        sourceName: 'Have I Been Pwned',
        sourceUrl: 'https://haveibeenpwned.com/',
      }));
      return {
        outcome: mapped.length > 0 ? 'matches_found' : 'no_matches',
        breaches: mapped,
        entry: {
          provider: 'Have I Been Pwned API v3 (Optional)',
          url: 'https://haveibeenpwned.com/',
          status: mapped.length > 0 ? 'VERIFIED' : 'NO MATCH',
          checkedAt,
          summary:
            mapped.length > 0
              ? `Returned ${mapped.length} documented breach record(s) from optional Have I Been Pwned API v3.`
              : 'No breach record returned by optional Have I Been Pwned API v3.',
        },
      };
    }
    return {
      outcome: 'unavailable',
      breaches: [],
      entry: {
        provider: 'Have I Been Pwned API v3 (Optional)',
        url: 'https://haveibeenpwned.com/',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: `Optional Have I Been Pwned API v3 returned HTTP ${res.status}.`,
      },
    };
  } catch {
    return {
      outcome: 'unavailable',
      breaches: [],
      entry: {
        provider: 'Have I Been Pwned API v3 (Optional)',
        url: 'https://haveibeenpwned.com/',
        status: 'UNAVAILABLE',
        checkedAt,
        summary: 'Optional Have I Been Pwned API v3 request timed out or failed.',
      },
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function analyzeEmailExposure(rawEmail: string): Promise<EmailInvestigationResult> {
  const email = rawEmail.trim().toLowerCase();
  if (!isValidEmailAddress(email)) {
    throw new Error('Enter a valid email address (for example, name@example.com).');
  }
  const rawDomain = email.split('@')[1] ?? '';
  const domainCheck = validateAuthorizedDomain(rawDomain);
  if (!domainCheck.valid) {
    throw new Error('Email domain must be a valid public domain (internal or reserved domains are blocked).');
  }

  const domain = domainCheck.domain;
  const checkedAt = new Date().toISOString();

  // Query free XposedOrNot API by default + optional HIBP API v3 (only if configured) + mail DNS + threat intel
  const [mxRecords, txtChunks, dmarcChunks, xonResult, hibpResult, otxResult, cacheResult] = await Promise.all([
    dns.resolveMx(domain).catch(() => []),
    dns.resolveTxt(domain).catch(() => [] as string[][]),
    dns.resolveTxt(`_dmarc.${domain}`).catch(() => [] as string[][]),
    queryXposedOrNot(email, checkedAt),
    queryOptionalHibp(email, checkedAt),
    queryOtxIndicator('domain', domain, checkedAt),
    matchCachedThreatIntel(domain, checkedAt),
  ]);

  const flatTxt = txtChunks.map((c) => c.join(''));
  const hasSpf = flatTxt.some((t) => t.toLowerCase().startsWith('v=spf1'));
  const hasDmarc = dmarcChunks.map((c) => c.join('')).some((t) => t.toLowerCase().startsWith('v=dmarc1'));

  // Merge breach results from free XposedOrNot + optional HIBP (deduplicated)
  const mergedBreaches = hibpResult
    ? mergeEmailBreachRecords(xonResult.breaches, hibpResult.breaches)
    : xonResult.breaches;
  const totalBreachesReported = Math.max(xonResult.totalCount, mergedBreaches.length);
  const displayedBreaches = mergedBreaches.slice(0, 50);

  const anyResponded =
    xonResult.outcome === 'matches_found' ||
    xonResult.outcome === 'no_matches' ||
    hibpResult?.outcome === 'matches_found' ||
    hibpResult?.outcome === 'no_matches';
  const anyRateLimited = xonResult.outcome === 'rate_limited' || hibpResult?.outcome === 'rate_limited';

  let breachCheckOutcome: EmailBreachCheckOutcome;
  let investigationStatus: EmailInvestigationResult['investigationStatus'];
  let breachDatabaseStatus: string;

  if (mergedBreaches.length > 0) {
    breachCheckOutcome = 'matches_found';
    investigationStatus = 'Verified exposure found';
    breachDatabaseStatus = hibpResult
      ? `Found ${totalBreachesReported} breach record(s) across XposedOrNot${hibpResult.outcome === 'matches_found' ? ' and optional Have I Been Pwned' : ''}.`
      : xonResult.entry.summary;
  } else if (anyResponded) {
    breachCheckOutcome = 'no_matches';
    investigationStatus = 'No exposure found in checked sources';
    breachDatabaseStatus = hibpResult && hibpResult.outcome === 'no_matches'
      ? 'No matching breach records found in XposedOrNot or optional Have I Been Pwned.'
      : xonResult.entry.summary;
  } else if (anyRateLimited) {
    breachCheckOutcome = 'rate_limited';
    investigationStatus = 'Rate limited';
    breachDatabaseStatus = xonResult.entry.summary;
  } else {
    breachCheckOutcome = 'unavailable';
    investigationStatus = 'Provider unavailable';
    breachDatabaseStatus = xonResult.entry.summary;
  }

  const mailScore = (mxRecords.length > 0 ? 0 : 15) + (hasSpf ? 0 : 18) + (hasDmarc ? 0 : 20);
  const breachScore =
    mergedBreaches.length > 0
      ? Math.max(Math.min(60, 25 + totalBreachesReported * 5), xonResult.riskSummary ? Math.round(xonResult.riskSummary.score * 0.65) : 0)
      : 0;
  const exposureScore = Math.min(100, mailScore + breachScore);

  const primaryBreachProvider =
    hibpResult && (hibpResult.outcome === 'matches_found' || hibpResult.outcome === 'no_matches')
      ? 'XposedOrNot (Free Public API) + Have I Been Pwned API v3'
      : 'XposedOrNot (Free Public API)';

  const sourcesChecked: SourceEvidenceEntry[] = [
    xonResult.entry,
    ...(hibpResult ? [hibpResult.entry] : []),
    {
      provider: 'Authoritative Public DNS (Mail Auth)',
      status: mxRecords.length > 0 || hasSpf || hasDmarc ? 'VERIFIED' : 'NO MATCH',
      checkedAt,
      summary: `MX: ${mxRecords.length > 0 ? `${mxRecords.length} record(s)` : 'None'} · SPF: ${hasSpf ? 'Present' : 'Not detected'} · DMARC: ${hasDmarc ? 'Present' : 'Not detected'}.`,
    },
    otxResult.entry,
    cacheResult.entry,
  ];

  const threatIntelMatches = [...otxResult.matches, ...cacheResult.matches];

  const isPlaceholderDomain = /^example\.(com|org|net)$/i.test(domain);
  const limitations = [
    '“No exposure found in checked sources” does NOT mean an email address has never been exposed in private, unlisted, or unindexed breaches.',
    'AHMEX never scrapes stolen credential dumps and never retrieves or displays passwords, authentication tokens, or private messages.',
    ...(isPlaceholderDomain && mergedBreaches.length > 0
      ? [`"${email}" uses a reserved RFC 2606 placeholder domain (${domain}). Matches shown are real records returned verbatim by the public breach API for that literal shared string, not a verified individual mailbox.`]
      : []),
    ...(breachCheckOutcome === 'rate_limited'
      ? ['The free XposedOrNot public API enforces IP-based rate limits (2/sec, 25/hr, 100/day). Wait briefly and retry — this status does NOT mean no breaches exist.']
      : []),
    ...(breachCheckOutcome === 'unavailable'
      ? ['The email breach provider could not be reached during this check. Only mail DNS (MX/SPF/DMARC) and reachable threat feeds were verified.']
      : []),
    ...(totalBreachesReported > displayedBreaches.length
      ? [`Displaying the ${displayedBreaches.length} most recent breach entries out of ${totalBreachesReported} total records reported by XposedOrNot.`]
      : []),
  ];

  const checklist = [
    'Use a unique password for this email inbox that is never reused on any other service.',
    'Enable phishing-resistant MFA (passkey/security key or authenticator app) on your primary email.',
    'Review inbox forwarding rules, delegates, and authorized third-party OAuth applications.',
    'Use email aliases for newsletters and retail sign-ups to limit the blast radius of future leaks.',
  ];

  return {
    email,
    emailDomain: domain,
    checkedAt,
    investigationStatus,
    breachCheckOutcome,
    primaryBreachProvider,
    totalBreachesReported,
    riskSummary: xonResult.riskSummary,
    retryAfterSeconds: xonResult.retryAfterSeconds,
    exposureScore,
    breachDatabaseStatus,
    breaches: displayedBreaches,
    domainMailPosture: {
      hasMx: mxRecords.length > 0,
      hasSpf,
      hasDmarc,
      mxRecords,
    },
    threatIntelMatches,
    sourcesChecked,
    limitations,
    checklist,
  };
}

export async function analyzeUrlExposure(rawUrl: string): Promise<UrlAnalysisResult> {
  const heuristics = analyzeUrlHeuristics(rawUrl);
  if (!heuristics.valid || !heuristics.normalizedUrl || !heuristics.hostname || !heuristics.protocol) {
    throw new Error(heuristics.error || 'Enter a valid http:// or https:// URL.');
  }

  const normalizedUrl = heuristics.normalizedUrl;
  const hostname = heuristics.hostname.replace(/^\[|\]$/g, '');
  const assessedAt = new Date().toISOString();

  // Check if hostname is literal IP or domain and block private/reserved ranges (SSRF guard)
  let aRecords: string[] = [];
  let aaaaRecords: string[] = [];
  let resolvesToPrivate = false;

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error('URLs pointing to private, loopback, link-local, or reserved IP addresses are blocked.');
    }
    if (net.isIPv4(hostname)) aRecords = [hostname];
    else aaaaRecords = [hostname];
  } else {
    const check = validateAuthorizedDomain(hostname);
    if (!check.valid) {
      throw new Error(check.error);
    }
    [aRecords, aaaaRecords] = await Promise.all([
      dns.resolve4(check.domain).catch(() => [] as string[]),
      dns.resolve6(check.domain).catch(() => [] as string[]),
    ]);
    if ([...aRecords, ...aaaaRecords].some((ip) => isPrivateOrReservedIp(ip))) {
      resolvesToPrivate = true;
      throw new Error('Target URL hostname resolves to a private, loopback, or reserved IP address and cannot be inspected.');
    }
  }

  const pinnedIp = aRecords[0] || aaaaRecords[0];

  // Safe inspection: NEVER fetch arbitrary untrusted HTTP response bodies or follow redirects.
  // Only check TLS handshake (when HTTPS & public IP), URLhaus, OTX, and local threat cache.
  const [tlsResult, urlhausUrlRes, otxResult, cacheResult] = await Promise.all([
    heuristics.isHttps && pinnedIp
      ? inspectTlsCertificate(hostname, pinnedIp)
      : Promise.resolve<UrlAnalysisResult['tls']>({
          available: false,
          valid: false,
          error: heuristics.isHttps
            ? 'No public IP resolved for TLS inspection.'
            : 'URL uses plain HTTP (no TLS encryption).',
        }),
    queryUrlhausLookup('url', normalizedUrl, assessedAt),
    net.isIP(hostname)
      ? queryOtxIndicator(net.isIPv4(hostname) ? 'IPv4' : 'IPv6', hostname, assessedAt)
      : queryOtxIndicator('domain', hostname, assessedAt),
    matchCachedThreatIntel(hostname, assessedAt),
  ]);

  const threatIntelMatches = [...urlhausUrlRes.matches, ...otxResult.matches, ...cacheResult.matches];
  const findings: DomainFinding[] = [];
  let exposureScore = heuristics.heuristicScore;

  if (urlhausUrlRes.matchCount > 0) {
    exposureScore = Math.min(100, exposureScore + 55);
    findings.push({
      id: 'url-urlhaus-match',
      category: 'Configuration',
      title: 'URL Listed in URLhaus Malware Database',
      severity: 'High',
      evidence: urlhausUrlRes.note,
      explanation: 'URLhaus maintains verified reports of URLs observed distributing malware.',
      recommendation: 'Do NOT open this URL in a browser. Block it at DNS/web proxy layers if unauthorized.',
      scoreImpact: 55,
    });
  }

  if (heuristics.heuristicFlags.length > 0) {
    findings.push({
      id: 'url-heuristics',
      category: 'Configuration',
      title: 'Suspicious URL Structure Indicators',
      severity: heuristics.heuristicScore >= 35 ? 'Medium' : 'Low',
      evidence: heuristics.heuristicFlags.join(' '),
      explanation: 'Structural anomalies can indicate phishing lures or deceptive redirects, though legitimate services can occasionally trigger individual cues.',
      recommendation: 'Verify the sender and domain independently via a known bookmark before interacting.',
      scoreImpact: heuristics.heuristicScore,
    });
  }

  if (heuristics.isHttps && tlsResult.available && !tlsResult.valid) {
    exposureScore = Math.min(100, exposureScore + 20);
    findings.push({
      id: 'url-tls-invalid',
      category: 'TLS',
      title: 'TLS Certificate Warning',
      severity: 'High',
      evidence: `TLS check on ${hostname}:443 reported an untrusted or expired certificate.`,
      explanation: 'An invalid certificate undermines transport trust.',
      recommendation: 'Avoid entering credentials or downloading files from hosts with invalid TLS certificates.',
      scoreImpact: 20,
    });
  }

  if (otxResult.matches.length > 0) {
    exposureScore = Math.min(100, exposureScore + 18);
    findings.push({
      id: 'url-otx-match',
      category: 'Configuration',
      title: 'Host Referenced in AlienVault OTX Pulses',
      severity: 'Medium',
      evidence: otxResult.entry.summary,
      explanation: 'Community threat pulses reference the host in this URL.',
      recommendation: 'Inspect the linked OTX pulses before trusting this destination.',
      scoreImpact: 18,
    });
  }

  if (cacheResult.matches.length > 0) {
    exposureScore = Math.min(100, exposureScore + 20);
    findings.push({
      id: 'url-cache-match',
      category: 'Configuration',
      title: 'Host Matched Live Threat Feed Record',
      severity: 'High',
      evidence: `Matched ${cacheResult.matches.length} record(s) in AHMEX live threat feeds.`,
      explanation: 'The destination host appears in synchronized threat intelligence reports.',
      recommendation: 'Treat the URL with extreme caution and verify with your security team.',
      scoreImpact: 20,
    });
  }

  let riskTier: UrlAnalysisResult['riskTier'] = 'Low Exposure';
  if (exposureScore >= 70) riskTier = 'High Exposure';
  else if (exposureScore >= 45) riskTier = 'Elevated Exposure';
  else if (exposureScore >= 20) riskTier = 'Moderate Exposure';

  const recommendations =
    findings.length > 0
      ? findings.map((f) => f.recommendation)
      : ['No immediate indicators triggered in checked sources. Always verify unexpected links before signing in.'];

  const sourcesChecked: SourceEvidenceEntry[] = [
    {
      provider: 'AHMEX URL Syntax & Heuristic Engine',
      status: heuristics.heuristicFlags.length > 0 ? 'REPORTED' : 'NO MATCH',
      checkedAt: assessedAt,
      summary:
        heuristics.heuristicFlags.length > 0
          ? `${heuristics.heuristicFlags.length} structural indicator(s) observed (score: ${heuristics.heuristicScore}/100).`
          : 'No deceptive URL syntax patterns flagged.',
    },
    {
      provider: 'Public DNS Resolution',
      status: aRecords.length > 0 || aaaaRecords.length > 0 ? 'VERIFIED' : 'NO MATCH',
      checkedAt: assessedAt,
      summary: `Resolved ${aRecords.length} IPv4 and ${aaaaRecords.length} IPv6 record(s). Private/loopback destinations are blocked.`,
    },
    {
      provider: 'TLS Certificate Inspection',
      status: heuristics.isHttps ? (tlsResult.available ? 'VERIFIED' : 'UNAVAILABLE') : 'UNAVAILABLE',
      checkedAt: assessedAt,
      summary: tlsResult.available
        ? `Issuer: ${tlsResult.issuer ?? 'Unknown'}, valid: ${tlsResult.valid ? 'Yes' : 'No'}.`
        : tlsResult.error || 'TLS check not performed.',
    },
    urlhausUrlRes.entry,
    otxResult.entry,
    cacheResult.entry,
  ];

  const limitations = [
    'For safety, AHMEX does NOT fetch webpage HTML bodies, execute JavaScript, or follow redirects to untrusted target URLs from the server.',
    'A low heuristic score or absence of threat feed matches does NOT guarantee a link is safe — newly created phishing URLs may not yet be indexed.',
  ];

  return {
    url: normalizedUrl,
    hostname,
    protocol: heuristics.protocol,
    assessedAt,
    exposureScore,
    riskTier,
    syntaxChecks: {
      isHttps: heuristics.isHttps,
      hasIpHost: heuristics.hasIpHost,
      hasAtSymbol: heuristics.hasAtSymbol,
      hasPunycode: heuristics.hasPunycode,
      hasSuspiciousTld: heuristics.hasSuspiciousTld,
      subdomainDepth: heuristics.subdomainDepth,
      urlLength: heuristics.urlLength,
      suspiciousKeywords: heuristics.suspiciousKeywords,
      heuristicFlags: heuristics.heuristicFlags,
    },
    dns: {
      aRecords,
      aaaaRecords,
      resolvesToPrivate,
    },
    tls: tlsResult,
    urlhaus: {
      available: urlhausUrlRes.available,
      matchCount: urlhausUrlRes.matchCount,
      status: urlhausUrlRes.entry.status,
      note: urlhausUrlRes.note,
    },
    threatIntelMatches,
    findings,
    recommendations,
    sourcesChecked,
    limitations,
  };
}
