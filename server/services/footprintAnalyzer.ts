import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { DomainAnalysisResult, DomainFinding, IpAnalysisResult, UsernameCheckResult } from '../../src/types/ahmex.ts';
import { isPrivateOrReservedIp, validateAuthorizedDomain } from '../../src/utils/ssrfGuard.ts';
import { buildDomainFindings, calculateDomainExposureScore } from '../../src/utils/exposureScoring.ts';

const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
];

async function inspectTlsCertificate(domain: string): Promise<DomainAnalysisResult['tls']> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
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
              ? pickStr(cert.subject.CN) || domain
              : domain;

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
      },
    );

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

async function inspectHttpHeaders(domain: string): Promise<DomainAnalysisResult['headers']> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(`https://${domain}/`, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: { 'User-Agent': 'AHMEX-Footprint-Inspector/1.0' },
    });
    const present: Record<string, string> = {};
    const missing: string[] = [];

    for (const h of SECURITY_HEADERS) {
      const val = res.headers.get(h);
      if (val) {
        present[h] = val;
      } else {
        missing.push(h);
      }
    }

    return {
      httpsReachable: true,
      statusCode: res.status,
      present,
      missing,
    };
  } catch {
    return {
      httpsReachable: false,
      present: {},
      missing: [...SECURITY_HEADERS],
    };
  } finally {
    clearTimeout(timer);
  }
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
        if (clean.endsWith(domain) && clean !== domain) {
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

export async function analyzeDomainExposure(rawDomain: string): Promise<DomainAnalysisResult> {
  const check = validateAuthorizedDomain(rawDomain);
  if (!check.valid) {
    throw new Error(check.error);
  }
  const domain = check.domain;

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

  const [tlsResult, headersResult, ctResult] = await Promise.all([
    inspectTlsCertificate(domain),
    inspectHttpHeaders(domain),
    inspectCertificateTransparency(domain),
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

  const recommendations =
    findings.length > 0
      ? findings.map((f) => f.recommendation)
      : ['Continue monitoring certificate expiration and DNS record integrity.'];

  return {
    domain,
    assessedAt: new Date().toISOString(),
    exposureScore: scoring.exposureScore,
    riskTier: scoring.riskTier,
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
    tls: tlsResult,
    headers: headersResult,
    subdomains: ctResult,
    findings,
    recommendations,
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
  let geolocation: IpAnalysisResult['geolocation'] = {
    available: false,
    note: 'Public IP geolocation/ASN lookup was unavailable or timed out.',
  };
  {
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
          geolocation = {
            available: true,
            country: data.country,
            region: data.region,
            city: data.city,
            isp: data.connection?.isp,
            org: data.connection?.org,
            asn: data.connection?.asn ? `AS${data.connection.asn}` : undefined,
            note: 'Approximate network registration/geolocation only — does not identify an individual or prove malicious attribution.',
          };
        } else {
          geolocation = {
            available: false,
            note: data.message || 'Lookup service could not resolve metadata for this IP.',
          };
        }
      }
    } catch {
      geolocation = {
        available: false,
        note: 'Public IP geolocation/ASN service timed out or could not be reached.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  // Optional AbuseIPDB reputation check (only when API key is configured server-side)
  let reputation: IpAnalysisResult['reputation'] = {
    provider: 'AbuseIPDB',
    available: false,
    note: 'ABUSEIPDB_API_KEY is not configured. Reputation score was not checked and is not estimated.',
  };
  const abuseKey = process.env.ABUSEIPDB_API_KEY?.trim();
  if (abuseKey) {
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
        reputation = {
          provider: 'AbuseIPDB',
          available: true,
          abuseConfidenceScore: json.data?.abuseConfidenceScore ?? 0,
          totalReports: json.data?.totalReports ?? 0,
          lastReportedAt: json.data?.lastReportedAt ?? undefined,
          note: 'Live reputation score returned from AbuseIPDB community reports (last 90 days).',
        };
      } else {
        reputation = {
          provider: 'AbuseIPDB',
          available: false,
          note: `AbuseIPDB returned HTTP ${res.status}. Reputation could not be verified.`,
        };
      }
    } catch {
      reputation = {
        provider: 'AbuseIPDB',
        available: false,
        note: 'AbuseIPDB reputation check timed out or failed.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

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
      title: 'Reputation Lookup Unavailable',
      severity: 'Info',
      evidence: reputation.note,
      explanation: 'Score reflects limited public telemetry only (PTR/ASN metadata); live abuse reputation was not evaluated.',
      recommendation: 'Configure ABUSEIPDB_API_KEY in server environment secrets to enable live IP abuse checks.',
      scoreImpact: 0,
    });
    recommendations.push('Cross-check this IP against official threat reputation services before trusting or blocking it.');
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
    findings,
    recommendations,
  };
}
