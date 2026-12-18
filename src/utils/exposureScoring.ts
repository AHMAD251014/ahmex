import type { DomainFinding, PrivacyAssessmentAnswers } from '../types/ahmex.ts';

export interface DomainExposureInput {
  httpsReachable: boolean;
  tlsValid: boolean;
  tlsDaysRemaining?: number;
  hasSpf: boolean;
  hasDmarc: boolean;
  missingHeaders: string[];
  subdomainCount: number;
}

export interface ScoreBreakdownItem {
  category: string;
  points: number;
  maxPoints: number;
  reason: string;
}

export function calculateDomainExposureScore(input: DomainExposureInput): {
  exposureScore: number;
  riskTier: 'Low Exposure' | 'Moderate Exposure' | 'Elevated Exposure' | 'High Exposure';
  scoreBreakdown: ScoreBreakdownItem[];
} {
  const breakdown: ScoreBreakdownItem[] = [];

  // 1. Transport & TLS (max 30 points)
  let tlsPoints = 0;
  let tlsReason = 'HTTPS reachable with valid TLS certificate.';
  if (!input.httpsReachable) {
    tlsPoints = 30;
    tlsReason = 'HTTPS endpoint was not reachable during inspection.';
  } else if (!input.tlsValid) {
    tlsPoints = 25;
    tlsReason = 'TLS certificate validation reported an issue or expired chain.';
  } else if (typeof input.tlsDaysRemaining === 'number' && input.tlsDaysRemaining < 14) {
    tlsPoints = 12;
    tlsReason = `TLS certificate expires soon (${input.tlsDaysRemaining} days remaining).`;
  }
  breakdown.push({
    category: 'Transport & TLS Posture',
    points: tlsPoints,
    maxPoints: 30,
    reason: tlsReason,
  });

  // 2. Email Authentication DNS (max 25 points)
  let dnsPoints = 0;
  const dnsMissing: string[] = [];
  if (!input.hasSpf) {
    dnsPoints += 12;
    dnsMissing.push('SPF');
  }
  if (!input.hasDmarc) {
    dnsPoints += 13;
    dnsMissing.push('DMARC');
  }
  breakdown.push({
    category: 'Email Spoofing Controls (SPF/DMARC)',
    points: dnsPoints,
    maxPoints: 25,
    reason:
      dnsMissing.length === 0
        ? 'Both SPF and DMARC TXT records detected.'
        : `Missing ${dnsMissing.join(' and ')} DNS records, which weakens domain spoofing defenses.`,
  });

  // 3. HTTP Security Headers (max 25 points)
  // Note: Missing headers indicate hardening opportunities, never active compromise.
  const headerWeight = Math.min(25, input.missingHeaders.length * 4);
  breakdown.push({
    category: 'HTTP Security Headers',
    points: headerWeight,
    maxPoints: 25,
    reason:
      input.missingHeaders.length === 0
        ? 'All checked HTTP hardening headers are present.'
        : `${input.missingHeaders.length} recommended hardening header(s) absent (${input.missingHeaders.slice(0, 3).join(', ')}).`,
  });

  // 4. Public Attack Surface / Subdomains (max 20 points)
  let surfacePoints = 4;
  let surfaceReason = 'Minimal public subdomain footprint observed.';
  if (input.subdomainCount > 25) {
    surfacePoints = 18;
    surfaceReason = `${input.subdomainCount} public subdomains indexed in certificate transparency logs — review for stale hosts.`;
  } else if (input.subdomainCount > 8) {
    surfacePoints = 10;
    surfaceReason = `${input.subdomainCount} public subdomains observed in certificate transparency logs.`;
  }
  breakdown.push({
    category: 'Public Subdomain Footprint',
    points: surfacePoints,
    maxPoints: 20,
    reason: surfaceReason,
  });

  const exposureScore = Math.min(
    100,
    breakdown.reduce((acc, item) => acc + item.points, 0),
  );

  let riskTier: 'Low Exposure' | 'Moderate Exposure' | 'Elevated Exposure' | 'High Exposure' = 'Low Exposure';
  if (exposureScore >= 70) riskTier = 'High Exposure';
  else if (exposureScore >= 45) riskTier = 'Elevated Exposure';
  else if (exposureScore >= 20) riskTier = 'Moderate Exposure';

  return { exposureScore, riskTier, scoreBreakdown: breakdown };
}

export function calculatePrivacyAssessmentScore(answers: PrivacyAssessmentAnswers): {
  exposureScore: number;
  riskTier: 'Low Exposure' | 'Moderate Exposure' | 'Elevated Exposure' | 'High Exposure';
  breakdown: ScoreBreakdownItem[];
  recommendations: string[];
} {
  const breakdown: ScoreBreakdownItem[] = [];
  const recommendations: string[] = [];

  const socialMap = { private: 0, friends_only: 8, public: 18 } as const;
  const socialPts = socialMap[answers.socialVisibility];
  breakdown.push({
    category: 'Social Profile Visibility',
    points: socialPts,
    maxPoints: 18,
    reason:
      answers.socialVisibility === 'private'
        ? 'Accounts restricted from public indexing.'
        : 'Public or semi-public social posts increase OSINT profiling surface.',
  });
  if (socialPts > 0) {
    recommendations.push('Audit social media audience controls and restrict follower lists or personal bio details.');
  }

  const reviewMap = { recent: 0, over_year: 8, never: 14 } as const;
  const reviewPts = reviewMap[answers.accountPrivacyReviewed];
  breakdown.push({
    category: 'Privacy Setting Hygiene',
    points: reviewPts,
    maxPoints: 14,
    reason:
      reviewPts === 0 ? 'Privacy settings reviewed recently.' : 'Default app permissions often expand over time.',
  });
  if (reviewPts > 0) {
    recommendations.push('Schedule a quarterly privacy checkup across primary email, cloud, and social accounts.');
  }

  const mfaMap = { all_critical: 0, some_accounts: 14, none: 26 } as const;
  const mfaPts = mfaMap[answers.mfaAdoption];
  breakdown.push({
    category: 'Multi-Factor Authentication',
    points: mfaPts,
    maxPoints: 26,
    reason:
      mfaPts === 0
        ? 'MFA enabled on critical accounts.'
        : 'Accounts without phishing-resistant MFA are vulnerable to credential takeover.',
  });
  if (mfaPts > 0) {
    recommendations.push('Enable app-based TOTP or hardware security keys (passkeys) on email, banking, and GitHub.');
  }

  const pwMap = { unique_manager: 0, mostly_unique: 10, reused: 22 } as const;
  const pwPts = pwMap[answers.passwordPractice];
  breakdown.push({
    category: 'Credential Uniqueness',
    points: pwPts,
    maxPoints: 22,
    reason:
      pwPts === 0
        ? 'Unique passwords managed securely.'
        : 'Password reuse amplifies single-service breaches into multi-account compromise.',
  });
  if (pwPts > 0) {
    recommendations.push('Adopt a password manager and replace any reused passwords with unique 16+ character passphrases.');
  }

  const contactMap = { minimal: 0, work_only: 5, personal_exposed: 12 } as const;
  const contactPts = contactMap[answers.publicContactInfo];
  breakdown.push({
    category: 'Public Contact Exposure',
    points: contactPts,
    maxPoints: 12,
    reason:
      contactPts === 0
        ? 'Personal phone and email kept off public pages.'
        : 'Publicly listed personal phone/email increases targeted phishing and SIM-swap risk.',
  });
  if (contactPts > 0) {
    recommendations.push('Use email aliases for public registrations and remove personal phone numbers from public bios.');
  }

  const detailMap = { minimal: 0, moderate: 4, extensive: 8 } as const;
  const detailPts = detailMap[answers.personalDetailsShared];
  breakdown.push({
    category: 'Personal Metadata Sharing',
    points: detailPts,
    maxPoints: 8,
    reason:
      detailPts === 0
        ? 'Minimal personal milestones shared publicly.'
        : 'Public birthdates, locations, and employer details assist social engineering.',
  });
  if (detailPts > 0) {
    recommendations.push('Avoid posting travel dates, home neighborhood clues, or security-question answers publicly.');
  }

  const exposureScore = Math.min(
    100,
    breakdown.reduce((sum, item) => sum + item.points, 0),
  );
  let riskTier: 'Low Exposure' | 'Moderate Exposure' | 'Elevated Exposure' | 'High Exposure' = 'Low Exposure';
  if (exposureScore >= 70) riskTier = 'High Exposure';
  else if (exposureScore >= 45) riskTier = 'Elevated Exposure';
  else if (exposureScore >= 20) riskTier = 'Moderate Exposure';

  if (recommendations.length === 0) {
    recommendations.push('Maintain your current privacy controls and periodically review third-party OAuth app grants.');
  }

  return { exposureScore, riskTier, breakdown, recommendations };
}

export function buildDomainFindings(params: {
  domain: string;
  httpsReachable: boolean;
  tlsValid: boolean;
  tlsDaysRemaining?: number;
  hasSpf: boolean;
  hasDmarc: boolean;
  missingHeaders: string[];
  subdomainCount: number;
}): DomainFinding[] {
  const findings: DomainFinding[] = [];

  if (!params.httpsReachable) {
    findings.push({
      id: 'https-unreachable',
      category: 'TLS',
      title: 'HTTPS Endpoint Unreachable',
      severity: 'High',
      evidence: `Attempted HTTPS request to https://${params.domain} failed or timed out.`,
      explanation: 'Public visitors may be forced onto unencrypted HTTP or encounter connection errors.',
      recommendation: 'Verify TLS listener configuration on port 443 and enforce HTTPS redirects.',
      scoreImpact: 30,
    });
  } else if (!params.tlsValid) {
    findings.push({
      id: 'tls-invalid',
      category: 'TLS',
      title: 'TLS Certificate Validation Warning',
      severity: 'High',
      evidence: `TLS handshake to ${params.domain}:443 reported an untrusted or expired certificate.`,
      explanation: 'Browsers display security warnings when certificates are expired, self-signed, or mismatched.',
      recommendation: 'Renew or reissue the TLS certificate via a trusted CA and verify intermediate chains.',
      scoreImpact: 25,
    });
  } else if (typeof params.tlsDaysRemaining === 'number' && params.tlsDaysRemaining < 14) {
    findings.push({
      id: 'tls-expiring',
      category: 'TLS',
      title: 'TLS Certificate Nearing Expiration',
      severity: 'Medium',
      evidence: `Certificate expires in ${params.tlsDaysRemaining} day(s).`,
      explanation: 'Short remaining validity increases outage risk if automated renewal fails.',
      recommendation: 'Check ACME/Certbot renewal timers immediately.',
      scoreImpact: 12,
    });
  }

  if (!params.hasSpf) {
    findings.push({
      id: 'dns-no-spf',
      category: 'DNS',
      title: 'Missing SPF Record',
      severity: 'Medium',
      evidence: `No TXT record starting with "v=spf1" found for ${params.domain}.`,
      explanation: 'Without SPF, receiving mail servers cannot easily verify which hosts are authorized to send mail for your domain.',
      recommendation: 'Publish a restrictive SPF TXT record listing authorized mail senders.',
      scoreImpact: 12,
    });
  }

  if (!params.hasDmarc) {
    findings.push({
      id: 'dns-no-dmarc',
      category: 'DNS',
      title: 'Missing DMARC Policy',
      severity: 'Medium',
      evidence: `No DMARC TXT record found at _dmarc.${params.domain}.`,
      explanation: 'DMARC instructs receiving mail providers how to handle messages that fail SPF/DKIM checks.',
      recommendation: 'Publish a _dmarc TXT record starting with p=none for monitoring, then move to p=quarantine or p=reject.',
      scoreImpact: 13,
    });
  }

  if (params.missingHeaders.length > 0) {
    findings.push({
      id: 'headers-missing',
      category: 'Headers',
      title: 'Recommended HTTP Hardening Headers Absent',
      severity: 'Low',
      evidence: `Headers not observed in response: ${params.missingHeaders.join(', ')}.`,
      explanation:
        'Missing security headers are defense-in-depth hardening opportunities and do not mean the domain is compromised.',
      recommendation: 'Add Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options, and Referrer-Policy at your web server or CDN.',
      scoreImpact: Math.min(25, params.missingHeaders.length * 4),
    });
  }

  if (params.subdomainCount > 8) {
    findings.push({
      id: 'ct-subdomains',
      category: 'Subdomains',
      title: 'Public Subdomain Enumeration Surface',
      severity: params.subdomainCount > 25 ? 'Medium' : 'Info',
      evidence: `${params.subdomainCount} distinct hostnames observed in public Certificate Transparency logs.`,
      explanation: 'Public CT logs reveal subdomain names to anyone; forgotten staging or dev subdomains increase exposure.',
      recommendation: 'Review active subdomains and decommission unused DNS records or internal-only hostnames.',
      scoreImpact: params.subdomainCount > 25 ? 18 : 10,
    });
  }

  return findings;
}
