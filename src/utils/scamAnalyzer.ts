import type { ScamAnalysisResult } from '../types/ahmex.ts';

const URGENCY_PATTERNS = [
  /\burgent\b/i,
  /\bimmediately\b/i,
  /\bwithin\s+\d+\s*(hours?|minutes?|hrs?)\b/i,
  /\baccount\s+(will\s+be\s+)?(suspended|locked|closed|terminated)\b/i,
  /\bfinal\s+(warning|notice)\b/i,
  /\bact\s+now\b/i,
  /\bverify\s+immediately\b/i,
];

const FINANCIAL_PATTERNS = [
  /\b(gift\s*card|steam\s*card|apple\s*card|itunes)\b/i,
  /\b(wire\s*transfer|western\s*union|zelle|cashapp|bitcoin|usdt|crypto\s*wallet)\b/i,
  /\b(credit\s*card|cvv|pin\s*number|bank\s*account|routing\s*number|ssn|social\s*security)\b/i,
  /\b(refund|unclaimed\s+prize|lottery|inheritance|tax\s+rebate)\b/i,
  /\b(otp|one[- ]time\s*(code|password)|verification\s*code)\b/i,
];

const IMPERSONATION_PATTERNS = [
  /\b(irs|hmrc|tax\s*agency|customs|post\s*office|usps|fedex|dhl|ups)\b/i,
  /\b(paypal|amazon|apple\s*support|microsoft\s*security|bank\s*fraud\s*department|ceo|hr\s*department)\b/i,
  /\b(dear\s+customer|dear\s+user|valued\s+member)\b/i,
];

const SUSPICIOUS_URL_REGEX = /https?:\/\/[^\s]+/gi;

const SHORTENER_HOSTS = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'ow.ly', 'cutt.ly'];

export function analyzeScamMessageDeterministic(rawMessage: string): ScamAnalysisResult {
  const message = rawMessage.trim();
  const indicators: ScamAnalysisResult['detectedIndicators'] = [];
  let score = 0;

  // 1. Urgency / Pressure tactics
  const urgencyMatches = URGENCY_PATTERNS.filter((rx) => rx.test(message));
  if (urgencyMatches.length > 0) {
    score += Math.min(30, urgencyMatches.length * 14);
    indicators.push({
      indicator: 'Urgency & Pressure Language',
      severity: urgencyMatches.length >= 2 ? 'High' : 'Medium',
      detail: 'The message pressures the recipient to act quickly or threatens account suspension.',
    });
  }

  // 2. Financial / Credential / OTP Requests
  const financialMatches = FINANCIAL_PATTERNS.filter((rx) => rx.test(message));
  if (financialMatches.length > 0) {
    score += Math.min(35, financialMatches.length * 18);
    indicators.push({
      indicator: 'Sensitive Financial or Credential Request',
      severity: 'High',
      detail: 'Detected references to payment details, gift cards, cryptocurrency, or one-time security codes.',
    });
  }

  // 3. Impersonation patterns
  const impersonationMatches = IMPERSONATION_PATTERNS.filter((rx) => rx.test(message));
  if (impersonationMatches.length > 0) {
    score += Math.min(20, impersonationMatches.length * 10);
    indicators.push({
      indicator: 'Authority or Brand Impersonation Cue',
      severity: 'Medium',
      detail: 'Mentions a well-known institution, delivery carrier, or generic greeting common in impersonation templates.',
    });
  }

  // 4. Suspicious URLs / IP URLs / Shorteners
  const urls = message.match(SUSPICIOUS_URL_REGEX) ?? [];
  if (urls.length > 0) {
    let urlRiskAdded = false;
    for (const urlStr of urls) {
      try {
        const parsed = new URL(urlStr);
        const host = parsed.hostname.toLowerCase();
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
          score += 25;
          indicators.push({
            indicator: 'Direct IP Address Link',
            severity: 'High',
            detail: `Link points directly to raw IP host (${host}) rather than a verified organization domain.`,
          });
          urlRiskAdded = true;
        } else if (SHORTENER_HOSTS.some((s) => host === s || host.endsWith('.' + s))) {
          score += 18;
          indicators.push({
            indicator: 'Shortened Destination URL',
            severity: 'Medium',
            detail: `Uses URL shortener (${host}) which obscures the final destination domain.`,
          });
          urlRiskAdded = true;
        } else if (host.includes('xn--')) {
          score += 25;
          indicators.push({
            indicator: 'Punycode / Lookalike Domain',
            severity: 'High',
            detail: `Domain (${host}) uses punycode encoding that can disguise lookalike characters.`,
          });
          urlRiskAdded = true;
        }
      } catch {
        // Ignore malformed URL tokens
      }
    }
    if (!urlRiskAdded) {
      score += 8;
      indicators.push({
        indicator: 'Embedded External Link',
        severity: 'Low',
        detail: `Contains ${urls.length} link(s). Always confirm the domain independently via bookmarks before signing in.`,
      });
    }
  }

  const boundedScore = Math.min(100, score);
  let riskLevel: ScamAnalysisResult['riskLevel'] = 'Low Indicators (Verify Independently)';
  if (boundedScore >= 55) {
    riskLevel = 'High Risk';
  } else if (boundedScore >= 25) {
    riskLevel = 'Moderate Suspicion';
  }

  const explanation =
    indicators.length > 0
      ? `Rule-based inspection identified ${indicators.length} common social-engineering pattern(s). Treat unsolicited requests for action, links, or codes with caution until verified through an independent official channel.`
      : 'No overt automated scam signatures matched, but absence of automated indicators never guarantees a message is safe. Always verify the sender out-of-band.';

  return {
    riskLevel,
    score: boundedScore,
    method: 'Rule-Based Heuristic Analysis',
    detectedIndicators: indicators,
    explanation,
    nextSteps: [
      'Do not click links or reply directly to the message.',
      'If it claims to be from your bank, employer, or delivery carrier, open their official app or type their known website manually.',
      'Never share one-time passcodes (OTP), passwords, or gift card numbers with anyone.',
      'Report suspicious messages to your email provider or IT security team.',
    ],
  };
}
