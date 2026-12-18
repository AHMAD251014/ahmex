import test from 'node:test';
import assert from 'node:assert/strict';
import { filterThreatIncidents, computeThreatStatistics } from './threatFilter.ts';
import { calculateDomainExposureScore, calculatePrivacyAssessmentScore } from './exposureScoring.ts';
import { analyzeScamMessageDeterministic } from './scamAnalyzer.ts';
import { isPrivateOrReservedIp, validateAuthorizedDomain } from './ssrfGuard.ts';
import { safeExternalUrl } from './urlSafety.ts';
import type { ThreatFilterState, ThreatIncident } from '../types/ahmex.ts';

const NOW = Date.parse('2026-12-18T12:00:00Z');

const SAMPLE_INCIDENTS: ThreatIncident[] = [
  {
    id: 'inc-1',
    title: 'KEV Advisory CVE-2026-1001',
    category: 'Vulnerability Exploitation',
    severity: 'Critical',
    description: 'Exploited edge appliance vulnerability.',
    country: 'United States',
    region: 'North America',
    latitude: 38.9,
    longitude: -77.0,
    sourceName: 'CISA',
    sourceUrl: 'https://www.cisa.gov/',
    sourcePublishedAt: '2026-12-18T06:00:00Z',
    lastUpdatedAt: '2026-12-18T08:00:00Z',
    verificationStatus: 'Confirmed',
    confidence: 95,
    recordType: 'Vulnerability Intelligence',
    dataMode: 'cached',
    potentialImpact: 'Remote code execution on unpatched appliances.',
    recommendedActions: ['Apply vendor patch'],
  },
  {
    id: 'inc-2',
    title: 'Phishing Campaign Targeting Logistics',
    category: 'Phishing',
    severity: 'High',
    description: 'Credential harvesting campaign.',
    country: 'Germany',
    region: 'Europe',
    latitude: 52.5,
    longitude: 13.4,
    sourceName: 'URLhaus',
    sourceUrl: 'https://urlhaus.abuse.ch/',
    sourcePublishedAt: '2026-12-10T10:00:00Z',
    lastUpdatedAt: '2026-12-10T12:00:00Z',
    verificationStatus: 'Reported',
    confidence: 80,
    recordType: 'Threat Intelligence Indicator',
    dataMode: 'demonstration',
    potentialImpact: 'Credential theft.',
    recommendedActions: ['Enforce MFA'],
  },
];

const DEFAULT_FILTER: ThreatFilterState = {
  search: '',
  categories: [],
  severities: [],
  regions: [],
  sources: [],
  statuses: [],
  timePeriod: '30d',
  sortBy: 'latest',
};

test('filterThreatIncidents filters by category and timePeriod accurately', () => {
  const onlyPhishing = filterThreatIncidents(
    SAMPLE_INCIDENTS,
    { ...DEFAULT_FILTER, categories: ['Phishing'] },
    NOW,
  );
  assert.equal(onlyPhishing.length, 1);
  assert.equal(onlyPhishing[0].id, 'inc-2');

  const last24h = filterThreatIncidents(
    SAMPLE_INCIDENTS,
    { ...DEFAULT_FILTER, timePeriod: '24h' },
    NOW,
  );
  assert.equal(last24h.length, 1);
  assert.equal(last24h[0].id, 'inc-1');
});

test('computeThreatStatistics aggregates active selection accurately', () => {
  const stats = computeThreatStatistics(SAMPLE_INCIDENTS, NOW);
  assert.equal(stats.totalInPeriod, 2);
  assert.equal(stats.criticalCount, 1);
  assert.equal(stats.recentlyUpdatedCount, 1);
});

test('calculateDomainExposureScore stays bounded and does not over-penalize missing headers alone', () => {
  const res = calculateDomainExposureScore({
    httpsReachable: true,
    tlsValid: true,
    tlsDaysRemaining: 60,
    hasSpf: true,
    hasDmarc: true,
    missingHeaders: ['Content-Security-Policy'],
    subdomainCount: 3,
  });
  assert.equal(res.exposureScore < 20, true);
  assert.equal(res.riskTier, 'Low Exposure');
});

test('calculatePrivacyAssessmentScore rewards MFA and unique passwords', () => {
  const lowRisk = calculatePrivacyAssessmentScore({
    socialVisibility: 'private',
    accountPrivacyReviewed: 'recent',
    mfaAdoption: 'all_critical',
    passwordPractice: 'unique_manager',
    publicContactInfo: 'minimal',
    personalDetailsShared: 'minimal',
  });
  assert.equal(lowRisk.exposureScore, 0);

  const highRisk = calculatePrivacyAssessmentScore({
    socialVisibility: 'public',
    accountPrivacyReviewed: 'never',
    mfaAdoption: 'none',
    passwordPractice: 'reused',
    publicContactInfo: 'personal_exposed',
    personalDetailsShared: 'extensive',
  });
  assert.equal(highRisk.exposureScore, 100);
  assert.equal(highRisk.riskTier, 'High Exposure');
});

test('analyzeScamMessageDeterministic detects high risk urgency + gift card + IP link', () => {
  const result = analyzeScamMessageDeterministic(
    'URGENT: Your bank account will be suspended within 24 hours. Send a gift card or verify at http://192.0.2.55/login immediately!',
  );
  assert.equal(result.riskLevel, 'High Risk');
  assert.equal(result.detectedIndicators.length >= 3, true);
});

test('analyzeScamMessageDeterministic never claims uncertain messages are definitely safe', () => {
  const result = analyzeScamMessageDeterministic('Hello, let us meet for coffee tomorrow at 10am.');
  assert.equal(result.riskLevel, 'Low Indicators (Verify Independently)');
  assert.match(result.explanation, /never guarantees/i);
});

test('ssrfGuard blocks private, loopback, metadata, and invalid domains', () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('10.20.0.5'), true);
  assert.equal(isPrivateOrReservedIp('172.16.5.1'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.1'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('fe80::1'), true);
  assert.equal(isPrivateOrReservedIp('fc00::1'), true);
  assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);

  assert.equal(validateAuthorizedDomain('localhost').valid, false);
  assert.equal(validateAuthorizedDomain('127.0.0.1').valid, false);
  assert.equal(validateAuthorizedDomain('metadata.google.internal').valid, false);
  assert.equal(validateAuthorizedDomain('https://example.com/path').valid, true);
});

test('safeExternalUrl allows only http and https schemes', () => {
  assert.equal(safeExternalUrl('https://www.cisa.gov/advisory'), 'https://www.cisa.gov/advisory');
  assert.equal(safeExternalUrl('http://example.com'), 'http://example.com/');
  assert.equal(safeExternalUrl('javascript:alert(1)'), null);
  assert.equal(safeExternalUrl('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(safeExternalUrl('vbscript:msgbox(1)'), null);
  assert.equal(safeExternalUrl('not-a-url'), null);
  assert.equal(safeExternalUrl(null), null);
});
