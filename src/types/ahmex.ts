export type ThreatCategory =
  | 'Ransomware'
  | 'Phishing'
  | 'DDoS'
  | 'Malware'
  | 'Data Breach'
  | 'Vulnerability Exploitation'
  | 'Other Incidents';

export type ThreatSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Unknown';

export type ThreatRegion =
  | 'North America'
  | 'Europe'
  | 'Asia'
  | 'South America'
  | 'Africa'
  | 'Oceania';

export type ThreatSourceName =
  | 'CISA'
  | 'PKCERT'
  | 'CERT-In'
  | 'INCD'
  | 'URLhaus'
  | 'ThreatFox'
  | 'MalwareBazaar'
  | 'Feodo Tracker'
  | 'NVD'
  | 'AlienVault OTX'
  | 'AbuseIPDB'
  | 'TheHackerNews'
  | 'BleepingComputer'
  | 'SANS ISC'
  | 'AHMEX Advisory';

export type FocusCountryCode = 'PK' | 'IN' | 'IL';

export type LocationCategory =
  | 'confirmed_incident_location'
  | 'target_country'
  | 'indicator_infrastructure_location'
  | 'unknown';

export type SourceHealthState = 'LIVE' | 'RECENT' | 'STALE' | 'OFFLINE' | 'UNVERIFIED';

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

export type VerificationStatus = 'Confirmed' | 'Reported' | 'Under Investigation' | 'Unverified';

export type ThreatRecordType =
  | 'Reported Incident'
  | 'Vulnerability Intelligence'
  | 'Threat Intelligence Indicator'
  | 'IP Reputation Indicator'
  | 'Confirmed Source-Target';

export type DataFreshnessMode = 'live' | 'cached' | 'historical' | 'demonstration';

export interface ThreatIncident {
  id: string;
  title: string;
  category: ThreatCategory;
  severity: ThreatSeverity;
  description: string;
  affectedSector?: string;
  country: string;
  countryCode?: string;
  focusCountries?: FocusCountryCode[];
  region: ThreatRegion;
  latitude: number;
  longitude: number;
  locationCategory?: LocationCategory;
  locationNote?: string;
  sourceLat?: number;
  sourceLng?: number;
  sourceCountry?: string;
  connectionMeaning?: string;
  sourceName: ThreatSourceName;
  sourceUrl: string;
  sourcePublishedAt: string;
  firstSeenAt?: string;
  lastSeenAt?: string;
  ingestedAt?: string;
  lastUpdatedAt: string;
  verificationStatus: VerificationStatus;
  confidence: number; // 0 - 100
  recordType: ThreatRecordType;
  dataMode: DataFreshnessMode;
  potentialImpact: string;
  recommendedActions: string[];
  indicatorValue?: string;
  mitreTechniques?: MitreTechnique[];
  threatActor?: string;
  campaign?: string;
  supportingEvidence?: string[];
  analystAssessment?: string;
  isCriticalInfrastructure?: boolean;
  tags?: string[];
}

export interface ThreatFilterState {
  search: string;
  categories: ThreatCategory[];
  severities: ThreatSeverity[];
  regions: ThreatRegion[];
  countries?: string[];
  locationCategories?: LocationCategory[];
  sources: ThreatSourceName[];
  statuses: VerificationStatus[];
  timePeriod: '24h' | '7d' | '30d' | '90d' | 'all' | 'custom';
  customStart?: string;
  customEnd?: string;
  sortBy: 'latest' | 'severity' | 'category';
}

export interface ThreatSyncLog {
  id: string;
  provider: ThreatSourceName;
  scope?: FocusCountryCode | 'Global';
  status: 'success' | 'degraded' | 'unavailable';
  healthState?: SourceHealthState;
  dataMode: DataFreshnessMode;
  recordsProcessed: number;
  newRecords?: number;
  updatedRecords?: number;
  failedRequests?: number;
  message: string;
  syncedAt: string;
  lastSuccessAt?: string;
  freshnessThresholdMinutes?: number;
  durationMs?: number;
  providerUrl?: string;
  authRequired?: boolean;
  retryCount?: number;
  configured: boolean;
}

export interface ThreatIngestionMeta {
  lastPipelineRunAt: string;
  lastSuccessAt?: string;
  totalNew: number;
  totalUpdated: number;
  totalDeduplicated: number;
  totalFailedSources: number;
  syncIntervalSeconds: number;
  overallState: SourceHealthState;
}

export interface RegionalCountrySummary {
  code: FocusCountryCode;
  name: string;
  certName: string;
  certUrl: string;
  totalRecords: number;
  liveRecords: number;
  demoRecords: number;
  criticalCount: number;
  vulnerabilityCount: number;
  phishingCount: number;
  malwareCount: number;
  ransomwareCount: number;
  ddosCount: number;
  dataBreachCount: number;
  criticalInfraCount: number;
  actorCampaignCount: number;
  lastSyncedAt?: string;
  primarySourceState: SourceHealthState;
  byCategory: Array<{ category: string; count: number }>;
  bySeverity: Array<{ severity: string; count: number }>;
  sourcesPresent: Array<{ source: ThreatSourceName; count: number; state: SourceHealthState }>;
  recentIncidents: ThreatIncident[];
  coverageNote: string;
}

export interface RegionalComparisonData {
  countries: RegionalCountrySummary[];
  trendSeries: Array<{ date: string; PK: number; IN: number; IL: number }>;
  categoryComparison: Array<{ category: string; PK: number; IN: number; IL: number }>;
  severityComparison: Array<{ severity: string; PK: number; IN: number; IL: number }>;
  disclaimer: string;
}

export interface ThreatStatistics {
  totalInPeriod: number;
  criticalCount: number;
  mostReportedCategory: string;
  mostAffectedRegion: string;
  recentlyUpdatedCount: number;
  scopeNote: string;
  trendSeries: Array<{ date: string; count: number; critical: number }>;
  byCategory: Array<{ category: string; count: number }>;
  bySeverity: Array<{ severity: string; count: number }>;
  byRegion: Array<{ region: string; count: number }>;
}

export interface UsernameCheckResult {
  platform: string;
  profileUrl: string;
  status: 'Found' | 'Not Found' | 'Rate Limited' | 'Unverified';
  confidence: 'High' | 'Medium' | 'Low';
  verifiedAt: string;
  note: string;
}

export interface DomainFinding {
  id: string;
  category: 'DNS' | 'TLS' | 'Headers' | 'Subdomains' | 'Configuration';
  title: string;
  severity: 'High' | 'Medium' | 'Low' | 'Info';
  evidence: string;
  explanation: string;
  recommendation: string;
  scoreImpact: number;
}

export interface DomainAnalysisResult {
  domain: string;
  assessedAt: string;
  exposureScore: number;
  riskTier: 'Low Exposure' | 'Moderate Exposure' | 'Elevated Exposure' | 'High Exposure';
  scoreBreakdown: Array<{ category: string; points: number; maxPoints: number; reason: string }>;
  dns: {
    aRecords: string[];
    aaaaRecords: string[];
    mxRecords: Array<{ exchange: string; priority: number }>;
    nsRecords: string[];
    txtRecords: string[];
    hasSpf: boolean;
    hasDmarc: boolean;
    caaRecords: string[];
  };
  tls: {
    available: boolean;
    valid: boolean;
    issuer?: string;
    subject?: string;
    validFrom?: string;
    validTo?: string;
    daysRemaining?: number;
    protocol?: string;
    error?: string;
  };
  headers: {
    httpsReachable: boolean;
    statusCode?: number;
    present: Record<string, string>;
    missing: string[];
  };
  subdomains: {
    source: string;
    available: boolean;
    entries: string[];
    note: string;
  };
  findings: DomainFinding[];
  recommendations: string[];
}

export interface IpAnalysisResult {
  ip: string;
  ipVersion: 4 | 6;
  assessedAt: string;
  isPublic: boolean;
  exposureScore: number;
  riskTier: 'Low Exposure' | 'Moderate Exposure' | 'Elevated Exposure' | 'High Exposure';
  reverseDns: string[];
  geolocation: {
    available: boolean;
    country?: string;
    region?: string;
    city?: string;
    isp?: string;
    org?: string;
    asn?: string;
    note: string;
  };
  reputation: {
    provider: string;
    available: boolean;
    abuseConfidenceScore?: number;
    totalReports?: number;
    lastReportedAt?: string;
    note: string;
  };
  findings: DomainFinding[];
  recommendations: string[];
}

export interface PrivacyAssessmentAnswers {
  socialVisibility: 'private' | 'friends_only' | 'public';
  accountPrivacyReviewed: 'recent' | 'over_year' | 'never';
  mfaAdoption: 'all_critical' | 'some_accounts' | 'none';
  passwordPractice: 'unique_manager' | 'mostly_unique' | 'reused';
  publicContactInfo: 'minimal' | 'work_only' | 'personal_exposed';
  personalDetailsShared: 'minimal' | 'moderate' | 'extensive';
}

export interface SavedReport {
  id: string;
  userId: string;
  reportType: 'domain' | 'ip' | 'username' | 'privacy' | 'email_checklist';
  assetIdentifier: string;
  exposureScore: number;
  summary: string;
  findings: Array<{
    title: string;
    severity: string;
    evidence: string;
    confidence: string;
    recommendation: string;
  }>;
  recommendations: string[];
  createdAt: string;
}

export interface AcademyCourse {
  id: string;
  title: string;
  category: string;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  estimatedMinutes: number;
  summary: string;
  explanation: string[];
  practicalExample: {
    title: string;
    scenario: string;
    takeaway: string;
  };
  preventionTips: string[];
  quickCheck: {
    question: string;
    options: string[];
    correctIndex: number;
    explanation: string;
  };
}

export interface PhishingScenario {
  id: string;
  title: string;
  channel: 'Email' | 'SMS' | 'Direct Message';
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  senderName: string;
  senderAddress: string;
  subject?: string;
  timestamp: string;
  body: string;
  links: Array<{ label: string; actualUrl: string }>;
  attachment?: { filename: string; size: string };
  isPhishing: boolean;
  redFlags: string[];
  explanation: string;
}

export interface QuizQuestion {
  id: string;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  topic: string;
  scenario?: string;
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface ScamAnalysisResult {
  riskLevel: 'High Risk' | 'Moderate Suspicion' | 'Low Indicators (Verify Independently)';
  score: number;
  method: 'Rule-Based Heuristic Analysis' | 'Rule-Based + Gemini Intelligence';
  detectedIndicators: Array<{
    indicator: string;
    severity: 'High' | 'Medium' | 'Low';
    detail: string;
  }>;
  explanation: string;
  nextSteps: string[];
  aiSummary?: string;
  aiAvailable?: boolean;
}

export interface UserPreferences {
  showDemoBanner: boolean;
  aiExplanationsEnabled: boolean;
  alertCriticalAdvisories?: boolean;
  alertHighConfidenceIndicators?: boolean;
  alertMajorIncidents?: boolean;
  alertExploitedVulnerabilities?: boolean;
  alertSyncFailures?: boolean;
  alertFocusCountries?: FocusCountryCode[];
}

export interface UserProfile {
  id: string;
  displayName: string;
  email: string;
  role: 'analyst' | 'member';
  organization?: string;
  preferences?: UserPreferences;
  createdAt: string;
}

export interface AssessmentHistoryItem {
  id: string;
  userId: string;
  assetType: 'domain' | 'ip' | 'username' | 'privacy' | 'email_checklist';
  assetIdentifier: string;
  exposureScore: number;
  summary: string;
  findings?: Array<{
    title: string;
    severity: string;
    evidence: string;
    recommendation: string;
  }>;
  recommendations?: string[];
  createdAt: string;
}

export interface AcademyProgressState {
  completedLessons: string[];
  quizAttempts: Array<{
    id: string;
    difficulty: string;
    score: number;
    totalQuestions: number;
    createdAt: string;
  }>;
  phishingCompleted: string[];
  points: number;
  streakDays: number;
  badges: string[];
}
