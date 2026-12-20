import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  Globe,
  History,
  Link2,
  Lock,
  Mail,
  Network,
  RefreshCw,
  Save,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserCheck,
} from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { EvidenceLedgerCard } from '../components/EvidenceLedgerCard.tsx';
import { SeverityLabel } from '../components/SeverityText.tsx';
import { apiUrl, fetchWithTimeout, parseApiResponse } from '../utils/safeApi.ts';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { exportReportToPdf } from '../utils/pdfExport.ts';
import { safeExternalUrl } from '../utils/urlSafety.ts';
import type {
  AssessmentHistoryItem,
  DomainAnalysisResult,
  EmailInvestigationResult,
  IpAnalysisResult,
  PrivacyAssessmentAnswers,
  UrlAnalysisResult,
  UsernameCheckResult,
} from '../types/ahmex.ts';

type FootprintTab = 'domain' | 'ip' | 'url' | 'username' | 'email' | 'privacy' | 'history';

const VALID_TABS: FootprintTab[] = ['domain', 'ip', 'url', 'username', 'email', 'privacy', 'history'];

const TYPE_LABELS: Record<AssessmentHistoryItem['assetType'], string> = {
  domain: 'Domain',
  ip: 'IP Address',
  url: 'URL',
  username: 'Username',
  privacy: 'Privacy',
  email: 'Email',
  email_checklist: 'Email Posture',
};

interface PrivacyResult {
  assessedAt: string;
  exposureScore: number;
  riskTier: string;
  breakdown: Array<{ category: string; points: number; maxPoints: number; reason: string }>;
  recommendations: string[];
}

export default function FootprintPage() {
  const { isAuthenticated, authChecked, authFetch, preferences } = useAuth();
  const aiEnabled = preferences.aiExplanationsEnabled;
  const { showToast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const initialTabParam = searchParams.get('tab') as FootprintTab | null;
  const [activeTab, setActiveTab] = useState<FootprintTab>(
    initialTabParam && VALID_TABS.includes(initialTabParam) ? initialTabParam : 'domain',
  );

  useEffect(() => {
    const param = searchParams.get('tab') as FootprintTab | null;
    if (param && VALID_TABS.includes(param) && param !== activeTab) {
      setActiveTab(param);
    }
  }, [searchParams, activeTab]);

  const switchTab = (tab: FootprintTab) => {
    setActiveTab(tab);
    const next = new URLSearchParams(searchParams);
    next.set('tab', tab);
    setSearchParams(next, { replace: true });
  };

  // Domain state
  const [domainInput, setDomainInput] = useState('');
  const [authorizedConfirm, setAuthorizedConfirm] = useState(false);
  const [domainLoading, setDomainLoading] = useState(false);
  const [domainError, setDomainError] = useState<string | null>(null);
  const [domainResult, setDomainResult] = useState<DomainAnalysisResult | null>(null);
  const [aiFindingText, setAiFindingText] = useState<string | null>(null);
  const [aiLoading, setAiLoading] = useState(false);

  // IP state
  const [ipInput, setIpInput] = useState('');
  const [ipAuthorizedConfirm, setIpAuthorizedConfirm] = useState(false);
  const [ipLoading, setIpLoading] = useState(false);
  const [ipError, setIpError] = useState<string | null>(null);
  const [ipResult, setIpResult] = useState<IpAnalysisResult | null>(null);
  const [ipAiText, setIpAiText] = useState<string | null>(null);
  const [ipAiLoading, setIpAiLoading] = useState(false);

  // URL investigation state
  const [urlInput, setUrlInput] = useState('');
  const [urlLoading, setUrlLoading] = useState(false);
  const [urlError, setUrlError] = useState<string | null>(null);
  const [urlResult, setUrlResult] = useState<UrlAnalysisResult | null>(null);

  // Username state
  const [usernameInput, setUsernameInput] = useState('');
  const [usernameLoading, setUsernameLoading] = useState(false);
  const [usernameError, setUsernameError] = useState<string | null>(null);
  const [usernameResults, setUsernameResults] = useState<{
    username: string;
    exposureScore: number;
    checkedAt: string;
    results: UsernameCheckResult[];
  } | null>(null);

  // Email investigation state
  const [emailInput, setEmailInput] = useState('');
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailError, setEmailError] = useState<string | null>(null);
  const [emailResult, setEmailResult] = useState<EmailInvestigationResult | null>(null);

  // Privacy state
  const [privacyAnswers, setPrivacyAnswers] = useState<PrivacyAssessmentAnswers>({
    socialVisibility: 'friends_only',
    accountPrivacyReviewed: 'recent',
    mfaAdoption: 'all_critical',
    passwordPractice: 'unique_manager',
    publicContactInfo: 'minimal',
    personalDetailsShared: 'minimal',
  });
  const [privacyResult, setPrivacyResult] = useState<PrivacyResult | null>(null);
  const [privacyLoading, setPrivacyLoading] = useState(false);

  // History state
  const [historyItems, setHistoryItems] = useState<AssessmentHistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [expandedHistoryId, setExpandedHistoryId] = useState<string | null>(null);
  const [confirmClearHistory, setConfirmClearHistory] = useState(false);

  const loadHistory = useCallback(async () => {
    if (!isAuthenticated) {
      setHistoryItems([]);
      return;
    }
    setHistoryLoading(true);
    setHistoryError(null);
    try {
      const res = await authFetch('/api/footprint/history');
      const parsed = await parseApiResponse<{ assessments?: AssessmentHistoryItem[]; error?: string }>(
        res,
        'Unable to load scan history.',
      );
      if (!parsed.ok) {
        setHistoryError(parsed.error);
        return;
      }
      setHistoryItems(parsed.data.assessments ?? []);
    } catch {
      setHistoryError('Network error loading scan history.');
    } finally {
      setHistoryLoading(false);
    }
  }, [isAuthenticated, authFetch]);

  useEffect(() => {
    if (activeTab === 'history' && authChecked && isAuthenticated) {
      void loadHistory();
    }
  }, [activeTab, authChecked, isAuthenticated, loadHistory]);

  const handleDomainAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setDomainError(null);
    setAiFindingText(null);
    setDomainLoading(true);
    try {
      const res = await authFetch('/api/footprint/domain', {
        method: 'POST',
        body: JSON.stringify({ domain: domainInput, authorizedConfirmation: authorizedConfirm }),
      });
      const parsed = await parseApiResponse<{ analysis?: DomainAnalysisResult; error?: string }>(
        res,
        'Unable to analyze domain.',
      );
      if (!parsed.ok || !parsed.data.analysis) {
        setDomainError(!parsed.ok ? parsed.error : 'Unable to analyze domain.');
        setDomainResult(null);
      } else {
        setDomainResult(parsed.data.analysis);
        showToast(`Domain inspection complete for ${parsed.data.analysis.domain}`, 'success');
      }
    } catch {
      setDomainError('Network error communicating with footprint analyzer.');
    } finally {
      setDomainLoading(false);
    }
  };

  const handleAiExplainDomain = async () => {
    if (!domainResult || !aiEnabled) return;
    setAiLoading(true);
    try {
      const res = await fetchWithTimeout(
        apiUrl('/api/ai/explain-finding'),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            asset: domainResult.domain,
            exposureScore: domainResult.exposureScore,
            findings: domainResult.findings.map((f) => ({
              title: f.title,
              severity: f.severity,
              evidence: f.evidence,
            })),
          }),
        },
        25_000,
      );
      const parsed = await parseApiResponse<{ explanation?: string }>(res, 'Unable to generate summary.');
      setAiFindingText(parsed.ok ? parsed.data.explanation || 'Unable to generate summary.' : parsed.error);
    } catch {
      setAiFindingText('Network error requesting AI guidance.');
    } finally {
      setAiLoading(false);
    }
  };

  const handleSaveDomainReport = async () => {
    if (!domainResult) return;
    if (!isAuthenticated) {
      showToast('Please sign in to save reports to your account.', 'info');
      return;
    }
    try {
      const res = await authFetch('/api/reports', {
        method: 'POST',
        body: JSON.stringify({
          reportType: 'domain',
          assetIdentifier: domainResult.domain,
          exposureScore: domainResult.exposureScore,
          summary: `${domainResult.riskTier} · ${domainResult.findings.length} finding(s) observed.`,
          findings: domainResult.findings.map((f) => ({
            title: f.title,
            severity: f.severity,
            evidence: f.evidence,
            confidence: 'High',
            recommendation: f.recommendation,
          })),
          recommendations: domainResult.recommendations,
          sourcesChecked: domainResult.sourcesChecked,
          limitations: domainResult.limitations,
        }),
      });
      if (res.ok) {
        showToast('Report saved to your account.', 'success');
      } else {
        const parsed = await parseApiResponse<{ error?: string }>(res, 'Could not save report.');
        showToast(!parsed.ok ? parsed.error : 'Could not save report.', 'error');
      }
    } catch {
      showToast('Network error saving report.', 'error');
    }
  };

  const handleExportDomainPdf = () => {
    if (!domainResult) return;
    exportReportToPdf({
      reportType: 'domain',
      assetIdentifier: domainResult.domain,
      exposureScore: domainResult.exposureScore,
      summary: `${domainResult.riskTier} (${domainResult.exposureScore}/100) assessed across DNS, RDAP, TLS, HTTP headers, Certificate Transparency, and reachable threat feeds.`,
      findings: domainResult.findings.map((f) => ({
        title: f.title,
        severity: f.severity,
        evidence: f.evidence,
        confidence: 'High',
        recommendation: f.recommendation,
      })),
      recommendations: domainResult.recommendations,
      sourcesChecked: domainResult.sourcesChecked,
      limitations: domainResult.limitations,
      createdAt: domainResult.assessedAt,
    });
    showToast('PDF report downloaded.', 'success');
  };

  const handleIpAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setIpError(null);
    setIpAiText(null);
    setIpLoading(true);
    try {
      const res = await authFetch('/api/footprint/ip', {
        method: 'POST',
        body: JSON.stringify({ ip: ipInput, authorizedConfirmation: ipAuthorizedConfirm }),
      });
      const parsed = await parseApiResponse<{ analysis?: IpAnalysisResult; error?: string }>(
        res,
        'Unable to analyze IP address.',
      );
      if (!parsed.ok || !parsed.data.analysis) {
        setIpError(!parsed.ok ? parsed.error : 'Unable to analyze IP address.');
        setIpResult(null);
      } else {
        setIpResult(parsed.data.analysis);
        showToast(`IP inspection complete for ${parsed.data.analysis.ip}`, 'success');
      }
    } catch {
      setIpError('Network error communicating with footprint analyzer.');
    } finally {
      setIpLoading(false);
    }
  };

  const handleAiExplainIp = async () => {
    if (!ipResult || !aiEnabled) return;
    setIpAiLoading(true);
    try {
      const res = await fetchWithTimeout(
        apiUrl('/api/ai/explain-finding'),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            asset: ipResult.ip,
            exposureScore: ipResult.exposureScore,
            findings: ipResult.findings.map((f) => ({
              title: f.title,
              severity: f.severity,
              evidence: f.evidence,
            })),
          }),
        },
        25_000,
      );
      const parsed = await parseApiResponse<{ explanation?: string }>(res, 'Unable to generate summary.');
      setIpAiText(parsed.ok ? parsed.data.explanation || 'Unable to generate summary.' : parsed.error);
    } catch {
      setIpAiText('Network error requesting AI guidance.');
    } finally {
      setIpAiLoading(false);
    }
  };

  const handleSaveIpReport = async () => {
    if (!ipResult) return;
    if (!isAuthenticated) {
      showToast('Please sign in to save reports to your account.', 'info');
      return;
    }
    try {
      const res = await authFetch('/api/reports', {
        method: 'POST',
        body: JSON.stringify({
          reportType: 'ip',
          assetIdentifier: ipResult.ip,
          exposureScore: ipResult.exposureScore,
          summary: `${ipResult.riskTier} · IPv${ipResult.ipVersion}${ipResult.geolocation.country ? ` · ${ipResult.geolocation.country}` : ''}${ipResult.reputation.available ? ` · Abuse ${ipResult.reputation.abuseConfidenceScore}%` : ' · Reputation unavailable'}`,
          findings: ipResult.findings.map((f) => ({
            title: f.title,
            severity: f.severity,
            evidence: f.evidence,
            confidence: ipResult.reputation.available ? 'High' : 'Partial (Reputation Unavailable)',
            recommendation: f.recommendation,
          })),
          recommendations: ipResult.recommendations,
          sourcesChecked: ipResult.sourcesChecked,
          limitations: ipResult.limitations,
        }),
      });
      if (res.ok) {
        showToast('IP report saved to your account.', 'success');
      } else {
        const parsed = await parseApiResponse<{ error?: string }>(res, 'Could not save report.');
        showToast(!parsed.ok ? parsed.error : 'Could not save report.', 'error');
      }
    } catch {
      showToast('Network error saving report.', 'error');
    }
  };

  const handleExportIpPdf = () => {
    if (!ipResult) return;
    exportReportToPdf({
      reportType: 'ip',
      assetIdentifier: ipResult.ip,
      exposureScore: ipResult.exposureScore,
      summary: `${ipResult.riskTier} (IPv${ipResult.ipVersion}) assessed via reverse DNS, public network metadata, and reachable threat reputation sources.`,
      findings: ipResult.findings.map((f) => ({
        title: f.title,
        severity: f.severity,
        evidence: f.evidence,
        confidence: ipResult.reputation.available ? 'High' : 'Partial',
        recommendation: f.recommendation,
      })),
      recommendations: ipResult.recommendations,
      sourcesChecked: ipResult.sourcesChecked,
      limitations: ipResult.limitations,
      createdAt: ipResult.assessedAt,
    });
    showToast('IP PDF report downloaded.', 'success');
  };

  const handleUrlAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setUrlError(null);
    setUrlLoading(true);
    try {
      const res = await authFetch('/api/footprint/url', {
        method: 'POST',
        body: JSON.stringify({ url: urlInput }),
      });
      const parsed = await parseApiResponse<{ analysis?: UrlAnalysisResult; error?: string }>(
        res,
        'Unable to inspect URL.',
      );
      if (!parsed.ok || !parsed.data.analysis) {
        setUrlError(!parsed.ok ? parsed.error : 'Unable to inspect URL.');
        setUrlResult(null);
      } else {
        setUrlResult(parsed.data.analysis);
        showToast(`URL inspection complete for ${parsed.data.analysis.hostname}`, 'success');
      }
    } catch {
      setUrlError('Network error running URL investigation.');
    } finally {
      setUrlLoading(false);
    }
  };

  const handleSaveUrlReport = async () => {
    if (!urlResult) return;
    if (!isAuthenticated) {
      showToast('Please sign in to save reports to your account.', 'info');
      return;
    }
    try {
      const res = await authFetch('/api/reports', {
        method: 'POST',
        body: JSON.stringify({
          reportType: 'url',
          assetIdentifier: urlResult.url.slice(0, 200),
          exposureScore: urlResult.exposureScore,
          summary: `${urlResult.riskTier} · ${urlResult.hostname} (${urlResult.findings.length} finding(s))`,
          findings: urlResult.findings.map((f) => ({
            title: f.title,
            severity: f.severity,
            evidence: f.evidence,
            confidence: urlResult.urlhaus.available ? 'High' : 'Partial',
            recommendation: f.recommendation,
          })),
          recommendations: urlResult.recommendations,
          sourcesChecked: urlResult.sourcesChecked,
          limitations: urlResult.limitations,
        }),
      });
      if (res.ok) {
        showToast('URL investigation saved to your account.', 'success');
      } else {
        const parsed = await parseApiResponse<{ error?: string }>(res, 'Could not save report.');
        showToast(!parsed.ok ? parsed.error : 'Could not save report.', 'error');
      }
    } catch {
      showToast('Network error saving report.', 'error');
    }
  };

  const handleExportUrlPdf = () => {
    if (!urlResult) return;
    exportReportToPdf({
      reportType: 'url',
      assetIdentifier: urlResult.url.slice(0, 200),
      exposureScore: urlResult.exposureScore,
      summary: `${urlResult.riskTier} for ${urlResult.hostname} assessed via syntax heuristics, DNS, TLS, and reachable threat feeds.`,
      findings: urlResult.findings.map((f) => ({
        title: f.title,
        severity: f.severity,
        evidence: f.evidence,
        confidence: urlResult.urlhaus.available ? 'High' : 'Partial',
        recommendation: f.recommendation,
      })),
      recommendations: urlResult.recommendations,
      sourcesChecked: urlResult.sourcesChecked,
      limitations: urlResult.limitations,
      createdAt: urlResult.assessedAt,
    });
    showToast('URL PDF report downloaded.', 'success');
  };

  const handleUsernameCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    setUsernameError(null);
    setUsernameLoading(true);
    try {
      const res = await authFetch('/api/footprint/username', {
        method: 'POST',
        body: JSON.stringify({ username: usernameInput }),
      });
      const parsed = await parseApiResponse<{
        username?: string;
        exposureScore?: number;
        checkedAt?: string;
        results?: UsernameCheckResult[];
        error?: string;
      }>(res, 'Username check failed.');
      if (!parsed.ok || !parsed.data.results) {
        setUsernameError(!parsed.ok ? parsed.error : 'Username check failed.');
      } else {
        setUsernameResults({
          username: parsed.data.username!,
          exposureScore: parsed.data.exposureScore ?? 0,
          checkedAt: parsed.data.checkedAt!,
          results: parsed.data.results,
        });
      }
    } catch {
      setUsernameError('Network error checking username.');
    } finally {
      setUsernameLoading(false);
    }
  };

  const handleSaveUsernameReport = async () => {
    if (!usernameResults) return;
    if (!isAuthenticated) {
      showToast('Please sign in to save reports to your account.', 'info');
      return;
    }
    const foundCount = usernameResults.results.filter((r) => r.status === 'Found').length;
    try {
      const res = await authFetch('/api/reports', {
        method: 'POST',
        body: JSON.stringify({
          reportType: 'username',
          assetIdentifier: usernameResults.username,
          exposureScore: usernameResults.exposureScore,
          summary: `Public profile detected on ${foundCount} of ${usernameResults.results.length} checked platforms.`,
          findings: usernameResults.results.map((r) => ({
            title: `${r.platform}: ${r.status}`,
            severity: r.status === 'Found' ? 'Medium' : 'Info',
            evidence: r.note,
            confidence: r.confidence,
            recommendation:
              r.status === 'Found'
                ? 'Confirm this handle is intentionally public and review profile privacy settings.'
                : 'No action needed unless monitoring impersonation.',
          })),
          recommendations: ['Avoid reusing sensitive personal handles across unrelated public platforms.'],
        }),
      });
      if (res.ok) {
        showToast('Username report saved to your account.', 'success');
      } else {
        const parsed = await parseApiResponse<{ error?: string }>(res, 'Could not save report.');
        showToast(!parsed.ok ? parsed.error : 'Could not save report.', 'error');
      }
    } catch {
      showToast('Network error saving report.', 'error');
    }
  };

  const handleExportUsernamePdf = () => {
    if (!usernameResults) return;
    const foundCount = usernameResults.results.filter((r) => r.status === 'Found').length;
    exportReportToPdf({
      reportType: 'username',
      assetIdentifier: usernameResults.username,
      exposureScore: usernameResults.exposureScore,
      summary: `Public handle check found ${foundCount} of ${usernameResults.results.length} checked platforms.`,
      findings: usernameResults.results.map((r) => ({
        title: `${r.platform}: ${r.status}`,
        severity: r.status === 'Found' ? 'Medium' : 'Info',
        evidence: r.note,
        confidence: r.confidence,
        recommendation:
          r.status === 'Found'
            ? 'Review public profile visibility and linked personal metadata.'
            : 'No public profile detected at check time.',
      })),
      recommendations: ['Avoid reusing sensitive personal handles across unrelated public platforms.'],
      createdAt: usernameResults.checkedAt,
    });
    showToast('Username PDF report downloaded.', 'success');
  };

  const handleEmailChecklist = async (e: React.FormEvent) => {
    e.preventDefault();
    setEmailError(null);
    setEmailLoading(true);
    try {
      const res = await authFetch('/api/footprint/email', {
        method: 'POST',
        body: JSON.stringify({ email: emailInput }),
      });
      const parsed = await parseApiResponse<EmailInvestigationResult & { error?: string }>(
        res,
        'Unable to inspect email address.',
      );
      if (!parsed.ok) {
        setEmailError(parsed.error);
        setEmailResult(null);
      } else {
        setEmailResult(parsed.data);
        showToast(`Email investigation complete: ${parsed.data.investigationStatus}`, 'success');
      }
    } catch {
      setEmailError('Network error running email investigation.');
    } finally {
      setEmailLoading(false);
    }
  };

  const buildEmailFindings = (res: EmailInvestigationResult) => {
    const providerLabel = res.primaryBreachProvider || 'XposedOrNot (Free Public API)';
    const confidenceLabel =
      res.breachCheckOutcome === 'matches_found' || res.breachCheckOutcome === 'no_matches'
        ? 'High (Provider Responded)'
        : res.breachCheckOutcome === 'rate_limited'
          ? 'Unverified (Rate Limited)'
          : 'Unverified (Provider Unavailable)';
    return [
      {
        title: `Breach Exposure Status: ${res.investigationStatus}`,
        severity: res.breaches.length > 0 ? 'High' : res.breachCheckOutcome === 'no_matches' ? 'Low' : 'Info',
        evidence: `${res.breachDatabaseStatus} Source: ${providerLabel}. Checked: ${new Date(res.checkedAt).toLocaleString()}.`,
        confidence: confidenceLabel,
        recommendation:
          res.breaches.length > 0
            ? 'Rotate passwords for affected services immediately and enable phishing-resistant MFA.'
            : res.breachCheckOutcome === 'rate_limited'
              ? 'Wait briefly for the public API rate limit window to reset and run the check again.'
              : res.breachCheckOutcome === 'unavailable'
                ? 'Retry later when the breach lookup service is reachable; do not treat an unavailable check as safe.'
                : 'Continue using unique passwords and enable MFA on your primary email account.',
      },
      {
        title: 'Mail Domain Authentication (MX / SPF / DMARC)',
        severity: res.domainMailPosture.hasSpf && res.domainMailPosture.hasDmarc ? 'Low' : 'Medium',
        evidence: `MX: ${res.domainMailPosture.hasMx ? 'Configured' : 'Not Detected'} · SPF: ${res.domainMailPosture.hasSpf ? 'Present' : 'Missing'} · DMARC: ${res.domainMailPosture.hasDmarc ? 'Present' : 'Missing'}`,
        confidence: 'High',
        recommendation: 'Publish SPF and DMARC DNS policies for custom domains to deter spoofing.',
      },
      ...res.breaches.slice(0, 15).map((b) => ({
        title: `Breach Record: ${b.name}`,
        severity: 'High',
        evidence: [
          b.breachDate ? `Date: ${b.breachDate}` : null,
          b.domain ? `Domain: ${b.domain}` : null,
          b.dataClasses.length > 0 ? `Exposed data: ${b.dataClasses.join(', ')}` : null,
          `Source: ${b.sourceName}`,
        ]
          .filter(Boolean)
          .join(' · '),
        confidence: b.isVerified ? 'Verified' : 'Reported',
        recommendation: 'Change any password shared with this service and monitor account activity.',
      })),
    ];
  };

  const handleSaveEmailReport = async () => {
    if (!emailResult) return;
    if (!isAuthenticated) {
      showToast('Please sign in to save reports to your account.', 'info');
      return;
    }
    try {
      const res = await authFetch('/api/reports', {
        method: 'POST',
        body: JSON.stringify({
          reportType: 'email',
          assetIdentifier: emailResult.emailDomain,
          exposureScore: emailResult.exposureScore,
          summary: `${emailResult.investigationStatus} · Mail DNS for ${emailResult.emailDomain}`,
          findings: buildEmailFindings(emailResult),
          recommendations: emailResult.checklist,
          sourcesChecked: emailResult.sourcesChecked,
          limitations: emailResult.limitations,
        }),
      });
      if (res.ok) {
        showToast('Email investigation report saved to your account.', 'success');
      } else {
        const parsed = await parseApiResponse<{ error?: string }>(res, 'Could not save report.');
        showToast(!parsed.ok ? parsed.error : 'Could not save report.', 'error');
      }
    } catch {
      showToast('Network error saving report.', 'error');
    }
  };

  const handleExportEmailPdf = () => {
    if (!emailResult) return;
    exportReportToPdf({
      reportType: 'email',
      assetIdentifier: emailResult.emailDomain,
      exposureScore: emailResult.exposureScore,
      summary: `${emailResult.investigationStatus} — domain mail DNS posture and reachable threat intelligence check.`,
      findings: buildEmailFindings(emailResult),
      recommendations: emailResult.checklist,
      sourcesChecked: emailResult.sourcesChecked,
      limitations: emailResult.limitations,
      createdAt: emailResult.checkedAt || new Date().toISOString(),
    });
    showToast('Email investigation PDF report downloaded.', 'success');
  };

  const handlePrivacySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPrivacyLoading(true);
    try {
      const res = await authFetch('/api/footprint/privacy-check', {
        method: 'POST',
        body: JSON.stringify(privacyAnswers),
      });
      const parsed = await parseApiResponse<PrivacyResult & { error?: string }>(
        res,
        'Could not calculate score.',
      );
      if (parsed.ok) {
        setPrivacyResult(parsed.data);
        showToast('Privacy exposure score calculated.', 'success');
      } else {
        showToast(parsed.error, 'error');
      }
    } catch {
      showToast('Network error calculating privacy score.', 'error');
    } finally {
      setPrivacyLoading(false);
    }
  };

  const handleSavePrivacyReport = async () => {
    if (!privacyResult) return;
    if (!isAuthenticated) {
      showToast('Sign in to save your privacy assessment report.', 'info');
      return;
    }
    try {
      const res = await authFetch('/api/reports', {
        method: 'POST',
        body: JSON.stringify({
          reportType: 'privacy',
          assetIdentifier: 'Personal Privacy Posture',
          exposureScore: privacyResult.exposureScore,
          summary: `${privacyResult.riskTier} (${privacyResult.exposureScore}/100) across 6 privacy dimensions.`,
          findings: privacyResult.breakdown.map((b) => ({
            title: b.category,
            severity: b.points > 10 ? 'Medium' : 'Low',
            evidence: `${b.points}/${b.maxPoints} exposure points — ${b.reason}`,
            confidence: 'Self-Assessed',
            recommendation: 'Review account controls.',
          })),
          recommendations: privacyResult.recommendations,
        }),
      });
      if (res.ok) showToast('Privacy report saved to your account.', 'success');
      else showToast('Could not save privacy report.', 'error');
    } catch {
      showToast('Network error saving privacy report.', 'error');
    }
  };

  const handleExportPrivacyPdf = () => {
    if (!privacyResult) return;
    exportReportToPdf({
      reportType: 'privacy',
      assetIdentifier: 'Personal Privacy Posture',
      exposureScore: privacyResult.exposureScore,
      summary: `${privacyResult.riskTier} (${privacyResult.exposureScore}/100) across 6 self-assessed privacy controls.`,
      findings: privacyResult.breakdown.map((b) => ({
        title: b.category,
        severity: b.points > 10 ? 'Medium' : 'Low',
        evidence: `${b.points}/${b.maxPoints} exposure points — ${b.reason}`,
        confidence: 'Self-Assessed',
        recommendation: 'Review account privacy settings.',
      })),
      recommendations: privacyResult.recommendations,
      createdAt: privacyResult.assessedAt,
    });
    showToast('Privacy PDF report downloaded.', 'success');
  };

  const handleDeleteHistoryItem = async (id: string) => {
    try {
      const res = await authFetch(`/api/footprint/history/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setHistoryItems((prev) => prev.filter((item) => item.id !== id));
        if (expandedHistoryId === id) setExpandedHistoryId(null);
        showToast('History entry removed.', 'success');
      } else {
        showToast('Unable to remove history entry.', 'error');
      }
    } catch {
      showToast('Network error removing entry.', 'error');
    }
  };

  const handleClearHistory = async () => {
    try {
      const res = await authFetch('/api/footprint/history', { method: 'DELETE' });
      if (res.ok) {
        setHistoryItems([]);
        setExpandedHistoryId(null);
        setConfirmClearHistory(false);
        showToast('Scan history cleared.', 'success');
      } else {
        showToast('Unable to clear scan history.', 'error');
      }
    } catch {
      showToast('Network error clearing scan history.', 'error');
    }
  };

  return (
    <AppShell
      title="Digital Footprint Intelligence"
      subtitle="Authorized public exposure assessment across domains, IP addresses, handles, and privacy posture"
      breadcrumbs={[{ label: 'Dashboard', to: '/dashboard' }, { label: 'Digital Footprint' }]}
    >
      <div className="space-y-6">
        {/* Segmented Tab Controls */}
        <div
          role="tablist"
          aria-label="Digital Footprint Assessment Tools"
          className="flex flex-wrap gap-2 p-1.5 rounded-xl border border-slate-800 bg-[#0D1525] w-fit max-w-full"
        >
          {[
            { id: 'domain', label: 'Domain Analysis', icon: Globe },
            { id: 'ip', label: 'IP Analysis', icon: Network },
            { id: 'url', label: 'URL Check', icon: Link2 },
            { id: 'username', label: 'Username Exposure', icon: UserCheck },
            { id: 'email', label: 'Email Investigation', icon: Mail },
            { id: 'privacy', label: 'Privacy Assessment', icon: Lock },
            { id: 'history', label: 'Scan History', icon: History },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => switchTab(tab.id as FootprintTab)}
                className={`inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs sm:text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#3B82F6] text-white'
                    : 'text-[#94A3B8] hover:text-[#F8FAFC] hover:bg-slate-800/50'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {/* Tab 1: Domain Exposure Analysis */}
        {activeTab === 'domain' && (
          <div className="space-y-6">
            <form onSubmit={handleDomainAnalyze} className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                  Authorized Domain Exposure Inspection
                </h2>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Inspects public DNS records (SPF, DMARC, MX, CAA), TLS certificate validity, HTTP hardening headers,
                  and public Certificate Transparency subdomains. Private or internal IP targets are strictly blocked.
                </p>
              </div>

              <div className="flex flex-col sm:flex-row gap-3">
                <div className="flex-1">
                  <label htmlFor="domain-input" className="sr-only">
                    Public domain name
                  </label>
                  <input
                    id="domain-input"
                    type="text"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    placeholder="Enter public domain (e.g. example.com)"
                    className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] placeholder:text-slate-500 focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <button
                  type="submit"
                  disabled={domainLoading}
                  className="px-5 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap"
                >
                  {domainLoading ? 'Analyzing...' : 'Analyze Domain'}
                </button>
              </div>

              <label className="flex items-start gap-2.5 text-xs text-[#94A3B8] cursor-pointer">
                <input
                  type="checkbox"
                  checked={authorizedConfirm}
                  onChange={(e) => setAuthorizedConfirm(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 accent-[#3B82F6]"
                />
                <span>
                  I confirm that I own this domain or am explicitly authorized to assess its publicly accessible posture.
                </span>
              </label>

              {domainError && (
                <div role="alert" className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-200">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{domainError}</span>
                </div>
              )}
            </form>

            {domainResult && (
              <div className="space-y-6">
                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
                  <div className="flex items-center gap-5">
                    <div className="w-20 h-20 rounded-xl border border-slate-700 bg-[#0D1525] flex flex-col items-center justify-center shrink-0">
                      <span className="font-mono text-2xl font-bold text-[#F8FAFC] tabular-nums">
                        {domainResult.exposureScore}
                      </span>
                      <span className="text-[10px] text-[#94A3B8]">/ 100</span>
                    </div>
                    <div>
                      <p className="text-xs text-[#22D3EE]">{domainResult.riskTier}</p>
                      <h3 className="font-display text-xl font-bold text-[#F8FAFC]">{domainResult.domain}</h3>
                      <p className="text-xs text-[#94A3B8] mt-1">
                        Higher scores indicate more public exposure. Missing HTTP headers reflect hardening opportunities,
                        never active compromise.
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    {aiEnabled && (
                      <button
                        type="button"
                        onClick={handleAiExplainDomain}
                        disabled={aiLoading}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#22D3EE] hover:border-cyan-500/50"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                        {aiLoading ? 'Explaining...' : 'AI Summary'}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={handleSaveDomainReport}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                    >
                      <Save className="w-3.5 h-3.5" />
                      Save Report
                    </button>
                    <button
                      type="button"
                      onClick={handleExportDomainPdf}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Export PDF
                    </button>
                  </div>
                </div>

                {aiFindingText && (
                  <div className="rounded-xl border border-cyan-500/30 bg-[#111C2E] p-4 text-sm text-[#F8FAFC]">
                    <p className="text-xs font-medium text-[#22D3EE] mb-1">Intelligence Interpretation</p>
                    <p className="leading-relaxed text-[#94A3B8]">{aiFindingText}</p>
                  </div>
                )}

                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
                  <h3 className="font-display text-base font-semibold text-[#F8FAFC] mb-4">
                    Exposure Score Calculation
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {domainResult.scoreBreakdown.map((item) => (
                      <div key={item.category} className="rounded-lg border border-slate-800 bg-[#0D1525] p-3.5">
                        <div className="flex items-center justify-between text-xs mb-1">
                          <span className="font-medium text-[#F8FAFC]">{item.category}</span>
                          <span className="font-mono text-[#22D3EE] tabular-nums">
                            {item.points}/{item.maxPoints} pts
                          </span>
                        </div>
                        <p className="text-xs text-[#94A3B8]">{item.reason}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 text-xs space-y-2.5">
                    <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">DNS Posture</h3>
                    <p className="text-[#94A3B8]">
                      A Records:{' '}
                      <span className="font-mono text-[#F8FAFC]">{domainResult.dns.aRecords.join(', ') || 'None'}</span>
                    </p>
                    <p className="text-[#94A3B8]">
                      SPF Record:{' '}
                      <span className={domainResult.dns.hasSpf ? 'text-[#22C55E]' : 'text-[#F97316]'}>
                        {domainResult.dns.hasSpf ? 'Present' : 'Missing'}
                      </span>
                    </p>
                    <p className="text-[#94A3B8]">
                      DMARC Policy:{' '}
                      <span className={domainResult.dns.hasDmarc ? 'text-[#22C55E]' : 'text-[#F97316]'}>
                        {domainResult.dns.hasDmarc ? 'Present' : 'Missing'}
                      </span>
                    </p>
                    <p className="text-[#94A3B8]">
                      Name Servers:{' '}
                      <span className="font-mono text-[#F8FAFC]">
                        {domainResult.dns.nsRecords.slice(0, 2).join(', ') || 'None'}
                      </span>
                    </p>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 text-xs space-y-2.5">
                    <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">TLS Certificate</h3>
                    <p className="text-[#94A3B8]">
                      Status:{' '}
                      <span className={domainResult.tls.valid ? 'text-[#22C55E]' : 'text-[#EF4444]'}>
                        {domainResult.tls.valid ? 'Valid Chain' : domainResult.tls.error || 'Validation Issue'}
                      </span>
                    </p>
                    {domainResult.tls.issuer && (
                      <p className="text-[#94A3B8]">
                        Issuer: <span className="text-[#F8FAFC]">{domainResult.tls.issuer}</span>
                      </p>
                    )}
                    {domainResult.tls.protocol && (
                      <p className="text-[#94A3B8]">
                        Protocol: <span className="font-mono text-[#F8FAFC]">{domainResult.tls.protocol}</span>
                      </p>
                    )}
                    {typeof domainResult.tls.daysRemaining === 'number' && (
                      <p className="text-[#94A3B8]">
                        Days Remaining:{' '}
                        <span className="font-mono text-[#22D3EE] tabular-nums">{domainResult.tls.daysRemaining}d</span>
                      </p>
                    )}
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 text-xs space-y-2.5">
                    <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">HTTP Security Headers</h3>
                    <p className="text-[#94A3B8]">
                      HTTPS Status:{' '}
                      <span className="font-mono text-[#F8FAFC]">
                        {domainResult.headers.httpsReachable ? `HTTP ${domainResult.headers.statusCode}` : 'Unreachable'}
                      </span>
                    </p>
                    <p className="text-[#94A3B8]">
                      Present:{' '}
                      <span className="text-[#22C55E]">{Object.keys(domainResult.headers.present).length}</span> · Missing:{' '}
                      <span className="text-[#F97316]">{domainResult.headers.missing.length}</span>
                    </p>
                    <p className="text-[#94A3B8] leading-relaxed">
                      Subdomains ({domainResult.subdomains.source}): {domainResult.subdomains.note}
                    </p>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
                  <h3 className="font-display text-base font-semibold text-[#F8FAFC] mb-4">
                    Findings & Explanations ({domainResult.findings.length})
                  </h3>
                  {domainResult.findings.length === 0 ? (
                    <p className="text-sm text-[#22C55E] flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4" />
                      All checked public DNS, TLS, and hardening header controls look healthy.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-800/80">
                      {domainResult.findings.map((f) => (
                        <div key={f.id} className="py-4 first:pt-0 last:pb-0 space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="font-medium text-sm text-[#F8FAFC]">{f.title}</p>
                            <SeverityLabel severity={f.severity} />
                          </div>
                          <p className="text-xs font-mono text-[#22D3EE] break-all">{f.evidence}</p>
                          <p className="text-xs text-[#94A3B8]">{f.explanation}</p>
                          <p className="text-xs text-[#22C55E]">Action: {f.recommendation}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {domainResult.registration && (
                  <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-2 text-xs">
                    <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">Domain Registration (RDAP)</h3>
                    {domainResult.registration.available ? (
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                        <div>
                          <p className="text-[#94A3B8]">Registrar</p>
                          <p className="font-medium text-[#F8FAFC] mt-0.5">{domainResult.registration.registrar ?? 'Not listed'}</p>
                        </div>
                        <div>
                          <p className="text-[#94A3B8]">Registered</p>
                          <p className="font-mono text-[#F8FAFC] mt-0.5 tabular-nums">
                            {domainResult.registration.createdAt ? domainResult.registration.createdAt.slice(0, 10) : 'Not listed'}
                          </p>
                        </div>
                        <div>
                          <p className="text-[#94A3B8]">Expires</p>
                          <p className="font-mono text-[#F8FAFC] mt-0.5 tabular-nums">
                            {domainResult.registration.expiresAt ? domainResult.registration.expiresAt.slice(0, 10) : 'Not listed'}
                          </p>
                        </div>
                      </div>
                    ) : (
                      <p className="text-[#94A3B8]">{domainResult.registration.note}</p>
                    )}
                  </div>
                )}

                {domainResult.sourcesChecked && domainResult.sourcesChecked.length > 0 && (
                  <EvidenceLedgerCard
                    sourcesChecked={domainResult.sourcesChecked}
                    threatIntelMatches={domainResult.threatIntelMatches}
                    limitations={domainResult.limitations}
                  />
                )}
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Public IP Address Analysis */}
        {activeTab === 'ip' && (
          <div className="space-y-6">
            <form onSubmit={handleIpAnalyze} className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                  Authorized Public IP Address Inspection
                </h2>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Checks reverse DNS (PTR), approximate public network geolocation/ASN metadata, and reputation status
                  (when AbuseIPDB is configured). Private, loopback, link-local, and reserved ranges are strictly blocked.
                </p>
              </div>

              <div className="flex flex-col sm:flex-row gap-3">
                <div className="flex-1">
                  <label htmlFor="ip-input" className="sr-only">
                    Public IPv4 or IPv6 address
                  </label>
                  <input
                    id="ip-input"
                    type="text"
                    value={ipInput}
                    onChange={(e) => setIpInput(e.target.value)}
                    placeholder="Enter public IPv4 or IPv6 (e.g. 1.1.1.1)"
                    className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm font-mono text-[#F8FAFC] placeholder:font-sans placeholder:text-slate-500 focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <button
                  type="submit"
                  disabled={ipLoading}
                  className="px-5 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap"
                >
                  {ipLoading ? 'Analyzing...' : 'Analyze IP'}
                </button>
              </div>

              <label className="flex items-start gap-2.5 text-xs text-[#94A3B8] cursor-pointer">
                <input
                  type="checkbox"
                  checked={ipAuthorizedConfirm}
                  onChange={(e) => setIpAuthorizedConfirm(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 accent-[#3B82F6]"
                />
                <span>
                  I confirm that I am authorized to inspect publicly published metadata for this IP address.
                </span>
              </label>

              {ipError && (
                <div role="alert" className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-200">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{ipError}</span>
                </div>
              )}
            </form>

            {ipResult && (
              <div className="space-y-6">
                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
                  <div className="flex items-center gap-5">
                    <div className="w-20 h-20 rounded-xl border border-slate-700 bg-[#0D1525] flex flex-col items-center justify-center shrink-0">
                      <span className="font-mono text-2xl font-bold text-[#F8FAFC] tabular-nums">
                        {ipResult.exposureScore}
                      </span>
                      <span className="text-[10px] text-[#94A3B8]">/ 100</span>
                    </div>
                    <div>
                      <p className="text-xs text-[#22D3EE]">
                        {ipResult.riskTier} · IPv{ipResult.ipVersion}
                      </p>
                      <h3 className="font-mono text-xl font-bold text-[#F8FAFC] break-all">{ipResult.ip}</h3>
                      <p className="text-xs text-[#94A3B8] mt-1 tabular-nums">
                        Assessed {new Date(ipResult.assessedAt).toLocaleString()}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    {aiEnabled && (
                      <button
                        type="button"
                        onClick={handleAiExplainIp}
                        disabled={ipAiLoading}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#22D3EE] hover:border-cyan-500/50"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                        {ipAiLoading ? 'Explaining...' : 'AI Summary'}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={handleSaveIpReport}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                    >
                      <Save className="w-3.5 h-3.5" />
                      Save Report
                    </button>
                    <button
                      type="button"
                      onClick={handleExportIpPdf}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Export PDF
                    </button>
                  </div>
                </div>

                {ipAiText && (
                  <div className="rounded-xl border border-cyan-500/30 bg-[#111C2E] p-4 text-sm text-[#F8FAFC]">
                    <p className="text-xs font-medium text-[#22D3EE] mb-1">Intelligence Interpretation</p>
                    <p className="leading-relaxed text-[#94A3B8]">{ipAiText}</p>
                  </div>
                )}

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 text-xs space-y-2.5">
                    <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">Reverse DNS (PTR)</h3>
                    {ipResult.reverseDns.length > 0 ? (
                      <ul className="space-y-1 font-mono text-[#22D3EE] break-all">
                        {ipResult.reverseDns.map((ptr) => (
                          <li key={ptr}>{ptr}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-[#94A3B8]">No PTR record returned by DNS.</p>
                    )}
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 text-xs space-y-2">
                    <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">Network & Geolocation</h3>
                    {ipResult.geolocation.available ? (
                      <>
                        <p className="text-[#94A3B8]">
                          Location:{' '}
                          <span className="text-[#F8FAFC]">
                            {[ipResult.geolocation.city, ipResult.geolocation.region, ipResult.geolocation.country]
                              .filter(Boolean)
                              .join(', ') || 'Unknown'}
                          </span>
                        </p>
                        {ipResult.geolocation.isp && (
                          <p className="text-[#94A3B8]">
                            ISP: <span className="text-[#F8FAFC]">{ipResult.geolocation.isp}</span>
                          </p>
                        )}
                        {ipResult.geolocation.org && (
                          <p className="text-[#94A3B8]">
                            Org: <span className="text-[#F8FAFC]">{ipResult.geolocation.org}</span>
                          </p>
                        )}
                        {ipResult.geolocation.asn && (
                          <p className="text-[#94A3B8]">
                            ASN: <span className="font-mono text-[#22D3EE]">{ipResult.geolocation.asn}</span>
                          </p>
                        )}
                      </>
                    ) : (
                      <p className="text-[#F97316]">Geolocation lookup unavailable right now.</p>
                    )}
                    <p className="text-[11px] text-slate-400 pt-1">{ipResult.geolocation.note}</p>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 text-xs space-y-2">
                    <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">
                      Reputation ({ipResult.reputation.provider})
                    </h3>
                    {ipResult.reputation.available ? (
                      <>
                        <p className="text-[#94A3B8]">
                          Abuse Confidence:{' '}
                          <span className="font-mono text-[#F8FAFC] tabular-nums">
                            {ipResult.reputation.abuseConfidenceScore ?? 0}%
                          </span>
                        </p>
                        <p className="text-[#94A3B8]">
                          Total Reports:{' '}
                          <span className="font-mono text-[#F8FAFC] tabular-nums">
                            {ipResult.reputation.totalReports ?? 0}
                          </span>
                        </p>
                        {ipResult.reputation.lastReportedAt && (
                          <p className="text-[#94A3B8] tabular-nums">
                            Last Reported: {new Date(ipResult.reputation.lastReportedAt).toLocaleDateString()}
                          </p>
                        )}
                      </>
                    ) : (
                      <p className="text-[#F97316]">{ipResult.reputation.note}</p>
                    )}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
                  <h3 className="font-display text-base font-semibold text-[#F8FAFC] mb-4">
                    Observations & Guidance ({ipResult.findings.length})
                  </h3>
                  <div className="divide-y divide-slate-800/80">
                    {ipResult.findings.map((f) => (
                      <div key={f.id} className="py-4 first:pt-0 last:pb-0 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <p className="font-medium text-sm text-[#F8FAFC]">{f.title}</p>
                          <SeverityLabel severity={f.severity} />
                        </div>
                        <p className="text-xs font-mono text-[#22D3EE] break-all">{f.evidence}</p>
                        <p className="text-xs text-[#94A3B8]">{f.explanation}</p>
                        <p className="text-xs text-[#22C55E]">Action: {f.recommendation}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {ipResult.sourcesChecked && ipResult.sourcesChecked.length > 0 && (
                  <EvidenceLedgerCard
                    sourcesChecked={ipResult.sourcesChecked}
                    threatIntelMatches={ipResult.threatIntelMatches}
                    limitations={ipResult.limitations}
                  />
                )}
              </div>
            )}
          </div>
        )}

        {/* Tab: Safe URL Investigation */}
        {activeTab === 'url' && (
          <div className="space-y-6">
            <form onSubmit={handleUrlAnalyze} className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                  Safe URL Investigation &amp; Indicator Check
                </h2>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Validates URL syntax, flags deceptive phishing structures, resolves DNS, checks TLS certificates,
                  and queries reachable threat intelligence feeds without opening the destination page from the server.
                </p>
              </div>
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  type="url"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/login"
                  aria-label="URL to investigate"
                  className="flex-1 px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
                />
                <button
                  type="submit"
                  disabled={urlLoading}
                  className="px-5 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap"
                >
                  {urlLoading ? 'Inspecting...' : 'Investigate URL'}
                </button>
              </div>
              {urlError && (
                <p className="text-xs text-[#EF4444] flex items-center gap-1.5">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  {urlError}
                </p>
              )}
            </form>

            {urlResult && (
              <div className="space-y-5">
                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-xs text-[#22D3EE] uppercase tracking-wider">{urlResult.riskTier}</p>
                    <h3 className="font-display text-lg font-bold text-[#F8FAFC] break-all mt-0.5">{urlResult.hostname}</h3>
                    <p className="text-xs font-mono text-[#94A3B8] break-all mt-1">{urlResult.url}</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <span className="font-mono text-2xl font-bold text-[#F8FAFC] tabular-nums mr-2">
                      {urlResult.exposureScore}<span className="text-xs text-[#94A3B8]">/100</span>
                    </span>
                    <button
                      type="button"
                      onClick={handleSaveUrlReport}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                    >
                      <Save className="w-3.5 h-3.5" />
                      Save Report
                    </button>
                    <button
                      type="button"
                      onClick={handleExportUrlPdf}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Export PDF
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                  <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
                    <p className="text-[#94A3B8]">Transport</p>
                    <p className="font-medium text-[#F8FAFC] mt-1">{urlResult.syntaxChecks.isHttps ? 'HTTPS (TLS)' : 'Plain HTTP'}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
                    <p className="text-[#94A3B8]">TLS Certificate</p>
                    <p className="font-medium text-[#F8FAFC] mt-1">
                      {urlResult.tls.available ? (urlResult.tls.valid ? 'Valid' : 'Warning') : 'Unavailable'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
                    <p className="text-[#94A3B8]">Subdomain Depth</p>
                    <p className="font-mono text-[#F8FAFC] mt-1 tabular-nums">{urlResult.syntaxChecks.subdomainDepth}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#111C2E] p-3.5">
                    <p className="text-[#94A3B8]">URLhaus Feed</p>
                    <p className="font-medium text-[#F8FAFC] mt-1">{urlResult.urlhaus.status}</p>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
                  <h3 className="font-display text-base font-semibold text-[#F8FAFC] mb-4">
                    Observations &amp; Guidance ({urlResult.findings.length})
                  </h3>
                  {urlResult.findings.length === 0 ? (
                    <p className="text-sm text-[#22C55E] flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4" />
                      No suspicious URL patterns or feed hits triggered in checked sources. Always verify unexpected links before signing in.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-800/80">
                      {urlResult.findings.map((f) => (
                        <div key={f.id} className="py-4 first:pt-0 last:pb-0 space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="font-medium text-sm text-[#F8FAFC]">{f.title}</p>
                            <SeverityLabel severity={f.severity} />
                          </div>
                          <p className="text-xs font-mono text-[#22D3EE] break-all">{f.evidence}</p>
                          <p className="text-xs text-[#94A3B8]">{f.explanation}</p>
                          <p className="text-xs text-[#22C55E]">Action: {f.recommendation}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <EvidenceLedgerCard
                  sourcesChecked={urlResult.sourcesChecked}
                  threatIntelMatches={urlResult.threatIntelMatches}
                  limitations={urlResult.limitations}
                />
              </div>
            )}
          </div>
        )}

        {/* Tab 3: Username Exposure Check */}
        {activeTab === 'username' && (
          <div className="space-y-6">
            <form onSubmit={handleUsernameCheck} className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Public Username Footprint Check</h2>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Queries selected developer and community platforms via official public endpoints without bypassing
                  authentication or CAPTCHAs.
                </p>
              </div>
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  type="text"
                  value={usernameInput}
                  onChange={(e) => setUsernameInput(e.target.value)}
                  placeholder="Enter handle (e.g. octocat)"
                  aria-label="Username handle"
                  className="flex-1 px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
                />
                <button
                  type="submit"
                  disabled={usernameLoading}
                  className="px-5 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap"
                >
                  {usernameLoading ? 'Checking...' : 'Check Handle'}
                </button>
              </div>
              {usernameError && <p className="text-xs text-[#EF4444]">{usernameError}</p>}
            </form>

            {usernameResults && (
              <div className="rounded-xl border border-slate-800 bg-[#111C2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="font-display text-base font-semibold text-[#F8FAFC]">
                      Results for "{usernameResults.username}"
                    </h3>
                    <p className="text-xs text-[#94A3B8] tabular-nums">
                      Verified {new Date(usernameResults.checkedAt).toLocaleString()} · Exposure Index:{' '}
                      <span className="font-mono text-[#22D3EE]">{usernameResults.exposureScore}/100</span>
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={handleSaveUsernameReport}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                    >
                      <Save className="w-3.5 h-3.5" />
                      Save Report
                    </button>
                    <button
                      type="button"
                      onClick={handleExportUsernamePdf}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Export PDF
                    </button>
                  </div>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-[#0D1525] border-b border-slate-800 text-xs text-[#94A3B8]">
                      <tr>
                        <th className="py-3 px-4">Platform</th>
                        <th className="py-3 px-4">Status</th>
                        <th className="py-3 px-4">Confidence</th>
                        <th className="py-3 px-4">Profile URL</th>
                        <th className="py-3 px-4">Notes</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80 text-xs">
                      {usernameResults.results.map((r) => {
                        const safeHref = safeExternalUrl(r.profileUrl);
                        return (
                          <tr key={r.platform}>
                            <td className="py-3 px-4 font-medium text-[#F8FAFC]">{r.platform}</td>
                            <td className="py-3 px-4">
                              <span
                                className={
                                  r.status === 'Found'
                                    ? 'text-[#F97316] font-medium'
                                    : r.status === 'Not Found'
                                    ? 'text-[#22C55E]'
                                    : 'text-[#94A3B8]'
                                }
                              >
                                {r.status}
                              </span>
                            </td>
                            <td className="py-3 px-4 text-[#94A3B8]">{r.confidence}</td>
                            <td className="py-3 px-4">
                              {safeHref ? (
                                <a
                                  href={safeHref}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 text-[#22D3EE] hover:underline"
                                >
                                  Open
                                  <ExternalLink className="w-3 h-3" />
                                </a>
                              ) : (
                                <span className="text-slate-500">—</span>
                              )}
                            </td>
                            <td className="py-3 px-4 text-[#94A3B8]">{r.note}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Tab 4: Email Exposure Investigation */}
        {activeTab === 'email' && (
          <div className="space-y-6">
            <form onSubmit={handleEmailChecklist} className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                  Email Exposure Investigation &amp; Mail Posture
                </h2>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Uses the free public XposedOrNot breach API (no API key required), verifies mail domain DNS
                  (MX, SPF, DMARC), and cross-references reachable threat feeds. Never scrapes or displays passwords.
                </p>
              </div>
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  type="email"
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  placeholder="you@example.com"
                  aria-label="Email address"
                  className="flex-1 px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
                />
                <button
                  type="submit"
                  disabled={emailLoading}
                  className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap"
                >
                  {emailLoading && <RefreshCw className="w-4 h-4 animate-spin" />}
                  {emailLoading ? 'Investigating...' : 'Investigate Email'}
                </button>
              </div>
              {emailError && <p className="text-xs text-[#EF4444]">{emailError}</p>}
            </form>

            {emailLoading && (
              <div
                role="status"
                aria-live="polite"
                className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 flex items-center gap-3 text-sm text-[#CBD5E1]"
              >
                <RefreshCw className="w-4 h-4 text-[#22D3EE] animate-spin shrink-0" />
                <div>
                  <p className="font-medium text-[#F8FAFC]">Running live email exposure investigation…</p>
                  <p className="text-xs text-[#94A3B8] mt-0.5">
                    Querying XposedOrNot free public API (no key required), mail DNS (MX, SPF, DMARC), and reachable threat feeds.
                  </p>
                </div>
              </div>
            )}

            {!emailLoading && emailResult && (
              <div className="space-y-5">
                <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`text-xs font-mono font-semibold ${
                            emailResult.breachCheckOutcome === 'matches_found'
                              ? 'text-[#EF4444]'
                              : emailResult.breachCheckOutcome === 'no_matches'
                                ? 'text-[#22C55E]'
                                : 'text-[#F59E0B]'
                          }`}
                        >
                          {emailResult.investigationStatus}
                        </span>
                        {emailResult.riskSummary && (
                          <span className="text-[11px] font-mono px-2 py-0.5 rounded border border-red-500/30 bg-red-500/10 text-red-300">
                            Risk: {emailResult.riskSummary.label} ({emailResult.riskSummary.score}/100)
                          </span>
                        )}
                      </div>
                      <h3 className="font-display text-base font-semibold text-[#F8FAFC] mt-1 break-all">
                        {emailResult.email} ({emailResult.emailDomain})
                      </h3>
                      <p
                        className={`text-xs mt-1 ${
                          emailResult.breachCheckOutcome === 'matches_found'
                            ? 'text-red-300'
                            : emailResult.breachCheckOutcome === 'no_matches'
                              ? 'text-[#22C55E]'
                              : 'text-[#F59E0B]'
                        }`}
                      >
                        {emailResult.breachDatabaseStatus}
                      </p>
                      <p className="text-[11px] text-[#94A3B8] mt-1.5">
                        Source: {emailResult.primaryBreachProvider || 'XposedOrNot (Free Public API)'} · Investigated:{' '}
                        {new Date(emailResult.checkedAt).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={handleSaveEmailReport}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                      >
                        <Save className="w-3.5 h-3.5" />
                        Save Report
                      </button>
                      <button
                        type="button"
                        onClick={handleExportEmailPdf}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                      >
                        <Download className="w-3.5 h-3.5" />
                        Export PDF
                      </button>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                    <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3">
                      <p className="text-[#94A3B8]">Mail Exchange (MX)</p>
                      <p className="font-medium text-[#F8FAFC] mt-1">
                        {emailResult.domainMailPosture.hasMx ? 'Configured' : 'Not Detected'}
                      </p>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3">
                      <p className="text-[#94A3B8]">SPF Record</p>
                      <p className="font-medium text-[#F8FAFC] mt-1">
                        {emailResult.domainMailPosture.hasSpf ? 'Present' : 'Missing'}
                      </p>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3">
                      <p className="text-[#94A3B8]">DMARC Record</p>
                      <p className="font-medium text-[#F8FAFC] mt-1">
                        {emailResult.domainMailPosture.hasDmarc ? 'Present' : 'Missing'}
                      </p>
                    </div>
                  </div>

                  {emailResult.breachCheckOutcome === 'no_matches' && (
                    <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3.5 text-xs text-emerald-200">
                      Zero matching breach records were returned by {emailResult.primaryBreachProvider || 'XposedOrNot'} at{' '}
                      {new Date(emailResult.checkedAt).toLocaleString()}. This does not guarantee the address has never
                      appeared in private or unindexed leaks.
                    </div>
                  )}

                  {(emailResult.breachCheckOutcome === 'rate_limited' || emailResult.breachCheckOutcome === 'unavailable') && (
                    <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3.5 text-xs text-amber-200">
                      {emailResult.breachCheckOutcome === 'rate_limited'
                        ? `The public breach API temporarily rate-limited this request${emailResult.retryAfterSeconds ? ` (retry in ~${emailResult.retryAfterSeconds}s)` : ''}. This is NOT a clean result — no breach findings were fabricated.`
                        : 'The breach lookup service could not be reached for this investigation. This is NOT a clean result — no breach findings were fabricated.'}
                    </div>
                  )}

                  {emailResult.breaches.length > 0 && (
                    <div className="rounded-lg border border-red-500/30 bg-[#0D1525] p-4 space-y-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="font-semibold text-[#F8FAFC]">
                          Reported Breach Matches ({emailResult.totalBreachesReported ?? emailResult.breaches.length})
                          {(emailResult.totalBreachesReported ?? 0) > emailResult.breaches.length && (
                            <span className="font-normal text-[#94A3B8]">
                              {' '}
                              · showing {emailResult.breaches.length} most recent
                            </span>
                          )}
                        </p>
                        <a
                          href="https://xposedornot.com/"
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-[11px] text-[#22D3EE] hover:underline"
                        >
                          Source: XposedOrNot
                        </a>
                      </div>
                      <div className="divide-y divide-slate-800 max-h-[28rem] overflow-y-auto pr-1">
                        {emailResult.breaches.map((b, idx) => (
                          <div key={`${b.name}-${idx}`} className="py-3 first:pt-0 last:pb-0 space-y-1.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <p className="font-semibold text-[#F8FAFC]">
                                {b.name}
                                {b.domain && <span className="font-normal text-[#94A3B8]"> · {b.domain}</span>}
                              </p>
                              <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#94A3B8]">
                                {b.breachDate && <span>Date: {b.breachDate}</span>}
                                {b.isVerified && (
                                  <span className="text-[#22C55E] font-medium">Verified</span>
                                )}
                              </div>
                            </div>
                            {(b.industry || b.exposedRecords) && (
                              <p className="text-[11px] text-[#94A3B8]">
                                {[
                                  b.industry ? `Sector: ${b.industry}` : null,
                                  b.exposedRecords ? `${b.exposedRecords.toLocaleString()} records reported` : null,
                                ]
                                  .filter(Boolean)
                                  .join(' · ')}
                              </p>
                            )}
                            {b.description && (
                              <p className="text-[#CBD5E1] leading-relaxed">{b.description}</p>
                            )}
                            {b.dataClasses.length > 0 && (
                              <p className="text-[#94A3B8]">
                                <span className="text-[#CBD5E1]">Exposed data:</span> {b.dataClasses.join(', ')}
                              </p>
                            )}
                            <p className="text-[11px] text-slate-500">
                              Attribution: {b.sourceName}
                              {b.addedDate ? ` · Indexed: ${new Date(b.addedDate).toLocaleDateString()}` : ''}
                            </p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <ul className="space-y-2 text-sm text-[#94A3B8]">
                    {emailResult.checklist.map((item, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <ShieldCheck className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                {emailResult.sourcesChecked && emailResult.sourcesChecked.length > 0 && (
                  <EvidenceLedgerCard
                    sourcesChecked={emailResult.sourcesChecked}
                    threatIntelMatches={emailResult.threatIntelMatches}
                    limitations={emailResult.limitations}
                  />
                )}
              </div>
            )}
          </div>
        )}

        {/* Tab 5: Personal Privacy Assessment */}
        {activeTab === 'privacy' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <form onSubmit={handlePrivacySubmit} className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
              <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Personal Privacy Questionnaire</h2>

              <div className="space-y-3 text-sm">
                <div>
                  <label className="block text-xs text-[#94A3B8] mb-1">1. Public Social Media Visibility</label>
                  <select
                    value={privacyAnswers.socialVisibility}
                    onChange={(e) =>
                      setPrivacyAnswers((p) => ({
                        ...p,
                        socialVisibility: e.target.value as PrivacyAssessmentAnswers['socialVisibility'],
                      }))
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                  >
                    <option value="private">Private / Restricted to approved contacts</option>
                    <option value="friends_only">Mostly friends-only with public profile bio</option>
                    <option value="public">Public posts and searchable contact details</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs text-[#94A3B8] mb-1">2. Account Privacy Settings Review</label>
                  <select
                    value={privacyAnswers.accountPrivacyReviewed}
                    onChange={(e) =>
                      setPrivacyAnswers((p) => ({
                        ...p,
                        accountPrivacyReviewed: e.target.value as PrivacyAssessmentAnswers['accountPrivacyReviewed'],
                      }))
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                  >
                    <option value="recent">Reviewed within the last 6 months</option>
                    <option value="over_year">Reviewed over a year ago</option>
                    <option value="never">Never reviewed default privacy settings</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs text-[#94A3B8] mb-1">3. Multi-Factor Authentication (MFA)</label>
                  <select
                    value={privacyAnswers.mfaAdoption}
                    onChange={(e) =>
                      setPrivacyAnswers((p) => ({
                        ...p,
                        mfaAdoption: e.target.value as PrivacyAssessmentAnswers['mfaAdoption'],
                      }))
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                  >
                    <option value="all_critical">Enabled on all email, banking, and work accounts</option>
                    <option value="some_accounts">Enabled on some accounts only</option>
                    <option value="none">Not enabled</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs text-[#94A3B8] mb-1">4. Password Reuse Practice</label>
                  <select
                    value={privacyAnswers.passwordPractice}
                    onChange={(e) =>
                      setPrivacyAnswers((p) => ({
                        ...p,
                        passwordPractice: e.target.value as PrivacyAssessmentAnswers['passwordPractice'],
                      }))
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                  >
                    <option value="unique_manager">Unique generated passwords via password manager</option>
                    <option value="mostly_unique">Mostly unique with occasional variations</option>
                    <option value="reused">Same or similar password reused across sites</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs text-[#94A3B8] mb-1">5. Public Contact Information</label>
                  <select
                    value={privacyAnswers.publicContactInfo}
                    onChange={(e) =>
                      setPrivacyAnswers((p) => ({
                        ...p,
                        publicContactInfo: e.target.value as PrivacyAssessmentAnswers['publicContactInfo'],
                      }))
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                  >
                    <option value="minimal">Personal phone and primary email kept private</option>
                    <option value="work_only">Work contact or alias listed publicly</option>
                    <option value="personal_exposed">Personal phone or primary email listed publicly</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs text-[#94A3B8] mb-1">6. Personal Details Shared Online</label>
                  <select
                    value={privacyAnswers.personalDetailsShared}
                    onChange={(e) =>
                      setPrivacyAnswers((p) => ({
                        ...p,
                        personalDetailsShared: e.target.value as PrivacyAssessmentAnswers['personalDetailsShared'],
                      }))
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                  >
                    <option value="minimal">Minimal personal milestones shared</option>
                    <option value="moderate">Moderate location or employer details visible</option>
                    <option value="extensive">Birthdate, travel, and family details publicly visible</option>
                  </select>
                </div>
              </div>

              <button
                type="submit"
                disabled={privacyLoading}
                className="px-5 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60"
              >
                {privacyLoading ? 'Scoring...' : 'Calculate Privacy Score'}
              </button>
            </form>

            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#111C2E] p-5 flex flex-col justify-between">
              {privacyResult ? (
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-xs text-[#22D3EE]">{privacyResult.riskTier}</p>
                      <h3 className="font-display text-lg font-bold text-[#F8FAFC]">Privacy Exposure Score</h3>
                    </div>
                    <span className="font-mono text-3xl font-bold text-[#F8FAFC] tabular-nums">
                      {privacyResult.exposureScore}/100
                    </span>
                  </div>

                  <div className="space-y-2 text-xs">
                    {privacyResult.breakdown.map((b) => (
                      <div key={b.category} className="flex items-center justify-between gap-2 py-1.5 border-b border-slate-800/80">
                        <span className="text-[#94A3B8]">{b.category}</span>
                        <span className="font-mono text-[#F8FAFC] tabular-nums">
                          {b.points}/{b.maxPoints}
                        </span>
                      </div>
                    ))}
                  </div>

                  <div>
                    <h4 className="font-display text-sm font-semibold mb-2">Recommended Actions</h4>
                    <ul className="space-y-1.5 text-xs text-[#94A3B8]">
                      {privacyResult.recommendations.map((rec, i) => (
                        <li key={i}>• {rec}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="pt-3 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={handleSavePrivacyReport}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                    >
                      <Save className="w-3.5 h-3.5" />
                      Save to Account
                    </button>
                    <button
                      type="button"
                      onClick={handleExportPrivacyPdf}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      PDF
                    </button>
                    <Link
                      to="/reports"
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#22D3EE]"
                    >
                      View Saved Reports
                    </Link>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center text-center py-12 text-sm text-[#94A3B8]">
                  <Lock className="w-8 h-8 text-[#3B82F6] mb-3" />
                  <p>Complete the 6 privacy hygiene questions to calculate your transparent exposure score.</p>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Tab 6: Scan History */}
        {activeTab === 'history' && (
          <div className="space-y-4">
            {!authChecked ? (
              <div className="h-32 rounded-xl bg-slate-800/40 animate-pulse" />
            ) : !isAuthenticated ? (
              <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-8 text-center max-w-lg mx-auto space-y-4">
                <History className="w-8 h-8 text-[#3B82F6] mx-auto" />
                <h2 className="font-display text-lg font-semibold">Sign in to view Scan History</h2>
                <p className="text-sm text-[#94A3B8]">
                  Assessment history is private and isolated to your account. Sign in to review, inspect, or clear past
                  scans.
                </p>
                <Link
                  to="/login"
                  className="inline-block px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                >
                  Sign In
                </Link>
              </div>
            ) : (
              <div className="rounded-xl border border-slate-800 bg-[#111C2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                      Personal Scan History ({historyItems.length})
                    </h2>
                    <p className="text-xs text-[#94A3B8]">
                      Latest 50 assessments stored exclusively for your account.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={loadHistory}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Refresh
                    </button>
                    {historyItems.length > 0 &&
                      (confirmClearHistory ? (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={handleClearHistory}
                            className="px-3 py-1.5 rounded-lg bg-[#EF4444] text-xs font-medium text-white hover:bg-red-500"
                          >
                            Confirm Clear All
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmClearHistory(false)}
                            className="px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs text-[#94A3B8]"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmClearHistory(true)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-red-500/40 text-xs font-medium text-[#EF4444] hover:bg-red-950/30"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          Clear History
                        </button>
                      ))}
                  </div>
                </div>

                {historyLoading ? (
                  <div className="p-5 space-y-3">
                    {[1, 2, 3].map((i) => (
                      <div key={i} className="h-14 rounded-lg bg-slate-800/40 animate-pulse" />
                    ))}
                  </div>
                ) : historyError ? (
                  <div className="p-6 text-center space-y-2 text-xs text-[#EF4444]">
                    <p>{historyError}</p>
                    <button
                      type="button"
                      onClick={loadHistory}
                      className="text-[#22D3EE] hover:underline"
                    >
                      Retry
                    </button>
                  </div>
                ) : historyItems.length === 0 ? (
                  <div className="p-8 text-center text-xs text-[#94A3B8] space-y-2">
                    <p>No assessments recorded yet. Run a domain, IP, username, email posture, or privacy check.</p>
                    <button
                      type="button"
                      onClick={() => switchTab('domain')}
                      className="px-3.5 py-2 rounded-lg bg-[#3B82F6] text-white font-medium"
                    >
                      Run Domain Check
                    </button>
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800/80">
                    {historyItems.map((item) => {
                      const isExpanded = expandedHistoryId === item.id;
                      const hasDetails =
                        (item.findings && item.findings.length > 0) ||
                        (item.recommendations && item.recommendations.length > 0);
                      return (
                        <div key={item.id} className="p-4 sm:px-5 space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-3">
                            <div className="min-w-0 space-y-1">
                              <div className="flex flex-wrap items-center gap-2 text-xs">
                                <span className="text-[#22D3EE] font-medium">
                                  {TYPE_LABELS[item.assetType] ?? item.assetType}
                                </span>
                                <span className="text-slate-600">·</span>
                                <span className="font-mono text-[#F8FAFC] tabular-nums">
                                  Score {item.exposureScore}/100
                                </span>
                                <span className="text-slate-600">·</span>
                                <span className="text-[#94A3B8] tabular-nums">
                                  {new Date(item.createdAt).toLocaleString()}
                                </span>
                              </div>
                              <p className="font-display text-sm font-semibold text-[#F8FAFC] break-all">
                                {item.assetIdentifier}
                              </p>
                              <p className="text-xs text-[#94A3B8]">{item.summary}</p>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              {hasDetails && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedHistoryId(isExpanded ? null : item.id)
                                  }
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs text-[#F8FAFC] hover:border-slate-500"
                                >
                                  Details
                                  {isExpanded ? (
                                    <ChevronUp className="w-3.5 h-3.5" />
                                  ) : (
                                    <ChevronDown className="w-3.5 h-3.5" />
                                  )}
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => {
                                  exportReportToPdf({
                                    reportType: item.assetType,
                                    assetIdentifier: item.assetIdentifier,
                                    exposureScore: item.exposureScore,
                                    summary: item.summary,
                                    findings: (item.findings ?? []).map((f) => ({
                                      ...f,
                                      confidence: 'Recorded',
                                    })),
                                    recommendations: item.recommendations ?? [],
                                    sourcesChecked: item.sourcesChecked,
                                    limitations: item.limitations,
                                    createdAt: item.createdAt,
                                  });
                                  showToast('History PDF downloaded.', 'success');
                                }}
                                aria-label={`Download PDF report for ${item.assetIdentifier}`}
                                className="p-2 rounded-lg border border-slate-700 text-[#94A3B8] hover:text-[#22D3EE] hover:border-cyan-500/40"
                              >
                                <Download className="w-3.5 h-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDeleteHistoryItem(item.id)}
                                aria-label={`Delete scan history for ${item.assetIdentifier}`}
                                className="p-2 rounded-lg border border-slate-700 text-[#94A3B8] hover:text-[#EF4444] hover:border-red-500/40"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>

                          {isExpanded && hasDetails && (
                            <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-4 space-y-3 text-xs">
                              {item.findings && item.findings.length > 0 && (
                                <div className="space-y-2">
                                  <p className="font-semibold text-[#F8FAFC]">Recorded Findings</p>
                                  {item.findings.map((f, idx) => (
                                    <div key={idx} className="border-t border-slate-800/80 pt-2 first:border-t-0 first:pt-0 space-y-0.5">
                                      <div className="flex items-center justify-between gap-2">
                                        <span className="font-medium text-[#F8FAFC]">{f.title}</span>
                                        <SeverityLabel severity={f.severity} />
                                      </div>
                                      <p className="font-mono text-[#22D3EE] break-all">{f.evidence}</p>
                                      <p className="text-[#94A3B8]">{f.recommendation}</p>
                                    </div>
                                  ))}
                                </div>
                              )}
                              {item.recommendations && item.recommendations.length > 0 && (
                                <div className="border-t border-slate-800/80 pt-2">
                                  <p className="font-semibold text-[#F8FAFC] mb-1">Recommendations</p>
                                  <ul className="space-y-1 text-[#94A3B8]">
                                    {item.recommendations.map((rec, idx) => (
                                      <li key={idx}>• {rec}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                              {item.sourcesChecked && item.sourcesChecked.length > 0 && (
                                <div className="border-t border-slate-800/80 pt-3">
                                  <EvidenceLedgerCard
                                    sourcesChecked={item.sourcesChecked}
                                    limitations={item.limitations ?? []}
                                  />
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </AppShell>
  );
}
