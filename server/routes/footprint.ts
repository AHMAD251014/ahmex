import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import {
  attachOptionalUser,
  isDemoAccount,
  requireAuth,
  requireNonDemo,
  type AuthenticatedRequest,
} from '../middleware/auth.ts';
import { createRateLimiter } from '../middleware/rateLimit.ts';
import {
  analyzeDomainExposure,
  analyzeEmailExposure,
  analyzeIpExposure,
  analyzeUrlExposure,
  checkUsernameExposure,
} from '../services/footprintAnalyzer.ts';
import { calculatePrivacyAssessmentScore } from '../../src/utils/exposureScoring.ts';
import { loadDb, saveDb, type StoredAssessment } from '../db/store.ts';

const router = Router();
const scanLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 25, keyPrefix: 'footprint' });

function pushUserAssessment(db: ReturnType<typeof loadDb>, entry: StoredAssessment) {
  db.assessments.unshift(entry);
  // Keep up to 50 history entries per user without evicting other users' records
  const counts = new Map<string, number>();
  db.assessments = db.assessments.filter((a) => {
    const c = (counts.get(a.userId) ?? 0) + 1;
    counts.set(a.userId, c);
    return c <= 50;
  });
}

const DomainBodySchema = z.object({
  domain: z.string().trim().min(3, 'Enter a valid domain name.').max(253),
  authorizedConfirmation: z.boolean().refine((v) => v === true, {
    message: 'Please confirm that you own or are authorized to assess this domain.',
  }),
});

const IpBodySchema = z.object({
  ip: z.string().trim().min(3, 'Enter a valid IPv4 or IPv6 address.').max(64),
  authorizedConfirmation: z.boolean().refine((v) => v === true, {
    message: 'Please confirm that you are authorized to inspect this public IP address.',
  }),
});

const UrlBodySchema = z.object({
  url: z.string().trim().min(8, 'Enter a valid http:// or https:// URL.').max(2048),
});

const UsernameBodySchema = z.object({
  username: z
    .string()
    .trim()
    .regex(/^[a-zA-Z0-9._-]{2,39}$/, 'Username must be 2–39 characters (letters, numbers, ., _, -).'),
});

const PrivacyBodySchema = z.object({
  socialVisibility: z.enum(['private', 'friends_only', 'public']),
  accountPrivacyReviewed: z.enum(['recent', 'over_year', 'never']),
  mfaAdoption: z.enum(['all_critical', 'some_accounts', 'none']),
  passwordPractice: z.enum(['unique_manager', 'mostly_unique', 'reused']),
  publicContactInfo: z.enum(['minimal', 'work_only', 'personal_exposed']),
  personalDetailsShared: z.enum(['minimal', 'moderate', 'extensive']),
});

const EmailCheckSchema = z.object({
  email: z.string().trim().email('Enter a valid email address.').max(150),
});

const SourceEvidenceSchema = z.object({
  provider: z.string().max(120),
  url: z.string().max(500).optional(),
  status: z.enum(['VERIFIED', 'CORROBORATED', 'REPORTED', 'UNVERIFIED', 'NO MATCH', 'UNAVAILABLE']),
  checkedAt: z.string().max(60),
  publishedAt: z.string().max(60).optional(),
  summary: z.string().max(500),
});

const SaveReportSchema = z.object({
  reportType: z.enum(['domain', 'ip', 'url', 'username', 'privacy', 'email', 'email_checklist']),
  assetIdentifier: z.string().trim().min(1).max(300),
  exposureScore: z.number().min(0).max(100),
  summary: z.string().trim().min(1).max(1000),
  findings: z.array(
    z.object({
      title: z.string().max(200),
      severity: z.string().max(40),
      evidence: z.string().max(1000),
      confidence: z.string().max(60),
      recommendation: z.string().max(1000),
    }),
  ).max(50),
  recommendations: z.array(z.string().max(500)).max(30),
  sourcesChecked: z.array(SourceEvidenceSchema).max(20).optional(),
  limitations: z.array(z.string().max(500)).max(12).optional(),
});

router.post('/domain', scanLimiter, attachOptionalUser, async (req: AuthenticatedRequest, res) => {
  const parsed = DomainBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid domain analysis request.' });
    return;
  }

  try {
    const result = await analyzeDomainExposure(parsed.data.domain);
    if (req.user && !isDemoAccount(req.user)) {
      const db = loadDb();
      pushUserAssessment(db, {
        id: crypto.randomUUID(),
        userId: req.user.id,
        assetType: 'domain',
        assetIdentifier: result.domain,
        exposureScore: result.exposureScore,
        summary: `${result.riskTier} (${result.findings.length} finding(s))`,
        findings: result.findings.map((f) => ({
          title: f.title,
          severity: f.severity,
          evidence: f.evidence,
          recommendation: f.recommendation,
        })),
        recommendations: result.recommendations,
        sourcesChecked: result.sourcesChecked,
        limitations: result.limitations,
        createdAt: result.assessedAt,
      });
      saveDb(db);
    }
    res.json({ analysis: result });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Unable to complete domain analysis.',
    });
  }
});

router.post('/ip', scanLimiter, attachOptionalUser, async (req: AuthenticatedRequest, res) => {
  const parsed = IpBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid IP analysis request.' });
    return;
  }

  try {
    const result = await analyzeIpExposure(parsed.data.ip);
    if (req.user && !isDemoAccount(req.user)) {
      const db = loadDb();
      pushUserAssessment(db, {
        id: crypto.randomUUID(),
        userId: req.user.id,
        assetType: 'ip',
        assetIdentifier: result.ip,
        exposureScore: result.exposureScore,
        summary: `${result.riskTier}${result.geolocation.country ? ` · ${result.geolocation.country}` : ''}${result.reputation.available ? ` · Abuse ${result.reputation.abuseConfidenceScore}%` : ' · Reputation unavailable'}`,
        findings: result.findings.map((f) => ({
          title: f.title,
          severity: f.severity,
          evidence: f.evidence,
          recommendation: f.recommendation,
        })),
        recommendations: result.recommendations,
        sourcesChecked: result.sourcesChecked,
        limitations: result.limitations,
        createdAt: result.assessedAt,
      });
      saveDb(db);
    }
    res.json({ analysis: result });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Unable to complete IP address analysis.',
    });
  }
});

router.post('/url', scanLimiter, attachOptionalUser, async (req: AuthenticatedRequest, res) => {
  const parsed = UrlBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid URL analysis request.' });
    return;
  }

  try {
    const result = await analyzeUrlExposure(parsed.data.url);
    if (req.user && !isDemoAccount(req.user)) {
      const db = loadDb();
      pushUserAssessment(db, {
        id: crypto.randomUUID(),
        userId: req.user.id,
        assetType: 'url',
        assetIdentifier: result.url.slice(0, 200),
        exposureScore: result.exposureScore,
        summary: `${result.riskTier} · ${result.hostname} (${result.findings.length} finding(s))`,
        findings: result.findings.map((f) => ({
          title: f.title,
          severity: f.severity,
          evidence: f.evidence,
          recommendation: f.recommendation,
        })),
        recommendations: result.recommendations,
        sourcesChecked: result.sourcesChecked,
        limitations: result.limitations,
        createdAt: result.assessedAt,
      });
      saveDb(db);
    }
    res.json({ analysis: result });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Unable to complete URL investigation.',
    });
  }
});

router.post('/username', scanLimiter, attachOptionalUser, async (req: AuthenticatedRequest, res) => {
  const parsed = UsernameBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid username.' });
    return;
  }

  try {
    const results = await checkUsernameExposure(parsed.data.username);
    const foundCount = results.filter((r) => r.status === 'Found').length;
    const score = Math.min(100, foundCount * 16);
    const checkedAt = new Date().toISOString();

    if (req.user && !isDemoAccount(req.user)) {
      const db = loadDb();
      pushUserAssessment(db, {
        id: crypto.randomUUID(),
        userId: req.user.id,
        assetType: 'username',
        assetIdentifier: parsed.data.username,
        exposureScore: score,
        summary: `Public profile detected on ${foundCount} of ${results.length} checked platforms`,
        findings: results.map((r) => ({
          title: `${r.platform}: ${r.status}`,
          severity: r.status === 'Found' ? 'Medium' : 'Info',
          evidence: r.note,
          recommendation:
            r.status === 'Found'
              ? 'Verify you intend this handle to remain publicly linked across platforms.'
              : 'No action required unless monitoring impersonation.',
        })),
        recommendations: ['Avoid reusing sensitive personal handles across unrelated public platforms.'],
        createdAt: checkedAt,
      });
      saveDb(db);
    }

    res.json({
      username: parsed.data.username,
      exposureScore: score,
      checkedAt,
      results,
    });
  } catch {
    res.status(500).json({ error: 'Username exposure check failed.' });
  }
});

router.post('/privacy-check', scanLimiter, attachOptionalUser, (req: AuthenticatedRequest, res) => {
  const parsed = PrivacyBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please answer all privacy assessment questions.' });
    return;
  }

  const evaluation = calculatePrivacyAssessmentScore(parsed.data);
  const assessedAt = new Date().toISOString();

  if (req.user && !isDemoAccount(req.user)) {
    const db = loadDb();
    pushUserAssessment(db, {
      id: crypto.randomUUID(),
      userId: req.user.id,
      assetType: 'privacy',
      assetIdentifier: req.user.email,
      exposureScore: evaluation.exposureScore,
      summary: `${evaluation.riskTier} personal privacy posture`,
      findings: evaluation.breakdown.map((b) => ({
        title: b.category,
        severity: b.points >= 14 ? 'High' : b.points >= 8 ? 'Medium' : 'Low',
        evidence: `${b.points}/${b.maxPoints} exposure points — ${b.reason}`,
        recommendation: 'Review privacy controls for this dimension.',
      })),
      recommendations: evaluation.recommendations,
      createdAt: assessedAt,
    });
    saveDb(db);
  }

  res.json({
    assessedAt,
    ...evaluation,
  });
});

async function handleEmailInvestigation(req: AuthenticatedRequest, res: import('express').Response) {
  const parsed = EmailCheckSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid email address.' });
    return;
  }

  try {
    const result = await analyzeEmailExposure(parsed.data.email);
    if (req.user && !isDemoAccount(req.user)) {
      const db = loadDb();
      pushUserAssessment(db, {
        id: crypto.randomUUID(),
        userId: req.user.id,
        assetType: 'email',
        assetIdentifier: result.emailDomain,
        exposureScore: result.exposureScore,
        summary: `${result.investigationStatus} · Mail DNS for ${result.emailDomain}: MX ${result.domainMailPosture.hasMx ? 'OK' : 'Missing'}, SPF ${result.domainMailPosture.hasSpf ? 'OK' : 'Missing'}, DMARC ${result.domainMailPosture.hasDmarc ? 'OK' : 'Missing'}`,
        findings: [
          {
            title: `Breach Exposure Status: ${result.investigationStatus}`,
            severity: result.breaches.length > 0 ? 'High' : 'Info',
            evidence: result.breachDatabaseStatus,
            recommendation:
              result.breaches.length > 0
                ? 'Rotate passwords for any affected service immediately and enable phishing-resistant MFA.'
                : 'Continue using unique passwords and check official breach notification services periodically.',
          },
          {
            title: 'Domain Mail Authentication',
            severity: result.domainMailPosture.hasSpf && result.domainMailPosture.hasDmarc ? 'Low' : 'Medium',
            evidence: `MX: ${result.domainMailPosture.hasMx ? 'Configured' : 'Missing'} · SPF: ${result.domainMailPosture.hasSpf ? 'Present' : 'Missing'} · DMARC: ${result.domainMailPosture.hasDmarc ? 'Present' : 'Missing'}`,
            recommendation: 'Ensure SPF and DMARC records are published for custom email domains.',
          },
        ],
        recommendations: result.checklist,
        sourcesChecked: result.sourcesChecked,
        limitations: result.limitations,
        createdAt: result.checkedAt,
      });
      saveDb(db);
    }

    res.json(result);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Unable to complete email investigation.',
    });
  }
}

router.post('/email', scanLimiter, attachOptionalUser, handleEmailInvestigation);
router.post('/email-checklist', scanLimiter, attachOptionalUser, handleEmailInvestigation);

router.get('/history', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const assessments = db.assessments.filter((a) => a.userId === req.user!.id);
  res.json({ assessments });
});

router.get('/history/:id', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const assessment = db.assessments.find((a) => a.id === req.params.id && a.userId === req.user!.id);
  if (!assessment) {
    res.status(404).json({ error: 'History item not found.' });
    return;
  }
  res.json({ assessment });
});

router.delete('/history/:id', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const idx = db.assessments.findIndex((a) => a.id === req.params.id && a.userId === req.user!.id);
  if (idx === -1) {
    res.status(404).json({ error: 'History item not found.' });
    return;
  }
  db.assessments.splice(idx, 1);
  saveDb(db);
  res.json({ ok: true });
});

router.delete('/history', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const before = db.assessments.length;
  db.assessments = db.assessments.filter((a) => a.userId !== req.user!.id);
  const removed = before - db.assessments.length;
  saveDb(db);
  res.json({ ok: true, removed });
});

router.get('/reports', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const reports = db.reports.filter((r) => r.userId === req.user!.id);
  res.json({ reports });
});

export const reportsRouter = Router();

reportsRouter.get('/', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const reports = db.reports.filter((r) => r.userId === req.user!.id);
  const assessments = db.assessments.filter((a) => a.userId === req.user!.id);
  res.json({ reports, assessments });
});

reportsRouter.get('/:id', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const report = db.reports.find((r) => r.id === req.params.id && r.userId === req.user!.id);
  if (!report) {
    res.status(404).json({ error: 'Report not found.' });
    return;
  }
  res.json({ report });
});

reportsRouter.post('/', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const parsed = SaveReportSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid report payload.' });
    return;
  }
  const db = loadDb();
  const newReport = {
    id: crypto.randomUUID(),
    userId: req.user!.id,
    ...parsed.data,
    createdAt: new Date().toISOString(),
  };
  db.reports.unshift(newReport);
  saveDb(db);
  res.status(201).json({ report: newReport });
});

reportsRouter.delete('/:id', requireAuth, requireNonDemo, (req: AuthenticatedRequest, res) => {
  const db = loadDb();
  const idx = db.reports.findIndex((r) => r.id === req.params.id && r.userId === req.user!.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Report not found.' });
    return;
  }
  db.reports.splice(idx, 1);
  saveDb(db);
  res.json({ ok: true });
});

export default router;
