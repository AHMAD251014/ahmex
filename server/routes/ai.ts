import { Router } from 'express';
import { z } from 'zod';
import { createRateLimiter } from '../middleware/rateLimit.ts';
import { callGeminiIntelligence } from '../services/geminiService.ts';
import { analyzeScamMessageDeterministic } from '../../src/utils/scamAnalyzer.ts';

const router = Router();
const aiLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 15, keyPrefix: 'ai' });

const ExplainThreatSchema = z.object({
  title: z.string().min(1).max(300),
  category: z.string().min(1).max(80),
  severity: z.string().min(1).max(40),
  sourceName: z.string().min(1).max(80),
  sourceUrl: z.string().max(300).optional(),
  verificationStatus: z.string().max(60),
  recordType: z.string().max(80),
  description: z.string().min(1).max(2000),
  potentialImpact: z.string().max(1000).optional(),
});

const AnalyzeMessageSchema = z.object({
  message: z.string().trim().min(10).max(4000),
});

const ExplainFindingSchema = z.object({
  asset: z.string().min(1).max(200),
  exposureScore: z.number().min(0).max(100),
  findings: z.array(
    z.object({
      title: z.string(),
      severity: z.string(),
      evidence: z.string(),
    }),
  ),
});

const AskAcademySchema = z.object({
  question: z.string().trim().min(5).max(800),
  topic: z.string().max(120).optional(),
});

router.post('/explain-threat', aiLimiter, async (req, res) => {
  const parsed = ExplainThreatSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid threat record payload.' });
    return;
  }

  const d = parsed.data;
  const aiRes = await callGeminiIntelligence({
    systemInstruction:
      'You are the AHMEX Threat Intelligence Analyst. Summarize ONLY the supplied record data in 3-4 concise plain-text sentences without markdown headings, bullets, or asterisks. Explicitly distinguish confirmed facts from uncertainty or unverified indicators. NEVER invent attacker identities, victim names, attribution, CVEs, or technical details not present in the input.',
    prompt: `Summarize this intelligence record and highlight defensive priorities and any uncertainty:\nTitle: ${d.title}\nCategory: ${d.category}\nSeverity: ${d.severity}\nRecord Type: ${d.recordType}\nVerification Status: ${d.verificationStatus}\nSource: ${d.sourceName} (${d.sourceUrl ?? 'N/A'})\nDescription: ${d.description}\nPotential Impact: ${d.potentialImpact ?? 'Not specified'}`,
  });

  if (!aiRes.ok) {
    res.status(200).json({
      aiAvailable: false,
      notice: aiRes.message,
      explanation: `Fact Summary (${d.sourceName} · ${d.recordType} · ${d.verificationStatus}): ${d.description} Confidence and attribution remain bounded by the originating feed.`,
    });
    return;
  }

  res.json({
    aiAvailable: true,
    explanation: aiRes.text,
  });
});

router.post('/analyze-message', aiLimiter, async (req, res) => {
  const parsed = AnalyzeMessageSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Provide at least 10 characters to analyze.' });
    return;
  }
  const deterministic = analyzeScamMessageDeterministic(parsed.data.message);
  const aiRes = await callGeminiIntelligence({
    systemInstruction:
      'You are the AHMEX SafeClick Scam Analyzer. Explain phishing and fraud cues in the provided text in 2-4 concise plain-text sentences without markdown symbols. Never tell the user an uncertain message is definitely safe.',
    prompt: `Message:\n"""\n${parsed.data.message}\n"""\nRule-based cues: ${JSON.stringify(deterministic.detectedIndicators)}`,
  });

  res.json({
    aiAvailable: aiRes.ok,
    deterministic,
    aiExplanation: aiRes.ok ? aiRes.text : aiRes.message,
  });
});

router.post('/explain-finding', aiLimiter, async (req, res) => {
  const parsed = ExplainFindingSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid finding data.' });
    return;
  }
  const d = parsed.data;
  const aiRes = await callGeminiIntelligence({
    systemInstruction:
      'You are the AHMEX Digital Footprint Advisor. Explain public exposure findings calmly in 3-4 plain-text sentences without markdown headings or asterisks. Never claim a domain is compromised solely due to missing HTTP headers. Provide prioritized defensive actions.',
    prompt: `Asset: ${d.asset}\nExposure Score: ${d.exposureScore}/100\nFindings:\n${JSON.stringify(d.findings)}`,
  });

  if (!aiRes.ok) {
    res.json({
      aiAvailable: false,
      notice: aiRes.message,
      explanation: `Assessment for ${d.asset} produced an exposure score of ${d.exposureScore}/100 across ${d.findings.length} observed item(s). Prioritize transport/TLS and email authentication (SPF/DMARC) controls first.`,
    });
    return;
  }

  res.json({
    aiAvailable: true,
    explanation: aiRes.text,
  });
});

router.post('/ask-academy', aiLimiter, async (req, res) => {
  const parsed = AskAcademySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please enter a cybersecurity question (5-800 characters).' });
    return;
  }
  const aiRes = await callGeminiIntelligence({
    systemInstruction:
      'You are a patient cybersecurity instructor at AHMEX SafeClick Academy. Answer defensive security awareness questions in 2-4 clear plain-text sentences without markdown formatting or offensive exploitation steps.',
    prompt: `${parsed.data.topic ? `Topic context: ${parsed.data.topic}\n` : ''}Question: ${parsed.data.question}`,
  });

  if (!aiRes.ok) {
    res.json({
      aiAvailable: false,
      answer: `${aiRes.message} Review the SafeClick modules on Phishing, MFA, and Password Managers for guided examples.`,
    });
    return;
  }

  res.json({
    aiAvailable: true,
    answer: aiRes.text,
  });
});

export default router;
