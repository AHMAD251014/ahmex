import { useState } from 'react';
import { AlertTriangle, ArrowLeft, ArrowRight, CheckCircle2, Paperclip } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { PHISHING_SCENARIOS } from '../data/academyData.ts';
import { parseApiResponse } from '../utils/safeApi.ts';

const FLAG_OPTIONS = [
  'Suspicious link',
  'Unexpected attachment',
  'Urgent language',
  'Fake sender identity',
  'Requests sensitive information',
  'Requests financial information',
];

export default function PhishingLabPage() {
  const { authFetch } = useAuth();
  const { showToast } = useToast();
  const [index, setIndex] = useState(0);
  const [verdict, setVerdict] = useState<'phishing' | 'legitimate' | null>(null);
  const [selectedFlags, setSelectedFlags] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{
    correct: boolean;
    explanation: string;
    redFlags: string[];
    savedToAccount: boolean;
  } | null>(null);

  const scenario = PHISHING_SCENARIOS[index];

  const toggleFlag = (flag: string) => {
    setSelectedFlags((prev) => (prev.includes(flag) ? prev.filter((f) => f !== flag) : [...prev, flag]));
  };

  const handleSubmitVerdict = async () => {
    if (!verdict) return;
    setSubmitting(true);
    try {
      const res = await authFetch('/api/academy/phishing/complete', {
        method: 'POST',
        body: JSON.stringify({ scenarioId: scenario.id, verdict }),
      });
      const parsed = await parseApiResponse<{
        correct?: boolean;
        explanation?: string;
        redFlags?: string[];
        savedToAccount?: boolean;
        error?: string;
      }>(res, 'Could not evaluate classification.');
      if (!parsed.ok || typeof parsed.data.correct !== 'boolean') {
        showToast(!parsed.ok ? parsed.error : 'Could not evaluate classification.', 'error');
        return;
      }
      const data = parsed.data;
      setFeedback({
        correct: Boolean(data.correct),
        explanation: data.explanation ?? scenario.explanation,
        redFlags: data.redFlags ?? scenario.redFlags,
        savedToAccount: Boolean(data.savedToAccount),
      });
    } catch {
      showToast('Network error submitting phishing verdict.', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const resetForIndex = (nextIdx: number) => {
    setIndex(nextIdx);
    setVerdict(null);
    setSelectedFlags([]);
    setFeedback(null);
  };

  const handlePrev = () => {
    resetForIndex((index - 1 + PHISHING_SCENARIOS.length) % PHISHING_SCENARIOS.length);
  };

  const handleNext = () => {
    resetForIndex((index + 1) % PHISHING_SCENARIOS.length);
  };

  return (
    <AppShell
      title="Phishing Awareness Lab"
      subtitle="Inspect synthetic messages using reserved example domains to practice spotting social engineering"
      breadcrumbs={[
        { label: 'Dashboard', to: '/dashboard' },
        { label: 'SafeClick Academy', to: '/academy' },
        { label: 'Phishing Lab' },
      ]}
    >
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Simulated Inbox / Message Viewer */}
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#111C2E] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 bg-[#0D1525] flex flex-wrap items-center justify-between gap-2 text-xs text-[#94A3B8]">
            <span>
              Scenario {index + 1} of {PHISHING_SCENARIOS.length} · {scenario.channel} · {scenario.difficulty}
            </span>
            <span>Synthetic Training Example</span>
          </div>

          <div className="p-5 space-y-4">
            <div className="border-b border-slate-800 pb-4 space-y-1 text-sm">
              {scenario.subject && <h2 className="font-display text-lg font-bold text-[#F8FAFC]">{scenario.subject}</h2>}
              <p className="text-xs text-[#94A3B8]">
                From: <span className="text-[#F8FAFC] font-medium">{scenario.senderName}</span>{' '}
                <span className="font-mono text-[#22D3EE] break-all">&lt;{scenario.senderAddress}&gt;</span>
              </p>
              <p className="text-xs text-[#94A3B8]">Received: {scenario.timestamp}</p>
            </div>

            <div className="whitespace-pre-line text-sm text-[#F8FAFC] leading-relaxed">{scenario.body}</div>

            {scenario.links.length > 0 && (
              <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3.5 space-y-2">
                <p className="text-xs font-medium text-[#94A3B8]">Embedded Links (Hover / Inspected Destination):</p>
                {scenario.links.map((lnk, i) => (
                  <div key={i} className="text-xs">
                    <span className="text-[#3B82F6] underline">{lnk.label}</span>
                    <p className="font-mono text-[11px] text-[#F97316] mt-0.5 break-all">
                      Destination URL: {lnk.actualUrl}
                    </p>
                  </div>
                ))}
              </div>
            )}

            {scenario.attachment && (
              <div className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#0D1525] px-3 py-2 text-xs text-[#F8FAFC]">
                <Paperclip className="w-4 h-4 text-[#F97316]" />
                <span className="font-mono">{scenario.attachment.filename}</span>
                <span className="text-[#94A3B8]">({scenario.attachment.size})</span>
              </div>
            )}
          </div>
        </div>

        {/* Interactive Evaluation Panel */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-5">
          <div>
            <h3 className="font-display text-base font-semibold text-[#F8FAFC] mb-2">1. Classify This Message</h3>
            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setVerdict('phishing')}
                className={`py-2.5 px-3 rounded-lg border text-xs font-medium transition-colors ${
                  verdict === 'phishing'
                    ? 'border-[#EF4444] bg-red-950/40 text-white'
                    : 'border-slate-700 bg-[#0D1525] text-[#94A3B8] hover:text-white'
                }`}
              >
                Suspicious / Phishing
              </button>
              <button
                type="button"
                onClick={() => setVerdict('legitimate')}
                className={`py-2.5 px-3 rounded-lg border text-xs font-medium transition-colors ${
                  verdict === 'legitimate'
                    ? 'border-[#22C55E] bg-emerald-950/40 text-white'
                    : 'border-slate-700 bg-[#0D1525] text-[#94A3B8] hover:text-white'
                }`}
              >
                Legitimate Notice
              </button>
            </div>
          </div>

          <div>
            <h3 className="font-display text-base font-semibold text-[#F8FAFC] mb-2">2. Identify Red Flags (Optional)</h3>
            <div className="flex flex-wrap gap-2">
              {FLAG_OPTIONS.map((flag) => {
                const active = selectedFlags.includes(flag);
                return (
                  <button
                    key={flag}
                    type="button"
                    onClick={() => toggleFlag(flag)}
                    className={`px-2.5 py-1.5 rounded border text-xs transition-colors ${
                      active
                        ? 'border-[#3B82F6] bg-[#3B82F6]/20 text-white'
                        : 'border-slate-700 bg-[#0D1525] text-[#94A3B8] hover:text-white'
                    }`}
                  >
                    {flag}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={!verdict || submitting}
              onClick={handleSubmitVerdict}
              className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
            >
              {submitting ? 'Evaluating...' : 'Check Assessment'}
            </button>
            <button
              type="button"
              onClick={handlePrev}
              className="inline-flex items-center gap-1 px-3 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Previous
            </button>
            <button
              type="button"
              onClick={handleNext}
              className="inline-flex items-center gap-1 px-3 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
            >
              Next
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {feedback && (
            <div
              className={`rounded-lg border p-4 text-xs space-y-2 ${
                feedback.correct
                  ? 'border-[#22C55E]/50 bg-emerald-950/20'
                  : 'border-[#F97316]/50 bg-orange-950/20'
              }`}
            >
              <div className="flex items-center gap-2 font-semibold text-sm">
                {feedback.correct ? (
                  <>
                    <CheckCircle2 className="w-4 h-4 text-[#22C55E]" />
                    <span className="text-[#22C55E]">Correct Classification</span>
                  </>
                ) : (
                  <>
                    <AlertTriangle className="w-4 h-4 text-[#F97316]" />
                    <span className="text-[#F97316]">Review the Clues</span>
                  </>
                )}
              </div>
              <p className="text-[#F8FAFC] leading-relaxed">{feedback.explanation}</p>
              {feedback.redFlags.length > 0 && (
                <p className="text-[#94A3B8]">Key indicators: {feedback.redFlags.join(' · ')}</p>
              )}
              <p className="text-[11px] text-slate-400">
                {feedback.savedToAccount
                  ? 'Completion saved to your account progress.'
                  : 'Evaluated by server. Sign in to save completion points to your account.'}
              </p>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
