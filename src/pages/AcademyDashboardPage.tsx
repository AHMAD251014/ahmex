import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Award, BookOpen, CheckCircle2, History, MailWarning, ShieldQuestion, Sparkles } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { ACADEMY_COURSES, PHISHING_SCENARIOS } from '../data/academyData.ts';
import { apiUrl, fetchWithTimeout, parseApiResponse, readApiJson } from '../utils/safeApi.ts';
import type { AcademyProgressState, ScamAnalysisResult } from '../types/ahmex.ts';

export default function AcademyDashboardPage() {
  const { isAuthenticated, authFetch, preferences } = useAuth();
  const aiEnabled = preferences.aiExplanationsEnabled;
  const [progress, setProgress] = useState<AcademyProgressState>({
    completedLessons: [],
    quizAttempts: [],
    phishingCompleted: [],
    points: 0,
    streakDays: 1,
    badges: [],
  });
  const [progressError, setProgressError] = useState<string | null>(null);

  // Scam Message Analyzer state
  const [scamText, setScamText] = useState('');
  const [useAi, setUseAi] = useState(aiEnabled);
  const [analyzing, setAnalyzing] = useState(false);
  const [scamError, setScamError] = useState<string | null>(null);
  const [scamResult, setScamResult] = useState<ScamAnalysisResult | null>(null);

  // Ask Academy Tutor state
  const [tutorQuestion, setTutorQuestion] = useState('');
  const [tutorAnswer, setTutorAnswer] = useState<string | null>(null);
  const [tutorError, setTutorError] = useState<string | null>(null);
  const [tutorLoading, setTutorLoading] = useState(false);

  useEffect(() => {
    setUseAi(aiEnabled);
  }, [aiEnabled]);

  useEffect(() => {
    setProgressError(null);
    authFetch('/api/academy/progress')
      .then(async (res) => {
        const data = await readApiJson<{ progress?: AcademyProgressState }>(res, 'Unable to load learning progress.');
        if (data?.progress) setProgress(data.progress);
      })
      .catch(() => {
        setProgressError('Unable to load learning progress right now.');
      });
  }, [isAuthenticated, authFetch]);

  const handleAnalyzeScam = async (e: React.FormEvent) => {
    e.preventDefault();
    setScamError(null);
    if (scamText.trim().length < 10) {
      setScamError('Paste at least 10 characters of the suspicious message to analyze.');
      return;
    }
    setAnalyzing(true);
    try {
      const res = await fetchWithTimeout(
        apiUrl('/api/academy/analyze-scam'),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message: scamText, useAiEnrichment: aiEnabled && useAi }),
        },
        25_000,
      );
      const parsed = await parseApiResponse<{ analysis?: ScamAnalysisResult; error?: string }>(
        res,
        'Could not analyze message.',
      );
      if (!parsed.ok || !parsed.data.analysis) {
        setScamError(!parsed.ok ? parsed.error : 'Could not analyze message.');
      } else {
        setScamResult(parsed.data.analysis);
      }
    } catch {
      setScamError('Network error analyzing message.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAskTutor = async (e: React.FormEvent) => {
    e.preventDefault();
    setTutorError(null);
    if (!aiEnabled) {
      setTutorError('AI explanations are disabled in Settings.');
      return;
    }
    if (tutorQuestion.trim().length < 5) {
      setTutorError('Enter a question of at least 5 characters.');
      return;
    }
    setTutorLoading(true);
    try {
      const res = await fetchWithTimeout(
        apiUrl('/api/ai/ask-academy'),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ question: tutorQuestion }),
        },
        25_000,
      );
      const parsed = await parseApiResponse<{ answer?: string; error?: string }>(
        res,
        'Unable to answer right now.',
      );
      if (!parsed.ok) {
        setTutorError(parsed.error);
        setTutorAnswer(null);
      } else {
        setTutorAnswer(parsed.data.answer || 'No response returned.');
      }
    } catch {
      setTutorError('Network error contacting SafeClick instructor.');
    } finally {
      setTutorLoading(false);
    }
  };

  const level = progress.points >= 200 ? 'Guardian' : progress.points >= 80 ? 'Defender' : 'Initiate';

  return (
    <AppShell
      title="SafeClick Academy"
      subtitle="Interactive cybersecurity education, phishing lab, scam analyzer, and assessments"
      breadcrumbs={[{ label: 'Dashboard', to: '/dashboard' }, { label: 'SafeClick Academy' }]}
    >
      <div className="space-y-6">
        {progressError && (
          <div className="rounded-lg border border-red-500/40 bg-red-950/20 px-4 py-2.5 text-xs text-red-200">
            {progressError}
          </div>
        )}

        {/* Progress Overview */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <Link
            to="/academy/learn"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-4 hover:border-[#3B82F6] transition-colors"
          >
            <p className="text-xs text-[#94A3B8]">Completed Lessons</p>
            <p className="font-mono text-2xl font-bold text-[#F8FAFC] mt-1 tabular-nums">
              {progress.completedLessons.length}/{ACADEMY_COURSES.length}
            </p>
          </Link>
          <Link
            to="/academy/phishing-lab"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-4 hover:border-[#3B82F6] transition-colors"
          >
            <p className="text-xs text-[#94A3B8]">Phishing Lab Completed</p>
            <p className="font-mono text-2xl font-bold text-[#F97316] mt-1 tabular-nums">
              {progress.phishingCompleted.length}/{PHISHING_SCENARIOS.length}
            </p>
          </Link>
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4">
            <p className="text-xs text-[#94A3B8]">Learning Points</p>
            <p className="font-mono text-2xl font-bold text-[#22D3EE] mt-1 tabular-nums">{progress.points}</p>
            <p className="text-[11px] text-[#94A3B8] mt-0.5">Level: {level}</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-4">
            <p className="text-xs text-[#94A3B8]">Badges Earned</p>
            <p className="font-mono text-2xl font-bold text-[#22C55E] mt-1 tabular-nums">{progress.badges.length}</p>
          </div>
        </div>

        {/* 3 Sub-Module Entry Cards */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
          <Link
            to="/academy/learn"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 hover:border-[#3B82F6] transition-colors flex flex-col justify-between"
          >
            <div>
              <BookOpen className="w-6 h-6 text-[#22D3EE] mb-3" />
              <h2 className="font-display text-lg font-semibold text-[#F8FAFC]">12 Learning Modules</h2>
              <p className="text-xs text-[#94A3B8] mt-1.5 leading-relaxed">
                Phishing, social engineering, MFA, ransomware, safe browsing, public Wi-Fi, and data protection.
              </p>
            </div>
            <span className="mt-4 text-xs font-medium text-[#22D3EE]">Browse Curriculum →</span>
          </Link>

          <Link
            to="/academy/phishing-lab"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 hover:border-[#3B82F6] transition-colors flex flex-col justify-between"
          >
            <div>
              <MailWarning className="w-6 h-6 text-[#F97316] mb-3" />
              <h2 className="font-display text-lg font-semibold text-[#F8FAFC]">Phishing Awareness Lab</h2>
              <p className="text-xs text-[#94A3B8] mt-1.5 leading-relaxed">
                Inspect realistic synthetic emails and SMS alerts, identify deceptive links, and verify safe notices.
              </p>
            </div>
            <span className="mt-4 text-xs font-medium text-[#22D3EE]">Launch Simulation →</span>
          </Link>

          <Link
            to="/academy/quiz"
            className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 hover:border-[#3B82F6] transition-colors flex flex-col justify-between"
          >
            <div>
              <ShieldQuestion className="w-6 h-6 text-[#22C55E] mb-3" />
              <h2 className="font-display text-lg font-semibold text-[#F8FAFC]">Interactive Assessments</h2>
              <p className="text-xs text-[#94A3B8] mt-1.5 leading-relaxed">
                Scenario-based quizzes across Beginner, Intermediate, and Advanced levels with instant explanations.
              </p>
            </div>
            <span className="mt-4 text-xs font-medium text-[#22D3EE]">Take Assessment →</span>
          </Link>
        </div>

        {/* Scam Message Analyzer + AI Q&A + Learning History */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 space-y-6">
            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Scam Message Analyzer</h2>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Paste a suspicious email, SMS, or direct message to inspect urgency tactics, impersonation cues, and
                  risky links. Never claims an uncertain message is definitely safe.
                </p>
              </div>

              <form onSubmit={handleAnalyzeScam} className="space-y-3">
                <label htmlFor="scam-input" className="sr-only">
                  Suspicious message text
                </label>
                <textarea
                  id="scam-input"
                  rows={4}
                  value={scamText}
                  onChange={(e) => setScamText(e.target.value)}
                  placeholder="Example: URGENT! Your bank account will be locked within 24 hours. Click http://192.0.2.12/verify..."
                  className="w-full rounded-lg border border-slate-700 bg-[#080D18] p-3 text-sm text-[#F8FAFC] placeholder:text-slate-500 focus:outline-none focus:border-[#3B82F6]"
                />
                <div className="flex flex-wrap items-center justify-between gap-3">
                  {aiEnabled ? (
                    <label className="inline-flex items-center gap-2 text-xs text-[#94A3B8] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={useAi}
                        onChange={(e) => setUseAi(e.target.checked)}
                        className="accent-[#3B82F6]"
                      />
                      <span>Include AI educational explanation (when configured)</span>
                    </label>
                  ) : (
                    <span className="text-xs text-[#94A3B8]">AI explanations disabled in Settings</span>
                  )}
                  <button
                    type="submit"
                    disabled={analyzing}
                    className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60"
                  >
                    {analyzing ? 'Analyzing...' : 'Analyze Message'}
                  </button>
                </div>
              </form>

              {scamError && <p className="text-xs text-[#EF4444]">{scamError}</p>}

              {scamResult && (
                <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span
                      className={`font-semibold text-sm ${
                        scamResult.riskLevel === 'High Risk'
                          ? 'text-[#EF4444]'
                          : scamResult.riskLevel === 'Moderate Suspicion'
                          ? 'text-[#F97316]'
                          : 'text-[#22D3EE]'
                      }`}
                    >
                      {scamResult.riskLevel}
                    </span>
                    <span className="text-[#94A3B8]">{scamResult.method}</span>
                  </div>
                  <p className="text-[#F8FAFC] leading-relaxed">{scamResult.explanation}</p>

                  {scamResult.detectedIndicators.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="font-medium text-[#F8FAFC]">Detected Warning Signs:</p>
                      {scamResult.detectedIndicators.map((ind, idx) => (
                        <div key={idx} className="rounded border border-slate-800 bg-[#111C2E] p-2.5">
                          <span className="font-medium text-[#F97316]">[{ind.severity}] {ind.indicator}: </span>
                          <span className="text-[#94A3B8]">{ind.detail}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {scamResult.aiSummary && (
                    <div className="pt-2 border-t border-slate-800">
                      <p className="text-[#22D3EE] font-medium mb-1">AI Perspective</p>
                      <p className="text-[#94A3B8] leading-relaxed">{scamResult.aiSummary}</p>
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Quiz Attempt History */}
            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <History className="w-4 h-4 text-[#22D3EE]" />
                  <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Quiz Attempt History</h2>
                </div>
                <Link to="/academy/quiz" className="text-xs text-[#22D3EE] hover:underline">
                  Start Quiz →
                </Link>
              </div>
              {!isAuthenticated ? (
                <p className="text-xs text-[#94A3B8]">
                  <Link to="/login" className="text-[#22D3EE] hover:underline">
                    Sign in
                  </Link>{' '}
                  to persist quiz scores, phishing lab completions, and learning badges.
                </p>
              ) : progress.quizAttempts.length === 0 ? (
                <p className="text-xs text-[#94A3B8]">No quiz attempts recorded yet.</p>
              ) : (
                <div className="divide-y divide-slate-800/80 text-xs">
                  {progress.quizAttempts.slice(0, 8).map((attempt) => {
                    const pct =
                      attempt.totalQuestions > 0
                        ? Math.round((attempt.score / attempt.totalQuestions) * 100)
                        : 0;
                    return (
                      <div key={attempt.id} className="py-2.5 flex items-center justify-between gap-3">
                        <div>
                          <p className="font-medium text-[#F8FAFC]">{attempt.difficulty} Assessment</p>
                          <p className="text-[#94A3B8] tabular-nums">
                            {new Date(attempt.createdAt).toLocaleString()}
                          </p>
                        </div>
                        <span className="font-mono text-[#22C55E] tabular-nums shrink-0">
                          {attempt.score}/{attempt.totalQuestions} ({pct}%)
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          <div className="lg:col-span-5 space-y-6">
            {/* Ask Academy Assistant */}
            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-[#22D3EE]" />
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Ask SafeClick Instructor</h2>
              </div>
              {aiEnabled ? (
                <form onSubmit={handleAskTutor} className="space-y-2.5">
                  <input
                    type="text"
                    value={tutorQuestion}
                    onChange={(e) => setTutorQuestion(e.target.value)}
                    placeholder="Ask e.g. How do passkeys stop phishing?"
                    aria-label="Cybersecurity question"
                    className="w-full px-3 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
                  />
                  <button
                    type="submit"
                    disabled={tutorLoading}
                    className="px-4 py-2 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#F8FAFC] hover:border-[#3B82F6] disabled:opacity-60"
                  >
                    {tutorLoading ? 'Thinking...' : 'Ask Question'}
                  </button>
                </form>
              ) : (
                <p className="text-xs text-[#94A3B8]">
                  AI explanations are turned off.{' '}
                  <Link to="/settings" className="text-[#22D3EE] hover:underline">
                    Enable in Settings
                  </Link>
                  .
                </p>
              )}
              {tutorError && <p className="text-xs text-[#EF4444]">{tutorError}</p>}
              {tutorAnswer && <p className="text-xs text-[#94A3B8] leading-relaxed pt-2">{tutorAnswer}</p>}
            </div>

            {/* Achievements */}
            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-5">
              <div className="flex items-center gap-2 mb-3">
                <Award className="w-4 h-4 text-[#22C55E]" />
                <h2 className="font-display text-base font-semibold text-[#F8FAFC]">Achievement Badges</h2>
              </div>
              {progress.badges.length === 0 ? (
                <p className="text-xs text-[#94A3B8]">
                  Complete a learning module, phishing simulation, or assessment to unlock your first badge.
                </p>
              ) : (
                <div className="space-y-2">
                  {progress.badges.map((b) => (
                    <div key={b} className="flex items-center gap-2 text-xs text-[#F8FAFC]">
                      <CheckCircle2 className="w-4 h-4 text-[#22C55E]" />
                      <span>{b}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
