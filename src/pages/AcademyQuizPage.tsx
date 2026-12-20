import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, RotateCcw, XCircle } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { QUIZ_QUESTIONS } from '../data/academyData.ts';
import { parseApiResponse } from '../utils/safeApi.ts';

type DifficultyFilter = 'All' | 'Beginner' | 'Intermediate' | 'Advanced';

interface EvaluationRow {
  questionId: string;
  correct: boolean;
  correctIndex: number;
  explanation: string;
}

export default function AcademyQuizPage() {
  const { authFetch } = useAuth();
  const { showToast } = useToast();
  const [difficulty, setDifficulty] = useState<DifficultyFilter>('All');
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    score: number;
    totalQuestions: number;
    evaluations: EvaluationRow[];
    savedToAccount: boolean;
  } | null>(null);

  const questions = useMemo(
    () =>
      difficulty === 'All' ? QUIZ_QUESTIONS : QUIZ_QUESTIONS.filter((q) => q.difficulty === difficulty),
    [difficulty],
  );

  const handleDifficultyChange = (level: DifficultyFilter) => {
    setDifficulty(level);
    setAnswers({});
    setResult(null);
    setSubmitError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);
    if (Object.keys(answers).length < questions.length) {
      showToast('Please answer every question before submitting.', 'info');
      return;
    }
    setSubmitting(true);
    try {
      const payload = {
        difficulty,
        answers: questions.map((q) => ({
          questionId: q.id,
          selectedIndex: answers[q.id],
        })),
      };
      const res = await authFetch('/api/academy/quiz/submit', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      const parsed = await parseApiResponse<{
        score?: number;
        totalQuestions?: number;
        evaluations?: EvaluationRow[];
        savedToAccount?: boolean;
        error?: string;
      }>(res, 'Unable to grade quiz right now.');
      if (!parsed.ok || !Array.isArray(parsed.data.evaluations) || typeof parsed.data.score !== 'number') {
        const msg = !parsed.ok ? parsed.error : 'Unable to grade quiz right now.';
        setSubmitError(msg);
        showToast(msg, 'error');
        return;
      }
      const { score, evaluations, savedToAccount } = parsed.data;
      const totalQuestions = parsed.data.totalQuestions ?? evaluations.length;
      setResult({
        score,
        totalQuestions,
        evaluations,
        savedToAccount: Boolean(savedToAccount),
      });
      showToast(
        `Scored ${score}/${totalQuestions}${savedToAccount ? ' · Saved to account' : ''}`,
        'success',
      );
    } catch {
      setSubmitError('Network error grading quiz.');
      showToast('Error grading quiz.', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRetry = () => {
    setAnswers({});
    setResult(null);
    setSubmitError(null);
  };

  return (
    <AppShell
      title="SafeClick Knowledge Assessments"
      subtitle="Scenario-based cybersecurity quizzes with immediate feedback and score tracking"
      breadcrumbs={[
        { label: 'Dashboard', to: '/dashboard' },
        { label: 'SafeClick Academy', to: '/academy' },
        { label: 'Assessments' },
      ]}
    >
      <div className="max-w-3xl space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5 p-1 rounded-lg border border-slate-800 bg-[#0D1525]">
            {(['All', 'Beginner', 'Intermediate', 'Advanced'] as const).map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => handleDifficultyChange(lvl)}
                className={`px-3 py-1.5 rounded text-xs font-medium transition-colors ${
                  difficulty === lvl ? 'bg-[#3B82F6] text-white' : 'text-[#94A3B8] hover:text-white'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>

          {result && (
            <div className="flex items-center gap-2">
              <Link
                to="/academy"
                className="px-3 py-1.5 rounded-lg border border-slate-700 text-xs text-[#22D3EE] hover:border-slate-500"
              >
                View History
              </Link>
              <button
                type="button"
                onClick={handleRetry}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 text-xs text-[#F8FAFC]"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Retry Quiz
              </button>
            </div>
          )}
        </div>

        {submitError && (
          <div className="rounded-lg border border-red-500/40 bg-red-950/20 px-4 py-3 text-xs text-red-200">
            {submitError}
          </div>
        )}

        {result && (
          <div className="rounded-xl border border-slate-700 bg-[#111C2E] p-5 flex items-center justify-between gap-4">
            <div>
              <p className="text-xs text-[#22D3EE]">Assessment Complete</p>
              <h2 className="font-display text-xl font-bold text-[#F8FAFC]">
                Score: {result.score} / {result.totalQuestions}
              </h2>
              <p className="text-xs text-[#94A3B8] mt-1">
                {result.savedToAccount
                  ? 'Attempt saved to your SafeClick Academy profile.'
                  : 'Sign in to save quiz scores and earn achievement badges.'}
              </p>
            </div>
            <span className="font-mono text-2xl font-bold text-[#22C55E] tabular-nums">
              {Math.round((result.score / result.totalQuestions) * 100)}%
            </span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-5">
          {questions.map((q, idx) => {
            const evalRow = result?.evaluations.find((ev) => ev.questionId === q.id);
            return (
              <div key={q.id} className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-3">
                <div className="flex items-center justify-between text-xs text-[#94A3B8]">
                  <span>
                    Question {idx + 1} · {q.topic} · {q.difficulty}
                  </span>
                  {evalRow &&
                    (evalRow.correct ? (
                      <span className="inline-flex items-center gap-1 text-[#22C55E]">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Correct
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-[#EF4444]">
                        <XCircle className="w-3.5 h-3.5" /> Incorrect
                      </span>
                    ))}
                </div>

                {q.scenario && (
                  <p className="rounded-lg border border-slate-800 bg-[#0D1525] p-3 text-xs text-[#94A3B8]">
                    {q.scenario}
                  </p>
                )}

                <p className="text-sm font-medium text-[#F8FAFC]">{q.question}</p>

                <div className="space-y-2">
                  {q.options.map((opt, optIdx) => {
                    const checked = answers[q.id] === optIdx;
                    return (
                      <label
                        key={optIdx}
                        className={`flex items-start gap-3 rounded-lg border px-3.5 py-2.5 text-xs cursor-pointer transition-colors ${
                          checked
                            ? 'border-[#3B82F6] bg-[#3B82F6]/15 text-white'
                            : 'border-slate-700 bg-[#080D18] text-[#94A3B8] hover:text-white'
                        }`}
                      >
                        <input
                          type="radio"
                          name={q.id}
                          checked={checked}
                          disabled={Boolean(result)}
                          onChange={() => setAnswers((a) => ({ ...a, [q.id]: optIdx }))}
                          className="mt-0.5 accent-[#3B82F6]"
                        />
                        <span>{opt}</span>
                      </label>
                    );
                  })}
                </div>

                {evalRow && <p className="text-xs text-[#22D3EE] pt-1">{evalRow.explanation}</p>}
              </div>
            );
          })}

          {!result && (
            <button
              type="submit"
              disabled={submitting}
              className="px-6 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60"
            >
              {submitting ? 'Submitting...' : 'Submit Assessment'}
            </button>
          )}
        </form>
      </div>
    </AppShell>
  );
}
