import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ArrowLeft, ArrowRight, CheckCircle2, Clock } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { ACADEMY_COURSES } from '../data/academyData.ts';
import { parseApiResponse, tryReadApiJson } from '../utils/safeApi.ts';
import type { AcademyCourse } from '../types/ahmex.ts';

type DifficultyFilter = 'All' | 'Beginner' | 'Intermediate' | 'Advanced';

export default function AcademyLearnPage() {
  const { isAuthenticated, authFetch } = useAuth();
  const { showToast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [difficultyFilter, setDifficultyFilter] = useState<DifficultyFilter>('All');
  const [selectedId, setSelectedId] = useState<string>(() => {
    const param = searchParams.get('lesson');
    return ACADEMY_COURSES.some((c) => c.id === param) ? param! : ACADEMY_COURSES[0].id;
  });
  const [completedIds, setCompletedIds] = useState<string[]>([]);
  const [quickChoice, setQuickChoice] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const param = searchParams.get('lesson');
    if (param && ACADEMY_COURSES.some((c) => c.id === param) && param !== selectedId) {
      setSelectedId(param);
      setQuickChoice(null);
    }
  }, [searchParams, selectedId]);

  useEffect(() => {
    if (!isAuthenticated) return;
    authFetch('/api/academy/progress')
      .then((res) => (res.ok ? tryReadApiJson<{ progress?: { completedLessons?: string[] } }>(res) : null))
      .then((data) => {
        if (data?.progress?.completedLessons) setCompletedIds(data.progress.completedLessons);
      })
      .catch(() => {
        showToast('Could not load saved module progress.', 'error');
      });
  }, [isAuthenticated, authFetch, showToast]);

  const filteredCourses = useMemo(
    () =>
      difficultyFilter === 'All'
        ? ACADEMY_COURSES
        : ACADEMY_COURSES.filter((c) => c.difficulty === difficultyFilter),
    [difficultyFilter],
  );

  const selected: AcademyCourse =
    ACADEMY_COURSES.find((c) => c.id === selectedId) ?? ACADEMY_COURSES[0];

  const currentIndex = ACADEMY_COURSES.findIndex((c) => c.id === selected.id);
  const prevCourse = currentIndex > 0 ? ACADEMY_COURSES[currentIndex - 1] : null;
  const nextCourse =
    currentIndex >= 0 && currentIndex < ACADEMY_COURSES.length - 1
      ? ACADEMY_COURSES[currentIndex + 1]
      : null;

  const handleSelectCourse = (course: AcademyCourse) => {
    setSelectedId(course.id);
    setQuickChoice(null);
    const next = new URLSearchParams(searchParams);
    next.set('lesson', course.id);
    setSearchParams(next, { replace: true });
  };

  const handleMarkComplete = async () => {
    if (!isAuthenticated) {
      if (!completedIds.includes(selected.id)) {
        setCompletedIds((prev) => [...prev, selected.id]);
      }
      showToast('Module marked complete locally. Sign in to save progress to your account.', 'info');
      return;
    }

    setSaving(true);
    try {
      const res = await authFetch('/api/academy/lesson/complete', {
        method: 'POST',
        body: JSON.stringify({ lessonId: selected.id }),
      });
      const parsed = await parseApiResponse<{ progress?: { completedLessons?: string[] } }>(
        res,
        'Could not save module progress.',
      );
      if (!parsed.ok || !parsed.data.progress?.completedLessons) {
        showToast(!parsed.ok ? parsed.error : 'Could not save module progress.', 'error');
        return;
      }
      setCompletedIds(parsed.data.progress.completedLessons);
      showToast('Module progress saved (+25 points).', 'success');
    } catch {
      showToast('Network error saving module progress.', 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <AppShell
      title="SafeClick Learning Modules"
      subtitle="12 structured cybersecurity awareness paths for individuals and teams"
      breadcrumbs={[
        { label: 'Dashboard', to: '/dashboard' },
        { label: 'SafeClick Academy', to: '/academy' },
        { label: 'Learning Modules' },
      ]}
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-1.5 p-1 rounded-lg border border-slate-800 bg-[#0D1525] w-fit">
          {(['All', 'Beginner', 'Intermediate', 'Advanced'] as const).map((lvl) => (
            <button
              key={lvl}
              type="button"
              onClick={() => setDifficultyFilter(lvl)}
              className={`px-3 py-1.5 rounded text-xs font-medium transition-colors ${
                difficultyFilter === lvl
                  ? 'bg-[#3B82F6] text-white'
                  : 'text-[#94A3B8] hover:text-white'
              }`}
            >
              {lvl}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <aside className="lg:col-span-4 rounded-xl border border-slate-800 bg-[#111C2E] divide-y divide-slate-800/80 max-h-[680px] overflow-y-auto">
            {filteredCourses.map((course) => {
              const globalIdx = ACADEMY_COURSES.findIndex((c) => c.id === course.id);
              const active = selected.id === course.id;
              const done = completedIds.includes(course.id);
              return (
                <button
                  key={course.id}
                  type="button"
                  onClick={() => handleSelectCourse(course)}
                  className={`w-full text-left p-4 hover:bg-slate-800/40 transition-colors ${
                    active ? 'bg-[#3B82F6]/15' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs text-[#94A3B8] mb-1">
                    <span>
                      {String(globalIdx + 1).padStart(2, '0')}. {course.difficulty}
                    </span>
                    {done && <CheckCircle2 className="w-4 h-4 text-[#22C55E]" />}
                  </div>
                  <p className="text-sm font-medium text-[#F8FAFC]">{course.title}</p>
                </button>
              );
            })}
          </aside>

          <article className="lg:col-span-8 rounded-xl border border-slate-800 bg-[#111C2E] p-5 sm:p-6 space-y-6">
            <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center gap-2 text-xs text-[#22D3EE] mb-1">
                  <span>{selected.difficulty}</span>
                  <span>·</span>
                  <span className="inline-flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5" />
                    {selected.estimatedMinutes} min
                  </span>
                </div>
                <h2 className="font-display text-2xl font-bold text-[#F8FAFC]">{selected.title}</h2>
                <p className="text-sm text-[#94A3B8] mt-1">{selected.summary}</p>
              </div>

              <button
                type="button"
                onClick={handleMarkComplete}
                disabled={saving}
                className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap"
              >
                {completedIds.includes(selected.id) ? 'Completed' : saving ? 'Saving...' : 'Mark Complete'}
              </button>
            </div>

            <div className="space-y-3 text-sm text-[#94A3B8] leading-relaxed">
              {selected.explanation.map((para, i) => (
                <p key={i}>{para}</p>
              ))}
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-4 space-y-1.5">
              <p className="text-xs font-medium text-[#22D3EE]">
                Practical Example: {selected.practicalExample.title}
              </p>
              <p className="text-sm text-[#F8FAFC]">{selected.practicalExample.scenario}</p>
              <p className="text-xs text-[#94A3B8] pt-1">Key Takeaway: {selected.practicalExample.takeaway}</p>
            </div>

            <div>
              <h3 className="font-display text-base font-semibold text-[#F8FAFC] mb-2">
                Prevention Recommendations
              </h3>
              <ul className="space-y-1.5 text-sm text-[#94A3B8]">
                {selected.preventionTips.map((tip, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-4 space-y-3">
              <h3 className="font-display text-sm font-semibold text-[#F8FAFC]">Quick Knowledge Check</h3>
              <p className="text-sm text-[#F8FAFC]">{selected.quickCheck.question}</p>
              <div className="space-y-2">
                {selected.quickCheck.options.map((opt, idx) => {
                  const picked = quickChoice === idx;
                  const isCorrect = idx === selected.quickCheck.correctIndex;
                  return (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => setQuickChoice(idx)}
                      className={`w-full text-left px-3.5 py-2.5 rounded-lg border text-xs transition-colors ${
                        picked
                          ? isCorrect
                            ? 'border-[#22C55E] bg-emerald-950/30 text-[#F8FAFC]'
                            : 'border-[#EF4444] bg-red-950/30 text-[#F8FAFC]'
                          : 'border-slate-700 bg-[#111C2E] text-[#94A3B8] hover:text-white'
                      }`}
                    >
                      {opt}
                    </button>
                  );
                })}
              </div>
              {quickChoice !== null && (
                <p className="text-xs text-[#22D3EE] pt-1">{selected.quickCheck.explanation}</p>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-slate-800">
              <button
                type="button"
                disabled={!prevCourse}
                onClick={() => prevCourse && handleSelectCourse(prevCourse)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500 disabled:opacity-40"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                Previous Lesson
              </button>
              <span className="text-xs text-[#94A3B8] tabular-nums">
                Module {currentIndex + 1} of {ACADEMY_COURSES.length}
              </span>
              <button
                type="button"
                disabled={!nextCourse}
                onClick={() => nextCourse && handleSelectCourse(nextCourse)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500 disabled:opacity-40"
              >
                Next Lesson
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </article>
        </div>
      </div>
    </AppShell>
  );
}
