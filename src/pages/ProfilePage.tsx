import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Award, Lock, User } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { readApiJson } from '../utils/safeApi.ts';
import type { AcademyProgressState } from '../types/ahmex.ts';

export default function ProfilePage() {
  const { user, isAuthenticated, isDemo, authChecked, updateProfile, authFetch } = useAuth();
  const { showToast } = useToast();
  const [displayName, setDisplayName] = useState(user?.displayName ?? '');
  const [organization, setOrganization] = useState(user?.organization ?? '');
  const [saving, setSaving] = useState(false);
  const [progress, setProgress] = useState<AcademyProgressState | null>(null);
  const [progressError, setProgressError] = useState<string | null>(null);

  useEffect(() => {
    if (user) {
      setDisplayName(user.displayName);
      setOrganization(user.organization ?? '');
    }
    if (isAuthenticated) {
      setProgressError(null);
      authFetch('/api/academy/progress')
        .then(async (r) => {
          const d = await readApiJson<{ progress?: AcademyProgressState }>(r, 'Unable to load learning summary.');
          if (d?.progress) setProgress(d.progress);
        })
        .catch(() => {
          setProgressError('Unable to load Academy progress right now.');
        });
    }
  }, [user, isAuthenticated, authFetch]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    const res = await updateProfile({ displayName, organization });
    setSaving(false);
    if (res.ok) {
      showToast('Profile updated.', 'success');
    } else {
      showToast(res.error || 'Could not update profile.', 'error');
    }
  };

  return (
    <AppShell
      title="User Profile"
      subtitle="Manage your identity and review SafeClick Academy milestones"
      breadcrumbs={[{ label: 'Dashboard', to: '/dashboard' }, { label: 'Profile' }]}
    >
      {!authChecked ? (
        <div className="max-w-4xl h-48 rounded-xl bg-slate-800/40 animate-pulse" />
      ) : !isAuthenticated || !user ? (
        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-8 text-center max-w-lg mx-auto space-y-4">
          <Lock className="w-8 h-8 text-[#3B82F6] mx-auto" />
          <h2 className="font-display text-lg font-semibold">Sign in to view your profile</h2>
          <Link
            to="/login?next=/profile"
            className="inline-block px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
          >
            Sign In
          </Link>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 max-w-4xl">
          <form onSubmit={handleSave} className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
            <div className="flex items-center gap-3 pb-3 border-b border-slate-800">
              <div className="w-10 h-10 rounded-lg bg-[#0D1525] border border-slate-700 flex items-center justify-center shrink-0">
                <User className="w-5 h-5 text-[#22D3EE]" />
              </div>
              <div className="min-w-0">
                <h2 className="font-display text-base font-semibold truncate">{user.displayName}</h2>
                <p className="text-xs text-[#94A3B8] truncate">{user.email}</p>
              </div>
            </div>

            {isDemo && (
              <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
                Profile edits are disabled in the shared Demo Workspace.{' '}
                <Link to="/register?next=/profile" className="text-[#22D3EE] hover:underline font-medium">
                  Create a personal account
                </Link>{' '}
                to save profile changes and Academy milestones.
              </div>
            )}

            <div>
              <label htmlFor="prof-name" className="block text-xs text-[#94A3B8] mb-1">
                Display Name
              </label>
              <input
                id="prof-name"
                type="text"
                required
                minLength={2}
                disabled={isDemo}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="w-full px-3.5 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm disabled:opacity-60"
              />
            </div>

            <div>
              <label htmlFor="prof-org" className="block text-xs text-[#94A3B8] mb-1">
                Organization / Team
              </label>
              <input
                id="prof-org"
                type="text"
                disabled={isDemo}
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
                className="w-full px-3.5 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm disabled:opacity-60"
              />
            </div>

            <button
              type="submit"
              disabled={saving || isDemo}
              className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60"
            >
              {saving ? 'Saving...' : 'Save Changes'}
            </button>
          </form>

          <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Award className="w-4 h-4 text-[#22C55E]" />
              <h2 className="font-display text-base font-semibold">Academy Achievements</h2>
            </div>

            {progressError && <p className="text-xs text-[#EF4444]">{progressError}</p>}

            <div className="grid grid-cols-2 gap-2.5 text-xs">
              <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3">
                <p className="text-[#94A3B8]">Points</p>
                <p className="font-mono text-lg font-bold text-[#22D3EE] tabular-nums">{progress?.points ?? 0}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3">
                <p className="text-[#94A3B8]">Modules Done</p>
                <p className="font-mono text-lg font-bold text-[#F8FAFC] tabular-nums">
                  {progress?.completedLessons.length ?? 0}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3">
                <p className="text-[#94A3B8]">Quiz Attempts</p>
                <p className="font-mono text-lg font-bold text-[#F8FAFC] tabular-nums">
                  {progress?.quizAttempts.length ?? 0}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-3">
                <p className="text-[#94A3B8]">Phishing Labs</p>
                <p className="font-mono text-lg font-bold text-[#F97316] tabular-nums">
                  {progress?.phishingCompleted.length ?? 0}
                </p>
              </div>
            </div>

            <div className="pt-1 space-y-2 text-xs">
              {(progress?.badges ?? []).length === 0 ? (
                <p className="text-[#94A3B8]">No badges earned yet.</p>
              ) : (
                progress!.badges.map((b) => (
                  <div key={b} className="rounded border border-slate-800 bg-[#0D1525] px-3 py-2 text-[#F8FAFC]">
                    {b}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
