import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';

export default function SettingsPage() {
  const { user, isAuthenticated, authChecked, preferences, updateProfile, changePassword, logout } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [savingPref, setSavingPref] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwSaving, setPwSaving] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);

  const isDemoAccount = user?.email.toLowerCase() === 'demo@ahmex.workspace';

  const handleTogglePreference = async (
    key: 'showDemoBanner' | 'aiExplanationsEnabled',
    value: boolean,
  ) => {
    setSavingPref(true);
    const res = await updateProfile({ preferences: { [key]: value } });
    setSavingPref(false);
    if (res.ok) {
      showToast('Preference saved to your account.', 'success');
    } else {
      showToast(res.error || 'Could not save preference.', 'error');
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwError(null);
    if (newPassword.length < 8) {
      setPwError('New password must be at least 8 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError('New passwords do not match.');
      return;
    }
    setPwSaving(true);
    const res = await changePassword(currentPassword, newPassword);
    setPwSaving(false);
    if (!res.ok) {
      setPwError(res.error || 'Could not update password.');
      return;
    }
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
    showToast('Password updated successfully.', 'success');
  };

  const handleLogout = async () => {
    await logout();
    showToast('Signed out cleanly.', 'info');
    navigate('/login');
  };

  return (
    <AppShell
      title="Account & Application Settings"
      subtitle="Session controls, intelligence display preferences, and password management"
      breadcrumbs={[{ label: 'Dashboard', to: '/dashboard' }, { label: 'Settings' }]}
    >
      {!authChecked ? (
        <div className="max-w-2xl space-y-4">
          <div className="h-40 rounded-xl bg-slate-800/40 animate-pulse" />
          <div className="h-40 rounded-xl bg-slate-800/40 animate-pulse" />
        </div>
      ) : !isAuthenticated || !user ? (
        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-8 text-center max-w-lg mx-auto space-y-4">
          <Lock className="w-8 h-8 text-[#3B82F6] mx-auto" />
          <h2 className="font-display text-lg font-semibold">Sign in to manage account settings</h2>
          <Link to="/login" className="inline-block px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white">
            Sign In
          </Link>
        </div>
      ) : (
        <div className="max-w-2xl space-y-6">
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
            <h2 className="font-display text-base font-semibold">Display & Intelligence Preferences</h2>
            <label className="flex items-center justify-between gap-4 text-sm cursor-pointer">
              <div>
                <p className="font-medium text-[#F8FAFC]">Explicit Demonstration Data Banner</p>
                <p className="text-xs text-[#94A3B8]">
                  Show a notice banner on ThreatMap whenever demonstration fallback records appear alongside live feeds.
                  Inline record labels remain visible for transparency.
                </p>
              </div>
              <input
                type="checkbox"
                disabled={savingPref}
                checked={preferences.showDemoBanner}
                onChange={(e) => void handleTogglePreference('showDemoBanner', e.target.checked)}
                className="accent-[#3B82F6] w-4 h-4 shrink-0"
              />
            </label>

            <label className="flex items-center justify-between gap-4 text-sm cursor-pointer pt-3 border-t border-slate-800">
              <div>
                <p className="font-medium text-[#F8FAFC]">Server-Side AI Intelligence Summaries</p>
                <p className="text-xs text-[#94A3B8]">
                  Enable grounded summaries on threat records, footprint findings, and SafeClick Q&A via server-side
                  Gemini integration.
                </p>
              </div>
              <input
                type="checkbox"
                disabled={savingPref}
                checked={preferences.aiExplanationsEnabled}
                onChange={(e) => void handleTogglePreference('aiExplanationsEnabled', e.target.checked)}
                className="accent-[#3B82F6] w-4 h-4 shrink-0"
              />
            </label>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
            <div className="flex items-center gap-2 text-sm font-medium text-[#F8FAFC]">
              <KeyRound className="w-4 h-4 text-[#22D3EE]" />
              <h2 className="font-display text-base font-semibold">Change Password</h2>
            </div>

            {isDemoAccount ? (
              <p className="text-xs text-[#94A3B8]">
                Password changes are disabled on the shared Demo Workspace account. Register a personal account to
                manage credentials.
              </p>
            ) : (
              <form onSubmit={handleChangePassword} className="space-y-3 text-sm">
                {pwError && (
                  <p role="alert" className="text-xs text-[#EF4444]">
                    {pwError}
                  </p>
                )}
                <div>
                  <label htmlFor="pw-current" className="block text-xs text-[#94A3B8] mb-1">
                    Current Password
                  </label>
                  <input
                    id="pw-current"
                    type="password"
                    required
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    className="w-full px-3.5 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="pw-new" className="block text-xs text-[#94A3B8] mb-1">
                      New Password (min 8 chars)
                    </label>
                    <input
                      id="pw-new"
                      type="password"
                      required
                      minLength={8}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      className="w-full px-3.5 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                    />
                  </div>
                  <div>
                    <label htmlFor="pw-confirm" className="block text-xs text-[#94A3B8] mb-1">
                      Confirm New Password
                    </label>
                    <input
                      id="pw-confirm"
                      type="password"
                      required
                      minLength={8}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      className="w-full px-3.5 py-2 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={pwSaving}
                  className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60"
                >
                  {pwSaving ? 'Updating...' : 'Update Password'}
                </button>
              </form>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
            <div className="flex items-center gap-2 text-[#22C55E] text-sm font-medium">
              <ShieldCheck className="w-4 h-4" />
              <span>Active Session Security</span>
            </div>
            <p className="text-xs text-[#94A3B8]">
              Signed in as <span className="text-[#F8FAFC] font-medium">{user.email}</span>. Sessions use signed
              HttpOnly cookies verified server-side with HMAC-SHA256 signatures and same-origin request validation.
            </p>
            <button
              type="button"
              onClick={handleLogout}
              className="px-4 py-2 rounded-lg border border-red-500/40 text-xs font-medium text-[#EF4444] hover:bg-red-950/30"
            >
              Sign Out of Workspace
            </button>
          </div>
        </div>
      )}
    </AppShell>
  );
}
