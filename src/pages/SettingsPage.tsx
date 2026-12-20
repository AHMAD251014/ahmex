import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Bell, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import type { FocusCountryCode, UserPreferences } from '../types/ahmex.ts';

export default function SettingsPage() {
  const { user, isAuthenticated, isDemo, authChecked, preferences, updateProfile, changePassword, logout } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [savingPref, setSavingPref] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwSaving, setPwSaving] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);

  const isDemoAccount = isDemo;

  const handleTogglePreference = async (
    key: Exclude<keyof UserPreferences, 'alertFocusCountries'>,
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

  const handleToggleFocusCountry = async (code: FocusCountryCode) => {
    const current = preferences.alertFocusCountries ?? ['PK', 'IN', 'IL'];
    const next = current.includes(code) ? current.filter((c) => c !== code) : [...current, code];
    setSavingPref(true);
    const res = await updateProfile({ preferences: { alertFocusCountries: next } });
    setSavingPref(false);
    if (res.ok) {
      showToast('Alert regions updated.', 'success');
    } else {
      showToast(res.error || 'Could not save alert regions.', 'error');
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
          <Link
            to="/login?next=/settings"
            className="inline-block px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
          >
            Sign In
          </Link>
        </div>
      ) : (
        <div className="max-w-2xl space-y-6">
          {isDemoAccount && (
            <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-4 text-xs text-amber-200">
              Account settings and password updates are read-only in Demo Mode.{' '}
              <Link to="/register?next=/settings" className="text-[#22D3EE] hover:underline font-medium">
                Create a personal account
              </Link>{' '}
              to save your preferences.
            </div>
          )}
          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
            <h2 className="font-display text-base font-semibold">Display & Intelligence Preferences</h2>
            <label className={`flex items-center justify-between gap-4 text-sm ${isDemoAccount ? 'opacity-60 cursor-not-allowed' : 'cursor-pointer'}`}>
              <div>
                <p className="font-medium text-[#F8FAFC]">Explicit Demonstration Data Banner</p>
                <p className="text-xs text-[#94A3B8]">
                  Show a notice banner on ThreatMap whenever demonstration fallback records appear alongside live feeds.
                  Inline record labels remain visible for transparency.
                </p>
              </div>
              <input
                type="checkbox"
                disabled={savingPref || isDemoAccount}
                checked={preferences.showDemoBanner}
                onChange={(e) => void handleTogglePreference('showDemoBanner', e.target.checked)}
                className="accent-[#3B82F6] w-4 h-4 shrink-0"
              />
            </label>

            <label className={`flex items-center justify-between gap-4 text-sm pt-3 border-t border-slate-800 ${isDemoAccount ? 'opacity-60 cursor-not-allowed' : 'cursor-pointer'}`}>
              <div>
                <p className="font-medium text-[#F8FAFC]">Server-Side AI Intelligence Summaries</p>
                <p className="text-xs text-[#94A3B8]">
                  Enable grounded summaries on threat records, footprint findings, and SafeClick Q&A via server-side
                  Gemini integration.
                </p>
              </div>
              <input
                type="checkbox"
                disabled={savingPref || isDemoAccount}
                checked={preferences.aiExplanationsEnabled}
                onChange={(e) => void handleTogglePreference('aiExplanationsEnabled', e.target.checked)}
                className="accent-[#3B82F6] w-4 h-4 shrink-0"
              />
            </label>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
            <div className="flex items-center gap-2 text-sm font-medium text-[#F8FAFC]">
              <Bell className="w-4 h-4 text-[#22D3EE]" />
              <h2 className="font-display text-base font-semibold">Threat Alert & Notification Preferences</h2>
            </div>
            <p className="text-xs text-[#94A3B8]">
              Controls which intelligence events appear inside your header Notifications panel. No private account
              details are shared externally.
            </p>
            <div className="space-y-3 pt-1">
              {(
                [
                  {
                    key: 'alertCriticalAdvisories',
                    title: 'New Critical Advisories',
                    desc: 'Show critical-severity alerts and national CERT urgent advisories.',
                  },
                  {
                    key: 'alertHighConfidenceIndicators',
                    title: 'High-Confidence Malicious Indicators',
                    desc: 'Highlight live indicators with 90%+ source confidence.',
                  },
                  {
                    key: 'alertExploitedVulnerabilities',
                    title: 'Exploited Vulnerabilities (KEV)',
                    desc: 'Surface actively exploited CVE entries published by CISA.',
                  },
                  {
                    key: 'alertMajorIncidents',
                    title: 'Major Reported Incidents',
                    desc: 'Include high-impact ransomware, DDoS, or data breach disclosures.',
                  },
                  {
                    key: 'alertSyncFailures',
                    title: 'Source Synchronization Failures',
                    desc: 'Display warnings when official CERT or OSINT feeds are offline or rate-limited.',
                  },
                ] as const
              ).map((item) => {
                const checked =
                  item.key === 'alertSyncFailures'
                    ? Boolean(preferences[item.key])
                    : preferences[item.key] !== false;
                return (
                  <label key={item.key} className={`flex items-center justify-between gap-4 text-sm ${isDemoAccount ? 'opacity-60 cursor-not-allowed' : 'cursor-pointer'}`}>
                    <div>
                      <p className="font-medium text-[#F8FAFC]">{item.title}</p>
                      <p className="text-xs text-[#94A3B8]">{item.desc}</p>
                    </div>
                    <input
                      type="checkbox"
                      disabled={savingPref || isDemoAccount}
                      checked={checked}
                      onChange={(e) => void handleTogglePreference(item.key, e.target.checked)}
                      className="accent-[#3B82F6] w-4 h-4 shrink-0"
                    />
                  </label>
                );
              })}
            </div>
            <div className="pt-3 border-t border-slate-800 space-y-2">
              <p className="text-xs font-medium text-[#F8FAFC]">Focus Monitoring Regions</p>
              <div className="flex flex-wrap gap-2">
                {(
                  [
                    { code: 'PK', label: 'Pakistan (PK)' },
                    { code: 'IN', label: 'India (IN)' },
                    { code: 'IL', label: 'Israel (IL)' },
                  ] as const
                ).map((c) => {
                  const active = (preferences.alertFocusCountries ?? ['PK', 'IN', 'IL']).includes(c.code);
                  return (
                    <button
                      key={c.code}
                      type="button"
                      disabled={savingPref || isDemoAccount}
                      onClick={() => void handleToggleFocusCountry(c.code)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors disabled:opacity-60 ${
                        active
                          ? 'bg-[#3B82F6]/20 border-[#3B82F6] text-[#F8FAFC]'
                          : 'bg-[#080D18] border-slate-700 text-[#94A3B8]'
                      }`}
                    >
                      {c.label}
                    </button>
                  );
                })}
              </div>
            </div>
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
