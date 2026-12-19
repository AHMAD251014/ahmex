import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, ArrowLeft, KeyRound } from 'lucide-react';
import { AhmexLogo } from '../components/AhmexLogo.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';

export function LoginPage() {
  const navigate = useNavigate();
  const { login, loginDemoWorkspace } = useAuth();
  const { showToast } = useToast();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Password Reset inline state
  const [resetMode, setResetMode] = useState(false);
  const [resetEmail, setResetEmail] = useState('');
  const [resetNotice, setResetNotice] = useState<string | null>(null);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    const res = await login(email, password);
    setLoading(false);
    if (!res.ok) {
      setError(res.error || 'Invalid credentials.');
      return;
    }
    showToast('Signed in to AHMEX.', 'success');
    navigate('/dashboard');
  };

  const handleDemo = async () => {
    setError(null);
    setLoading(true);
    const res = await loginDemoWorkspace();
    setLoading(false);
    if (!res.ok) {
      setError(res.error || 'Unable to start demo workspace.');
      return;
    }
    showToast('Demo Workspace session active.', 'info');
    navigate('/dashboard');
  };

  const handleResetRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setResetNotice(null);
    try {
      const res = await fetch('/api/auth/reset-password/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: resetEmail }),
      });
      const data = (await res.json()) as { message?: string; error?: string };
      if (!res.ok) {
        setError(data.error || 'Unable to request reset.');
        return;
      }
      setResetNotice(
        data.message ||
          'If an account exists for that email, a reset request was logged. Automated email delivery requires SMTP configuration.',
      );
    } catch {
      setError('Network error submitting password reset request.');
    }
  };

  return (
    <div className="min-h-screen bg-[#080D18] text-[#F8FAFC] flex flex-col justify-center px-4 py-12">
      <div className="max-w-md w-full mx-auto space-y-6">
        <div className="flex items-center justify-between">
          <Link to="/" className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-white">
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to AHMEX
          </Link>
          <AhmexLogo size={24} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-5">
          {!resetMode ? (
            <>
              <div>
                <h1 className="font-display text-xl font-bold">Sign in to AHMEX</h1>
                <p className="text-xs text-[#94A3B8] mt-1">
                  Access saved footprint reports, SafeClick progress, and workspace settings.
                </p>
              </div>

              {error && (
                <div role="alert" className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-200">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label htmlFor="login-email" className="block text-xs text-[#94A3B8] mb-1">
                    Email address
                  </label>
                  <input
                    id="login-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label htmlFor="login-password" className="text-xs text-[#94A3B8]">
                      Password
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        setResetMode(true);
                        setError(null);
                      }}
                      className="text-xs text-[#22D3EE] hover:underline"
                    >
                      Forgot password?
                    </button>
                  </div>
                  <input
                    id="login-password"
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC] focus:outline-none focus:border-[#3B82F6]"
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60"
                >
                  {loading ? 'Signing in...' : 'Sign In'}
                </button>
              </form>

              <div className="pt-4 border-t border-slate-800 space-y-3">
                <button
                  type="button"
                  onClick={handleDemo}
                  disabled={loading}
                  className="w-full py-2.5 rounded-lg border border-slate-700 bg-[#0D1525] text-xs font-medium text-[#22D3EE] hover:border-cyan-500/50"
                >
                  Enter Demo Workspace (No Registration Needed)
                </button>
                <p className="text-center text-xs text-[#94A3B8]">
                  New to AHMEX?{' '}
                  <Link to="/register" className="text-[#22D3EE] hover:underline">
                    Create an account
                  </Link>
                </p>
              </div>
            </>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-[#22D3EE]" />
                <h1 className="font-display text-lg font-bold">Reset Password</h1>
              </div>
              <p className="text-xs text-[#94A3B8]">
                Note: Outbound email delivery (SMTP) is not configured in this environment. Signed-in users can change
                their password directly in Account Settings.
              </p>
              {error && <p className="text-xs text-[#EF4444]">{error}</p>}
              {resetNotice && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
                  {resetNotice}
                </div>
              )}

              <form onSubmit={handleResetRequest} className="space-y-3">
                <input
                  type="email"
                  required
                  value={resetEmail}
                  onChange={(e) => setResetEmail(e.target.value)}
                  placeholder="Account email address"
                  className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                />
                <button type="submit" className="w-full py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white">
                  Submit Reset Request
                </button>
              </form>

              <button
                type="button"
                onClick={() => {
                  setResetMode(false);
                  setResetNotice(null);
                  setError(null);
                }}
                className="text-xs text-[#94A3B8] hover:text-white"
              >
                ← Back to sign in
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function RegisterPage() {
  const navigate = useNavigate();
  const { register } = useAuth();
  const { showToast } = useToast();

  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password !== confirmPassword) {
      setError('Passwords do not match. Please re-enter them.');
      return;
    }
    setLoading(true);
    const res = await register({ displayName, email, password, organization });
    setLoading(false);
    if (!res.ok) {
      setError(res.error || 'Could not register account.');
      return;
    }
    showToast('Account created and signed in.', 'success');
    navigate('/dashboard');
  };

  return (
    <div className="min-h-screen bg-[#080D18] text-[#F8FAFC] flex flex-col justify-center px-4 py-12">
      <div className="max-w-md w-full mx-auto space-y-6">
        <div className="flex items-center justify-between">
          <Link to="/" className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-white">
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to AHMEX
          </Link>
          <AhmexLogo size={24} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-5">
          <div>
            <h1 className="font-display text-xl font-bold">Create AHMEX Account</h1>
            <p className="text-xs text-[#94A3B8] mt-1">Save footprint reports, quiz attempts, and privacy baselines.</p>
          </div>

          {error && (
            <div role="alert" className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-200">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleRegister} className="space-y-4">
            <div>
              <label htmlFor="reg-name" className="block text-xs text-[#94A3B8] mb-1">
                Full name or analyst handle
              </label>
              <input
                id="reg-name"
                type="text"
                required
                minLength={2}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
              />
            </div>

            <div>
              <label htmlFor="reg-email" className="block text-xs text-[#94A3B8] mb-1">
                Email address
              </label>
              <input
                id="reg-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
              />
            </div>

            <div>
              <label htmlFor="reg-org" className="block text-xs text-[#94A3B8] mb-1">
                Organization or Team (Optional)
              </label>
              <input
                id="reg-org"
                type="text"
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
              />
            </div>

            <div>
              <label htmlFor="reg-password" className="block text-xs text-[#94A3B8] mb-1">
                Password (min 8 characters)
              </label>
              <input
                id="reg-password"
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
              />
            </div>

            <div>
              <label htmlFor="reg-confirm-password" className="block text-xs text-[#94A3B8] mb-1">
                Confirm password
              </label>
              <input
                id="reg-confirm-password"
                type="password"
                required
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60"
            >
              {loading ? 'Creating account...' : 'Create Account'}
            </button>
          </form>

          <p className="text-center text-xs text-[#94A3B8] pt-2 border-t border-slate-800">
            Already registered?{' '}
            <Link to="/login" className="text-[#22D3EE] hover:underline">
              Sign in
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
