import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { AlertCircle, ArrowLeft, CheckCircle2, KeyRound, MailCheck } from 'lucide-react';
import { AhmexLogo } from '../components/AhmexLogo.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { apiUrl, fetchWithTimeout, getApiCredentialsMode, parseApiResponse } from '../utils/safeApi.ts';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function getSafeNextPath(search: string): string {
  const params = new URLSearchParams(search);
  const raw = params.get('next') || '';
  // Permit only single-slash relative internal paths (block //host, scheme:, or backslash tricks)
  if (raw.startsWith('/') && !raw.startsWith('//') && !raw.includes('\\') && !/[\r\n]/.test(raw)) {
    return raw;
  }
  return '/dashboard';
}

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, loginDemoWorkspace } = useAuth();
  const { showToast } = useToast();
  const submittingRef = useRef(false);

  const nextPath = getSafeNextPath(location.search);
  const registerHref = nextPath !== '/dashboard' ? `/register?next=${encodeURIComponent(nextPath)}` : '/register';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Password Reset inline state
  const [resetMode, setResetMode] = useState(false);
  const [resetEmail, setResetEmail] = useState('');
  const [resetLoading, setResetLoading] = useState(false);
  const [resetNotice, setResetNotice] = useState<{ text: string; configured: boolean } | null>(null);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    setError(null);
    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      setError('Please enter your email address.');
      return;
    }
    if (!EMAIL_PATTERN.test(trimmedEmail)) {
      setError('Please enter a valid email address.');
      return;
    }
    if (!password) {
      setError('Please enter your password.');
      return;
    }
    submittingRef.current = true;
    setLoading(true);
    try {
      const res = await login(trimmedEmail, password);
      if (!res.ok) {
        setError(res.error || 'Invalid credentials.');
        return;
      }
      showToast('Signed in to AHMEX.', 'success');
      navigate(nextPath);
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const handleDemo = async () => {
    if (submittingRef.current) return;
    setError(null);
    submittingRef.current = true;
    setLoading(true);
    try {
      const res = await loginDemoWorkspace();
      if (!res.ok) {
        setError(res.error || 'Unable to start demo workspace.');
        return;
      }
      showToast('Demo Workspace active (read-only sandbox).', 'info');
      navigate(nextPath);
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  const handleResetRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    setError(null);
    setResetNotice(null);
    const trimmedEmail = resetEmail.trim();
    if (!trimmedEmail || !EMAIL_PATTERN.test(trimmedEmail)) {
      setError('Please enter a valid account email address.');
      return;
    }
    submittingRef.current = true;
    setResetLoading(true);
    try {
      const res = await fetchWithTimeout(apiUrl('/api/auth/reset-password/request'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'AHMEX' },
        credentials: getApiCredentialsMode(),
        body: JSON.stringify({ email: trimmedEmail }),
      });
      const parsed = await parseApiResponse<{ message?: string; emailDeliveryConfigured?: boolean; error?: string }>(
        res,
        'Unable to request reset.',
        'auth',
      );
      if (!parsed.ok) {
        setError(parsed.error);
        return;
      }
      setResetNotice({
        text:
          parsed.data.message ||
          'If an account exists for that email, a reset request was processed.',
        configured: Boolean(parsed.data.emailDeliveryConfigured),
      });
    } catch {
      setError('Network error submitting password reset request.');
    } finally {
      submittingRef.current = false;
      setResetLoading(false);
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

              <form onSubmit={handleLogin} noValidate className="space-y-4">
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
                  <Link to={registerHref} className="text-[#22D3EE] hover:underline">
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
                Enter your account email. If SMTP delivery is configured on the server, we will send a single-use reset link valid for 15 minutes.
              </p>
              {error && <p className="text-xs text-[#EF4444]">{error}</p>}
              {resetNotice && (
                <div
                  className={
                    resetNotice.configured
                      ? 'rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-3 text-xs text-cyan-100'
                      : 'rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200'
                  }
                >
                  {resetNotice.text}
                </div>
              )}

              <form onSubmit={handleResetRequest} noValidate className="space-y-3">
                <input
                  type="email"
                  required
                  value={resetEmail}
                  onChange={(e) => setResetEmail(e.target.value)}
                  placeholder="Account email address"
                  className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm"
                />
                <button
                  type="submit"
                  disabled={resetLoading}
                  className="w-full py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-60"
                >
                  {resetLoading ? 'Submitting...' : 'Submit Reset Request'}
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
  const location = useLocation();
  const { register } = useAuth();
  const { showToast } = useToast();
  const submittingRef = useRef(false);

  const nextPath = getSafeNextPath(location.search);
  const loginHref = nextPath !== '/dashboard' ? `/login?next=${encodeURIComponent(nextPath)}` : '/login';

  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    setError(null);
    const trimmedName = displayName.trim();
    const trimmedEmail = email.trim();
    if (trimmedName.length < 2) {
      setError('Display name must be at least 2 characters.');
      return;
    }
    if (!trimmedEmail || !EMAIL_PATTERN.test(trimmedEmail)) {
      setError('Please enter a valid email address.');
      return;
    }
    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match. Please re-enter them.');
      return;
    }
    submittingRef.current = true;
    setLoading(true);
    try {
      const res = await register({
        displayName: trimmedName,
        email: trimmedEmail,
        password,
        organization: organization.trim(),
      });
      if (!res.ok) {
        setError(res.error || 'Could not register account.');
        return;
      }
      showToast(
        res.emailVerificationSent
          ? 'Account created. Check your email inbox to verify your address.'
          : 'Account created and signed in.',
        'success',
      );
      navigate(nextPath);
    } finally {
      submittingRef.current = false;
      setLoading(false);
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

          <form onSubmit={handleRegister} noValidate className="space-y-4">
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
            <Link to={loginHref} className="text-[#22D3EE] hover:underline">
              Sign in
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}

export function VerifyEmailPage() {
  const location = useLocation();
  const params = new URLSearchParams(location.search);
  const initialEmail = params.get('email') || '';
  const initialToken = params.get('token') || '';

  const [status, setStatus] = useState<'verifying' | 'success' | 'error'>(
    initialEmail && initialToken ? 'verifying' : 'error',
  );
  const [message, setMessage] = useState<string>(
    initialEmail && initialToken
      ? 'Verifying your email address...'
      : 'Verification link is missing required parameters.',
  );

  useEffect(() => {
    if (!initialEmail || !initialToken) return;
    let active = true;
    fetchWithTimeout(apiUrl('/api/auth/verify-email'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'AHMEX' },
      credentials: getApiCredentialsMode(),
      body: JSON.stringify({ email: initialEmail, token: initialToken }),
    })
      .then(async (res) => {
        const parsed = await parseApiResponse<{ message?: string; error?: string }>(
          res,
          'Unable to verify email address.',
          'auth',
        );
        if (!active) return;
        if (!parsed.ok) {
          setStatus('error');
          setMessage(parsed.error);
          return;
        }
        setStatus('success');
        setMessage(parsed.data.message || 'Your email address has been verified.');
      })
      .catch(() => {
        if (!active) return;
        setStatus('error');
        setMessage('Network error while verifying your email address.');
      });
    return () => {
      active = false;
    };
  }, [initialEmail, initialToken]);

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
        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
          <div className="flex items-center gap-2">
            {status === 'success' ? (
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
            ) : status === 'error' ? (
              <AlertCircle className="w-5 h-5 text-red-400" />
            ) : (
              <MailCheck className="w-5 h-5 text-[#22D3EE]" />
            )}
            <h1 className="font-display text-lg font-bold">Email Verification</h1>
          </div>
          <p className="text-sm text-[#CBD5E1]">{message}</p>
          <div className="flex gap-3 pt-2">
            <Link
              to="/login"
              className="flex-1 text-center py-2.5 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
            >
              Sign In
            </Link>
            <Link
              to="/dashboard"
              className="flex-1 text-center py-2.5 rounded-lg border border-slate-700 text-xs font-medium text-[#CBD5E1] hover:border-slate-500"
            >
              Dashboard
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ResetPasswordPage() {
  const location = useLocation();
  const params = new URLSearchParams(location.search);
  const initialEmail = params.get('email') || '';
  const initialToken = params.get('token') || '';

  const [email, setEmail] = useState(initialEmail);
  const [token, setToken] = useState(initialToken);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const submittingRef = useRef(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    setError(null);
    setSuccess(null);
    const trimmedEmail = email.trim();
    const trimmedToken = token.trim();
    if (!trimmedEmail || !EMAIL_PATTERN.test(trimmedEmail)) {
      setError('Enter a valid email address.');
      return;
    }
    if (trimmedToken.length < 6) {
      setError('Enter the reset token from your email.');
      return;
    }
    if (newPassword.length < 8) {
      setError('New password must be at least 8 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    submittingRef.current = true;
    setLoading(true);
    try {
      const res = await fetchWithTimeout(apiUrl('/api/auth/reset-password/confirm'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'AHMEX' },
        credentials: getApiCredentialsMode(),
        body: JSON.stringify({ email: trimmedEmail, token: trimmedToken, newPassword }),
      });
      const parsed = await parseApiResponse<{ message?: string; error?: string }>(
        res,
        'Unable to reset password.',
        'auth',
      );
      if (!parsed.ok) {
        setError(parsed.error);
        return;
      }
      setSuccess(parsed.data.message || 'Password updated successfully. You can now sign in.');
      setNewPassword('');
      setConfirmPassword('');
    } catch {
      setError('Network error submitting new password.');
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#080D18] text-[#F8FAFC] flex flex-col justify-center px-4 py-12">
      <div className="max-w-md w-full mx-auto space-y-6">
        <div className="flex items-center justify-between">
          <Link to="/login" className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-white">
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Sign In
          </Link>
          <AhmexLogo size={24} />
        </div>
        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#22D3EE]" />
            <h1 className="font-display text-lg font-bold">Choose a New Password</h1>
          </div>
          {error && (
            <div role="alert" className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-200">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}
          {success ? (
            <div className="space-y-4">
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3 text-xs text-emerald-200">
                {success}
              </div>
              <Link
                to="/login"
                className="block w-full text-center py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500"
              >
                Continue to Sign In
              </Link>
            </div>
          ) : (
            <form onSubmit={handleSubmit} noValidate className="space-y-3">
              <div>
                <label htmlFor="reset-email" className="block text-xs text-[#94A3B8] mb-1">
                  Account email
                </label>
                <input
                  id="reset-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
                />
              </div>
              {!initialToken && (
                <div>
                  <label htmlFor="reset-token" className="block text-xs text-[#94A3B8] mb-1">
                    Reset token
                  </label>
                  <input
                    id="reset-token"
                    type="text"
                    required
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
                  />
                </div>
              )}
              <div>
                <label htmlFor="reset-new-password" className="block text-xs text-[#94A3B8] mb-1">
                  New password (min 8 characters)
                </label>
                <input
                  id="reset-new-password"
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#080D18] text-sm text-[#F8FAFC]"
                />
              </div>
              <div>
                <label htmlFor="reset-confirm-password" className="block text-xs text-[#94A3B8] mb-1">
                  Confirm new password
                </label>
                <input
                  id="reset-confirm-password"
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
                {loading ? 'Updating password...' : 'Update Password'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
