import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiUrl, fetchWithTimeout, getApiCredentialsMode, parseApiResponse, tryReadApiJson } from '../utils/safeApi.ts';
import type { UserPreferences, UserProfile } from '../types/ahmex.ts';

interface AuthContextValue {
  user: UserProfile | null;
  token: string | null;
  isAuthenticated: boolean;
  isDemo: boolean;
  authChecked: boolean;
  preferences: UserPreferences;
  login: (email: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  register: (payload: {
    displayName: string;
    email: string;
    password: string;
    organization?: string;
  }) => Promise<{ ok: boolean; error?: string; emailVerificationSent?: boolean }>;
  loginDemoWorkspace: () => Promise<{ ok: boolean; error?: string }>;
  logout: () => Promise<void>;
  updateProfile: (payload: {
    displayName?: string;
    organization?: string;
    preferences?: Partial<UserPreferences>;
  }) => Promise<{ ok: boolean; error?: string }>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<{ ok: boolean; error?: string }>;
  authFetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
}

const DEFAULT_PREFERENCES: UserPreferences = {
  showDemoBanner: true,
  aiExplanationsEnabled: true,
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  // Token kept strictly in React memory alongside HttpOnly session cookie (never localStorage/sessionStorage)
  const [user, setUser] = useState<UserProfile | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const clearAuthState = useCallback(() => {
    setToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    fetchWithTimeout(apiUrl('/api/auth/session'), { credentials: getApiCredentialsMode() }, 10_000)
      .then((res) => (res.ok ? tryReadApiJson<{ user?: UserProfile | null }>(res) : null))
      .then((data) => {
        if (data?.user) {
          setUser(data.user);
        }
      })
      .catch(() => {})
      .finally(() => setAuthChecked(true));
  }, []);

  const authFetch = useCallback(
    async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const target = typeof input === 'string' && input.startsWith('/api/') ? apiUrl(input) : input;
      const headers = new Headers(init.headers);
      headers.set('X-Requested-With', 'AHMEX');
      if (token) {
        headers.set('Authorization', `Bearer ${token}`);
      }
      if (!headers.has('Content-Type') && init.body && typeof init.body === 'string') {
        headers.set('Content-Type', 'application/json');
      }
      const res = await fetchWithTimeout(target, { ...init, headers, credentials: getApiCredentialsMode() });
      if (res.status === 401) {
        clearAuthState();
      }
      return res;
    },
    [token, clearAuthState],
  );

  const login = useCallback(async (email: string, password: string) => {
    try {
      const res = await fetchWithTimeout(apiUrl('/api/auth/login'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'AHMEX' },
        credentials: getApiCredentialsMode(),
        body: JSON.stringify({ email, password }),
      });
      const parsed = await parseApiResponse<{ token?: string; user?: UserProfile; error?: string }>(
        res,
        'Sign in failed.',
        'auth',
      );
      if (!parsed.ok || !parsed.data.token || !parsed.data.user) {
        return { ok: false, error: !parsed.ok ? parsed.error : 'Sign in failed.' };
      }
      setToken(parsed.data.token);
      setUser(parsed.data.user);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Unable to reach the account service. Please try again shortly.' };
    }
  }, []);

  const register = useCallback(
    async (payload: { displayName: string; email: string; password: string; organization?: string }) => {
      try {
        const res = await fetchWithTimeout(apiUrl('/api/auth/register'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'AHMEX' },
          credentials: getApiCredentialsMode(),
          body: JSON.stringify(payload),
        });
        const parsed = await parseApiResponse<{
          token?: string;
          user?: UserProfile;
          emailVerificationSent?: boolean;
          error?: string;
        }>(
          res,
          'Registration failed.',
          'auth',
        );
        if (!parsed.ok || !parsed.data.token || !parsed.data.user) {
          return { ok: false, error: !parsed.ok ? parsed.error : 'Registration failed.' };
        }
        setToken(parsed.data.token);
        setUser(parsed.data.user);
        return { ok: true, emailVerificationSent: Boolean(parsed.data.emailVerificationSent) };
      } catch {
        return { ok: false, error: 'Unable to reach the account service. Please try again shortly.' };
      }
    },
    [],
  );

  const loginDemoWorkspace = useCallback(async () => {
    try {
      const res = await fetchWithTimeout(apiUrl('/api/auth/demo-workspace'), {
        method: 'POST',
        headers: { 'X-Requested-With': 'AHMEX' },
        credentials: getApiCredentialsMode(),
      });
      const parsed = await parseApiResponse<{ token?: string; user?: UserProfile; error?: string }>(
        res,
        'Could not start demo workspace.',
        'auth',
      );
      if (!parsed.ok || !parsed.data.token || !parsed.data.user) {
        return { ok: false, error: !parsed.ok ? parsed.error : 'Could not start demo workspace.' };
      }
      setToken(parsed.data.token);
      setUser(parsed.data.user);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Unable to reach the account service. Please try again shortly.' };
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      const headers: Record<string, string> = { 'X-Requested-With': 'AHMEX' };
      if (token) headers.Authorization = `Bearer ${token}`;
      await fetchWithTimeout(
        apiUrl('/api/auth/logout'),
        {
          method: 'POST',
          headers,
          credentials: getApiCredentialsMode(),
        },
        8_000,
      );
    } catch {
      // ignore network failure on logout; clear client state regardless
    }
    clearAuthState();
  }, [token, clearAuthState]);

  const updateProfile = useCallback(
    async (payload: {
      displayName?: string;
      organization?: string;
      preferences?: Partial<UserPreferences>;
    }) => {
      if (!user) return { ok: false, error: 'Sign in required.' };
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'X-Requested-With': 'AHMEX',
        };
        if (token) headers.Authorization = `Bearer ${token}`;
        const res = await fetchWithTimeout(apiUrl('/api/profile'), {
          method: 'PATCH',
          headers,
          credentials: getApiCredentialsMode(),
          body: JSON.stringify(payload),
        });
        if (res.status === 401) {
          clearAuthState();
          return { ok: false, error: 'Your session expired. Please sign in again.' };
        }
        const parsed = await parseApiResponse<{ user?: UserProfile; error?: string }>(
          res,
          'Failed to update profile.',
          'auth',
        );
        if (!parsed.ok || !parsed.data.user) {
          return { ok: false, error: !parsed.ok ? parsed.error : 'Failed to update profile.' };
        }
        setUser(parsed.data.user);
        return { ok: true };
      } catch {
        return { ok: false, error: 'Unable to reach the account service. Please try again shortly.' };
      }
    },
    [token, user, clearAuthState],
  );

  const changePassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      if (!user) return { ok: false, error: 'Sign in required.' };
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'X-Requested-With': 'AHMEX',
        };
        if (token) headers.Authorization = `Bearer ${token}`;
        const res = await fetchWithTimeout(apiUrl('/api/auth/change-password'), {
          method: 'POST',
          headers,
          credentials: getApiCredentialsMode(),
          body: JSON.stringify({ currentPassword, newPassword }),
        });
        if (res.status === 401) {
          const parsed = await parseApiResponse<{ error?: string }>(res, 'Session expired.', 'auth');
          if (parsed.ok || /session|sign in|token|unauthorized/i.test(parsed.error)) {
            clearAuthState();
          }
          return { ok: false, error: !parsed.ok ? parsed.error : 'Session expired. Please sign in again.' };
        }
        const parsed = await parseApiResponse<{ ok?: boolean; error?: string }>(
          res,
          'Failed to update password.',
          'auth',
        );
        if (!parsed.ok) {
          return { ok: false, error: parsed.error };
        }
        return { ok: true };
      } catch {
        return { ok: false, error: 'Unable to reach the account service. Please try again shortly.' };
      }
    },
    [token, user, clearAuthState],
  );

  const isDemo = Boolean(
    user?.isDemo || user?.email?.toLowerCase() === 'demo-workspace@ahmex.local',
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: Boolean(user),
        isDemo,
        authChecked,
        preferences: user?.preferences ?? DEFAULT_PREFERENCES,
        login,
        register,
        loginDemoWorkspace,
        logout,
        updateProfile,
        changePassword,
        authFetch,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
