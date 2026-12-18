import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import type { UserPreferences, UserProfile } from '../types/ahmex.ts';

interface AuthContextValue {
  user: UserProfile | null;
  token: string | null;
  isAuthenticated: boolean;
  authChecked: boolean;
  preferences: UserPreferences;
  login: (email: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  register: (payload: {
    displayName: string;
    email: string;
    password: string;
    organization?: string;
  }) => Promise<{ ok: boolean; error?: string }>;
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

  useEffect(() => {
    fetch('/api/auth/session', { credentials: 'same-origin' })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { user?: UserProfile | null } | null) => {
        if (data?.user) {
          setUser(data.user);
        }
      })
      .catch(() => {})
      .finally(() => setAuthChecked(true));
  }, []);

  const authFetch = useCallback(
    async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      headers.set('X-Requested-With', 'AHMEX');
      if (token) {
        headers.set('Authorization', `Bearer ${token}`);
      }
      if (!headers.has('Content-Type') && init.body && typeof init.body === 'string') {
        headers.set('Content-Type', 'application/json');
      }
      return fetch(input, { ...init, headers, credentials: 'same-origin' });
    },
    [token],
  );

  const login = useCallback(async (email: string, password: string) => {
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'AHMEX' },
        credentials: 'same-origin',
        body: JSON.stringify({ email, password }),
      });
      const data = (await res.json()) as { token?: string; user?: UserProfile; error?: string };
      if (!res.ok || !data.token || !data.user) {
        return { ok: false, error: data.error || 'Sign in failed.' };
      }
      setToken(data.token);
      setUser(data.user);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Network error while signing in.' };
    }
  }, []);

  const register = useCallback(
    async (payload: { displayName: string; email: string; password: string; organization?: string }) => {
      try {
        const res = await fetch('/api/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'AHMEX' },
          credentials: 'same-origin',
          body: JSON.stringify(payload),
        });
        const data = (await res.json()) as { token?: string; user?: UserProfile; error?: string };
        if (!res.ok || !data.token || !data.user) {
          return { ok: false, error: data.error || 'Registration failed.' };
        }
        setToken(data.token);
        setUser(data.user);
        return { ok: true };
      } catch {
        return { ok: false, error: 'Network error while creating account.' };
      }
    },
    [],
  );

  const loginDemoWorkspace = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/demo-workspace', {
        method: 'POST',
        headers: { 'X-Requested-With': 'AHMEX' },
        credentials: 'same-origin',
      });
      const data = (await res.json()) as { token?: string; user?: UserProfile; error?: string };
      if (!res.ok || !data.token || !data.user) {
        return { ok: false, error: data.error || 'Could not start demo workspace.' };
      }
      setToken(data.token);
      setUser(data.user);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Network error while starting demo workspace.' };
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'X-Requested-With': 'AHMEX' },
        credentials: 'same-origin',
      });
    } catch {
      // ignore
    }
    setToken(null);
    setUser(null);
  }, []);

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
        const res = await fetch('/api/profile', {
          method: 'PATCH',
          headers,
          credentials: 'same-origin',
          body: JSON.stringify(payload),
        });
        const data = (await res.json()) as { user?: UserProfile; error?: string };
        if (!res.ok || !data.user) {
          return { ok: false, error: data.error || 'Failed to update profile.' };
        }
        setUser(data.user);
        return { ok: true };
      } catch {
        return { ok: false, error: 'Network error updating profile.' };
      }
    },
    [token, user],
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
        const res = await fetch('/api/auth/change-password', {
          method: 'POST',
          headers,
          credentials: 'same-origin',
          body: JSON.stringify({ currentPassword, newPassword }),
        });
        const data = (await res.json()) as { ok?: boolean; error?: string };
        if (!res.ok) {
          return { ok: false, error: data.error || 'Failed to update password.' };
        }
        return { ok: true };
      } catch {
        return { ok: false, error: 'Network error updating password.' };
      }
    },
    [token, user],
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: Boolean(user),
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
