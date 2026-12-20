import crypto from 'node:crypto';
import type { CookieOptions, NextFunction, Request, Response } from 'express';
import { loadDb } from '../db/store.ts';
import type { UserProfile } from '../../src/types/ahmex.ts';

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

function getSessionSecret(): string {
  return process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : EPHEMERAL_SECRET;
}

export const DEMO_WORKSPACE_EMAIL = 'demo-workspace@ahmex.local';
export const DEMO_WORKSPACE_ID = 'demo-workspace-user';

const revokedTokens = new Map<string, number>();

function hashTokenForRevocation(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function pruneRevokedTokens(): void {
  const nowSec = Math.floor(Date.now() / 1000);
  for (const [hash, exp] of revokedTokens.entries()) {
    if (exp <= nowSec) revokedTokens.delete(hash);
  }
}

export function isDemoAccount(user?: { id?: string; email?: string; isDemo?: boolean } | null): boolean {
  if (!user) return false;
  if (user.isDemo) return true;
  if (user.id === DEMO_WORKSPACE_ID) return true;
  return Boolean(user.email && user.email.toLowerCase() === DEMO_WORKSPACE_EMAIL);
}

export interface TokenPayload {
  sub: string;
  email: string;
  role: 'analyst' | 'member';
  jti: string;
  exp: number;
}

export function signAuthToken(payload: Omit<TokenPayload, 'exp' | 'jti'>, ttlSeconds = 60 * 60 * 24): string {
  const fullPayload: TokenPayload = {
    ...payload,
    jti: crypto.randomUUID(),
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
  };
  const encoded = Buffer.from(JSON.stringify(fullPayload)).toString('base64url');
  const sig = crypto.createHmac('sha256', getSessionSecret()).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function revokeAuthToken(token: string | null): void {
  if (!token) return;
  pruneRevokedTokens();
  const payload = verifyAuthToken(token);
  if (!payload) return;
  revokedTokens.set(hashTokenForRevocation(token), payload.exp);
}

export function verifyAuthToken(token: string): TokenPayload | null {
  pruneRevokedTokens();
  if (revokedTokens.has(hashTokenForRevocation(token))) {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, providedSig] = parts;
  const expectedSig = crypto.createHmac('sha256', getSessionSecret()).update(encoded).digest('base64url');
  const a = Buffer.from(providedSig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as TokenPayload;
    if (!parsed.sub || !parsed.exp || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function parseCookieValue(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function extractRequestToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return parseCookieValue(req.headers.cookie, 'ahmex_session');
}

export const DEFAULT_PRODUCTION_FRONTEND_ORIGIN = 'https://ahmex-chi.vercel.app';

export function getAllowedOrigins(): Set<string> {
  const allowed = new Set<string>([DEFAULT_PRODUCTION_FRONTEND_ORIGIN]);
  const raw = [process.env.ALLOWED_ORIGINS, process.env.APP_URL].filter(Boolean).join(',');
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        allowed.add(parsed.origin.toLowerCase());
      }
    } catch {
      // ignore invalid origin entries
    }
  }
  return allowed;
}

function isSafeCookieMutation(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  // Requests explicitly authenticated via Bearer token or custom X-Requested-With header are immune to cross-site form/cookie CSRF
  if (req.headers.authorization?.startsWith('Bearer ')) return true;
  if (req.headers['x-requested-with']) return true;
  const origin = req.headers.origin;
  if (!origin) return true; // Non-browser/same-origin CLI requests without Origin header
  try {
    const parsedOrigin = new URL(origin);
    if (getAllowedOrigins().has(parsedOrigin.origin.toLowerCase())) {
      return true;
    }
    const originHost = parsedOrigin.host.toLowerCase();
    const expectedHost = (
      (typeof req.headers['x-forwarded-host'] === 'string' ? req.headers['x-forwarded-host'].split(',')[0].trim() : '') ||
      req.headers.host ||
      ''
    ).toLowerCase();
    return Boolean(expectedHost) && originHost === expectedHost;
  } catch {
    return false;
  }
}

export function setSessionCookie(req: Request, res: Response, token: string): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const options: CookieOptions & { partitioned?: boolean } = {
    httpOnly: true,
    sameSite: isHttps ? 'none' : 'lax',
    secure: isHttps,
    path: '/',
    maxAge: 24 * 60 * 60 * 1000,
    ...(isHttps ? { partitioned: true } : {}),
  };
  res.cookie('ahmex_session', token, options);
}

export function clearSessionCookie(req: Request, res: Response): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const options: CookieOptions & { partitioned?: boolean } = {
    httpOnly: true,
    sameSite: isHttps ? 'none' : 'lax',
    secure: isHttps,
    path: '/',
    ...(isHttps ? { partitioned: true } : {}),
  };
  res.clearCookie('ahmex_session', options);
}

export interface AuthenticatedRequest extends Request {
  user?: UserProfile;
}

export function toPublicUser(user: {
  id: string;
  displayName: string;
  email: string;
  role: 'analyst' | 'member';
  emailVerified?: boolean;
  organization?: string;
  preferences?: UserProfile['preferences'];
  createdAt: string;
}): UserProfile {
  const isDemo = isDemoAccount(user);
  return {
    id: user.id,
    displayName: user.displayName,
    email: user.email,
    role: user.role,
    isDemo,
    emailVerified: Boolean(user.emailVerified),
    organization: user.organization,
    preferences: {
      showDemoBanner: user.preferences?.showDemoBanner ?? true,
      aiExplanationsEnabled: user.preferences?.aiExplanationsEnabled ?? true,
      alertCriticalAdvisories: user.preferences?.alertCriticalAdvisories ?? true,
      alertHighConfidenceIndicators: user.preferences?.alertHighConfidenceIndicators ?? true,
      alertMajorIncidents: user.preferences?.alertMajorIncidents ?? true,
      alertExploitedVulnerabilities: user.preferences?.alertExploitedVulnerabilities ?? true,
      alertSyncFailures: user.preferences?.alertSyncFailures ?? false,
      alertFocusCountries: user.preferences?.alertFocusCountries ?? ['PK', 'IN', 'IL'],
    },
    createdAt: user.createdAt,
  };
}

export function attachOptionalUser(req: AuthenticatedRequest, _res: Response, next: NextFunction) {
  const usingBearer = Boolean(req.headers.authorization?.startsWith('Bearer '));
  const token = extractRequestToken(req);
  if (token && (usingBearer || isSafeCookieMutation(req))) {
    const payload = verifyAuthToken(token);
    if (payload) {
      const db = loadDb();
      const user = db.users.find((u) => u.id === payload.sub);
      if (user) {
        req.user = toPublicUser(user);
      }
    }
  }
  next();
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const usingBearer = Boolean(req.headers.authorization?.startsWith('Bearer '));
  if (!usingBearer && !isSafeCookieMutation(req)) {
    res.status(403).json({ error: 'Cross-site request rejected for security.' });
    return;
  }
  const token = extractRequestToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please sign in to continue.' });
    return;
  }
  const payload = verifyAuthToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  const db = loadDb();
  const user = db.users.find((u) => u.id === payload.sub);
  if (!user) {
    res.status(401).json({ error: 'User account not found.' });
    return;
  }
  req.user = toPublicUser(user);
  next();
}

export function requireNonDemo(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required. Please sign in to continue.' });
    return;
  }
  if (isDemoAccount(req.user)) {
    res.status(403).json({
      error:
        'Demo Workspace is read-only for protected account features and database writes. Create a free account to save reports and settings.',
    });
    return;
  }
  next();
}
