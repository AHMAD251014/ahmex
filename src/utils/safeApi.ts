export class ApiError extends Error {
  status: number;
  isNonJson: boolean;
  isNetworkError: boolean;

  constructor(
    message: string,
    options: { status?: number; isNonJson?: boolean; isNetworkError?: boolean } = {},
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = options.status ?? 0;
    this.isNonJson = options.isNonJson ?? false;
    this.isNetworkError = options.isNetworkError ?? false;
  }
}

export interface SafeApiFailure {
  ok: false;
  status: number;
  isNonJson: boolean;
  error: string;
}

export interface SafeApiSuccess<T> {
  ok: true;
  data: T;
}

export type SafeApiResult<T> = SafeApiSuccess<T> | SafeApiFailure;

export type ApiServiceContext = 'auth' | 'threats' | 'general';

function getApiBaseUrl(): string {
  try {
    const envObj = (import.meta as { env?: Record<string, string | undefined> }).env;
    const raw = envObj?.VITE_API_BASE_URL?.trim();
    if (!raw) return '';
    return raw.replace(/\/+$/, '');
  } catch {
    return '';
  }
}

/**
 * Resolves an API path against optional VITE_API_BASE_URL (for split frontend/backend hosting).
 * Defaults to same-origin relative path when served together from the Node.js server.
 */
export function apiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  const normalized = path.startsWith('/') ? path : `/${path}`;
  const base = getApiBaseUrl();
  return base ? `${base}${normalized}` : normalized;
}

export function getApiCredentialsMode(): RequestCredentials {
  return getApiBaseUrl() ? 'include' : 'same-origin';
}

export async function fetchWithTimeout(
  input: RequestInfo | URL,
  init: RequestInit = {},
  timeoutMs = 15_000,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (init.signal) {
    if (init.signal.aborted) {
      controller.abort();
    } else {
      init.signal.addEventListener('abort', () => controller.abort(), { once: true });
    }
  }
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function isLikelyHtml(text: string): boolean {
  const trimmed = text.trimStart().toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');
}

function isStaticHostNotFound(status: number, text: string): boolean {
  const lower = text.trim().toLowerCase();
  if (status === 200 && isLikelyHtml(lower)) return true;
  if (status !== 404) return false;
  return (
    lower.includes('the page could not be found') ||
    lower.includes('not_found') ||
    lower.includes('cannot get /api/') ||
    isLikelyHtml(lower)
  );
}

function inferServiceContext(res: Response, explicit?: ApiServiceContext): ApiServiceContext {
  if (explicit) return explicit;
  const url = (res.url || '').toLowerCase();
  if (url.includes('/api/auth/') || url.includes('/api/profile')) return 'auth';
  if (url.includes('/api/threats')) return 'threats';
  return 'general';
}

function extractRetryAfter(res: Response): string {
  const header = res.headers.get('retry-after');
  if (!header) return '';
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds > 0) {
    return ` Please retry in ${Math.ceil(seconds)}s.`;
  }
  return '';
}

function friendlyNonJsonMessage(res: Response, bodyText: string, context: ApiServiceContext): string {
  if (res.status === 429) {
    return `Too many requests right now.${extractRetryAfter(res) || ' Please wait a moment and try again.'}`;
  }
  if (res.status === 401) {
    return 'Authentication is required. Please sign in to continue.';
  }
  if (isStaticHostNotFound(res.status, bodyText)) {
    if (context === 'auth') {
      return 'Account service is temporarily unavailable on this deployment. Please try again later.';
    }
    if (context === 'threats') {
      return 'Live threat intelligence service is unavailable on this deployment.';
    }
    return 'The backend API service is unavailable on this deployment. Please try again later.';
  }
  if (res.status >= 500) {
    if (context === 'auth') {
      return `Account service encountered a temporary error (HTTP ${res.status}). Please try again shortly.`;
    }
    return `The backend service returned an error (HTTP ${res.status}). Please try again shortly.`;
  }
  if (res.status === 404) {
    return 'The requested API endpoint was not found on this host.';
  }
  return 'Received an unexpected non-JSON response from the server. The backend service may be temporarily unavailable.';
}

/**
 * Safely parses a fetch Response without ever throwing a raw JSON SyntaxError.
 * Detects static-host plain-text 404s, HTML error pages, empty bodies, and 429 rate limits.
 */
export async function parseApiResponse<T>(
  res: Response,
  fallbackError = 'Request failed.',
  serviceContext?: ApiServiceContext,
): Promise<SafeApiResult<T>> {
  const context = inferServiceContext(res, serviceContext);
  let rawText = '';
  try {
    rawText = await res.text();
  } catch {
    return {
      ok: false,
      status: res.status,
      isNonJson: true,
      error: fallbackError,
    };
  }

  const trimmed = rawText.trim();
  const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
  const looksJson =
    contentType.includes('application/json') ||
    contentType.includes('+json') ||
    trimmed.startsWith('{') ||
    trimmed.startsWith('[');

  if (!trimmed) {
    if (res.ok) {
      return { ok: true, data: {} as T };
    }
    return {
      ok: false,
      status: res.status,
      isNonJson: true,
      error:
        res.status === 429
          ? `Too many requests right now.${extractRetryAfter(res) || ' Please wait a moment and try again.'}`
          : `${fallbackError} (HTTP ${res.status})`,
    };
  }

  if (!looksJson || isLikelyHtml(trimmed)) {
    return {
      ok: false,
      status: res.status,
      isNonJson: true,
      error: friendlyNonJsonMessage(res, trimmed, context),
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {
      ok: false,
      status: res.status,
      isNonJson: true,
      error: friendlyNonJsonMessage(res, trimmed, context),
    };
  }

  if (!res.ok) {
    const serverMessage =
      parsed &&
      typeof parsed === 'object' &&
      'error' in parsed &&
      typeof (parsed as { error?: unknown }).error === 'string' &&
      (parsed as { error: string }).error.trim()
        ? (parsed as { error: string }).error.trim()
        : res.status === 429
          ? `Too many requests right now.${extractRetryAfter(res) || ' Please wait a moment and try again.'}`
          : fallbackError;
    return {
      ok: false,
      status: res.status,
      isNonJson: false,
      error: serverMessage,
    };
  }

  return { ok: true, data: parsed as T };
}

/**
 * Convenience helper that parses JSON safely and throws a clean ApiError on failure.
 */
export async function readApiJson<T>(
  res: Response,
  fallbackError = 'Request failed.',
  serviceContext?: ApiServiceContext,
): Promise<T> {
  const result = await parseApiResponse<T>(res, fallbackError, serviceContext);
  if (!result.ok) {
    throw new ApiError(result.error, {
      status: result.status,
      isNonJson: result.isNonJson,
    });
  }
  return result.data;
}

/**
 * Safely parses JSON from a Response, returning null if non-JSON or malformed.
 * Useful for optional background fetches where callers already handle null gracefully.
 */
export async function tryReadApiJson<T>(res: Response): Promise<T | null> {
  const result = await parseApiResponse<T>(res, 'Unable to read response.');
  return result.ok ? result.data : null;
}

/**
 * Identifies errors caused by a missing/unreachable backend API (e.g. static-only hosting 404 or offline network).
 */
export function isBackendUnavailableError(err: unknown): boolean {
  if (err instanceof ApiError) {
    return err.isNetworkError || (err.isNonJson && (err.status === 404 || err.status === 0 || err.status >= 502));
  }
  if (err instanceof TypeError) {
    return true;
  }
  return false;
}
