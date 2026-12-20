import express from 'express';
import authRouter, { profileRouter } from './routes/auth.ts';
import threatsRouter from './routes/threats.ts';
import footprintRouter, { reportsRouter } from './routes/footprint.ts';
import academyRouter from './routes/academy.ts';
import aiRouter from './routes/ai.ts';
import { getAllowedOrigins } from './middleware/auth.ts';
import { loadDb } from './db/store.ts';
import { getCachedHealthSnapshot } from './services/threatAdapters.ts';
import { getSmtpHealthSummary } from './services/emailService.ts';

/**
 * Creates the configured AHMEX Express application without starting a listener.
 * Shared by both persistent Node.js deployments (server.ts) and Vercel Serverless (api/index.js).
 */
export function createAhmexApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers (preserve iframe embedding inside AI Studio preview)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  app.use(express.json({ limit: '256kb' }));

  // Clean error response for malformed JSON bodies (never leak parser stack traces)
  app.use((err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (err instanceof SyntaxError && 'status' in err && (err as { status?: number }).status === 400) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    next(err);
  });

  // Strict allowlist CORS for optional split frontend/backend deployments (never wildcard with credentials)
  const allowedOrigins = getAllowedOrigins();
  app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    if (origin && allowedOrigins.has(origin.toLowerCase())) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With');
    }
    if (req.method === 'OPTIONS') {
      res.status(origin && allowedOrigins.has(origin.toLowerCase()) ? 204 : 403).end();
      return;
    }
    next();
  });

  // Health check — reports real backend, auth, storage, email, and cached provider states without exposing secrets
  app.get('/api/health', (_req, res) => {
    let databaseStatus: 'BACKEND ONLINE' | 'BACKEND OFFLINE' = 'BACKEND ONLINE';
    try {
      const db = loadDb();
      if (!Array.isArray(db.users)) {
        databaseStatus = 'BACKEND OFFLINE';
      }
    } catch {
      databaseStatus = 'BACKEND OFFLINE';
    }

    const isServerless = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
    const supabaseConfigured = Boolean(
      process.env.SUPABASE_URL?.trim() &&
        process.env.SUPABASE_ANON_KEY?.trim() &&
        process.env.SUPABASE_SERVICE_ROLE_KEY?.trim(),
    );
    const persistentSessionSecret = Boolean(
      process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16,
    );
    const smtpHealth = getSmtpHealthSummary();
    const smtpConfigured = smtpHealth.status === 'CONFIGURED';
    const aiConfigured = Boolean(process.env.GEMINI_API_KEY?.trim());
    const threats = getCachedHealthSnapshot();

    const overallStatus =
      databaseStatus === 'BACKEND OFFLINE'
        ? 'BACKEND OFFLINE'
        : threats.threatFeedStatus === 'BACKEND ONLINE' && persistentSessionSecret && smtpConfigured
          ? 'BACKEND ONLINE'
          : 'PARTIALLY AVAILABLE';

    res.status(databaseStatus === 'BACKEND OFFLINE' ? 503 : 200).json({
      ok: databaseStatus === 'BACKEND ONLINE',
      service: 'ahmex-api',
      runtime: isServerless ? 'vercel-serverless' : 'node-server',
      status: overallStatus,
      timestamp: new Date().toISOString(),
      subsystems: {
        backend: databaseStatus,
        auth: {
          status: databaseStatus === 'BACKEND ONLINE' ? 'BACKEND ONLINE' : 'BACKEND OFFLINE',
          persistentSessionSecret: persistentSessionSecret ? 'CONFIGURED' : 'EPHEMERAL_IN_MEMORY',
          passwordResetEmail: smtpHealth.status,
        },
        email: smtpHealth,
        database: {
          status: databaseStatus,
          mode: isServerless
            ? 'ephemeral-tmp-json (serverless)'
            : supabaseConfigured
              ? 'local-json-primary (supabase env present, adapter not active)'
              : 'local-json',
        },
        ai: {
          status: aiConfigured ? 'BACKEND ONLINE' : 'NOT CONFIGURED',
        },
        threatFeeds: {
          status: threats.threatFeedStatus,
          totalProviders: threats.totalProviders,
          liveProviders: threats.liveProviders,
          offlineProviders: threats.offlineProviders,
          notConfiguredProviders: threats.notConfiguredProviders,
          cachedLiveRecords: threats.cachedLiveRecords,
          lastPipelineRunAt: threats.lastPipelineRunAt,
        },
      },
    });
  });

  // API Routes
  app.use('/api/auth', authRouter);
  app.use('/api/profile', profileRouter);
  app.use('/api/threats', threatsRouter);
  app.use('/api/footprint', footprintRouter);
  app.use('/api/reports', reportsRouter);
  app.use('/api/academy', academyRouter);
  app.use('/api/ai', aiRouter);

  // API 404 handler
  app.use('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Safe JSON error handler for unexpected API runtime errors (never leak stack traces)
  app.use('/api', (_err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    if (res.headersSent) return;
    res.status(500).json({ error: 'An internal server error occurred. Please try again later.' });
  });

  return app;
}
