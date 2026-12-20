import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import authRouter, { profileRouter } from './server/routes/auth.ts';
import threatsRouter from './server/routes/threats.ts';
import footprintRouter, { reportsRouter } from './server/routes/footprint.ts';
import academyRouter from './server/routes/academy.ts';
import aiRouter from './server/routes/ai.ts';
import { getAllowedOrigins } from './server/middleware/auth.ts';
import { loadDb } from './server/db/store.ts';
import { getCachedHealthSnapshot, startThreatSyncScheduler } from './server/services/threatAdapters.ts';
import { getSmtpHealthSummary } from './server/services/emailService.ts';

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

async function startServer() {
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

  // Health check — reports real backend, auth, storage, and cached provider states without exposing secrets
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
          mode: supabaseConfigured ? 'local-json-primary (supabase env present, adapter not active)' : 'local-json',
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

  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AHMEX server listening on http://0.0.0.0:${PORT}`);
    startThreatSyncScheduler();
  });
}

startServer().catch((err) => {
  console.error('Failed to start AHMEX server:', err);
  process.exit(1);
});
