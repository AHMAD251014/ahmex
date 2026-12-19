import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import authRouter, { profileRouter } from './server/routes/auth.ts';
import threatsRouter from './server/routes/threats.ts';
import footprintRouter, { reportsRouter } from './server/routes/footprint.ts';
import academyRouter from './server/routes/academy.ts';
import aiRouter from './server/routes/ai.ts';
import { startThreatSyncScheduler } from './server/services/threatAdapters.ts';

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

  // Health check
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'ahmex-api', timestamp: new Date().toISOString() });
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
