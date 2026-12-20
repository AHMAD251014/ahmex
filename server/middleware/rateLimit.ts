import type { NextFunction, Request, Response } from 'express';

const buckets = new Map<string, number[]>();
const MAX_BUCKETS = 5000;
let lastPruneMs = Date.now();

function pruneExpiredBuckets(now: number, maxAgeMs: number): void {
  if (now - lastPruneMs < 60_000 && buckets.size < MAX_BUCKETS) return;
  lastPruneMs = now;
  for (const [k, timestamps] of buckets.entries()) {
    const active = timestamps.filter((ts) => now - ts < maxAgeMs);
    if (active.length === 0) buckets.delete(k);
    else buckets.set(k, active);
  }
  while (buckets.size >= MAX_BUCKETS) {
    const oldest = buckets.keys().next().value;
    if (!oldest) break;
    buckets.delete(oldest);
  }
}

export function createRateLimiter(options: { windowMs: number; maxRequests: number; keyPrefix: string }) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const key = `${options.keyPrefix}:${ip}`;
    const now = Date.now();
    pruneExpiredBuckets(now, Math.max(options.windowMs, 120_000));
    const cutoff = now - options.windowMs;
    const recent = (buckets.get(key) ?? []).filter((ts) => ts > cutoff);

    if (recent.length >= options.maxRequests) {
      res.status(429).json({
        error: 'Too many requests. Please wait a moment before trying again.',
      });
      return;
    }

    recent.push(now);
    buckets.set(key, recent);
    next();
  };
}
