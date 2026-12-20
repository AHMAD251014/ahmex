import { Router } from 'express';
import { getThreatIntelligenceBundle } from '../services/threatAdapters.ts';
import { requireAuth, requireNonDemo } from '../middleware/auth.ts';
import { createRateLimiter } from '../middleware/rateLimit.ts';
import { computeThreatStatistics, filterThreatIncidents } from '../../src/utils/threatFilter.ts';
import { buildRegionalComparison, computeSourceHealthState, incidentMatchesFocusCountry } from '../../src/utils/regionalIntel.ts';
import type {
  FocusCountryCode,
  LocationCategory,
  ThreatCategory,
  ThreatFilterState,
  ThreatRegion,
  ThreatSeverity,
  ThreatSourceName,
  VerificationStatus,
} from '../../src/types/ahmex.ts';

const router = Router();
const syncLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 4, keyPrefix: 'threats-sync' });
const readRefreshLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 2, keyPrefix: 'threats-refresh' });

function parseFilterQuery(query: Record<string, unknown>): ThreatFilterState {
  const splitList = (val: unknown): string[] =>
    typeof val === 'string' && val.trim() ? val.split(',').map((s) => s.trim()).filter(Boolean) : [];

  const timePeriodRaw = typeof query.timePeriod === 'string' ? query.timePeriod : '90d';
  const validPeriods = new Set(['24h', '7d', '30d', '90d', 'all', 'custom']);
  const sortRaw = typeof query.sortBy === 'string' ? query.sortBy : 'latest';
  const validSorts = new Set(['latest', 'severity', 'category']);

  return {
    search: typeof query.search === 'string' ? query.search : '',
    categories: splitList(query.categories) as ThreatCategory[],
    severities: splitList(query.severities) as ThreatSeverity[],
    regions: splitList(query.regions) as ThreatRegion[],
    countries: splitList(query.countries),
    locationCategories: splitList(query.locationCategories) as LocationCategory[],
    sources: splitList(query.sources) as ThreatSourceName[],
    statuses: splitList(query.statuses) as VerificationStatus[],
    timePeriod: (validPeriods.has(timePeriodRaw) ? timePeriodRaw : '90d') as ThreatFilterState['timePeriod'],
    customStart: typeof query.customStart === 'string' ? query.customStart : undefined,
    customEnd: typeof query.customEnd === 'string' ? query.customEnd : undefined,
    sortBy: (validSorts.has(sortRaw) ? sortRaw : 'latest') as ThreatFilterState['sortBy'],
  };
}

router.get('/', async (req, res) => {
  try {
    const forceRefresh = req.query.refresh === 'true';
    if (forceRefresh) {
      let limited = false;
      readRefreshLimiter(req, res, () => {
        limited = false;
      });
      if (res.headersSent) {
        limited = true;
      }
      if (limited) return;
    }
    const bundle = await getThreatIntelligenceBundle(forceRefresh);
    const filters = parseFilterQuery(req.query as Record<string, unknown>);
    let filtered = filterThreatIncidents(bundle.incidents, filters);
    if (req.query.dataMode === 'live') {
      filtered = filtered.filter((i) => i.dataMode === 'live');
    } else if (req.query.dataMode === 'demonstration') {
      filtered = filtered.filter((i) => i.dataMode !== 'live');
    }
    const stats = computeThreatStatistics(filtered);
    const syncLogs = bundle.syncLogs.map((l) => ({ ...l, healthState: computeSourceHealthState(l) }));
    const succeededSources = bundle.ingestionMeta.succeededSources ?? syncLogs.filter((l) => l.status === 'success').length;
    res.json({
      incidents: filtered,
      totalUnfiltered: bundle.incidents.length,
      statistics: stats,
      syncLogs,
      ingestionMeta: bundle.ingestionMeta,
      syncSummary: {
        cooldownSkipped: Boolean(bundle.ingestionMeta.cooldownSkipped),
        cooldownRemainingSeconds: bundle.ingestionMeta.cooldownRemainingSeconds ?? 0,
        succeededSources,
        failedSources: bundle.ingestionMeta.totalFailedSources,
        totalNew: bundle.ingestionMeta.totalNew,
        totalUpdated: bundle.ingestionMeta.totalUpdated,
        totalDeduplicated: bundle.ingestionMeta.totalDeduplicated,
        rejectedRecords: bundle.ingestionMeta.rejectedRecords ?? 0,
        lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
      },
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch {
    res.status(500).json({
      error: 'Unable to load threat intelligence feeds.',
    });
  }
});

router.get('/regional', async (req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const filters = parseFilterQuery(req.query as Record<string, unknown>);
    let filtered = filterThreatIncidents(bundle.incidents, filters);
    if (req.query.dataMode === 'live') {
      filtered = filtered.filter((i) => i.dataMode === 'live');
    } else if (req.query.dataMode === 'demonstration') {
      filtered = filtered.filter((i) => i.dataMode !== 'live');
    }
    const comparison = buildRegionalComparison(filtered, bundle.syncLogs);
    const focusIncidents = filtered.filter(
      (item) =>
        incidentMatchesFocusCountry(item, 'PK') ||
        incidentMatchesFocusCountry(item, 'IN') ||
        incidentMatchesFocusCountry(item, 'IL'),
    );
    res.json({
      countries: comparison.countries,
      focusIncidents,
      comparison,
      syncLogs: bundle.syncLogs.map((l) => ({ ...l, healthState: computeSourceHealthState(l) })),
      ingestionMeta: bundle.ingestionMeta,
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch {
    res.status(500).json({ error: 'Unable to load regional threat intelligence.' });
  }
});

router.get('/comparison', async (req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const filters = parseFilterQuery(req.query as Record<string, unknown>);
    const filtered = filterThreatIncidents(bundle.incidents, filters);
    res.json({
      comparison: buildRegionalComparison(filtered, bundle.syncLogs),
      ingestionMeta: bundle.ingestionMeta,
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch {
    res.status(500).json({ error: 'Unable to build regional comparison.' });
  }
});

router.get('/health', async (_req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const sources = bundle.syncLogs.map((l) => ({
      ...l,
      healthState: computeSourceHealthState(l),
    }));
    res.json({
      overallState: bundle.ingestionMeta.overallState,
      ingestionMeta: bundle.ingestionMeta,
      sources,
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch {
    res.status(500).json({ error: 'Failed to retrieve monitoring health status.' });
  }
});

router.get('/alerts', async (req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const countriesParam = typeof req.query.countries === 'string' && req.query.countries.trim()
      ? (req.query.countries.split(',').map((c) => c.trim().toUpperCase()) as FocusCountryCode[])
      : [];
    const includeSyncFailures = req.query.includeSyncFailures !== 'false';
    const includeCritical = req.query.includeCritical !== 'false';
    const includeExploited = req.query.includeExploited !== 'false';
    const includeHighConf = req.query.includeHighConf !== 'false';

    const alerts = bundle.incidents
      .filter((item) => {
        if (countriesParam.length > 0) {
          const matchesAny = countriesParam.some((c) =>
            c === 'PK' || c === 'IN' || c === 'IL' ? incidentMatchesFocusCountry(item, c) : false,
          );
          if (!matchesAny && item.severity !== 'Critical') return false;
        }
        const isCritical = includeCritical && item.severity === 'Critical';
        const isExploited = includeExploited && item.category === 'Vulnerability Exploitation' && item.sourceName === 'CISA';
        const isHighConf = includeHighConf && item.confidence >= 90 && item.dataMode === 'live';
        return isCritical || isExploited || isHighConf;
      })
      .sort((a, b) => (a.severity === 'Critical' ? 0 : 1) - (b.severity === 'Critical' ? 0 : 1))
      .slice(0, 6);

    const syncFailures = includeSyncFailures
      ? bundle.syncLogs
          .filter((l) => l.status !== 'success')
          .map((l) => ({
            provider: l.provider,
            scope: l.scope ?? 'Global',
            healthState: computeSourceHealthState(l),
            message: l.message,
            syncedAt: l.syncedAt,
          }))
      : [];

    res.json({
      alerts,
      syncFailures,
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch {
    res.status(500).json({ error: 'Failed to load alerts.' });
  }
});

// Authenticated non-demo manual sync trigger with strict rate limiting
router.post('/sync', syncLimiter, requireAuth, requireNonDemo, async (_req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(true);
    const syncLogs = bundle.syncLogs.map((l) => ({ ...l, healthState: computeSourceHealthState(l) }));
    const succeededSources = bundle.ingestionMeta.succeededSources ?? syncLogs.filter((l) => l.status === 'success').length;
    res.json({
      ok: true,
      totalRecords: bundle.incidents.length,
      ingestionMeta: bundle.ingestionMeta,
      syncSummary: {
        cooldownSkipped: Boolean(bundle.ingestionMeta.cooldownSkipped),
        cooldownRemainingSeconds: bundle.ingestionMeta.cooldownRemainingSeconds ?? 0,
        succeededSources,
        failedSources: bundle.ingestionMeta.totalFailedSources,
        totalNew: bundle.ingestionMeta.totalNew,
        totalUpdated: bundle.ingestionMeta.totalUpdated,
        totalDeduplicated: bundle.ingestionMeta.totalDeduplicated,
        rejectedRecords: bundle.ingestionMeta.rejectedRecords ?? 0,
        lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
      },
      syncLogs,
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Manual threat sync failed.',
    });
  }
});

router.get('/statistics', async (req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const filters = parseFilterQuery(req.query as Record<string, unknown>);
    const filtered = filterThreatIncidents(bundle.incidents, filters);
    res.json({
      statistics: computeThreatStatistics(filtered),
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch {
    res.status(500).json({ error: 'Failed to calculate threat statistics.' });
  }
});

router.get('/history', async (req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const filters = parseFilterQuery(req.query as Record<string, unknown>);
    const filtered = filterThreatIncidents(bundle.incidents, filters);
    const stats = computeThreatStatistics(filtered);
    res.json({
      trendSeries: stats.trendSeries,
      byCategory: stats.byCategory,
      bySeverity: stats.bySeverity,
      byRegion: stats.byRegion,
    });
  } catch {
    res.status(500).json({ error: 'Failed to fetch historical threat data.' });
  }
});

router.get('/sources', async (_req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    res.json({
      sources: bundle.syncLogs.map((l) => ({ ...l, healthState: computeSourceHealthState(l) })),
      ingestionMeta: bundle.ingestionMeta,
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch {
    res.status(500).json({ error: 'Failed to fetch threat feed source statuses.' });
  }
});

router.get('/:id', async (req, res) => {
  try {
    const bundle = await getThreatIntelligenceBundle(false);
    const item = bundle.incidents.find((i) => i.id === req.params.id);
    if (!item) {
      res.status(404).json({ error: 'Threat intelligence record not found.' });
      return;
    }
    res.json({ incident: item });
  } catch {
    res.status(500).json({ error: 'Failed to load incident details.' });
  }
});

export default router;
