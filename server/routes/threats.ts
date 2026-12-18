import { Router } from 'express';
import { getThreatIntelligenceBundle } from '../services/threatAdapters.ts';
import { computeThreatStatistics, filterThreatIncidents } from '../../src/utils/threatFilter.ts';
import type { ThreatCategory, ThreatFilterState, ThreatRegion, ThreatSeverity, ThreatSourceName, VerificationStatus } from '../../src/types/ahmex.ts';

const router = Router();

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
    const bundle = await getThreatIntelligenceBundle(forceRefresh);
    const filters = parseFilterQuery(req.query as Record<string, unknown>);
    const filtered = filterThreatIncidents(bundle.incidents, filters);
    const stats = computeThreatStatistics(filtered);
    res.json({
      incidents: filtered,
      totalUnfiltered: bundle.incidents.length,
      statistics: stats,
      syncLogs: bundle.syncLogs,
      lastSyncedAt: new Date(bundle.fetchedAtMs).toISOString(),
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Unable to load threat intelligence feeds.',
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
      sources: bundle.syncLogs,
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
