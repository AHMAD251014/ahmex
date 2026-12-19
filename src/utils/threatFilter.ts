import type { ThreatFilterState, ThreatIncident, ThreatSeverity, ThreatStatistics } from '../types/ahmex.ts';

const SEVERITY_RANK: Record<ThreatSeverity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Unknown: 1,
};

export function getPeriodCutoffMs(
  timePeriod: ThreatFilterState['timePeriod'],
  nowMs: number = Date.now(),
  customStart?: string,
  customEnd?: string,
): { startMs: number; endMs: number } {
  const dayMs = 24 * 60 * 60 * 1000;
  if (timePeriod === 'custom') {
    const startMs = customStart ? Date.parse(customStart) : 0;
    const endMs = customEnd ? Date.parse(customEnd) + dayMs - 1 : nowMs;
    return {
      startMs: Number.isNaN(startMs) ? 0 : startMs,
      endMs: Number.isNaN(endMs) ? nowMs : endMs,
    };
  }
  const daysMap: Record<string, number> = {
    '24h': 1,
    '7d': 7,
    '30d': 30,
    '90d': 90,
  };
  if (timePeriod === 'all') {
    return { startMs: 0, endMs: nowMs + dayMs };
  }
  const days = daysMap[timePeriod] ?? 30;
  return { startMs: nowMs - days * dayMs, endMs: nowMs + dayMs };
}

export function filterThreatIncidents(
  incidents: ThreatIncident[],
  filters: ThreatFilterState,
  nowMs: number = Date.now(),
): ThreatIncident[] {
  const query = filters.search.trim().toLowerCase();
  const { startMs, endMs } = getPeriodCutoffMs(
    filters.timePeriod,
    nowMs,
    filters.customStart,
    filters.customEnd,
  );

  const filtered = incidents.filter((item) => {
    if (filters.categories.length > 0 && !filters.categories.includes(item.category)) {
      return false;
    }
    if (filters.severities.length > 0 && !filters.severities.includes(item.severity)) {
      return false;
    }
    if (filters.regions.length > 0 && !filters.regions.includes(item.region)) {
      return false;
    }
    if (filters.countries && filters.countries.length > 0) {
      const normalized = filters.countries.map((c) => c.trim().toUpperCase());
      const matchesCountry =
        (item.countryCode && normalized.includes(item.countryCode.toUpperCase())) ||
        (item.focusCountries && item.focusCountries.some((fc) => normalized.includes(fc.toUpperCase()))) ||
        normalized.some((c) => item.country.toUpperCase().includes(c));
      if (!matchesCountry) {
        return false;
      }
    }
    if (filters.locationCategories && filters.locationCategories.length > 0) {
      const locCat = item.locationCategory ?? 'unknown';
      if (!filters.locationCategories.includes(locCat)) {
        return false;
      }
    }
    if (filters.sources.length > 0 && !filters.sources.includes(item.sourceName)) {
      return false;
    }
    if (filters.statuses.length > 0 && !filters.statuses.includes(item.verificationStatus)) {
      return false;
    }

    const publishedMs = Date.parse(item.sourcePublishedAt);
    if (!Number.isNaN(publishedMs)) {
      if (publishedMs < startMs || publishedMs > endMs) {
        return false;
      }
    }

    if (query) {
      const haystack = [
        item.title,
        item.description,
        item.country,
        item.countryCode ?? '',
        (item.focusCountries ?? []).join(' '),
        item.region,
        item.category,
        item.sourceName,
        item.affectedSector ?? '',
        item.indicatorValue ?? '',
        item.threatActor ?? '',
        item.campaign ?? '',
        (item.mitreTechniques ?? []).map((t) => `${t.id} ${t.name}`).join(' '),
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }

    return true;
  });

  return [...filtered].sort((a, b) => {
    if (filters.sortBy === 'severity') {
      const diff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (diff !== 0) return diff;
    } else if (filters.sortBy === 'category') {
      const catCmp = a.category.localeCompare(b.category);
      if (catCmp !== 0) return catCmp;
    }
    return Date.parse(b.sourcePublishedAt) - Date.parse(a.sourcePublishedAt);
  });
}

export function computeThreatStatistics(
  incidents: ThreatIncident[],
  nowMs: number = Date.now(),
): ThreatStatistics {
  const categoryCounts = new Map<string, number>();
  const severityCounts = new Map<string, number>();
  const regionCounts = new Map<string, number>();
  const dateBuckets = new Map<string, { count: number; critical: number }>();

  let criticalCount = 0;
  let recentlyUpdatedCount = 0;
  const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;

  for (const item of incidents) {
    if (item.severity === 'Critical') criticalCount++;
    const updatedMs = Date.parse(item.lastUpdatedAt);
    if (!Number.isNaN(updatedMs) && nowMs - updatedMs <= sevenDaysMs) {
      recentlyUpdatedCount++;
    }

    categoryCounts.set(item.category, (categoryCounts.get(item.category) ?? 0) + 1);
    severityCounts.set(item.severity, (severityCounts.get(item.severity) ?? 0) + 1);
    regionCounts.set(item.region, (regionCounts.get(item.region) ?? 0) + 1);

    const dateKey = item.sourcePublishedAt.slice(0, 10);
    const current = dateBuckets.get(dateKey) ?? { count: 0, critical: 0 };
    current.count += 1;
    if (item.severity === 'Critical' || item.severity === 'High') {
      current.critical += 1;
    }
    dateBuckets.set(dateKey, current);
  }

  const byCategory = Array.from(categoryCounts.entries())
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count);

  const bySeverity = Array.from(severityCounts.entries())
    .map(([severity, count]) => ({ severity, count }))
    .sort((a, b) => (SEVERITY_RANK[b.severity as ThreatSeverity] ?? 0) - (SEVERITY_RANK[a.severity as ThreatSeverity] ?? 0));

  const byRegion = Array.from(regionCounts.entries())
    .map(([region, count]) => ({ region, count }))
    .sort((a, b) => b.count - a.count);

  const trendSeries = Array.from(dateBuckets.entries())
    .sort(([d1], [d2]) => d1.localeCompare(d2))
    .map(([date, vals]) => ({ date, count: vals.count, critical: vals.critical }));

  return {
    totalInPeriod: incidents.length,
    criticalCount,
    mostReportedCategory: byCategory[0]?.category ?? 'None in selection',
    mostAffectedRegion: byRegion[0]?.region ?? 'None in selection',
    recentlyUpdatedCount,
    scopeNote:
      'Statistics reflect only records ingested from configured AHMEX intelligence feeds within the active filter scope, not total global cyber activity.',
    trendSeries,
    byCategory,
    bySeverity,
    byRegion,
  };
}
