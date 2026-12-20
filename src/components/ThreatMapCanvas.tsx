import { useEffect, useRef } from 'react';
import {
  Map as MapLibreMap,
  NavigationControl,
  Popup,
  setWorkerUrl,
  type GeoJSONSource,
  type MapLayerMouseEvent,
} from 'maplibre-gl';
import type { FocusCountryCode, ThreatCategory, ThreatIncident } from '../types/ahmex.ts';
import { CATEGORY_COLOR_MAP } from './SeverityText.tsx';
import { WORLD_CONTINENTS_GEOJSON } from '../data/worldContinents.ts';
import { FOCUS_COUNTRIES_GEOJSON } from '../data/worldFocusCountries.ts';
import { FOCUS_COUNTRIES, LOCATION_CATEGORY_META } from '../utils/regionalIntel.ts';

// Point MapLibre to static worker script served from /public so Vite pre-bundling never breaks worker resolution
setWorkerUrl('/maplibre-gl-worker.js');

interface ThreatMapCanvasProps {
  incidents: ThreatIncident[];
  selectedId: string | null;
  onSelectIncident: (incident: ThreatIncident) => void;
  enabledCategories: ThreatCategory[];
  onToggleCategory: (category: ThreatCategory) => void;
  focusCountry?: FocusCountryCode | 'GLOBAL';
  resetViewSignal?: number;
  heightClass?: string;
}

const ALL_CATEGORIES: ThreatCategory[] = [
  'Ransomware',
  'Phishing',
  'DDoS',
  'Malware',
  'Data Breach',
  'Vulnerability Exploitation',
  'Other Incidents',
];

function buildGraticuleGeoJson() {
  const features: Array<{
    type: 'Feature';
    properties: Record<string, unknown>;
    geometry: { type: 'LineString'; coordinates: Array<[number, number]> };
  }> = [];
  for (let lat = -60; lat <= 60; lat += 30) {
    features.push({
      type: 'Feature',
      properties: {},
      geometry: {
        type: 'LineString',
        coordinates: [
          [-180, lat],
          [0, lat],
          [180, lat],
        ],
      },
    });
  }
  for (let lng = -150; lng <= 150; lng += 30) {
    features.push({
      type: 'Feature',
      properties: {},
      geometry: {
        type: 'LineString',
        coordinates: [
          [lng, -80],
          [lng, 0],
          [lng, 80],
        ],
      },
    });
  }
  return { type: 'FeatureCollection' as const, features };
}

function hasValidCoords(item: ThreatIncident): boolean {
  return (
    typeof item.latitude === 'number' &&
    typeof item.longitude === 'number' &&
    Number.isFinite(item.latitude) &&
    Number.isFinite(item.longitude) &&
    Math.abs(item.latitude) <= 90 &&
    Math.abs(item.longitude) <= 180
  );
}

function buildIncidentGeoJson(incidents: ThreatIncident[]) {
  return {
    type: 'FeatureCollection' as const,
    features: incidents.filter(hasValidCoords).map((item) => ({
      type: 'Feature' as const,
      properties: {
        id: item.id,
        title: item.title,
        category: item.category,
        severity: item.severity,
        color: CATEGORY_COLOR_MAP[item.category]?.hex ?? '#3B82F6',
        strokeColor: LOCATION_CATEGORY_META[item.locationCategory ?? 'unknown']?.colorHex ?? '#94A3B8',
        locationLabel: LOCATION_CATEGORY_META[item.locationCategory ?? 'unknown']?.shortLabel ?? 'Unknown',
        country: item.country,
        recordType: item.recordType,
      },
      geometry: {
        type: 'Point' as const,
        coordinates: [item.longitude, item.latitude] as [number, number],
      },
    })),
  };
}

function buildConnectionGeoJson(incidents: ThreatIncident[]) {
  return {
    type: 'FeatureCollection' as const,
    features: incidents
      .filter(
        (item) =>
          hasValidCoords(item) &&
          item.recordType === 'Confirmed Source-Target' &&
          typeof item.sourceLat === 'number' &&
          typeof item.sourceLng === 'number' &&
          Number.isFinite(item.sourceLat) &&
          Number.isFinite(item.sourceLng) &&
          Math.abs(item.sourceLat) <= 90 &&
          Math.abs(item.sourceLng) <= 180,
      )
      .map((item) => ({
        type: 'Feature' as const,
        properties: {
          id: item.id,
          category: item.category,
          color: CATEGORY_COLOR_MAP[item.category]?.hex ?? '#3B82F6',
          meaning: item.connectionMeaning ?? 'Documented relationship',
        },
        geometry: {
          type: 'LineString' as const,
          coordinates: [
            [item.sourceLng!, item.sourceLat!] as [number, number],
            [item.longitude, item.latitude] as [number, number],
          ],
        },
      })),
  };
}

export function ThreatMapCanvas({
  incidents,
  selectedId,
  onSelectIncident,
  enabledCategories,
  onToggleCategory,
  focusCountry,
  resetViewSignal,
  heightClass,
}: ThreatMapCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<MapLibreMap | null>(null);
  const onSelectRef = useRef(onSelectIncident);
  const incidentsRef = useRef(incidents);

  useEffect(() => {
    onSelectRef.current = onSelectIncident;
  }, [onSelectIncident]);

  useEffect(() => {
    incidentsRef.current = incidents;
  }, [incidents]);

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = new MapLibreMap({
      container: containerRef.current,
      center: [12, 20],
      zoom: 1.45,
      minZoom: 1,
      maxZoom: 12,
      attributionControl: false,
      style: {
        version: 8,
        sources: {
          'osm-tiles': {
            type: 'raster',
            tiles: ['https://tile.openstreetmap.org/{z}/{x}/{y}.png'],
            tileSize: 256,
            attribution: 'OpenStreetMap contributors',
          },
          continents: {
            type: 'geojson',
            data: WORLD_CONTINENTS_GEOJSON,
          },
          'focus-countries': {
            type: 'geojson',
            data: FOCUS_COUNTRIES_GEOJSON,
          },
          graticule: {
            type: 'geojson',
            data: buildGraticuleGeoJson(),
          },
          connections: {
            type: 'geojson',
            data: buildConnectionGeoJson(incidents),
          },
          incidents: {
            type: 'geojson',
            data: buildIncidentGeoJson(incidents),
            cluster: true,
            clusterMaxZoom: 3,
            clusterRadius: 36,
          },
        },
        layers: [
          {
            id: 'background',
            type: 'background',
            paint: { 'background-color': '#070C17' },
          },
          {
            id: 'continents-fill',
            type: 'fill',
            source: 'continents',
            paint: {
              'fill-color': '#0F1C33',
              'fill-opacity': 0.95,
            },
          },
          {
            id: 'continents-outline',
            type: 'line',
            source: 'continents',
            paint: {
              'line-color': '#1E3A5F',
              'line-width': 1,
            },
          },
          {
            id: 'focus-countries-fill',
            type: 'fill',
            source: 'focus-countries',
            paint: {
              'fill-color': ['get', 'fillColor'],
              'fill-opacity': 0.16,
            },
          },
          {
            id: 'focus-countries-outline',
            type: 'line',
            source: 'focus-countries',
            paint: {
              'line-color': ['get', 'lineColor'],
              'line-width': 1.8,
              'line-opacity': 0.85,
            },
          },
          {
            id: 'graticule-lines',
            type: 'line',
            source: 'graticule',
            paint: {
              'line-color': 'rgba(148, 163, 184, 0.08)',
              'line-width': 1,
            },
          },
          {
            id: 'osm-dark-overlay',
            type: 'raster',
            source: 'osm-tiles',
            paint: {
              'raster-opacity': 0.28,
              'raster-brightness-max': 0.35,
              'raster-saturation': -0.85,
              'raster-contrast': 0.3,
              'raster-hue-rotate': 195,
            },
          },
          {
            id: 'connections-solid',
            type: 'line',
            source: 'connections',
            filter: [
              'in',
              ['get', 'category'],
              ['literal', ['Ransomware', 'Malware', 'Vulnerability Exploitation', 'Other Incidents']],
            ],
            paint: {
              'line-color': ['get', 'color'],
              'line-width': 2.2,
              'line-opacity': 0.85,
            },
          },
          {
            id: 'connections-dashed',
            type: 'line',
            source: 'connections',
            filter: ['in', ['get', 'category'], ['literal', ['Phishing', 'DDoS']]],
            paint: {
              'line-color': ['get', 'color'],
              'line-width': 2.2,
              'line-dasharray': [4, 3],
              'line-opacity': 0.88,
            },
          },
          {
            id: 'connections-dotted',
            type: 'line',
            source: 'connections',
            filter: ['==', ['get', 'category'], 'Data Breach'],
            paint: {
              'line-color': ['get', 'color'],
              'line-width': 2.2,
              'line-dasharray': [1, 2],
              'line-opacity': 0.88,
            },
          },
          {
            id: 'clusters',
            type: 'circle',
            source: 'incidents',
            filter: ['has', 'point_count'],
            paint: {
              'circle-color': '#1D4ED8',
              'circle-stroke-color': '#22D3EE',
              'circle-stroke-width': 2,
              'circle-opacity': 0.9,
              'circle-radius': ['step', ['get', 'point_count'], 13, 5, 17, 12, 21],
            },
          },
          {
            id: 'unclustered-point',
            type: 'circle',
            source: 'incidents',
            filter: ['!', ['has', 'point_count']],
            paint: {
              'circle-color': ['get', 'color'],
              'circle-radius': 7,
              'circle-stroke-width': 2.2,
              'circle-stroke-color': ['get', 'strokeColor'],
            },
          },
        ],
      },
    });

    map.addControl(new NavigationControl({ showCompass: false }), 'top-right');

    map.on('error', () => {
      // Vector continents & graticule remain crisp if raster tiles fail
    });

    map.on('click', 'clusters', async (e: MapLayerMouseEvent) => {
      const features = map.queryRenderedFeatures(e.point, { layers: ['clusters'] });
      const clusterId = features[0]?.properties?.cluster_id as number | undefined;
      if (clusterId === undefined) return;
      const source = map.getSource('incidents') as GeoJSONSource | undefined;
      if (!source) return;
      try {
        const zoom = await source.getClusterExpansionZoom(clusterId);
        const geom = features[0].geometry as { type: 'Point'; coordinates: [number, number] };
        map.easeTo({ center: geom.coordinates, zoom });
      } catch {
        // ignore
      }
    });

    map.on('click', 'unclustered-point', (e: MapLayerMouseEvent) => {
      const feature = e.features?.[0];
      const id = feature?.properties?.id as string | undefined;
      if (!id) return;
      const found = incidentsRef.current.find((item) => item.id === id);
      if (found) {
        onSelectRef.current(found);
      }
    });

    const hoverPopup = new Popup({
      closeButton: false,
      closeOnClick: false,
      offset: 12,
      maxWidth: '280px',
    });

    map.on('mouseenter', 'unclustered-point', (e: MapLayerMouseEvent) => {
      map.getCanvas().style.cursor = 'pointer';
      const feature = e.features?.[0];
      if (!feature) return;
      const props = feature.properties ?? {};
      const geom = feature.geometry as { type: 'Point'; coordinates: [number, number] };

      const wrap = document.createElement('div');
      wrap.className = 'rounded bg-[#0D1525] border border-slate-700 px-2.5 py-2 text-[11px] text-[#F8FAFC] shadow-lg space-y-1';
      const titleEl = document.createElement('div');
      titleEl.className = 'font-semibold leading-snug';
      titleEl.textContent = String(props.title ?? 'Threat record');
      const metaEl = document.createElement('div');
      metaEl.className = 'text-[#94A3B8]';
      metaEl.textContent = `${String(props.category ?? '')} · ${String(props.severity ?? '')} · ${String(props.country ?? '')}`;
      const locEl = document.createElement('div');
      locEl.className = 'text-[10px] text-[#22D3EE]';
      locEl.textContent = `Location type: ${String(props.locationLabel ?? 'Unknown')}`;
      wrap.appendChild(titleEl);
      wrap.appendChild(metaEl);
      wrap.appendChild(locEl);

      hoverPopup.setLngLat(geom.coordinates).setDOMContent(wrap).addTo(map);
    });
    map.on('mouseleave', 'unclustered-point', () => {
      map.getCanvas().style.cursor = '';
      hoverPopup.remove();
    });
    map.on('mouseenter', 'clusters', () => {
      map.getCanvas().style.cursor = 'pointer';
    });
    map.on('mouseleave', 'clusters', () => {
      map.getCanvas().style.cursor = '';
    });

    mapRef.current = map;

    return () => {
      hoverPopup.remove();
      map.remove();
      mapRef.current = null;
    };
  }, []);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;

    const updateSources = () => {
      const incSource = map.getSource('incidents') as GeoJSONSource | undefined;
      const connSource = map.getSource('connections') as GeoJSONSource | undefined;
      if (incSource) incSource.setData(buildIncidentGeoJson(incidents));
      if (connSource) connSource.setData(buildConnectionGeoJson(incidents));
    };

    if (map.isStyleLoaded()) {
      updateSources();
    } else {
      map.once('load', updateSources);
    }
  }, [incidents]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || !selectedId) return;
    const target = incidents.find((i) => i.id === selectedId);
    if (!target || !hasValidCoords(target)) return;
    map.easeTo({
      center: [target.longitude, target.latitude],
      zoom: Math.max(map.getZoom(), 3.2),
      duration: 600,
    });
  }, [selectedId, incidents]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || !focusCountry) return;
    if (focusCountry === 'GLOBAL') {
      map.flyTo({ center: [12, 20], zoom: 1.45, duration: 550 });
      return;
    }
    const target = FOCUS_COUNTRIES[focusCountry];
    if (target) {
      map.flyTo({ center: target.center, zoom: target.zoom, duration: 600 });
    }
  }, [focusCountry]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || !resetViewSignal) return;
    map.flyTo({ center: [12, 20], zoom: 1.45, duration: 500 });
  }, [resetViewSignal]);

  const validPlottedCount = incidents.filter(hasValidCoords).length;
  const unplottedCount = incidents.length - validPlottedCount;

  return (
    <div
      className={`relative w-full ${heightClass ?? 'h-[420px] lg:h-[520px]'} rounded-xl border border-slate-800 bg-[#080D18] overflow-hidden`}
    >
      <div
        ref={containerRef}
        data-testid="threatmap-canvas"
        aria-label="Interactive Global Cyber Threat Map"
        className="w-full h-full"
      />

      <div className="absolute bottom-3 left-3 right-3 sm:right-auto sm:max-w-lg rounded-lg border border-slate-800/90 bg-[#0D1525]/95 backdrop-blur px-3 py-2.5 text-xs space-y-2">
        <div className="flex items-center justify-between gap-2">
          <span className="font-medium text-[#F8FAFC]">Threat Categories & Legend</span>
          <span className="text-[11px] text-[#94A3B8] tabular-nums">
            {validPlottedCount} plotted
            {unplottedCount > 0 ? ` (${unplottedCount} without coords)` : ''}
          </span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {ALL_CATEGORIES.map((cat) => {
            const active = enabledCategories.length === 0 || enabledCategories.includes(cat);
            const meta = CATEGORY_COLOR_MAP[cat];
            return (
              <button
                key={cat}
                type="button"
                onClick={() => onToggleCategory(cat)}
                className={`inline-flex items-center gap-1.5 px-2 py-1 rounded border text-[11px] transition-colors whitespace-nowrap ${
                  active
                    ? 'border-slate-700 bg-[#111C2E] text-[#F8FAFC]'
                    : 'border-slate-800/60 bg-transparent text-slate-500 opacity-60'
                }`}
                title={`${cat} (${meta.lineStyle})`}
              >
                <span
                  className="w-2.5 h-2.5 rounded-xs shrink-0"
                  style={{ backgroundColor: meta.hex }}
                  aria-hidden="true"
                />
                <span>{cat}</span>
              </button>
            );
          })}
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1.5 border-t border-slate-800/80 text-[10px] text-[#94A3B8]">
          <span className="text-[#F8FAFC] font-medium">Ring:</span>
          {(['confirmed_incident_location', 'target_country', 'indicator_infrastructure_location', 'unknown'] as const).map(
            (key) => (
              <span key={key} className="inline-flex items-center gap-1 whitespace-nowrap">
                <span
                  className="w-2 h-2 rounded-full border-2 bg-transparent shrink-0"
                  style={{ borderColor: LOCATION_CATEGORY_META[key].colorHex }}
                  aria-hidden="true"
                />
                {LOCATION_CATEGORY_META[key].shortLabel}
              </span>
            ),
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[10px] text-[#94A3B8]">
          <span className="text-[#F8FAFC] font-medium">Highlighted:</span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2.5 h-2 rounded-xs bg-[#22C55E]/40 border border-[#4ADE80]" /> Pakistan
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2.5 h-2 rounded-xs bg-[#3B82F6]/40 border border-[#60A5FA]" /> India
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2.5 h-2 rounded-xs bg-[#22D3EE]/40 border border-[#67E8F9]" /> Israel
          </span>
        </div>
      </div>
    </div>
  );
}
