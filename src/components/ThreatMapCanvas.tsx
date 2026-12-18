import { useEffect, useRef } from 'react';
import {
  Map as MapLibreMap,
  NavigationControl,
  setWorkerUrl,
  type GeoJSONSource,
  type MapLayerMouseEvent,
} from 'maplibre-gl';
import type { ThreatCategory, ThreatIncident } from '../types/ahmex.ts';
import { CATEGORY_COLOR_MAP } from './SeverityText.tsx';
import { WORLD_CONTINENTS_GEOJSON } from '../data/worldContinents.ts';

// Point MapLibre to static worker script served from /public so Vite pre-bundling never breaks worker resolution
setWorkerUrl('/maplibre-gl-worker.js');

interface ThreatMapCanvasProps {
  incidents: ThreatIncident[];
  selectedId: string | null;
  onSelectIncident: (incident: ThreatIncident) => void;
  enabledCategories: ThreatCategory[];
  onToggleCategory: (category: ThreatCategory) => void;
  resetViewSignal?: number;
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

function buildIncidentGeoJson(incidents: ThreatIncident[]) {
  return {
    type: 'FeatureCollection' as const,
    features: incidents.map((item) => ({
      type: 'Feature' as const,
      properties: {
        id: item.id,
        title: item.title,
        category: item.category,
        severity: item.severity,
        color: CATEGORY_COLOR_MAP[item.category]?.hex ?? '#3B82F6',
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
          item.recordType === 'Confirmed Source-Target' &&
          typeof item.sourceLat === 'number' &&
          typeof item.sourceLng === 'number',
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
  resetViewSignal,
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
              'circle-stroke-width': 2,
              'circle-stroke-color': '#080D18',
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

    map.on('mouseenter', 'unclustered-point', () => {
      map.getCanvas().style.cursor = 'pointer';
    });
    map.on('mouseleave', 'unclustered-point', () => {
      map.getCanvas().style.cursor = '';
    });
    map.on('mouseenter', 'clusters', () => {
      map.getCanvas().style.cursor = 'pointer';
    });
    map.on('mouseleave', 'clusters', () => {
      map.getCanvas().style.cursor = '';
    });

    mapRef.current = map;

    return () => {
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
    if (!target) return;
    map.easeTo({
      center: [target.longitude, target.latitude],
      zoom: Math.max(map.getZoom(), 3.2),
      duration: 600,
    });
  }, [selectedId, incidents]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || !resetViewSignal) return;
    map.flyTo({ center: [12, 20], zoom: 1.45, duration: 500 });
  }, [resetViewSignal]);

  return (
    <div className="relative w-full h-[420px] lg:h-[520px] rounded-xl border border-slate-800 bg-[#080D18] overflow-hidden">
      <div
        ref={containerRef}
        data-testid="threatmap-canvas"
        aria-label="Interactive Global Cyber Threat Map"
        className="w-full h-full"
      />

      <div className="absolute bottom-3 left-3 right-3 sm:right-auto sm:max-w-md rounded-lg border border-slate-800/90 bg-[#0D1525]/95 backdrop-blur px-3 py-2.5 text-xs">
        <div className="flex items-center justify-between gap-2 mb-2">
          <span className="font-medium text-[#F8FAFC]">Threat Categories & Line Encoding</span>
          <span className="text-[11px] text-[#94A3B8] tabular-nums">{incidents.length} plotted</span>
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
      </div>
    </div>
  );
}
