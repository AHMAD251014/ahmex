// Simplified Natural-Earth-derived world continent polygons for offline-resilient dark vector basemap
export const WORLD_CONTINENTS_GEOJSON = {
  type: 'FeatureCollection' as const,
  features: [
    {
      type: 'Feature' as const,
      properties: { name: 'North America' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [-168, 65], [-160, 71], [-135, 70], [-125, 72], [-95, 74], [-78, 72], [-62, 66],
          [-55, 52], [-66, 44], [-75, 35], [-81, 25], [-90, 29], [-97, 26], [-96, 19],
          [-87, 21], [-83, 10], [-78, 8], [-85, 11], [-93, 15], [-105, 20], [-112, 28],
          [-117, 32], [-124, 42], [-130, 54], [-152, 60], [-168, 65],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'Greenland' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [-52, 60], [-42, 60], [-22, 70], [-18, 81], [-45, 83], [-68, 77], [-54, 68], [-52, 60],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'South America' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [-78, 9], [-72, 12], [-61, 10], [-50, 1], [-35, -6], [-39, -15], [-42, -23],
          [-53, -33], [-62, -41], [-68, -54], [-74, -52], [-73, -40], [-71, -18], [-81, -5], [-78, 9],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'Europe' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [-9, 36], [-9, 43], [-2, 44], [-5, 48], [2, 51], [8, 54], [6, 61], [18, 69],
          [32, 70], [44, 67], [58, 68], [58, 52], [44, 44], [30, 41], [23, 37], [16, 38],
          [12, 44], [5, 43], [0, 39], [-9, 36],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'UK_Ireland' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [-6, 50], [1.5, 51], [-1, 58], [-6, 57], [-10, 53], [-6, 50],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'Africa' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [-17, 15], [-13, 28], [-6, 36], [10, 37], [25, 32], [33, 31], [43, 12],
          [51, 12], [41, -2], [40, -15], [33, -26], [20, -35], [15, -26], [12, -12],
          [9, 4], [2, 6], [-8, 5], [-17, 15],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'Asia' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [28, 41], [44, 44], [58, 52], [58, 68], [85, 73], [125, 72], [170, 66],
          [162, 54], [142, 52], [132, 42], [122, 38], [121, 24], [109, 20], [104, 2],
          [98, 16], [89, 22], [78, 8], [68, 23], [56, 26], [48, 30], [35, 31], [28, 41],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'Japan' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [130, 32], [136, 34], [141, 38], [145, 44], [140, 42], [135, 36], [130, 32],
        ]],
      },
    },
    {
      type: 'Feature' as const,
      properties: { name: 'Australia' },
      geometry: {
        type: 'Polygon' as const,
        coordinates: [[
          [114, -22], [129, -14], [142, -11], [153, -26], [149, -37], [137, -35], [122, -34], [114, -22],
        ]],
      },
    },
  ],
};
