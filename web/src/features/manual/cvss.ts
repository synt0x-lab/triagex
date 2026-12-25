/**
 * CVSS vectors for the calculator: the metrics the form offers and the
 * conversion between metric values and vector strings. Scores are always computed
 * by the server (POST /cvss/score), never here.
 */

export type CVSSVersion = '3.1' | '4.0';

export interface Metric {
  /** The abbreviation in the vector, e.g. AV. */
  key: string;
  /** The values in the order shown; the first one is the default. */
  values: readonly string[];
  /** Optional metrics have X (not defined), which the vector omits. */
  optional?: boolean;
}

export interface MetricGroup {
  /** The group's name for i18n: base, threat, supplemental. */
  name: 'base' | 'threat' | 'supplemental';
  metrics: readonly Metric[];
}

const impact = ['H', 'L', 'N'] as const;

export const cvssMetrics: Record<CVSSVersion, readonly MetricGroup[]> = {
  '3.1': [
    {
      name: 'base',
      metrics: [
        { key: 'AV', values: ['N', 'A', 'L', 'P'] },
        { key: 'AC', values: ['L', 'H'] },
        { key: 'PR', values: ['N', 'L', 'H'] },
        { key: 'UI', values: ['N', 'R'] },
        { key: 'S', values: ['U', 'C'] },
        { key: 'C', values: impact },
        { key: 'I', values: impact },
        { key: 'A', values: impact },
      ],
    },
  ],
  '4.0': [
    {
      name: 'base',
      metrics: [
        { key: 'AV', values: ['N', 'A', 'L', 'P'] },
        { key: 'AC', values: ['L', 'H'] },
        { key: 'AT', values: ['N', 'P'] },
        { key: 'PR', values: ['N', 'L', 'H'] },
        { key: 'UI', values: ['N', 'P', 'A'] },
        { key: 'VC', values: impact },
        { key: 'VI', values: impact },
        { key: 'VA', values: impact },
        { key: 'SC', values: impact },
        { key: 'SI', values: impact },
        { key: 'SA', values: impact },
      ],
    },
    { name: 'threat', metrics: [{ key: 'E', values: ['X', 'A', 'P', 'U'], optional: true }] },
    {
      name: 'supplemental',
      metrics: [
        { key: 'S', values: ['X', 'N', 'P'], optional: true },
        { key: 'AU', values: ['X', 'N', 'Y'], optional: true },
        { key: 'R', values: ['X', 'A', 'U', 'I'], optional: true },
        { key: 'V', values: ['X', 'D', 'C'], optional: true },
        { key: 'RE', values: ['X', 'L', 'M', 'H'], optional: true },
        { key: 'U', values: ['X', 'Clear', 'Green', 'Amber', 'Red'], optional: true },
      ],
    },
  ],
};

export type MetricValues = Record<string, string>;

const allMetrics = (version: CVSSVersion) => cvssMetrics[version].flatMap((g) => g.metrics);

/** The values of a new vector: the first value of every metric. */
export function defaultValues(version: CVSSVersion): MetricValues {
  return Object.fromEntries(allMetrics(version).map((m) => [m.key, m.values[0] ?? '']));
}

/** Formats metric values as a vector; optional metrics that are X are left out. */
export function formatVector(version: CVSSVersion, values: MetricValues): string {
  const parts = allMetrics(version)
    .filter((m) => !(m.optional && (values[m.key] ?? 'X') === 'X'))
    .map((m) => `${m.key}:${values[m.key] ?? m.values[0] ?? ''}`);
  return [`CVSS:${version}`, ...parts].join('/');
}

/**
 * Parses a vector the calculator can show: its version and metric values, or
 * undefined when the vector is not one (unknown metrics, missing base metrics, a
 * metric twice, CVSS 3.0, which the server scores but the calculator does not
 * edit). The server validates every vector anyway.
 */
export function parseVector(
  vector: string,
): { version: CVSSVersion; values: MetricValues } | undefined {
  const [prefix, ...parts] = vector.trim().split('/');
  const version = prefix === 'CVSS:3.1' ? '3.1' : prefix === 'CVSS:4.0' ? '4.0' : undefined;
  if (!version) {
    return undefined;
  }
  const metrics = new Map(allMetrics(version).map((m) => [m.key, m]));
  const values = defaultValues(version);
  const seen = new Set<string>();
  for (const part of parts) {
    const [key = '', value = ''] = part.split(':');
    const metric = metrics.get(key);
    if (!metric || seen.has(key) || !metric.values.includes(value)) {
      return undefined;
    }
    seen.add(key);
    values[key] = value;
  }
  if (allMetrics(version).some((m) => !m.optional && !seen.has(m.key))) {
    return undefined;
  }
  return { version, values };
}
