import type { Scan, ScanFormat } from '@/features/scans/api';

/** The tool that produced the report, or the format until the report is processed. */
export function scanTool(scan: Scan): string {
  if (!scan.tool) {
    return scan.format.toUpperCase();
  }
  return scan.tool.version ? `${scan.tool.name} ${scan.tool.version}` : scan.tool.name;
}

/** Formats a size in bytes with a binary unit (1024 bytes are 1 kB). */
export function formatBytes(bytes: number, locale: string): string {
  const units = ['byte', 'kilobyte', 'megabyte', 'gigabyte', 'terabyte', 'petabyte'] as const;
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return new Intl.NumberFormat(locale, {
    style: 'unit',
    unit: units[unit],
    unitDisplay: 'short',
    maximumFractionDigits: unit === 0 ? 0 : 1,
  }).format(value);
}

/**
 * Guesses the format from a file name: SARIF and Nessus files say so by their
 * extension, SBOMs by theirs (.cdx.json, .spdx.json); Trivy, ZAP and
 * Burp reports often by their name.
 */
export function guessFormat(name: string): ScanFormat | undefined {
  const lower = name.toLowerCase().replace(/\.gz$/, '');
  if (lower.endsWith('.sarif') || lower.endsWith('.sarif.json')) {
    return 'sarif';
  }
  if (lower.endsWith('.nessus')) {
    return 'nessus';
  }
  // cdxgen writes bom.json; Syft and Trivy users often name SBOMs *.cdx.json.
  if (
    lower.endsWith('.cdx.json') ||
    /(^|[/._-])bom\.json$/.test(lower) ||
    lower.includes('cyclonedx')
  ) {
    return 'cyclonedx';
  }
  if (lower.endsWith('.spdx.json')) {
    return 'spdx';
  }
  const xml = lower.endsWith('.xml');
  const json = lower.endsWith('.json');
  if (lower.includes('zap') && (xml || json)) {
    return xml ? 'zap-xml' : 'zap-json';
  }
  if (lower.includes('burp') && xml) {
    return 'burp-xml';
  }
  if (lower.includes('trivy')) {
    return 'trivy';
  }
  return undefined;
}
