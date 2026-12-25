import type { ReactNode } from 'react';

/*
 * Own chart components: plain SVG sized by
 * attributes and colored by Tailwind classes, so that the strict CSP (no inline
 * styles) holds, without a chart library. The numbers are always text next to the
 * bars; the SVG is decoration (aria-hidden) and never the only carrier of a value.
 */

export interface BarRow {
  key: string;
  /** The row header: a name, often a link. */
  label: ReactNode;
  value: number;
  /** What the value cell shows instead of the bare number, e.g. a link. */
  display?: ReactNode;
  /** Fill class of the bar, e.g. "fill-red-700". */
  barClass: string;
}

/** Percentage of max as an SVG length; at least a sliver for non-zero values. */
function percent(value: number, max: number): string {
  if (max <= 0 || value <= 0) {
    return '0%';
  }
  return `${Math.max(1, Math.round((value / max) * 1000) / 10)}%`;
}

/**
 * A horizontal bar chart as a table: one row per entry with its header, a bar
 * proportional to the largest value (or max) and the number. Screen readers read
 * it as the table it is.
 */
export function BarTable({
  caption,
  rows,
  max,
  valueHeader,
}: {
  /** Names the table for assistive technology (visually hidden). */
  caption: string;
  rows: readonly BarRow[];
  max?: number;
  /** Header of the value column (visually hidden). */
  valueHeader: string;
}) {
  const top = max ?? Math.max(0, ...rows.map((r) => r.value));
  return (
    <table className="w-full border-collapse text-sm">
      <caption className="sr-only">{caption}</caption>
      <thead className="sr-only">
        <tr>
          <th scope="col">{caption}</th>
          <td />
          <th scope="col">{valueHeader}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.key}>
            <th scope="row" className="w-1/3 py-1 pr-3 text-left font-normal break-words">
              {r.label}
            </th>
            <td className="py-1" aria-hidden="true">
              <svg width="100%" height="10" className="block" focusable="false">
                <rect
                  width="100%"
                  height="10"
                  rx="2"
                  className="fill-slate-100 dark:fill-slate-800"
                />
                <rect width={percent(r.value, top)} height="10" rx="2" className={r.barClass} />
              </svg>
            </td>
            <td className="w-16 py-1 pl-3 text-right tabular-nums">{r.display ?? r.value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export interface Segment {
  key: string;
  value: number;
  /** Fill class of the segment. */
  barClass: string;
}

/**
 * One bar split into segments by share of the total (e.g. findings by severity).
 * Decorative: the caller shows the numbers as text (a legend or a table).
 */
export function StackedBar({ segments }: { segments: readonly Segment[] }) {
  const total = segments.reduce((sum, s) => sum + Math.max(0, s.value), 0);
  if (total === 0) {
    return null;
  }
  // Start of each segment: the share of the segments before it.
  const shares = segments.map((s) => (Math.max(0, s.value) / total) * 100);
  const starts = shares.map((_, i) => shares.slice(0, i).reduce((sum, w) => sum + w, 0));
  return (
    <svg width="100%" height="14" className="block" aria-hidden="true" focusable="false">
      {segments.map((s, i) =>
        s.value > 0 ? (
          <rect
            key={s.key}
            x={`${starts[i] ?? 0}%`}
            width={`${shares[i] ?? 0}%`}
            height="14"
            className={s.barClass}
          />
        ) : null,
      )}
    </svg>
  );
}
