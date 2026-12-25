import { type ReactNode, useId } from 'react';
import { useTranslation } from 'react-i18next';

import { niceMax, runs } from '@/components/charts/scale';

/*
 * A line or stacked-area chart over evenly spaced points, under the same
 * rules as bars.tsx: SVG sized by attributes, colored by Tailwind classes, no inline
 * styles (strict CSP), decorative (aria-hidden) with the numbers in a table. Points
 * without data are gaps; reconstructed points are drawn dashed (lines) or faded
 * (areas), and the legend says what that means.
 */

export interface Series {
  key: string;
  label: string;
  /** One value per point; null is a gap. */
  values: readonly (number | null)[];
  /** Stroke class for lines (e.g. "stroke-red-700"), fill class for areas. */
  className: string;
  /** Fill class of the legend swatch. */
  swatchClass: string;
}

// The drawing area in viewBox units; the SVG stretches it to the container.
const W = 1000;
const H = 100;

export function SeriesChart({
  title,
  labels,
  series,
  reconstructed,
  stacked = false,
  height = 160,
  formatValue = (v) => String(v),
  extraLegend,
}: {
  title: string;
  /** One label per point (e.g. a date), for the axis and the table. */
  labels: readonly string[];
  series: readonly Series[];
  /** Points that are approximate (drawn dashed or faded). */
  reconstructed: readonly boolean[];
  stacked?: boolean;
  height?: number;
  formatValue?: (v: number) => string;
  extraLegend?: ReactNode;
}) {
  const { t } = useTranslation();
  const titleId = useId();
  const n = labels.length;
  const x = (i: number) => (n <= 1 ? W / 2 : (i / (n - 1)) * W);
  const has = (i: number) => series.some((s) => s.values[i] != null);

  // Stacked: each series sits on the sum of the ones before it.
  const lower: number[][] = [];
  const upper: number[][] = [];
  let top = 0;
  series.forEach((s, si) => {
    lower[si] = [];
    upper[si] = [];
    for (let i = 0; i < n; i++) {
      const base = stacked && si > 0 ? (upper[si - 1]?.[i] ?? 0) : 0;
      const v = s.values[i] ?? 0;
      lower[si][i] = base;
      upper[si][i] = base + v;
      top = Math.max(top, base + v);
    }
  });
  const max = niceMax(top);
  const y = (v: number) => H - (v / max) * H;
  const anyReconstructed = reconstructed.some((r, i) => r && has(i));
  const tickLabels = n > 0 ? [labels[0], labels[Math.floor((n - 1) / 2)], labels[n - 1]] : [];

  return (
    <figure aria-labelledby={titleId} className="space-y-2">
      <figcaption id={titleId} className="text-sm font-medium">
        {title}
      </figcaption>
      <div className="flex gap-2">
        <div
          className="flex w-10 flex-col justify-between text-right text-xs text-slate-500 tabular-nums dark:text-slate-400"
          aria-hidden="true"
        >
          <span>{formatValue(max)}</span>
          <span>{formatValue(0)}</span>
        </div>
        <svg
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          width="100%"
          height={height}
          className="block min-w-0 flex-1 overflow-visible"
          aria-hidden="true"
          focusable="false"
        >
          <line
            x1="0"
            x2={W}
            y1="0"
            y2="0"
            vectorEffect="non-scaling-stroke"
            className="stroke-slate-200 dark:stroke-slate-800"
          />
          <line
            x1="0"
            x2={W}
            y1={H / 2}
            y2={H / 2}
            vectorEffect="non-scaling-stroke"
            className="stroke-slate-200 dark:stroke-slate-800"
          />
          <line
            x1="0"
            x2={W}
            y1={H}
            y2={H}
            vectorEffect="non-scaling-stroke"
            className="stroke-slate-300 dark:stroke-slate-700"
          />
          {series.map((s, si) =>
            runs(n, (i) => s.values[i] != null, reconstructed).map((r) => {
              const key = `${s.key}-${r.from}`;
              if (stacked) {
                const points: string[] = [];
                for (let i = r.from; i <= r.to; i++) {
                  points.push(`${x(i)},${y(upper[si]?.[i] ?? 0)}`);
                }
                for (let i = r.to; i >= r.from; i--) {
                  points.push(`${x(i)},${y(lower[si]?.[i] ?? 0)}`);
                }
                return (
                  <polygon
                    key={key}
                    points={points.join(' ')}
                    className={s.className}
                    fillOpacity={r.faded ? 0.4 : 0.85}
                  />
                );
              }
              let d = '';
              for (let i = r.from; i <= r.to; i++) {
                d += `${i === r.from ? 'M' : 'L'}${x(i)},${y(s.values[i] ?? 0)}`;
              }
              if (r.from === r.to) {
                d += `L${x(r.from)},${y(s.values[r.from] ?? 0)}`; // a dot
              }
              return (
                <path
                  key={key}
                  d={d}
                  fill="none"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeDasharray={r.faded ? '4 4' : undefined}
                  vectorEffect="non-scaling-stroke"
                  className={s.className}
                />
              );
            }),
          )}
        </svg>
      </div>
      <div
        className="ml-12 flex justify-between text-xs text-slate-500 dark:text-slate-400"
        aria-hidden="true"
      >
        {tickLabels.map((l, i) => (
          <span key={i}>{l}</span>
        ))}
      </div>
      <ul className="ml-12 flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {series.map((s) => (
          <li key={s.key} className="flex items-center gap-1">
            <svg width="10" height="10" aria-hidden="true" focusable="false">
              <rect width="10" height="10" rx="2" className={s.swatchClass} />
            </svg>
            {s.label}
          </li>
        ))}
        {anyReconstructed && (
          <li className="text-slate-500 dark:text-slate-400">
            {stacked ? t('charts.reconstructedArea') : t('charts.reconstructedLine')}
          </li>
        )}
        {extraLegend}
      </ul>
      <details className="ml-12 text-sm">
        <summary className="cursor-pointer text-slate-600 dark:text-slate-400">
          {t('charts.showTable')}
        </summary>
        <div className="mt-2 max-h-80 overflow-auto">
          <table className="w-full border-collapse text-left text-xs">
            <caption className="sr-only">{title}</caption>
            <thead>
              <tr>
                <th scope="col" className="px-2 py-1 font-medium">
                  {t('charts.period')}
                </th>
                {series.map((s) => (
                  <th key={s.key} scope="col" className="px-2 py-1 text-right font-medium">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {labels.map((label, i) => (
                <tr key={i} className="border-t border-slate-100 dark:border-slate-900">
                  <th scope="row" className="px-2 py-1 font-normal whitespace-nowrap">
                    {label}
                    {reconstructed[i] && has(i) && ` (${t('charts.reconstructed')})`}
                  </th>
                  {series.map((s) => {
                    const v = s.values[i];
                    return (
                      <td key={s.key} className="px-2 py-1 text-right tabular-nums">
                        {v == null ? t('charts.noData') : formatValue(v)}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}
