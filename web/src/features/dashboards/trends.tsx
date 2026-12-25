import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ApiError } from '@/api/client';
import { StackedBar } from '@/components/charts/bars';
import { type Series, SeriesChart } from '@/components/charts/series';
import { ErrorAlert, Loading } from '@/components/feedback';
import { sectionClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type DashboardCounts,
  type DashboardScope,
  type TrendBucket,
  type TrendRange,
  type Trends as TrendsData,
  type TrendTTR,
  trendRanges,
  trendsQuery,
  unavailableReason,
} from '@/features/dashboards/api';
import type { FindingSeverity } from '@/features/findings/api';
import { SeverityBadge } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';

// Severities drawn as series; info and unknown stay in the tables (and totals).
const drawn = ['critical', 'high', 'medium', 'low'] as const;
const listed = ['critical', 'high', 'medium', 'low', 'unknown'] as const;

// Literal class names, so that Tailwind generates them.
const strokeOf: Record<(typeof drawn)[number], string> = {
  critical: 'stroke-red-700 dark:stroke-red-500',
  high: 'stroke-orange-500',
  medium: 'stroke-amber-400',
  low: 'stroke-sky-500',
};
const fillOf: Record<(typeof drawn)[number], string> = {
  critical: 'fill-red-700 dark:fill-red-500',
  high: 'fill-orange-500',
  medium: 'fill-amber-400',
  low: 'fill-sky-500',
};

/** The history of a scope, below its dashboard. */
export function Trends({ scope, idPrefix }: { scope: DashboardScope; idPrefix: string }) {
  const { t } = useTranslation();
  const [range, setRange] = useState<TrendRange>(trendRanges[1]);
  const trends = useQuery(trendsQuery(scope, range));
  const headingId = `${idPrefix}-trends`;

  return (
    <section aria-labelledby={headingId} className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id={headingId} className="text-lg font-medium">
          {t('trends.title')}
        </h3>
        <div role="group" aria-label={t('trends.range')} className="flex gap-1">
          {trendRanges.map((r) => (
            <button
              key={r.key}
              type="button"
              aria-pressed={r.key === range.key}
              onClick={() => {
                setRange(r);
              }}
              className={`rounded-md border px-2 py-1 text-xs ${
                r.key === range.key
                  ? 'border-brand-600 bg-brand-600 text-white'
                  : 'border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800'
              }`}
            >
              {t(`trends.ranges.${r.key}`)}
            </button>
          ))}
        </div>
      </div>
      {trends.isPending ? (
        <Loading />
      ) : trends.isError ? (
        trends.error instanceof ApiError && trends.error.status === 404 ? null : (
          <ErrorAlert>
            {unavailableReason(trends.error) === 'query_timeout'
              ? t('trends.queryTimeout')
              : t('trends.loadFailed')}
          </ErrorAlert>
        )
      ) : (
        <TrendsView data={trends.data} idPrefix={idPrefix} />
      )}
    </section>
  );
}

export function TrendsView({ data, idPrefix }: { data: TrendsData; idPrefix: string }) {
  const { t, i18n } = useTranslation();
  const formatTime = useDateFormat();
  const dayFormat = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: 'medium',
    timeZone: 'UTC',
  });
  const monthFormat = new Intl.DateTimeFormat(i18n.language, {
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  });
  const utc = (date: string) => new Date(`${date}T00:00:00Z`);
  const monthly = data.interval === 'month';
  const labels = data.points.map((p) => (monthly ? monthFormat : dayFormat).format(utc(p.from)));
  const reconstructed = data.points.map((p) => p.reconstructed);
  const value = (p: (typeof data.points)[number], v: number) => (p.days > 0 ? v : null);
  const withData = data.points.filter((p) => p.days > 0).length;

  if (withData === 0) {
    return <p className="text-sm text-slate-600 dark:text-slate-400">{t('trends.noData')}</p>;
  }

  const bySeverity = (pick: (p: (typeof data.points)[number]) => DashboardCounts): Series[] =>
    drawn.map((s) => ({
      key: s,
      label: t(`findings.severity.${s}`),
      values: data.points.map((p) => value(p, pick(p)[s])),
      className: fillOf[s],
      swatchClass: fillOf[s],
    }));

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {t(monthly ? 'trends.introMonthly' : 'trends.introDaily', {
          from: dayFormat.format(utc(data.from)),
          to: dayFormat.format(utc(data.to)),
        })}
      </p>
      <div className="grid gap-4 lg:grid-cols-2">
        <div className={sectionClass}>
          <SeriesChart
            title={t('trends.active')}
            labels={labels}
            stacked
            reconstructed={reconstructed}
            series={bySeverity((p) => p.active)}
          />
        </div>
        <div className={sectionClass}>
          <SeriesChart
            title={t('trends.overdue')}
            labels={labels}
            reconstructed={reconstructed}
            series={drawn.map((s) => ({
              key: s,
              label: t(`findings.severity.${s}`),
              values: data.points.map((p) => value(p, p.overdue[s])),
              className: strokeOf[s],
              swatchClass: fillOf[s],
            }))}
          />
        </div>
        <div className={sectionClass}>
          <SeriesChart
            title={t(monthly ? 'trends.flowMonthly' : 'trends.flowDaily')}
            labels={labels}
            reconstructed={reconstructed}
            series={[
              {
                key: 'new',
                label: t('trends.new'),
                values: data.points.map((p) => value(p, p.new.total)),
                className: 'stroke-red-600 dark:stroke-red-400',
                swatchClass: 'fill-red-600 dark:fill-red-400',
              },
              {
                key: 'mitigated',
                label: t('trends.mitigated'),
                values: data.points.map((p) => value(p, p.mitigated.total)),
                className: 'stroke-emerald-600 dark:stroke-emerald-400',
                swatchClass: 'fill-emerald-600 dark:fill-emerald-400',
              },
            ]}
          />
        </div>
        <Compliance data={data} idPrefix={idPrefix} monthFormat={monthFormat} />
        <RemediationTime
          data={data}
          idPrefix={idPrefix}
          labels={labels}
          reconstructed={reconstructed}
        />
      </div>
      {data.compliance_as_of && (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('trends.complianceAsOf')} {formatTime(data.compliance_as_of)}
        </p>
      )}
    </div>
  );
}

/** Percent of a part, rounded; null without a whole. */
function percent(part: number, whole: number): number | null {
  return whole > 0 ? Math.round((part / whole) * 100) : null;
}

function Compliance({
  data,
  idPrefix,
  monthFormat,
}: {
  data: TrendsData;
  idPrefix: string;
  monthFormat: Intl.DateTimeFormat;
}) {
  const { t } = useTranslation();
  const months = data.compliance.filter((c) => c.met.total + c.late.total + c.open.total > 0);
  const id = `${idPrefix}-compliance`;
  return (
    <section aria-labelledby={id} className={sectionClass}>
      <h4 id={id} className="text-sm font-medium">
        {t('trends.compliance.title')}
      </h4>
      <p className="text-xs text-slate-600 dark:text-slate-400">{t('trends.compliance.intro')}</p>
      {months.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('trends.compliance.none')}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th scope="col" className={thClass}>
                {t('trends.compliance.month')}
              </th>
              <td className={thClass} />
              <th scope="col" className={`${thClass} text-right`}>
                {t('trends.compliance.inTime')}
              </th>
              <th scope="col" className={`${thClass} text-right`}>
                {t('trends.compliance.counts')}
              </th>
            </tr>
          </thead>
          <tbody>
            {months.map((c) => {
              const whole = c.met.total + c.late.total + c.open.total;
              const pct = percent(c.met.total, whole);
              return (
                <tr key={c.month}>
                  <th scope="row" className={`${tdClass} font-normal whitespace-nowrap`}>
                    {monthFormat.format(new Date(`${c.month}T00:00:00Z`))}
                  </th>
                  <td className={`${tdClass} w-1/3`} aria-hidden="true">
                    <StackedBar
                      segments={[
                        {
                          key: 'met',
                          value: c.met.total,
                          barClass: 'fill-emerald-600 dark:fill-emerald-500',
                        },
                        { key: 'late', value: c.late.total, barClass: 'fill-amber-400' },
                        {
                          key: 'open',
                          value: c.open.total,
                          barClass: 'fill-red-700 dark:fill-red-500',
                        },
                      ]}
                    />
                  </td>
                  <td className={`${tdClass} text-right tabular-nums`}>
                    {pct == null ? '–' : `${pct} %`}
                  </td>
                  <td className={`${tdClass} text-right text-xs whitespace-nowrap tabular-nums`}>
                    {t('trends.compliance.breakdown', {
                      met: c.met.total,
                      late: c.late.total,
                      open: c.open.total,
                    })}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <ul className="flex flex-wrap gap-x-4 text-xs">
        {(
          [
            ['met', 'fill-emerald-600 dark:fill-emerald-500'],
            ['late', 'fill-amber-400'],
            ['open', 'fill-red-700 dark:fill-red-500'],
          ] as const
        ).map(([k, cls]) => (
          <li key={k} className="flex items-center gap-1">
            <svg width="10" height="10" aria-hidden="true" focusable="false">
              <rect width="10" height="10" rx="2" className={cls} />
            </svg>
            {t(`trends.compliance.${k}`)}
          </li>
        ))}
      </ul>
    </section>
  );
}

/** A bucket as text: "10–15 days", "under 1 day", "over 730 days". */
function useBucketText() {
  const { t } = useTranslation();
  return (buckets: readonly TrendBucket[], index: number | undefined) => {
    const b = index === undefined ? undefined : buckets[index];
    if (!b) {
      return '–';
    }
    if (b.to_days === undefined) {
      return t('trends.ttr.over', { count: b.from_days });
    }
    if (b.from_days === 0) {
      return t('trends.ttr.under', { count: b.to_days });
    }
    return t('trends.ttr.between', { from: b.from_days, to: b.to_days });
  };
}

function RemediationTime({
  data,
  idPrefix,
  labels,
  reconstructed,
}: {
  data: TrendsData;
  idPrefix: string;
  labels: readonly string[];
  reconstructed: readonly boolean[];
}) {
  const { t } = useTranslation();
  const bucketText = useBucketText();
  const id = `${idPrefix}-ttr`;
  // A median as the upper end of its bucket (the last bucket: its start).
  const days = (ttr: TrendTTR) => {
    if (ttr.median === undefined) {
      return null;
    }
    const b = data.ttr_buckets[ttr.median];
    return b ? (b.to_days ?? b.from_days) : null;
  };
  const totals = listed.map((s) => [s, data.ttr[s]] as const);
  const any = totals.some(([, v]) => v.findings > 0);
  return (
    <section aria-labelledby={id} className={`${sectionClass} lg:col-span-2`}>
      <h4 id={id} className="text-sm font-medium">
        {t('trends.ttr.title')}
      </h4>
      <p className="text-xs text-slate-600 dark:text-slate-400">{t('trends.ttr.intro')}</p>
      {!any ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('trends.ttr.none')}</p>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <table className={tableClass}>
            <thead>
              <tr>
                <th scope="col" className={thClass}>
                  {t('findings.fields.severity')}
                </th>
                <th scope="col" className={`${thClass} text-right`}>
                  {t('trends.ttr.remediated')}
                </th>
                <th scope="col" className={`${thClass} text-right`}>
                  {t('trends.ttr.median')}
                </th>
                <th scope="col" className={`${thClass} text-right`}>
                  {t('trends.ttr.p90')}
                </th>
              </tr>
            </thead>
            <tbody>
              {totals.map(([s, v]) => (
                <tr key={s}>
                  <th scope="row" className={`${tdClass} font-normal`}>
                    <SeverityBadge severity={s satisfies FindingSeverity} />
                  </th>
                  <td className={`${tdClass} text-right tabular-nums`}>{v.findings}</td>
                  <td className={`${tdClass} text-right whitespace-nowrap`}>
                    {bucketText(data.ttr_buckets, v.median)}
                  </td>
                  <td className={`${tdClass} text-right whitespace-nowrap`}>
                    {bucketText(data.ttr_buckets, v.p90)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <SeriesChart
            title={t('trends.ttr.chart')}
            labels={labels}
            reconstructed={reconstructed}
            formatValue={(v) => t('trends.ttr.days', { count: v })}
            series={drawn.map((s) => ({
              key: s,
              label: t(`findings.severity.${s}`),
              values: data.points.map((p) => (p.days > 0 ? days(p.ttr[s]) : null)),
              className: strokeOf[s],
              swatchClass: fillOf[s],
            }))}
          />
        </div>
      )}
    </section>
  );
}
