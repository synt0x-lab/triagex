import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import { ApiError } from '@/api/client';
import { BarTable, StackedBar } from '@/components/charts/bars';
import { ErrorAlert, Loading } from '@/components/feedback';
import { linkClass, sectionClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type Dashboard as DashboardData,
  type DashboardCounts,
  type DashboardRanked,
  type DashboardScope,
  dashboardQuery,
  oldestOverdueQuery,
  scopeTag,
  unavailableReason,
} from '@/features/dashboards/api';
import {
  type FindingSeverity,
  type Priority,
  findingSeverities,
  priorities,
  triageStates,
} from '@/features/findings/api';
import { SeverityBadge } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';
import type { FindingsSearch } from '@/features/findings/search';

// Bar colors per severity; the severity is always written next to them.
const severityFill: Record<FindingSeverity, string> = {
  critical: 'fill-red-700 dark:fill-red-500',
  high: 'fill-orange-500',
  medium: 'fill-amber-400',
  low: 'fill-sky-500',
  info: 'fill-slate-400',
  unknown: 'fill-slate-300 dark:fill-slate-600',
};

/** The colors of the priority bands of the risk score. */
const priorityFill: Record<Priority, string> = {
  p1: 'fill-red-700 dark:fill-red-500',
  p2: 'fill-orange-500',
  p3: 'fill-amber-400',
  p4: 'fill-slate-400',
};

/** The severities a top list shows as columns (the ranking order). */
const rankedSeverities = ['critical', 'high', 'medium', 'low'] as const;

/** The findings-list search of a dashboard number within the dashboard's scope. */
function scoped(scope: DashboardScope, patch: FindingsSearch): FindingsSearch {
  // Dashboards count the products with the tag: links filter the same.
  switch (scope.kind) {
    case 'global':
      return scope.tag ? { productTag: scope.tag, ...patch } : patch;
    case 'team':
      return { team: scope.teamId, ...(scope.tag ? { productTag: scope.tag } : {}), ...patch };
    case 'product':
      return { product: scope.productId, ...patch };
  }
}

/** The UTC day (YYYY-MM-DD) of a window start. */
const dayOf = (time: string) => time.slice(0, 10);

/** A number linking to the findings it counts; zero is plain text. */
function Count({
  value,
  search,
  label,
}: {
  value: number;
  search: FindingsSearch;
  /** Accessible name when the number alone is ambiguous. */
  label?: string | undefined;
}) {
  if (value === 0) {
    return <span className="text-slate-500 tabular-nums dark:text-slate-400">0</span>;
  }
  return (
    <Link to="/findings" search={search} className={`${linkClass} tabular-nums`} aria-label={label}>
      {value}
    </Link>
  );
}

function Tile({
  label,
  value,
  search,
  tone,
  hint,
}: {
  label: string;
  value: number;
  search: FindingsSearch;
  tone?: 'alert' | 'warn' | undefined;
  hint?: ReactNode;
}) {
  const toneClass =
    value > 0 && tone === 'alert'
      ? 'text-red-700 dark:text-red-400'
      : value > 0 && tone === 'warn'
        ? 'text-amber-700 dark:text-amber-400'
        : '';
  return (
    <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
      <dt className="text-sm text-slate-600 dark:text-slate-400">{label}</dt>
      <dd className={`text-2xl font-semibold ${toneClass}`}>
        <Count value={value} search={search} label={`${label}: ${value}`} />
      </dd>
      {hint && <dd className="text-xs text-slate-500 dark:text-slate-400">{hint}</dd>}
    </div>
  );
}

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className={sectionClass}>
      <h3 id={id} className="font-medium">
        {title}
      </h3>
      {children}
    </section>
  );
}

/** The current numbers of a scope; every number links to its findings. */
export function Dashboard({ scope, idPrefix }: { scope: DashboardScope; idPrefix: string }) {
  const { t } = useTranslation();
  const dashboard = useQuery(dashboardQuery(scope));
  if (dashboard.isPending) {
    return <Loading />;
  }
  if (dashboard.isError) {
    // A team without visible products answers 404; it simply has no dashboard.
    if (dashboard.error instanceof ApiError && dashboard.error.status === 404) {
      return null;
    }
    const reason = unavailableReason(dashboard.error);
    return (
      <ErrorAlert>
        {reason ? t(`dashboard.unavailable.${reason}`) : t('dashboard.loadFailed')}{' '}
        {reason && (
          <button type="button" className={linkClass} onClick={() => void dashboard.refetch()}>
            {t('dashboard.tryAgain')}
          </button>
        )}
      </ErrorAlert>
    );
  }
  return <DashboardView data={dashboard.data} scope={scope} idPrefix={idPrefix} />;
}

export function DashboardView({
  data,
  scope,
  idPrefix,
}: {
  data: DashboardData;
  scope: DashboardScope;
  idPrefix: string;
}) {
  const { t, i18n } = useTranslation();
  const formatTime = useDateFormat();
  const day = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeZone: 'UTC' });
  const link = (patch: FindingsSearch) => scoped(scope, patch);
  const week = dayOf(data.week_from);
  const month = dayOf(data.month_from);
  const severityLabel = (s: FindingSeverity) => t(`findings.severity.${s}`);

  if (data.products === 0 && scope.kind !== 'product') {
    const tag = scopeTag(scope);
    return (
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {tag ? t('dashboard.noTaggedProducts', { tag }) : t('dashboard.noProducts')}
      </p>
    );
  }

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {data.live
          ? t('dashboard.live')
          : data.as_of
            ? t('dashboard.asOf', { count: data.products })
            : t('dashboard.notYet')}{' '}
        {!data.live && data.as_of && formatTime(data.as_of)}
      </p>

      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
        <Tile
          label={t('dashboard.tiles.active')}
          value={data.active.total}
          search={link({ counted: true })}
        />
        <Tile
          label={t('dashboard.tiles.overdue')}
          value={data.overdue.total}
          search={link({ sla: ['overdue'] })}
          tone="alert"
        />
        <Tile
          label={t('dashboard.tiles.kev')}
          value={data.kev.total}
          search={link({ counted: true, kev: true })}
          tone="alert"
          hint={t('dashboard.kevHint')}
        />
        <Tile
          label={t('dashboard.tiles.dueSoon')}
          value={data.due_soon.total}
          search={link({ sla: ['due_soon'] })}
          tone="warn"
        />
        <Tile
          label={t('dashboard.tiles.unknown')}
          value={data.active.unknown}
          search={link({ counted: true, severity: ['unknown'] })}
          tone="warn"
        />
        <Tile
          label={t('dashboard.tiles.new')}
          value={data.new_week.total}
          search={link({ triage: 'any', seenFrom: week })}
          hint={t('dashboard.since', { date: day.format(new Date(data.week_from)) })}
        />
        <Tile
          label={t('dashboard.tiles.mitigated')}
          value={data.mitigated_week.total}
          search={link({ triage: 'any', mitigatedFrom: week })}
          hint={t('dashboard.since', { date: day.format(new Date(data.week_from)) })}
        />
      </dl>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section id={`${idPrefix}-severity`} title={t('dashboard.severity.title')}>
          <StackedBar
            segments={findingSeverities.map((s) => ({
              key: s,
              value: data.active[s],
              barClass: severityFill[s],
            }))}
          />
          <BarTable
            caption={t('dashboard.severity.title')}
            valueHeader={t('dashboard.findings')}
            rows={findingSeverities.map((s) => ({
              key: s,
              label: <SeverityBadge severity={s} />,
              value: data.active[s],
              display: (
                <Count
                  value={data.active[s]}
                  search={link({ counted: true, severity: [s] })}
                  label={`${severityLabel(s)}: ${data.active[s]}`}
                />
              ),
              barClass: severityFill[s],
            }))}
          />
        </Section>

        <Section id={`${idPrefix}-priority`} title={t('risk.dashboard.title')}>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('risk.dashboard.hint')}</p>
          <StackedBar
            segments={priorities.map((p) => ({
              key: p,
              value: data.priorities[p].total,
              barClass: priorityFill[p],
            }))}
          />
          <BarTable
            caption={t('risk.dashboard.title')}
            valueHeader={t('dashboard.findings')}
            rows={priorities.map((p) => ({
              key: p,
              label: t(`risk.priority.${p}`),
              value: data.priorities[p].total,
              display: (
                <Count
                  value={data.priorities[p].total}
                  search={link({ counted: true, priority: [p] })}
                  label={`${t(`risk.priority.${p}`)}: ${data.priorities[p].total}`}
                />
              ),
              barClass: priorityFill[p],
            }))}
          />
        </Section>

        <Section id={`${idPrefix}-sla`} title={t('dashboard.sla.title')}>
          <table className={tableClass}>
            <caption className="sr-only">{t('dashboard.sla.title')}</caption>
            <thead>
              <tr>
                <th scope="col" className={thClass}>
                  {t('findings.fields.severity')}
                </th>
                <th scope="col" className={`${thClass} text-right`}>
                  {t('sla.status.overdue')}
                </th>
                <th scope="col" className={`${thClass} text-right`}>
                  {t('sla.status.due_soon')}
                </th>
              </tr>
            </thead>
            <tbody>
              {findingSeverities
                .filter((s) => s !== 'info')
                .map((s) => (
                  <tr key={s}>
                    <th scope="row" className={`${tdClass} font-normal`}>
                      <SeverityBadge severity={s} />
                    </th>
                    <td className={`${tdClass} text-right`}>
                      <Count
                        value={data.overdue[s]}
                        search={link({ sla: ['overdue'], severity: [s] })}
                        label={`${t('sla.status.overdue')}, ${severityLabel(s)}: ${data.overdue[s]}`}
                      />
                    </td>
                    <td className={`${tdClass} text-right`}>
                      <Count
                        value={data.due_soon[s]}
                        search={link({ sla: ['due_soon'], severity: [s] })}
                        label={`${t('sla.status.due_soon')}, ${severityLabel(s)}: ${data.due_soon[s]}`}
                      />
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
          <OldestOverdue scope={scope} />
        </Section>

        <Section id={`${idPrefix}-triage`} title={t('dashboard.triage.title')}>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {t('dashboard.triage.intro')}
          </p>
          <BarTable
            caption={t('dashboard.triage.title')}
            valueHeader={t('dashboard.findings')}
            rows={triageStates.map((s) => ({
              key: s,
              label: t(`findings.triage.${s}`),
              value: data.triage[s].total,
              display: (
                <Count
                  value={data.triage[s].total}
                  search={link({ status: 'open', triage: s })}
                  label={`${t(`findings.triage.${s}`)}: ${data.triage[s].total}`}
                />
              ),
              barClass: 'fill-brand-600 dark:fill-brand-400',
            }))}
          />
        </Section>

        <Section id={`${idPrefix}-tools`} title={t('dashboard.tools.title')}>
          {data.tools.length === 0 ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">{t('dashboard.none')}</p>
          ) : (
            <>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                {t('dashboard.tools.intro')}
              </p>
              <BarTable
                caption={t('dashboard.tools.title')}
                valueHeader={t('dashboard.findings')}
                rows={data.tools.map((tool) => ({
                  key: tool.tool,
                  label: tool.tool,
                  value: tool.active.total,
                  display: (
                    <Count
                      value={tool.active.total}
                      search={link({ counted: true, tool: tool.tool })}
                      label={`${tool.tool}: ${tool.active.total}`}
                    />
                  ),
                  barClass: 'fill-brand-500 dark:fill-brand-400',
                }))}
              />
            </>
          )}
        </Section>

        <Section
          id={`${idPrefix}-top-severity`}
          title={t(
            scope.kind === 'product'
              ? 'dashboard.top.assetsBySeverity'
              : 'dashboard.top.productsBySeverity',
          )}
        >
          <TopTable entries={data.top_by_severity} scope={scope} />
        </Section>
        <Section
          id={`${idPrefix}-top-overdue`}
          title={t(
            scope.kind === 'product'
              ? 'dashboard.top.assetsByOverdue'
              : 'dashboard.top.productsByOverdue',
          )}
        >
          <TopTable entries={data.top_by_overdue} scope={scope} />
        </Section>

        <Section id={`${idPrefix}-activity`} title={t('dashboard.activity.title')}>
          <table className={tableClass}>
            <caption className="sr-only">{t('dashboard.activity.title')}</caption>
            <thead>
              <tr>
                <td className={thClass} />
                <th scope="col" className={`${thClass} text-right`}>
                  {t('dashboard.activity.days', { count: 7 })}
                </th>
                <th scope="col" className={`${thClass} text-right`}>
                  {t('dashboard.activity.days', { count: 30 })}
                </th>
              </tr>
            </thead>
            <tbody>
              <ActivityRow
                label={t('dashboard.activity.new')}
                week={data.new_week}
                month={data.new_month}
                search={(from) => link({ triage: 'any', seenFrom: from })}
                weekFrom={week}
                monthFrom={month}
              />
              <ActivityRow
                label={t('dashboard.activity.mitigated')}
                week={data.mitigated_week}
                month={data.mitigated_month}
                search={(from) => link({ triage: 'any', mitigatedFrom: from })}
                weekFrom={week}
                monthFrom={month}
              />
            </tbody>
          </table>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {t('dashboard.activity.windows', {
              week: day.format(new Date(data.week_from)),
              month: day.format(new Date(data.month_from)),
            })}
          </p>
        </Section>
      </div>
    </div>
  );
}

function ActivityRow({
  label,
  week,
  month,
  search,
  weekFrom,
  monthFrom,
}: {
  label: string;
  week: DashboardCounts;
  month: DashboardCounts;
  search: (from: string) => FindingsSearch;
  weekFrom: string;
  monthFrom: string;
}) {
  return (
    <tr>
      <th scope="row" className={`${tdClass} font-normal`}>
        {label}
      </th>
      <td className={`${tdClass} text-right`}>
        <Count value={week.total} search={search(weekFrom)} />
      </td>
      <td className={`${tdClass} text-right`}>
        <Count value={month.total} search={search(monthFrom)} />
      </td>
    </tr>
  );
}

/** A top list: products (global, team) or assets (product) with their counts. */
function TopTable({
  entries,
  scope,
}: {
  entries: readonly DashboardRanked[];
  scope: DashboardScope;
}) {
  const { t } = useTranslation();
  if (entries.length === 0) {
    return <p className="text-sm text-slate-600 dark:text-slate-400">{t('dashboard.none')}</p>;
  }
  return (
    <table className={tableClass}>
      <thead>
        <tr>
          <th scope="col" className={thClass}>
            {t(scope.kind === 'product' ? 'dashboard.top.asset' : 'dashboard.top.product')}
          </th>
          {rankedSeverities.map((s) => (
            <th key={s} scope="col" className={`${thClass} text-right`}>
              {t(`findings.severity.${s}`)}
            </th>
          ))}
          <th scope="col" className={`${thClass} text-right`}>
            {t('sla.status.overdue')}
          </th>
        </tr>
      </thead>
      <tbody>
        {entries.map((e) => {
          // Counts link to the entry's findings: of the product, or of the asset.
          const base: FindingsSearch = e.asset
            ? { product: scope.kind === 'product' ? scope.productId : undefined, asset: e.asset.id }
            : { product: e.product?.id };
          const name = e.asset ? (
            <Link
              to="/assets/$assetId"
              params={{ assetId: String(e.asset.id) }}
              className={linkClass}
            >
              {e.asset.name}
            </Link>
          ) : e.product ? (
            <>
              <Link
                to="/products/$productId"
                params={{ productId: String(e.product.id) }}
                className={linkClass}
              >
                {e.product.name}
              </Link>{' '}
              {scope.kind === 'global' && (
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  {e.product.team.name}
                </span>
              )}
            </>
          ) : null;
          const key = e.asset ? `a${e.asset.id}` : `p${e.product?.id ?? 0}`;
          return (
            <tr key={key}>
              <th scope="row" className={`${tdClass} font-normal`}>
                {name}
              </th>
              {rankedSeverities.map((s) => (
                <td key={s} className={`${tdClass} text-right`}>
                  <Count value={e.active[s]} search={{ ...base, counted: true, severity: [s] }} />
                </td>
              ))}
              <td className={`${tdClass} text-right`}>
                <Count value={e.overdue.total} search={{ ...base, sla: ['overdue'] }} />
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** The overdue findings that were due first (live). */
function OldestOverdue({ scope }: { scope: DashboardScope }) {
  const { t, i18n } = useTranslation();
  const overdue = useQuery(oldestOverdueQuery(scope));
  const day = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium' });
  if (!overdue.data || overdue.data.length === 0) {
    return null;
  }
  return (
    <div className="space-y-1">
      <h4 className="text-sm font-medium">{t('dashboard.sla.oldest')}</h4>
      <ul className="space-y-1 text-sm">
        {overdue.data.map((f) => (
          <li key={f.id} className="flex flex-wrap items-baseline gap-2">
            <SeverityBadge severity={f.severity} />
            <Link
              to="/findings/$findingId"
              params={{ findingId: String(f.id) }}
              className={`${linkClass} break-all`}
            >
              {f.title}
            </Link>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {scope.kind !== 'product' && `${f.product.name} · `}
              {f.sla.due_at &&
                t('dashboard.sla.dueOn', { date: day.format(new Date(f.sla.due_at)) })}
            </span>
          </li>
        ))}
      </ul>
      <Link
        to="/findings"
        search={scoped(scope, { sla: ['overdue'], sort: 'due' })}
        className={`${linkClass} text-sm`}
      >
        {t('dashboard.sla.allOverdue')}
      </Link>
    </div>
  );
}
