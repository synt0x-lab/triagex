import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Badge, ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import { inputClass, linkClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type AuditCategory,
  type AuditEvent,
  type AuditFilter,
  type AuditOutcome,
  auditCategories,
  auditEventsQuery,
  auditOutcomes,
  dayStart,
} from '@/features/audit/api';

/** Filters kept in the URL, so that other pages can link to them. */
export interface AuditSearch {
  actor?: number | undefined;
  targetType?: string | undefined;
  targetId?: string | undefined;
}

/** Targets with a page of their own. */
function TargetLink({ type, id }: { type: string; id: string }) {
  const label = `${type} ${id}`;
  if (!/^[1-9][0-9]*$/.test(id)) {
    return <>{label}</>;
  }
  switch (type) {
    case 'team':
      return (
        <Link to="/teams/$teamId" params={{ teamId: id }} className={linkClass}>
          {label}
        </Link>
      );
    case 'product':
      return (
        <Link to="/products/$productId" params={{ productId: id }} className={linkClass}>
          {label}
        </Link>
      );
    case 'asset':
      return (
        <Link to="/assets/$assetId" params={{ assetId: id }} className={linkClass}>
          {label}
        </Link>
      );
    case 'user':
      return (
        <Link to="/users/$userId" params={{ userId: id }} className={linkClass}>
          {label}
        </Link>
      );
    case 'service_account':
      return (
        <Link
          to="/service-accounts/$serviceAccountId"
          params={{ serviceAccountId: id }}
          className={linkClass}
        >
          {label}
        </Link>
      );
    default:
      return <>{label}</>;
  }
}

function EventRow({ event, date }: { event: AuditEvent; date: Intl.DateTimeFormat }) {
  const { t } = useTranslation();
  const hasDetails = Object.keys(event.details).length > 0;
  return (
    <tr>
      <td className={`${tdClass} whitespace-nowrap`}>
        <time dateTime={event.occurred_at}>{date.format(new Date(event.occurred_at))}</time>
      </td>
      <td className={tdClass}>
        <span className="font-mono">{event.action}</span>{' '}
        {event.outcome !== 'success' && <Badge>{t(`audit.outcome.${event.outcome}`)}</Badge>}
        {hasDetails && (
          <details className="mt-1">
            <summary className="cursor-pointer text-xs text-slate-500 dark:text-slate-400">
              {t('audit.details')}
            </summary>
            <pre className="mt-1 max-w-xl overflow-x-auto rounded bg-slate-50 p-2 text-xs dark:bg-slate-900">
              {JSON.stringify(event.details, null, 2)}
            </pre>
          </details>
        )}
      </td>
      <td className={tdClass}>
        {event.actor.id ? (
          <Link to="/audit" search={{ actor: event.actor.id }} className={linkClass}>
            {event.actor.name}
          </Link>
        ) : (
          event.actor.name
        )}
        {event.actor.token_id !== undefined && (
          <span className="block text-xs text-slate-500 dark:text-slate-400">
            {t('audit.viaToken', { id: event.actor.token_id })}
          </span>
        )}
      </td>
      <td className={tdClass}>
        {event.target_type && event.target_id && (
          <TargetLink type={event.target_type} id={event.target_id} />
        )}
      </td>
      <td className={`${tdClass} font-mono text-xs`}>
        {event.client_ip}
        {event.request_id && (
          <span className="block text-slate-500 dark:text-slate-400" title={t('audit.requestId')}>
            {event.request_id}
          </span>
        )}
      </td>
    </tr>
  );
}

interface LocalFilter {
  category: AuditCategory | '';
  outcome: AuditOutcome | '';
  fromDay: string;
  toDay: string;
}

function FilterControls({
  value,
  onChange,
}: {
  value: LocalFilter;
  onChange: (value: LocalFilter) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="flex flex-wrap items-end gap-4">
      <div className="space-y-1">
        <label htmlFor={`${id}-category`} className="block text-sm font-medium">
          {t('audit.fields.category')}
        </label>
        <select
          id={`${id}-category`}
          value={value.category}
          onChange={(event) => {
            const category = auditCategories.find((c) => c === event.target.value) ?? '';
            onChange({ ...value, category });
          }}
          className={inputClass}
        >
          <option value="">{t('audit.all')}</option>
          {auditCategories.map((c) => (
            <option key={c} value={c}>
              {t(`audit.category.${c}`)}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-1">
        <label htmlFor={`${id}-outcome`} className="block text-sm font-medium">
          {t('audit.fields.outcome')}
        </label>
        <select
          id={`${id}-outcome`}
          value={value.outcome}
          onChange={(event) => {
            const outcome = auditOutcomes.find((o) => o === event.target.value) ?? '';
            onChange({ ...value, outcome });
          }}
          className={inputClass}
        >
          <option value="">{t('audit.all')}</option>
          {auditOutcomes.map((o) => (
            <option key={o} value={o}>
              {t(`audit.outcome.${o}`)}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-1">
        <label htmlFor={`${id}-from`} className="block text-sm font-medium">
          {t('audit.fields.from')}
        </label>
        <input
          id={`${id}-from`}
          type="date"
          value={value.fromDay}
          onChange={(event) => {
            onChange({ ...value, fromDay: event.target.value });
          }}
          className={inputClass}
        />
      </div>
      <div className="space-y-1">
        <label htmlFor={`${id}-to`} className="block text-sm font-medium">
          {t('audit.fields.to')}
        </label>
        <input
          id={`${id}-to`}
          type="date"
          value={value.toDay}
          onChange={(event) => {
            onChange({ ...value, toDay: event.target.value });
          }}
          className={inputClass}
        />
      </div>
    </div>
  );
}

/**
 * The audit log (requires audit.view in the global scope): who did what, when
 * and from where, newest first.
 */
export function AuditPage({ search }: { search: AuditSearch }) {
  const { t, i18n } = useTranslation();
  const [local, setLocal] = useState<LocalFilter>({
    category: '',
    outcome: '',
    fromDay: '',
    toDay: '',
  });
  const filter: AuditFilter = {
    category: local.category || undefined,
    outcome: local.outcome || undefined,
    actorId: search.actor,
    targetType: search.targetType,
    targetId: search.targetId,
    from: dayStart(local.fromDay),
    // The "to" day is inclusive.
    to: dayStart(local.toDay, 1),
  };
  const events = useInfiniteQuery(auditEventsQuery(filter));
  const rows = events.data?.pages.flatMap((p) => p.items) ?? [];
  const date = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: 'medium',
    timeStyle: 'medium',
  });
  const linked = search.actor !== undefined || search.targetType !== undefined;

  return (
    <div className="space-y-6">
      <PageHeader title={t('audit.title')}>
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('audit.intro')}</p>
      </PageHeader>

      <FilterControls value={local} onChange={setLocal} />
      {linked && (
        <p className="flex flex-wrap items-center gap-2 text-sm">
          {search.actor !== undefined && (
            <Badge>{t('audit.filteredActor', { id: search.actor })}</Badge>
          )}
          {search.targetType !== undefined && (
            <Badge>
              {t('audit.filteredTarget', {
                target: `${search.targetType} ${search.targetId ?? ''}`.trim(),
              })}
            </Badge>
          )}
          <Link to="/audit" className={linkClass}>
            {t('audit.clearFilter')}
          </Link>
        </p>
      )}

      {events.isPending ? (
        <Loading />
      ) : events.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : rows.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t('audit.empty')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('audit.fields.time')}</th>
                <th className={thClass}>{t('audit.fields.action')}</th>
                <th className={thClass}>{t('audit.fields.actor')}</th>
                <th className={thClass}>{t('audit.fields.target')}</th>
                <th className={thClass}>{t('audit.fields.client')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((event) => (
                <EventRow key={event.id} event={event} date={date} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <LoadMore
        hasNextPage={events.hasNextPage}
        isFetching={events.isFetchingNextPage}
        onLoadMore={() => void events.fetchNextPage()}
      />
    </div>
  );
}
