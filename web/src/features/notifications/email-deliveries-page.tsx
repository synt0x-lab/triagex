import { useInfiniteQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import { inputClass, tableClass, tdClass, thClass } from '@/components/styles';
import { useDateFormat } from '@/features/findings/date-format';
import { type DeliveryStatus, deliveriesQuery } from '@/features/notifications/api';

const statuses: DeliveryStatus[] = ['pending', 'sent', 'failed', 'skipped'];

/**
 * E-mails sent, waiting, failed and skipped, for instance administrators; a
 * skipped e-mail names why its recipient no longer qualified.
 */
export function EmailDeliveriesPage() {
  const { t } = useTranslation();
  const date = useDateFormat();
  const id = useId();
  const [status, setStatus] = useState<DeliveryStatus | undefined>();
  const list = useInfiniteQuery(deliveriesQuery(status));
  const first = list.data?.pages[0];
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-6">
      <PageHeader title={t('emailDeliveries.title')}>
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('emailDeliveries.intro')}</p>
      </PageHeader>
      {first && !first.email_enabled && <Notice>{t('emailDeliveries.disabled')}</Notice>}
      <div className="max-w-xs space-y-1">
        <label htmlFor={id} className="block text-sm font-medium">
          {t('emailDeliveries.status')}
        </label>
        <select
          id={id}
          value={status ?? ''}
          onChange={(event) => {
            const v = event.target.value;
            setStatus(statuses.find((s) => s === v));
          }}
          className={inputClass}
        >
          <option value="">{t('emailDeliveries.all')}</option>
          {statuses.map((s) => (
            <option key={s} value={s}>
              {t(`emailDeliveries.statuses.${s}`)}
            </option>
          ))}
        </select>
      </div>
      {list.isPending ? (
        <Loading />
      ) : list.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t('emailDeliveries.none')}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('emailDeliveries.created')}</th>
              <th className={thClass}>{t('emailDeliveries.recipient')}</th>
              <th className={thClass}>{t('emailDeliveries.subject')}</th>
              <th className={thClass}>{t('emailDeliveries.status')}</th>
              <th className={thClass}>{t('emailDeliveries.attempts')}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((d) => (
              <tr key={d.id}>
                <td className={tdClass}>{date(d.created_at)}</td>
                <td className={tdClass}>
                  <div className="font-mono">{d.username}</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">{d.address}</div>
                </td>
                <td className={tdClass}>{d.subject}</td>
                <td className={tdClass}>
                  <div>{t(`emailDeliveries.statuses.${d.status}`)}</div>
                  {d.status === 'sent' && (
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {date(d.sent_at)}
                    </div>
                  )}
                  {d.status === 'skipped' && d.skip_reason && (
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {t(`emailDeliveries.skipReasons.${d.skip_reason}`)}
                    </div>
                  )}
                  {d.last_error && (
                    <div className="text-xs break-all text-red-700 dark:text-red-400">
                      {d.last_error}
                    </div>
                  )}
                </td>
                <td className={tdClass}>{d.attempts}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={list.hasNextPage}
        isFetching={list.isFetchingNextPage}
        onLoadMore={() => void list.fetchNextPage()}
      />
    </div>
  );
}
