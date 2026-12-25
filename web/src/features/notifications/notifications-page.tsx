import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import { linkClass, secondaryButtonClass } from '@/components/styles';
import { useDateFormat } from '@/features/findings/date-format';
import { notificationsQuery, useMarkRead } from '@/features/notifications/api';
import { NotificationLink } from '@/features/notifications/notification-link';
import { useNotificationText } from '@/features/notifications/notification-text';

/** The caller's notifications: unread ones stand out; opening one marks it read. */
export function NotificationsPage() {
  const { t } = useTranslation();
  const date = useDateFormat();
  const text = useNotificationText();
  const [unreadOnly, setUnreadOnly] = useState(false);
  const list = useInfiniteQuery(notificationsQuery(unreadOnly));
  const markRead = useMarkRead();
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="max-w-3xl space-y-6">
      <PageHeader
        title={t('notifications.title')}
        actions={
          <>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={unreadOnly}
                onChange={(event) => {
                  setUnreadOnly(event.target.checked);
                }}
              />
              {t('notifications.unreadOnly')}
            </label>
            <button
              type="button"
              disabled={markRead.isPending || items.every((n) => n.read)}
              onClick={() => {
                markRead.mutate({ all: true });
              }}
              className={secondaryButtonClass}
            >
              {t('notifications.markAllRead')}
            </button>
          </>
        }
      >
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {t('notifications.intro')}{' '}
          <Link to="/account" hash="notification-settings" className={linkClass}>
            {t('notifications.settingsLink')}
          </Link>
        </p>
      </PageHeader>
      {markRead.isError && <ErrorAlert>{t('notifications.markReadError')}</ErrorAlert>}
      {list.isPending ? (
        <Loading />
      ) : list.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">
          {unreadOnly ? t('notifications.noneUnread') : t('notifications.none')}
        </p>
      ) : (
        <ul className="divide-y divide-slate-200 rounded-md border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
          {items.map((n) => (
            <li
              key={n.id}
              className={n.read ? 'px-4 py-3' : 'bg-brand-50/60 px-4 py-3 dark:bg-slate-900'}
            >
              <div className="flex items-start justify-between gap-4">
                <div className="space-y-1">
                  <NotificationLink
                    notification={n}
                    className={n.read ? linkClass : `${linkClass} font-medium`}
                    onClick={() => {
                      if (!n.read) markRead.mutate({ ids: [n.id] });
                    }}
                  >
                    {text(n)}
                  </NotificationLink>
                  {n.kind === 'digest' && n.params.items && (
                    <ul className="text-sm text-slate-600 dark:text-slate-400">
                      {Object.entries(n.params.items).map(([kind, count]) => (
                        <li key={kind}>
                          {t(`notifications.digestItem.${kind}`, {
                            count,
                            defaultValue: `${kind}: ${String(count)}`,
                          })}
                        </li>
                      ))}
                    </ul>
                  )}
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {date(n.created_at)}
                    {!n.read && <span className="sr-only"> · {t('notifications.unread')}</span>}
                  </p>
                </div>
                {!n.read && (
                  <button
                    type="button"
                    onClick={() => {
                      markRead.mutate({ ids: [n.id] });
                    }}
                    className="text-xs text-slate-500 hover:underline dark:text-slate-400"
                  >
                    {t('notifications.markRead')}
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
      <LoadMore
        hasNextPage={list.hasNextPage}
        isFetching={list.isFetchingNextPage}
        onLoadMore={() => void list.fetchNextPage()}
      />
    </div>
  );
}
