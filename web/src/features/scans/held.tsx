import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';
import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { linkClass, primaryButtonClass, tableClass, tdClass, thClass } from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { useSession } from '@/features/auth/session';
import { SeverityBadge, StatusBadge, UserName } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';
import {
  type MitigationsView,
  type Scan,
  scanMitigationsQuery,
  useResolveHeld,
} from '@/features/scans/api';

interface Scope {
  teamId?: number | undefined;
  productId: number;
}

/** Explains a failed confirmation or discard. */
function useResolveErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    const reason = problemDetailValue(error, 'reason');
    if (error instanceof ApiError) {
      if (error.status === 403) {
        return reason === 'own_upload'
          ? t('scans.held.errors.own_upload')
          : t('scans.held.errors.forbidden');
      }
      if (error.status === 409 && (reason === 'not_held' || reason === 'import_running')) {
        return t(`scans.held.errors.${reason}`);
      }
    }
    return t('scans.held.errors.generic');
  };
}

/**
 * The hold of a scan's unusual mitigations: what happened and, while
 * they wait, confirming or discarding them. People who decide about findings may
 * do so, but never the uploader: a second person checks.
 */
export function HeldPanel({ scan, scope }: { scan: Scan; scope: Scope }) {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const { data: user } = useSession();
  const date = useDateFormat();
  const resolve = useResolveHeld(scan.id);
  const message = useResolveErrorMessage();
  const held = scan.held;
  if (!held) {
    return null;
  }
  if (held.status !== 'held') {
    return (
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {t(`scans.held.resolved.${held.status}`, { count: held.count })}
        {held.resolved_by && (
          <>
            {' '}
            {t('scans.held.by')} <UserName user={held.resolved_by} />
          </>
        )}
        {held.resolved_at && <> · {date(held.resolved_at)}</>}
      </p>
    );
  }
  const permitted = can('finding.triage', scope) || can('finding.triage.approve', scope);
  const own = user?.id === scan.uploader.id;
  return (
    <div className="space-y-3">
      <Notice>{t('scans.held.notice', { count: held.count })}</Notice>
      {permitted && own && (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('scans.held.ownUpload')}</p>
      )}
      {permitted && !own && (
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={resolve.isPending}
            onClick={() => {
              resolve.mutate('confirm');
            }}
            className={primaryButtonClass}
          >
            {t('scans.held.confirm', { count: held.count })}
          </button>
          <ConfirmButton
            label={t('scans.held.discard')}
            question={t('scans.held.confirmDiscard')}
            confirmLabel={t('scans.held.confirmDiscardYes')}
            disabled={resolve.isPending}
            onConfirm={() => {
              resolve.mutate('discard');
            }}
          />
        </div>
      )}
      {resolve.error && <ErrorAlert>{message(resolve.error)}</ErrorAlert>}
    </div>
  );
}

/** The findings a scan mitigated, or held, paged. */
export function ScanMitigations({ scanId, view }: { scanId: number; view: MitigationsView }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const list = useInfiniteQuery(scanMitigationsQuery(scanId, view));
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const heading = `scan-mitigations-${view}`;

  return (
    <section aria-labelledby={heading} className="space-y-3">
      <h2 id={heading} className="text-lg font-medium">
        {t(`scans.mitigations.title.${view}`)}
      </h2>
      {list.isPending ? (
        <Loading />
      ) : list.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t('scans.mitigations.empty')}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('scans.mitigations.finding')}</th>
              <th className={thClass}>{t('scans.mitigations.severity')}</th>
              <th className={thClass}>{t('scans.mitigations.status')}</th>
              {view === 'mitigated' && (
                <th className={thClass}>{t('scans.mitigations.confirmedBy')}</th>
              )}
            </tr>
          </thead>
          <tbody>
            {items.map((m) => (
              <tr key={m.occurrence_id}>
                <td className={tdClass}>
                  <Link
                    to="/findings/$findingId"
                    params={{ findingId: String(m.finding_id) }}
                    className={linkClass}
                  >
                    {m.title}
                  </Link>
                  {m.package && (
                    <span className="block font-mono text-xs break-all text-slate-500 dark:text-slate-400">
                      {m.package}
                    </span>
                  )}
                </td>
                <td className={tdClass}>
                  <SeverityBadge severity={m.severity} />
                </td>
                <td className={tdClass}>
                  <StatusBadge status={m.status} />
                  {m.status === 'mitigated' && m.mitigated_at && (
                    <span className="block text-xs text-slate-500 dark:text-slate-400">
                      {date(m.mitigated_at)}
                    </span>
                  )}
                </td>
                {view === 'mitigated' && (
                  <td className={tdClass}>
                    {m.confirmed_by ? <UserName user={m.confirmed_by} /> : '–'}
                  </td>
                )}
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
    </section>
  );
}
