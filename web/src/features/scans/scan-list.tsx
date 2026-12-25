import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { linkClass, tableClass, tdClass, thClass } from '@/components/styles';
import { type Scan, type ScanFilter, type ScanStatus, scansQuery } from '@/features/scans/api';
import { scanTool } from '@/features/scans/format';

const statusClasses: Record<ScanStatus, string> = {
  queued: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
  processing: 'bg-blue-50 text-blue-800 dark:bg-blue-950 dark:text-blue-200',
  succeeded: 'bg-green-50 text-green-800 dark:bg-green-950 dark:text-green-200',
  failed: 'bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-200',
  superseded: 'bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-200',
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useTranslation();
  return (
    <span
      className={`inline-block rounded-full px-2 py-0.5 text-xs font-medium ${statusClasses[status]}`}
    >
      {t(`scans.status.${status}`)}
    </span>
  );
}

/** The asset and version a scan was imported into, or what the upload named. */
/** The number of assets a report with several scan targets was imported into. */
function TargetCount({ count }: { count: number }) {
  const { t } = useTranslation();
  return (
    <span className="text-slate-600 dark:text-slate-400">{t('scans.targetCount', { count })}</span>
  );
}

/** A scan none of whose targets was an asset of the product. */
function NoTarget() {
  const { t } = useTranslation();
  return <span className="text-slate-600 dark:text-slate-400">{t('scans.noTarget')}</span>;
}

export function ScanTarget({ scan }: { scan: Scan }) {
  if (scan.asset) {
    return (
      <>
        <Link
          to="/assets/$assetId"
          params={{ assetId: String(scan.asset.id) }}
          className={`${linkClass} break-all`}
        >
          {scan.asset.name}
        </Link>
        {scan.version && (
          <span className="font-mono text-slate-600 dark:text-slate-400">
            {' '}
            @ {scan.version.name}
          </span>
        )}
      </>
    );
  }
  if (scan.target_count > 1) {
    return <TargetCount count={scan.target_count} />;
  }
  if (scan.status === 'succeeded' && scan.target_count === 0) {
    return <NoTarget />;
  }
  const { asset, version } = scan.requested;
  if (!asset && !version) {
    return null;
  }
  return (
    <span className="break-all text-slate-600 dark:text-slate-400">
      {asset}
      {version && <span className="font-mono"> @ {version}</span>}
    </span>
  );
}

function ScanRow({
  scan,
  date,
  showProduct,
}: {
  scan: Scan;
  date: Intl.DateTimeFormat;
  showProduct: boolean;
}) {
  const { t } = useTranslation();
  const changes = scan.stats?.changes;
  return (
    <tr>
      <td className={`${tdClass} whitespace-nowrap`}>
        <Link to="/scans/$scanId" params={{ scanId: String(scan.id) }} className={linkClass}>
          <time dateTime={scan.uploaded_at}>{date.format(new Date(scan.uploaded_at))}</time>
        </Link>
      </td>
      <td className={tdClass}>
        <ScanStatusBadge status={scan.status} />
        {scan.held?.status === 'held' && (
          <span className="mt-1 block w-fit rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium whitespace-nowrap text-amber-900 dark:bg-amber-900/40 dark:text-amber-200">
            {t('scans.held.badge')}
          </span>
        )}
      </td>
      {showProduct && (
        <td className={tdClass}>
          <Link
            to="/products/$productId"
            params={{ productId: String(scan.product.id) }}
            className={linkClass}
          >
            {scan.product.name}
          </Link>
        </td>
      )}
      <td className={tdClass}>
        <ScanTarget scan={scan} />
      </td>
      <td className={tdClass}>{scanTool(scan)}</td>
      <td className={`${tdClass} whitespace-nowrap`}>
        {scan.stats && (
          <>
            {scan.stats.findings}
            {changes && (changes.new > 0 || changes.mitigated > 0 || changes.reopened > 0) && (
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                {t('scans.changesShort', {
                  new: changes.new,
                  reopened: changes.reopened,
                  mitigated: changes.mitigated,
                })}
              </span>
            )}
          </>
        )}
      </td>
      <td className={tdClass}>{scan.uploader.name}</td>
    </tr>
  );
}

interface ScanListProps {
  filter: ScanFilter;
  /** Show the product column (lists across products). */
  showProduct?: boolean | undefined;
  /** Shown when there are no scans; defaults to "No scans found." */
  empty?: string | undefined;
}

/** Scans, newest first, refreshed while some are being processed. */
export function ScanList({ filter, showProduct = false, empty }: ScanListProps) {
  const { t, i18n } = useTranslation();
  const scans = useInfiniteQuery(scansQuery(filter));
  const rows = scans.data?.pages.flatMap((p) => p.items) ?? [];
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });

  if (scans.isPending) {
    return <Loading />;
  }
  if (scans.isError) {
    return <ErrorAlert>{t('common.loadError')}</ErrorAlert>;
  }
  if (rows.length === 0) {
    return (
      <p className="text-sm text-slate-500 dark:text-slate-400">{empty ?? t('scans.empty')}</p>
    );
  }
  return (
    <div className="space-y-4">
      <div className="overflow-x-auto">
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('scans.fields.uploadedAt')}</th>
              <th className={thClass}>{t('scans.fields.status')}</th>
              {showProduct && <th className={thClass}>{t('scans.fields.product')}</th>}
              <th className={thClass}>{t('scans.fields.target')}</th>
              <th className={thClass}>{t('scans.fields.tool')}</th>
              <th className={thClass}>{t('scans.fields.findings')}</th>
              <th className={thClass}>{t('scans.fields.uploader')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((scan) => (
              <ScanRow key={scan.id} scan={scan} date={date} showProduct={showProduct} />
            ))}
          </tbody>
        </table>
      </div>
      <LoadMore
        hasNextPage={scans.hasNextPage}
        isFetching={scans.isFetchingNextPage}
        onLoadMore={() => void scans.fetchNextPage()}
      />
    </div>
  );
}
