import { useInfiniteQuery, useMutation } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import {
  inputClass,
  linkClass,
  secondaryButtonClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import { exportVersionComponents, versionComponentsQuery } from '@/features/components/api';
import { saveDownload } from '@/lib/download';

interface VersionOption {
  id: number;
  name: string;
}

/**
 * The components of a version as its SBOMs list them, with a CSV export
 * for holders of finding.export.
 */
export function VersionComponents({
  versions,
  defaultVersionId,
  canExport,
}: {
  versions: VersionOption[];
  defaultVersionId: number;
  canExport: boolean;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [versionId, setVersionId] = useState(defaultVersionId);
  const list = useInfiniteQuery(versionComponentsQuery(versionId));
  const exporting = useMutation({
    mutationFn: async () => {
      const { blob, name } = await exportVersionComponents(versionId);
      saveDownload(blob, name);
    },
  });
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-4">
        {versions.length > 1 && (
          <>
            <label htmlFor={`${id}-version`} className="text-sm">
              {t('components.fields.version')}
            </label>
            <select
              id={`${id}-version`}
              value={versionId}
              onChange={(event) => {
                setVersionId(Number(event.target.value));
              }}
              className={`${inputClass} max-w-xs font-mono`}
            >
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.name}
                </option>
              ))}
            </select>
          </>
        )}
        {canExport && items.length > 0 && (
          <button
            type="button"
            className={secondaryButtonClass}
            disabled={exporting.isPending}
            onClick={() => {
              exporting.mutate();
            }}
          >
            {exporting.isPending ? t('common.loading') : t('components.exportCsv')}
          </button>
        )}
      </div>
      {exporting.isError && <ErrorAlert>{t('components.exportFailed')}</ErrorAlert>}
      {list.isPending ? (
        <Loading />
      ) : list.isError ? (
        <ErrorAlert>{t('components.loadFailed')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('components.noComponents')}</p>
      ) : (
        <>
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('components.fields.name')}</th>
                <th className={thClass}>{t('components.fields.componentVersion')}</th>
                <th className={thClass}>{t('components.fields.ecosystem')}</th>
                <th className={thClass}>{t('components.fields.licenses')}</th>
                <th className={thClass}>{t('components.fields.dependency')}</th>
                <th className={thClass}>{t('components.fields.source')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((c) => (
                <tr key={`${c.component_id}-${c.component_version}-${c.format}-${c.tool}`}>
                  <td className={tdClass}>
                    <Link
                      to="/components/$componentId"
                      params={{ componentId: String(c.component_id) }}
                      className={linkClass}
                    >
                      {c.name}
                    </Link>
                  </td>
                  <td className={`${tdClass} font-mono`}>{c.component_version || '–'}</td>
                  <td className={tdClass}>{c.ecosystem || '–'}</td>
                  <td className={`${tdClass} break-all`}>{c.licenses || '–'}</td>
                  <td className={tdClass}>{t(`components.dependency.${c.dependency}`)}</td>
                  <td className={tdClass}>
                    {t(`scans.format.${c.format}`)} · {c.tool}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <LoadMore
            hasNextPage={list.hasNextPage}
            isFetching={list.isFetchingNextPage}
            onLoadMore={() => void list.fetchNextPage()}
          />
        </>
      )}
    </div>
  );
}
