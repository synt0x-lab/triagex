import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import { ArchivedBadge, ErrorAlert, Loading, Notice } from '@/components/feedback';
import { inputClass, linkClass, tableClass, tdClass, thClass } from '@/components/styles';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import { LoadFailed } from '@/features/catalog/load-failed';
import { componentContainersQuery, componentQuery } from '@/features/components/api';
import type { ComponentSearch } from '@/features/components/search';

/**
 * A component and the versions of the user's products that contain it.
 * Containing a package is not being affected by its vulnerabilities: the findings
 * say that, and the page links to them.
 */
export function ComponentPage({
  componentId,
  search,
  onSearchChange,
}: {
  componentId: number;
  search: ComponentSearch;
  onSearchChange: (next: ComponentSearch) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const archived = search.archived ?? false;
  const version = search.version ?? '';
  const component = useQuery(componentQuery(componentId, archived));
  const containers = useInfiniteQuery(componentContainersQuery(componentId, version, archived));

  if (component.isPending) {
    return <Loading />;
  }
  if (component.isError) {
    return <LoadFailed error={component.error} />;
  }
  const c = component.data;
  const items = containers.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title={c.name}
        breadcrumbs={[
          <Link key="components" to="/components" className={linkClass}>
            {t('components.title')}
          </Link>,
        ]}
      >
        <p className="font-mono text-sm break-all text-slate-600 dark:text-slate-400">
          {c.package_key}
        </p>
      </PageHeader>
      <Notice>{t('components.notCheckedNotice')}</Notice>

      <div className="flex flex-wrap items-center gap-4">
        <label htmlFor={`${id}-version`} className="text-sm">
          {t('components.fields.componentVersion')}
        </label>
        <select
          id={`${id}-version`}
          value={version}
          onChange={(event) => {
            onSearchChange({ ...search, version: event.target.value || undefined });
          }}
          className={`${inputClass} max-w-xs font-mono`}
        >
          <option value="">{t('components.allVersions')}</option>
          {c.versions.map((v) => (
            <option key={v.version} value={v.version}>
              {t('components.versionOption', { version: v.version || '–', count: v.versions })}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={archived}
            onChange={(event) => {
              onSearchChange({ ...search, archived: event.target.checked || undefined });
            }}
          />
          {t('common.includeArchived')}
        </label>
      </div>

      {containers.isPending ? (
        <Loading />
      ) : containers.isError ? (
        <ErrorAlert>{t('components.loadFailed')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('components.noContainers')}</p>
      ) : (
        <div className="space-y-4">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('components.fields.product')}</th>
                <th className={thClass}>{t('components.fields.asset')}</th>
                <th className={thClass}>{t('components.fields.version')}</th>
                <th className={thClass}>{t('components.fields.componentVersion')}</th>
                <th className={thClass}>{t('components.fields.dependency')}</th>
                <th className={thClass}>{t('components.fields.source')}</th>
                <th className={thClass}>
                  <span className="sr-only">{t('components.fields.findings')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((row) => (
                <tr key={`${row.version.id}-${row.format}-${row.tool}-${row.component_version}`}>
                  <td className={tdClass}>
                    <Link
                      to="/products/$productId"
                      params={{ productId: String(row.product.id) }}
                      className={linkClass}
                    >
                      {row.product.name}
                    </Link>
                  </td>
                  <td className={tdClass}>
                    <Link
                      to="/assets/$assetId"
                      params={{ assetId: String(row.asset.id) }}
                      className={linkClass}
                    >
                      {row.asset.name}
                    </Link>
                  </td>
                  <td className={`${tdClass} font-mono`}>
                    {row.version.name} {row.version_state === 'archived' && <ArchivedBadge />}
                  </td>
                  <td className={`${tdClass} font-mono`}>{row.component_version || '–'}</td>
                  <td className={tdClass}>{t(`components.dependency.${row.dependency}`)}</td>
                  <td className={tdClass}>
                    {t(`scans.format.${row.format}`)} · {row.tool}
                  </td>
                  <td className={tdClass}>
                    <Link
                      to="/findings"
                      search={{
                        product: row.product.id,
                        asset: row.asset.id,
                        version: row.version.id,
                        package: c.package_key,
                      }}
                      className={linkClass}
                    >
                      {t('components.findingsOfPackage')}
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <LoadMore
            hasNextPage={containers.hasNextPage}
            isFetching={containers.isFetchingNextPage}
            onLoadMore={() => void containers.fetchNextPage()}
          />
        </div>
      )}
    </div>
  );
}
