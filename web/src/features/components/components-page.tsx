import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import { inputClass, linkClass, tableClass, tdClass, thClass } from '@/components/styles';
import { componentSearchQuery, minSearchLength } from '@/features/components/api';
import type { ComponentsSearch } from '@/features/components/search';
import { useDebouncedValue } from '@/lib/use-debounced-value';

/**
 * The component view: which versions of the user's products contain a
 * package, by name or package URL prefix.
 */
export function ComponentsPage({
  search,
  onSearchChange,
}: {
  search: ComponentsSearch;
  onSearchChange: (next: ComponentsSearch) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const q = useDebouncedValue((search.q ?? '').trim());
  const archived = search.archived ?? false;
  const results = useInfiniteQuery(componentSearchQuery(q, archived));
  const items = results.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-6">
      <PageHeader title={t('components.title')}>
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('components.intro')}</p>
      </PageHeader>
      <div className="flex flex-wrap items-center gap-4">
        <label htmlFor={`${id}-q`} className="sr-only">
          {t('components.search')}
        </label>
        <input
          id={`${id}-q`}
          type="search"
          value={search.q ?? ''}
          maxLength={512}
          placeholder={t('components.searchPlaceholder')}
          onChange={(event) => {
            onSearchChange({ ...search, q: event.target.value || undefined });
          }}
          className={`${inputClass} max-w-xl font-mono`}
        />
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

      {q.length < minSearchLength ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {t('components.searchHint', { count: minSearchLength })}
        </p>
      ) : results.isPending ? (
        <Loading />
      ) : results.isError ? (
        <ErrorAlert>{t('components.loadFailed')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('components.noResults')}</p>
      ) : (
        <div className="space-y-4">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('components.fields.name')}</th>
                <th className={thClass}>{t('components.fields.ecosystem')}</th>
                <th className={thClass}>{t('components.fields.componentVersions')}</th>
                <th className={thClass}>{t('components.fields.products')}</th>
                <th className={thClass}>{t('components.fields.versions')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((c) => (
                <tr key={c.id}>
                  <td className={tdClass}>
                    <Link
                      to="/components/$componentId"
                      params={{ componentId: String(c.id) }}
                      search={archived ? { archived: true } : {}}
                      className={linkClass}
                    >
                      {c.name}
                    </Link>
                    <div className="font-mono text-xs break-all text-slate-500">
                      {c.package_key}
                    </div>
                  </td>
                  <td className={tdClass}>{c.ecosystem || '–'}</td>
                  <td className={tdClass}>{c.component_versions}</td>
                  <td className={tdClass}>{c.products}</td>
                  <td className={tdClass}>{c.versions}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <LoadMore
            hasNextPage={results.hasNextPage}
            isFetching={results.isFetchingNextPage}
            onLoadMore={() => void results.fetchNextPage()}
          />
        </div>
      )}
    </div>
  );
}
