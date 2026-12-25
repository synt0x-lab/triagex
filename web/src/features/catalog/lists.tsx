import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ArchivedBadge, Badge, ErrorAlert, Loading } from '@/components/feedback';
import { ListControls, type ListFilterValue, LoadMore } from '@/components/list-controls';
import { linkClass, secondaryButtonClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type Asset,
  type ListFilter,
  assetsQuery,
  productsQuery,
  teamsQuery,
  useDeleteVersion,
  useUpdateAsset,
  useUpdateVersion,
  type VersionState,
  versionStates,
  versionsQuery,
} from '@/features/catalog/api';
import { useCatalogErrorMessage } from '@/features/catalog/errors';
import { useDateFormat } from '@/features/findings/date-format';
import { TagChips, TagFilter } from '@/features/catalog/tags';
import { useDebouncedValue } from '@/lib/use-debounced-value';

/** States a default version may have (it must count in dashboards). */
const countedStates: readonly VersionState[] = ['active', 'maintained'];

/** List filter state; the search text is debounced before it reaches the server. */
function useListFilter() {
  const [filter, setFilter] = useState<ListFilterValue>({ q: '', includeArchived: false });
  const debounced = useDebouncedValue(filter);
  return { filter, setFilter, query: debounced };
}

/** The list filter of products and assets: the shared one and a tag. */
function useTaggedListFilter() {
  const { filter, setFilter, query } = useListFilter();
  const [tag, setTag] = useState<string | undefined>();
  const tagged: ListFilter = { ...query, tag };
  return { filter, setFilter, tag, setTag, query: tagged };
}

interface ListStateProps {
  isPending: boolean;
  isError: boolean;
  empty: boolean;
  emptyText: string;
}

/** Loading, error and empty states shared by all lists; null when there are rows. */
function ListState({ isPending, isError, empty, emptyText }: ListStateProps) {
  const { t } = useTranslation();
  if (isPending) {
    return <Loading />;
  }
  if (isError) {
    return <ErrorAlert>{t('common.loadError')}</ErrorAlert>;
  }
  if (empty) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">{emptyText}</p>;
  }
  return null;
}

export function TeamList() {
  const { t } = useTranslation();
  const { filter, setFilter, query } = useListFilter();
  const teams = useInfiniteQuery(teamsQuery(query));
  const rows = teams.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-4">
      <ListControls value={filter} onChange={setFilter} />
      <ListState
        isPending={teams.isPending}
        isError={teams.isError}
        empty={rows.length === 0}
        emptyText={t('catalog.teams.empty')}
      />
      {rows.length > 0 && (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('catalog.fields.name')}</th>
              <th className={thClass}>{t('catalog.fields.slug')}</th>
              <th className={thClass}>{t('catalog.fields.description')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((team) => (
              <tr key={team.id}>
                <td className={tdClass}>
                  <Link
                    to="/teams/$teamId"
                    params={{ teamId: String(team.id) }}
                    className={linkClass}
                  >
                    {team.name}
                  </Link>{' '}
                  {team.archived && <ArchivedBadge />}
                </td>
                <td className={`${tdClass} font-mono`}>{team.slug}</td>
                <td className={`${tdClass} max-w-md truncate text-slate-600 dark:text-slate-400`}>
                  {team.description}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={teams.hasNextPage}
        isFetching={teams.isFetchingNextPage}
        onLoadMore={() => void teams.fetchNextPage()}
      />
    </div>
  );
}

/** Products of one team, or of all teams (with a team column) without teamId. */
export function ProductList({ teamId }: { teamId?: number | undefined }) {
  const { t } = useTranslation();
  const { filter, setFilter, tag, setTag, query } = useTaggedListFilter();
  const products = useInfiniteQuery(productsQuery(query, teamId));
  const rows = products.data?.pages.flatMap((p) => p.items) ?? [];
  const showTeam = teamId === undefined;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-4">
        <ListControls value={filter} onChange={setFilter} />
        <TagFilter value={tag} onChange={setTag} compact />
      </div>
      <ListState
        isPending={products.isPending}
        isError={products.isError}
        empty={rows.length === 0}
        emptyText={t('catalog.products.empty')}
      />
      {rows.length > 0 && (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('catalog.fields.name')}</th>
              <th className={thClass}>{t('catalog.fields.slug')}</th>
              {showTeam && <th className={thClass}>{t('catalog.fields.team')}</th>}
              <th className={thClass}>{t('catalog.fields.criticality')}</th>
              <th className={thClass}>{t('catalog.fields.tags')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((product) => (
              <tr key={product.id}>
                <td className={tdClass}>
                  <Link
                    to="/products/$productId"
                    params={{ productId: String(product.id) }}
                    className={linkClass}
                  >
                    {product.name}
                  </Link>{' '}
                  {(product.archived || product.team.archived) && <ArchivedBadge />}
                </td>
                <td className={`${tdClass} font-mono`}>{product.slug}</td>
                {showTeam && <td className={tdClass}>{product.team.name}</td>}
                <td className={tdClass}>{t(`catalog.criticality.${product.criticality}`)}</td>
                <td className={tdClass}>
                  <TagChips tags={product.tags} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={products.hasNextPage}
        isFetching={products.isFetchingNextPage}
        onLoadMore={() => void products.fetchNextPage()}
      />
    </div>
  );
}

export function AssetList({ productId }: { productId: number }) {
  const { t } = useTranslation();
  const { filter, setFilter, tag, setTag, query } = useTaggedListFilter();
  const assets = useInfiniteQuery(assetsQuery(query, productId));
  const rows = assets.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-4">
        <ListControls value={filter} onChange={setFilter} />
        <TagFilter
          value={tag}
          onChange={setTag}
          label={t('catalog.tags.effectiveFilter')}
          compact
        />
      </div>
      <ListState
        isPending={assets.isPending}
        isError={assets.isError}
        empty={rows.length === 0}
        emptyText={t('catalog.product.emptyAssets')}
      />
      {rows.length > 0 && (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('catalog.fields.name')}</th>
              <th className={thClass}>{t('catalog.fields.type')}</th>
              <th className={thClass}>{t('catalog.fields.environment')}</th>
              <th className={thClass}>{t('catalog.fields.exposure')}</th>
              <th className={thClass}>{t('catalog.fields.defaultVersion')}</th>
              <th className={thClass}>{t('catalog.fields.tags')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((asset) => (
              <tr key={asset.id}>
                <td className={tdClass}>
                  <Link
                    to="/assets/$assetId"
                    params={{ assetId: String(asset.id) }}
                    className={linkClass}
                  >
                    {asset.name}
                  </Link>{' '}
                  {asset.archived && <ArchivedBadge />}
                  {asset.name !== asset.identity_key && (
                    <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                      {asset.identity_key}
                    </div>
                  )}
                </td>
                <td className={tdClass}>{t(`catalog.assetType.${asset.type}`)}</td>
                <td className={tdClass}>{t(`catalog.environment.${asset.environment}`)}</td>
                <td className={tdClass}>{t(`catalog.exposure.${asset.exposure}`)}</td>
                <td className={`${tdClass} font-mono`}>{asset.default_version.name}</td>
                <td className={tdClass}>
                  {/* The product's tags are the same on every row: the asset's own only. */}
                  <TagChips tags={asset.tags} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={assets.hasNextPage}
        isFetching={assets.isFetchingNextPage}
        onLoadMore={() => void assets.fetchNextPage()}
      />
    </div>
  );
}

interface VersionListProps {
  asset: Asset;
  /** The asset (or an ancestor) is archived, so versions cannot change. */
  readOnly: boolean;
}

export function VersionList({ asset, readOnly }: VersionListProps) {
  const { t } = useTranslation();
  const message = useCatalogErrorMessage();
  const { filter, setFilter, query } = useListFilter();
  const versions = useInfiniteQuery(versionsQuery(query, asset.id));
  const date = useDateFormat();
  const updateVersion = useUpdateVersion();
  const deleteVersion = useDeleteVersion();
  const updateAsset = useUpdateAsset(asset.id);
  const rows = versions.data?.pages.flatMap((p) => p.items) ?? [];
  const failed = [updateVersion, deleteVersion, updateAsset].find((m) => m.isError);
  const busy = updateVersion.isPending || deleteVersion.isPending || updateAsset.isPending;

  return (
    <div className="space-y-4">
      <ListControls value={filter} onChange={setFilter} />
      {failed && <ErrorAlert>{message(failed.error)}</ErrorAlert>}
      <ListState
        isPending={versions.isPending}
        isError={versions.isError}
        empty={rows.length === 0}
        emptyText={t('catalog.asset.emptyVersions')}
      />
      {rows.length > 0 && (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('catalog.fields.name')}</th>
              <th className={thClass}>{t('catalog.fields.kind')}</th>
              <th className={thClass}>{t('catalog.fields.state')}</th>
              <th className={thClass}>{t('catalog.archiving.lastScan')}</th>
              {!readOnly && <th className={thClass}>{t('catalog.fields.actions')}</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map((version) => (
              <tr key={version.id}>
                <td className={`${tdClass} font-mono`}>
                  {version.name} {version.is_default && <Badge>{t('common.default')}</Badge>}
                </td>
                <td className={tdClass}>{t(`catalog.versionKind.${version.kind}`)}</td>
                <td className={tdClass}>
                  {readOnly ? (
                    t(`catalog.versionState.${version.state}`)
                  ) : (
                    <select
                      aria-label={`${t('catalog.fields.state')}: ${version.name}`}
                      value={version.state}
                      disabled={busy}
                      onChange={(event) => {
                        updateVersion.mutate({
                          id: version.id,
                          state: event.target.value as VersionState,
                        });
                      }}
                      className="rounded-md border border-slate-300 bg-white px-2 py-1 text-sm dark:border-slate-700 dark:bg-slate-900"
                    >
                      {(version.is_default ? countedStates : versionStates).map((s) => (
                        <option key={s} value={s}>
                          {t(`catalog.versionState.${s}`)}
                        </option>
                      ))}
                    </select>
                  )}
                  {version.archived_automatically && (
                    <>
                      {' '}
                      <Badge>{t('catalog.archiving.automatic')}</Badge>
                    </>
                  )}
                </td>
                <td className={tdClass}>
                  {version.last_scan_at
                    ? date(version.last_scan_at)
                    : t('catalog.archiving.neverScanned')}
                </td>
                {!readOnly && (
                  <td className={tdClass}>
                    {!version.is_default && (
                      <div className="flex flex-wrap items-center gap-2">
                        {(version.state === 'active' || version.state === 'maintained') && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => {
                              updateAsset.mutate({ default_version_id: version.id });
                            }}
                            className={secondaryButtonClass}
                          >
                            {t('catalog.asset.makeDefault')}
                          </button>
                        )}
                        <ConfirmButton
                          label={t('common.delete')}
                          disabled={busy}
                          onConfirm={() => {
                            deleteVersion.mutate(version.id);
                          }}
                        />
                      </div>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={versions.hasNextPage}
        isFetching={versions.isFetchingNextPage}
        onLoadMore={() => void versions.fetchNextPage()}
      />
    </div>
  );
}
