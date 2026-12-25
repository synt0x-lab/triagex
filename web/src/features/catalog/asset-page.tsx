import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ArchivedBadge, ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import { linkClass, primaryButtonClass, sectionClass } from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { assetQuery, useDeleteAsset, useUpdateAsset, versionsQuery } from '@/features/catalog/api';
import { useCatalogErrorMessage } from '@/features/catalog/errors';
import { AssetForm, VersionForm } from '@/features/catalog/forms';
import { TagChips } from '@/features/catalog/tags';
import { VersionList } from '@/features/catalog/lists';
import { LoadFailed } from '@/features/catalog/load-failed';
import { ObjectActions } from '@/features/catalog/object-actions';
import { VersionComponents } from '@/features/components/version-components';
import { EmbeddedFindingList } from '@/features/findings/finding-list';
import { AssetRemediation } from '@/features/findings/remediation';
import { ScanList } from '@/features/scans/scan-list';

export function AssetPage({ assetId }: { assetId: number }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const message = useCatalogErrorMessage();
  const { can } = usePermissions();
  const asset = useQuery(assetQuery(assetId));
  const update = useUpdateAsset(assetId);
  const remove = useDeleteAsset(assetId);
  const [editing, setEditing] = useState(false);
  const [creating, setCreating] = useState(false);
  // The versions to filter the findings by (archived ones included: they keep findings).
  const versions = useInfiniteQuery(versionsQuery({ q: '', includeArchived: true }, assetId));

  if (asset.isPending) {
    return <Loading />;
  }
  if (asset.isError) {
    return <LoadFailed error={asset.error} />;
  }
  const data = asset.data;
  const parentArchived = data.product.archived || data.team.archived;
  const readOnly = data.archived || parentArchived;
  const failed = update.isError ? update.error : remove.isError ? remove.error : null;
  const canManage = can('catalog.manage', { teamId: data.team.id, productId: data.product.id });

  return (
    <div className="space-y-6">
      <PageHeader
        title={data.name}
        breadcrumbs={[
          <Link key="teams" to="/teams" className={linkClass}>
            {t('nav.teams')}
          </Link>,
          <Link
            key="team"
            to="/teams/$teamId"
            params={{ teamId: String(data.team.id) }}
            className={linkClass}
          >
            {data.team.name}
          </Link>,
          <Link
            key="product"
            to="/products/$productId"
            params={{ productId: String(data.product.id) }}
            className={linkClass}
          >
            {data.product.name}
          </Link>,
        ]}
        badges={data.archived && <ArchivedBadge />}
        actions={
          <>
            {/* Findings entered by hand. */}
            {!data.archived &&
              can('finding.create', { teamId: data.team.id, productId: data.product.id }) && (
                <Link
                  to="/assets/$assetId/findings/new"
                  params={{ assetId: String(data.id) }}
                  className={primaryButtonClass}
                >
                  {t('manual.new')}
                </Link>
              )}
            {canManage && (
              <ObjectActions
                archived={data.archived}
                parentArchived={parentArchived}
                editing={editing}
                busy={update.isPending || remove.isPending}
                onEdit={() => {
                  setEditing(true);
                }}
                onArchive={(archived) => {
                  update.mutate({ archived });
                }}
                onDelete={() => {
                  remove.mutate(undefined, {
                    onSuccess: () =>
                      void navigate({
                        to: '/products/$productId',
                        params: { productId: String(data.product.id) },
                      }),
                  });
                }}
              />
            )}
          </>
        }
      />
      {failed !== null && <ErrorAlert>{message(failed)}</ErrorAlert>}
      {parentArchived ? (
        <Notice>{t('catalog.parentArchivedNotice')}</Notice>
      ) : (
        data.archived && <Notice>{t('catalog.archivedNotice')}</Notice>
      )}

      {editing ? (
        <section className={sectionClass}>
          <AssetForm
            asset={data}
            onDone={() => {
              setEditing(false);
            }}
            onCancel={() => {
              setEditing(false);
            }}
          />
        </section>
      ) : (
        <dl className="grid max-w-2xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
          <dt className="text-slate-500">{t('catalog.fields.type')}</dt>
          <dd>{t(`catalog.assetType.${data.type}`)}</dd>
          <dt className="text-slate-500">{t('catalog.fields.identityKey')}</dt>
          <dd className="font-mono break-all">{data.identity_key}</dd>
          <dt className="text-slate-500">{t('catalog.fields.environment')}</dt>
          <dd>{t(`catalog.environment.${data.environment}`)}</dd>
          <dt className="text-slate-500">{t('catalog.fields.exposure')}</dt>
          <dd>{t(`catalog.exposure.${data.exposure}`)}</dd>
          <dt className="text-slate-500">{t('catalog.fields.criticality')}</dt>
          <dd>
            {data.criticality === 'inherit'
              ? t('catalog.hints.inheritedCriticality', {
                  value: t(`catalog.criticality.${data.effective_criticality}`),
                })
              : t(`catalog.criticality.${data.criticality}`)}
          </dd>
          <dt className="text-slate-500">{t('catalog.fields.defaultVersion')}</dt>
          <dd className="font-mono">{data.default_version.name}</dd>
          {(data.tags.length > 0 || data.product_tags.length > 0) && (
            <>
              <dt className="text-slate-500">{t('catalog.fields.tags')}</dt>
              <dd>
                <TagChips tags={data.tags} inherited={data.product_tags} />
              </dd>
            </>
          )}
        </dl>
      )}

      <section aria-labelledby="asset-versions" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 id="asset-versions" className="text-lg font-medium">
              {t('catalog.asset.versions')}
            </h2>
            <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
              {data.versioned ? t('catalog.asset.versionsIntro') : t('catalog.asset.notVersioned')}
            </p>
          </div>
          {canManage && data.versioned && !readOnly && !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('catalog.asset.newVersion')}
            </button>
          )}
        </div>
        {creating && (
          <div className={sectionClass}>
            <VersionForm
              assetId={assetId}
              assetType={data.type}
              onDone={() => {
                setCreating(false);
              }}
              onCancel={() => {
                setCreating(false);
              }}
            />
          </div>
        )}
        <VersionList asset={data} readOnly={readOnly || !canManage} />
      </section>

      {can('finding.view', { teamId: data.team.id, productId: data.product.id }) && (
        <section aria-labelledby="asset-findings" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <h2 id="asset-findings" className="text-lg font-medium">
              {t('findings.title')}
            </h2>
            <Link
              to="/findings"
              search={{ product: data.product.id, asset: assetId }}
              className={`${linkClass} text-sm`}
            >
              {t('findings.openFullList')}
            </Link>
          </div>
          <EmbeddedFindingList
            scope={{
              productId: data.product.id,
              assetId,
              versions: data.versioned
                ? (versions.data?.pages.flatMap((p) => p.items) ?? []).map((v) => ({
                    id: v.id,
                    name: v.name,
                  }))
                : undefined,
            }}
          />
        </section>
      )}

      {can('finding.view', { teamId: data.team.id, productId: data.product.id }) && (
        <section aria-labelledby="asset-remediation" className="space-y-4">
          <div className="space-y-1">
            <h2 id="asset-remediation" className="text-lg font-medium">
              {t('remediation.title')}
            </h2>
            <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
              {t('remediation.intro')}
            </p>
          </div>
          <AssetRemediation
            productId={data.product.id}
            assetId={assetId}
            defaultVersionId={data.default_version.id}
            versions={
              data.versioned
                ? (versions.data?.pages.flatMap((p) => p.items) ?? []).map((v) => ({
                    id: v.id,
                    name: v.name,
                  }))
                : undefined
            }
          />
        </section>
      )}

      {can('finding.view', { teamId: data.team.id, productId: data.product.id }) && (
        <section aria-labelledby="asset-components" className="space-y-4">
          <div className="space-y-1">
            <h2 id="asset-components" className="text-lg font-medium">
              {t('components.sectionTitle')}
            </h2>
            <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
              {t('components.sectionIntro')}
            </p>
          </div>
          <VersionComponents
            defaultVersionId={data.default_version.id}
            canExport={can('finding.export', { teamId: data.team.id, productId: data.product.id })}
            versions={(data.versioned
              ? (versions.data?.pages.flatMap((p) => p.items) ?? [])
              : [data.default_version]
            ).map((v) => ({ id: v.id, name: v.name }))}
          />
        </section>
      )}

      {can('scan.view', { teamId: data.team.id, productId: data.product.id }) && (
        <section aria-labelledby="asset-scans" className="space-y-4">
          <h2 id="asset-scans" className="text-lg font-medium">
            {t('scans.title')}
          </h2>
          <ScanList filter={{ assetId }} />
        </section>
      )}
    </div>
  );
}
