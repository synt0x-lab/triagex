import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ArchivedBadge, ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import { linkClass, primaryButtonClass, sectionClass } from '@/components/styles';
import { MembersSection } from '@/features/access/role-assignments';
import { ProductArchivingSection } from '@/features/catalog/archiving';
import { ProductAssignmentSection } from '@/features/assignment/product-rules';
import { usePermissions } from '@/features/auth/permissions';
import {
  type Product,
  productQuery,
  useDeleteProduct,
  useUpdateProduct,
} from '@/features/catalog/api';
import { useCatalogErrorMessage } from '@/features/catalog/errors';
import { AssetForm, ProductForm } from '@/features/catalog/forms';
import { TagChips } from '@/features/catalog/tags';
import { AssetList } from '@/features/catalog/lists';
import { LoadFailed } from '@/features/catalog/load-failed';
import { ObjectActions } from '@/features/catalog/object-actions';
import { Dashboard } from '@/features/dashboards/dashboard';
import { Trends } from '@/features/dashboards/trends';
import { EmbeddedFindingList } from '@/features/findings/finding-list';
import { RemediationView } from '@/features/findings/remediation';
import { ProductPolicySection } from '@/features/findings/policy';
import { ProductSLAPolicySection } from '@/features/findings/sla';
import { ProductJiraSection } from '@/features/jira/product-jira';
import { formatBytes } from '@/features/scans/format';
import { ScanList } from '@/features/scans/scan-list';
import { UploadForm } from '@/features/scans/upload-form';

type Storage = NonNullable<Product['report_storage']>;

/** Uploads are refused once the quota is used up; warn from 90 % on. */
const nearlyFull = (s: Storage) => s.quota > 0 && s.used >= s.quota * 0.9;

/** The stored reports and attachments of a product against its quota. */
function ReportStorage({ storage, own }: { storage: Storage; own: boolean }) {
  const { t, i18n } = useTranslation();
  const used = formatBytes(storage.used, i18n.language);
  const parts = (
    <span className="block text-xs text-slate-500 dark:text-slate-400">
      {t('catalog.storage.parts', {
        reports: formatBytes(storage.reports, i18n.language),
        attachments: formatBytes(storage.attachments, i18n.language),
      })}
    </span>
  );
  if (storage.quota === 0) {
    return (
      <>
        {t('catalog.storage.unlimited', { used })}
        {parts}
      </>
    );
  }
  const percent = Math.min(100, Math.floor((storage.used / storage.quota) * 100));
  return (
    <>
      <span className={nearlyFull(storage) ? 'text-amber-700 dark:text-amber-400' : undefined}>
        {t(own ? 'catalog.storage.usedOwn' : 'catalog.storage.used', {
          used,
          quota: formatBytes(storage.quota, i18n.language),
          percent,
        })}
      </span>
      {parts}
    </>
  );
}

export function ProductPage({ productId }: { productId: number }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const message = useCatalogErrorMessage();
  const { can } = usePermissions();
  const product = useQuery(productQuery(productId));
  const update = useUpdateProduct(productId);
  const remove = useDeleteProduct(productId);
  const [editing, setEditing] = useState(false);
  const [creating, setCreating] = useState(false);
  const [uploading, setUploading] = useState(false);

  if (product.isPending) {
    return <Loading />;
  }
  if (product.isError) {
    return <LoadFailed error={product.error} />;
  }
  const data = product.data;
  const readOnly = data.archived || data.team.archived;
  const failed = update.isError ? update.error : remove.isError ? remove.error : null;
  const canManage = can('catalog.manage', { teamId: data.team.id, productId });
  const canImport = can('scan.import', { teamId: data.team.id, productId });
  const canViewScans = can('scan.view', { teamId: data.team.id, productId });
  const canViewFindings = can('finding.view', { teamId: data.team.id, productId });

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
        ]}
        badges={data.archived && <ArchivedBadge />}
        actions={
          canManage && (
            <ObjectActions
              archived={data.archived}
              parentArchived={data.team.archived}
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
                      to: '/teams/$teamId',
                      params: { teamId: String(data.team.id) },
                    }),
                });
              }}
            />
          )
        }
      />
      {failed !== null && <ErrorAlert>{message(failed)}</ErrorAlert>}
      {data.team.archived ? (
        <Notice>{t('catalog.parentArchivedNotice')}</Notice>
      ) : (
        data.archived && <Notice>{t('catalog.archivedNotice')}</Notice>
      )}

      {editing ? (
        <section className={sectionClass}>
          <ProductForm
            product={data}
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
          <dt className="text-slate-500">{t('catalog.fields.slug')}</dt>
          <dd className="font-mono">{data.slug}</dd>
          <dt className="text-slate-500">{t('catalog.fields.criticality')}</dt>
          <dd>{t(`catalog.criticality.${data.criticality}`)}</dd>
          {data.tags.length > 0 && (
            <>
              <dt className="text-slate-500">{t('catalog.fields.tags')}</dt>
              <dd>
                <TagChips tags={data.tags} />
              </dd>
            </>
          )}
          {data.report_storage && (
            <>
              <dt className="text-slate-500">{t('catalog.fields.reportStorage')}</dt>
              <dd>
                <ReportStorage
                  storage={data.report_storage}
                  own={data.report_quota !== undefined}
                />
              </dd>
            </>
          )}
          {data.description && (
            <>
              <dt className="text-slate-500">{t('catalog.fields.description')}</dt>
              <dd className="whitespace-pre-line">{data.description}</dd>
            </>
          )}
        </dl>
      )}

      {canViewFindings && (
        <section aria-labelledby="product-dashboard" className="space-y-4">
          <h2 id="product-dashboard" className="text-lg font-medium">
            {t('dashboard.title')}
          </h2>
          <Dashboard scope={{ kind: 'product', productId }} idPrefix="product" />
          <Trends scope={{ kind: 'product', productId }} idPrefix="product" />
        </section>
      )}

      <section aria-labelledby="product-assets" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 id="product-assets" className="text-lg font-medium">
              {t('catalog.product.assets')}
            </h2>
            <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
              {t('catalog.product.assetsIntro')}
            </p>
          </div>
          {canManage && !readOnly && !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('catalog.product.newAsset')}
            </button>
          )}
        </div>
        {creating && (
          <div className={sectionClass}>
            <AssetForm
              productId={productId}
              productTags={data.tags}
              onDone={(asset) =>
                void navigate({ to: '/assets/$assetId', params: { assetId: String(asset.id) } })
              }
              onCancel={() => {
                setCreating(false);
              }}
            />
          </div>
        )}
        <AssetList productId={productId} />
      </section>

      {canViewFindings && (
        <section aria-labelledby="product-findings" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <h2 id="product-findings" className="text-lg font-medium">
              {t('findings.title')}
            </h2>
            <Link to="/findings" search={{ product: productId }} className={`${linkClass} text-sm`}>
              {t('findings.openFullList')}
            </Link>
          </div>
          <EmbeddedFindingList scope={{ productId }} />
        </section>
      )}

      {canViewFindings && (
        <section aria-labelledby="product-remediation" className="space-y-4">
          <div className="space-y-1">
            <h2 id="product-remediation" className="text-lg font-medium">
              {t('remediation.title')}
            </h2>
            <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
              {t('remediation.productIntro')}
            </p>
          </div>
          <RemediationView scope={{ kind: 'product', productId }} />
        </section>
      )}

      {canViewScans && (
        <section aria-labelledby="product-scans" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <h2 id="product-scans" className="text-lg font-medium">
                {t('scans.title')}
              </h2>
              <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
                {t('scans.productIntro')}
              </p>
            </div>
            {canImport && !readOnly && !uploading && (
              <button
                type="button"
                onClick={() => {
                  setUploading(true);
                }}
                className={primaryButtonClass}
              >
                {t('scans.uploadReport')}
              </button>
            )}
          </div>
          {uploading && (
            <div className={sectionClass}>
              <UploadForm
                product={data.slug}
                onDone={(scan) =>
                  void navigate({ to: '/scans/$scanId', params: { scanId: String(scan.id) } })
                }
                onCancel={() => {
                  setUploading(false);
                }}
              />
            </div>
          )}
          {data.report_storage && nearlyFull(data.report_storage) && (
            <Notice>{t('catalog.storage.nearlyFull')}</Notice>
          )}
          <ScanList filter={{ productId }} />
        </section>
      )}

      {canViewFindings && <ProductPolicySection productId={productId} />}
      {canViewFindings && <ProductSLAPolicySection productId={productId} />}
      <ProductArchivingSection product={data} canManage={canManage} />
      <ProductJiraSection productId={productId} canManage={canManage} readOnly={readOnly} />
      <ProductAssignmentSection productId={productId} canManage={canManage} readOnly={readOnly} />

      <MembersSection
        scope={{ type: 'product', teamId: data.team.id, productId }}
        archived={readOnly}
      />
    </div>
  );
}
