import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import { assetQuery } from '@/features/catalog/api';
import { LoadFailed } from '@/features/catalog/load-failed';
import { useCreateManualFinding } from '@/features/manual/api';
import { ContentFields } from '@/features/manual/content-form';
import { type ContentValues, contentInput, emptyContent } from '@/features/manual/content-values';
import { useManualErrorMessage } from '@/features/manual/errors';
import { VersionPicker } from '@/features/manual/versions';

/**
 * Enters a finding by hand on an asset: it is reported in the chosen
 * versions (default: the asset's default version) through a manual scan, and then
 * triaged like any other finding. Evidence is added on the finding's page.
 */
export function NewFindingPage({ assetId }: { assetId: number }) {
  const { t } = useTranslation();
  const dayId = useId();
  const navigate = useNavigate();
  const asset = useQuery(assetQuery(assetId));
  const create = useCreateManualFinding();
  const message = useManualErrorMessage();
  const [content, setContent] = useState<ContentValues>(emptyContent);
  const [versions, setVersions] = useState<number[]>([]);
  const [discoveredOn, setDiscoveredOn] = useState('');

  if (asset.isPending) {
    return <Loading />;
  }
  if (asset.isError) {
    return <LoadFailed error={asset.error} />;
  }
  const a = asset.data;

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    create.mutate(
      {
        ...contentInput(content),
        asset_id: assetId,
        ...(versions.length > 0 ? { version_ids: versions } : {}),
        ...(discoveredOn ? { discovered_on: discoveredOn } : {}),
      },
      {
        onSuccess: (id) =>
          void navigate({ to: '/findings/$findingId', params: { findingId: String(id) } }),
      },
    );
  }

  return (
    <div className="max-w-3xl space-y-6">
      <PageHeader
        title={t('manual.new')}
        breadcrumbs={[
          <Link
            key="product"
            to="/products/$productId"
            params={{ productId: String(a.product.id) }}
            className={linkClass}
          >
            {a.product.name}
          </Link>,
          <Link
            key="asset"
            to="/assets/$assetId"
            params={{ assetId: String(a.id) }}
            className={`${linkClass} break-all`}
          >
            {a.name}
          </Link>,
        ]}
      >
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('manual.newHint')}</p>
      </PageHeader>
      <form onSubmit={submit} className="space-y-6">
        <ContentFields value={content} onChange={setContent} />
        <VersionPicker assetId={assetId} value={versions} onChange={setVersions} />
        <div className="space-y-1">
          <label htmlFor={dayId} className="block text-sm font-medium">
            {t('manual.fields.discoveredOn')}
            <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
              ({t('common.optional')})
            </span>
          </label>
          <input
            id={dayId}
            type="date"
            value={discoveredOn}
            onChange={(event) => {
              setDiscoveredOn(event.target.value);
            }}
            className={`${inputClass} max-w-xs`}
          />
        </div>
        {create.isError && <ErrorAlert>{message(create.error)}</ErrorAlert>}
        <div className="flex gap-2">
          <button type="submit" disabled={create.isPending} className={primaryButtonClass}>
            {t('manual.create')}
          </button>
          <Link
            to="/assets/$assetId"
            params={{ assetId: String(assetId) }}
            className={secondaryButtonClass}
          >
            {t('common.cancel')}
          </Link>
        </div>
      </form>
    </div>
  );
}
