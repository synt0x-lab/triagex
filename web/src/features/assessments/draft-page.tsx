import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { type SubmitEvent, useId, useState } from 'react';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { SelectField } from '@/components/fields';
import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
  sectionClass,
} from '@/components/styles';
import {
  type Assessment,
  type Draft,
  assessmentQuery,
  draftQuery,
  ownerFilesQuery,
  useCreateDraft,
  useDeleteDraft,
  useUpdateDraft,
} from '@/features/assessments/api';
import { OwnerFiles } from '@/features/assessments/files';
import { assetsQuery } from '@/features/catalog/api';
import { LoadFailed } from '@/features/catalog/load-failed';
import { UserName } from '@/features/findings/badges';
import { ContentFields } from '@/features/manual/content-form';
import {
  type ContentValues,
  contentInput,
  contentValues,
  emptyContent,
} from '@/features/manual/content-values';
import { useManualErrorMessage } from '@/features/manual/errors';
import { ManualContentView } from '@/features/manual/manual-panel';
import { VersionPicker } from '@/features/manual/versions';

/**
 * The assets a draft of a product may be about: the assessment's assets of the
 * product, or all of its assets when the whole product is in scope.
 */
function useScopeAssets(assessment: Assessment, productId: number) {
  const listed = assessment.assets.filter((a) => a.product_id === productId);
  const all = useInfiniteQuery({
    ...assetsQuery({ q: '', includeArchived: false }, productId),
    enabled: productId !== 0 && listed.length === 0,
  });
  if (listed.length > 0) {
    return listed.map((a) => ({ id: a.id, name: a.name }));
  }
  return all.data?.pages.flatMap((p) => p.items).map((a) => ({ id: a.id, name: a.name })) ?? [];
}

/** Creates or changes a draft. */
function DraftForm({
  assessment,
  draft,
  onDone,
  onCancel,
}: {
  assessment: Assessment;
  draft?: Draft | undefined;
  onDone: (id: number) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const dayId = useId();
  const create = useCreateDraft(assessment.id);
  const update = useUpdateDraft(draft?.id ?? 0);
  const message = useManualErrorMessage();
  // A draft keeps its product; a new one is written in a product where the caller
  // writes drafts.
  const products = assessment.products.filter((p) =>
    draft ? p.id === draft.product_id : assessment.access.write_in.includes(p.id),
  );
  const [productId, setProductId] = useState(draft?.product_id ?? products[0]?.id ?? 0);
  const assets = useScopeAssets(assessment, productId);
  const [assetId, setAssetId] = useState(draft?.asset_id ?? 0);
  const [versions, setVersions] = useState<number[]>(draft?.version_ids ?? []);
  const [discoveredOn, setDiscoveredOn] = useState(draft?.discovered_on ?? '');
  const [content, setContent] = useState<ContentValues>(
    draft ? contentValues(draft.content) : emptyContent,
  );
  // The first asset in scope until one is picked.
  const asset = assets.some((a) => a.id === assetId) ? assetId : (assets[0]?.id ?? 0);
  const mutation = draft ? update : create;

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const input = {
      ...contentInput(content),
      asset_id: asset,
      version_ids: versions,
      ...(discoveredOn ? { discovered_on: discoveredOn } : {}),
    };
    if (draft) {
      update.mutate(
        { ...input, revision: draft.revision },
        {
          onSuccess: () => {
            onDone(draft.id);
          },
        },
      );
    } else {
      create.mutate(input, { onSuccess: onDone });
    }
  }

  return (
    <form onSubmit={submit} className="max-w-3xl space-y-4">
      {products.length > 1 && (
        <SelectField<number>
          label={t('findings.fields.product')}
          value={productId}
          options={products.map((p) => p.id)}
          optionLabel={(id) => products.find((p) => p.id === id)?.name ?? String(id)}
          onChange={(id) => {
            setProductId(id);
            setVersions([]);
          }}
        />
      )}
      {assets.length > 0 ? (
        <SelectField<number>
          label={t('findings.fields.asset')}
          value={asset}
          options={assets.map((a) => a.id)}
          optionLabel={(id) => assets.find((a) => a.id === id)?.name ?? String(id)}
          onChange={(id) => {
            setAssetId(id);
            setVersions([]);
          }}
        />
      ) : (
        <p className="text-sm text-slate-500">{t('assessments.form.noAssets')}</p>
      )}
      {asset !== 0 && <VersionPicker assetId={asset} value={versions} onChange={setVersions} />}
      <ContentFields value={content} onChange={setContent} />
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
      {mutation.isError && <ErrorAlert>{message(mutation.error)}</ErrorAlert>}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={mutation.isPending || asset === 0}
          className={primaryButtonClass}
        >
          {draft ? t('common.save') : t('assessments.drafts.create')}
        </button>
        <button type="button" className={secondaryButtonClass} onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/** The breadcrumbs of draft pages: the assessments and the draft's assessment. */
function breadcrumbs(t: TFunction, assessment: Assessment) {
  return [
    <Link key="list" to="/assessments" className={linkClass}>
      {t('nav.assessments')}
    </Link>,
    <Link
      key="assessment"
      to="/assessments/$assessmentId"
      params={{ assessmentId: String(assessment.id) }}
      className={linkClass}
    >
      {assessment.name}
    </Link>,
  ];
}

/** Writes a new draft in an assessment. */
export function NewDraftPage({ assessmentId }: { assessmentId: number }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const assessment = useQuery(assessmentQuery(assessmentId));
  if (assessment.isPending) {
    return <Loading />;
  }
  if (assessment.isError) {
    return <LoadFailed error={assessment.error} />;
  }
  return (
    <div className="space-y-6">
      <PageHeader title={t('assessments.drafts.new')} breadcrumbs={breadcrumbs(t, assessment.data)}>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('assessments.drafts.newHint')}
        </p>
      </PageHeader>
      <DraftForm
        assessment={assessment.data}
        onDone={(id) => void navigate({ to: '/drafts/$draftId', params: { draftId: String(id) } })}
        onCancel={() =>
          void navigate({
            to: '/assessments/$assessmentId',
            params: { assessmentId: String(assessmentId) },
          })
        }
      />
    </div>
  );
}

/**
 * A draft: visible only to whoever writes drafts of its product in the
 * assessment. Its files become evidence of the finding when it is published.
 */
export function DraftPage({ draftId }: { draftId: number }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const draft = useQuery(draftQuery(draftId));
  const assessment = useQuery({
    ...assessmentQuery(draft.data?.assessment_id ?? 0),
    enabled: draft.data !== undefined,
  });
  const files = useQuery(ownerFilesQuery({ type: 'draft', id: draftId }));
  const remove = useDeleteDraft();
  const message = useManualErrorMessage();
  const [editing, setEditing] = useState(false);

  if (draft.isError) {
    return <LoadFailed error={draft.error} />;
  }
  if (assessment.isError) {
    return <LoadFailed error={assessment.error} />;
  }
  if (draft.isPending || assessment.isPending) {
    return <Loading />;
  }
  const d = draft.data;
  const a = assessment.data;
  const published = d.finding_id !== undefined;
  const writable = !published && a.status !== 'completed';
  const back = () =>
    void navigate({ to: '/assessments/$assessmentId', params: { assessmentId: String(a.id) } });

  return (
    <div className="space-y-6">
      <PageHeader
        title={d.content.title}
        breadcrumbs={breadcrumbs(t, a)}
        actions={
          writable &&
          !editing && (
            <>
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() => {
                  setEditing(true);
                }}
              >
                {t('common.edit')}
              </button>
              <ConfirmButton
                label={t('common.delete')}
                disabled={remove.isPending}
                onConfirm={() => {
                  remove.mutate(d.id, { onSuccess: back });
                }}
              />
            </>
          )
        }
      >
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {d.asset_name} · {t('assessments.drafts.author')} <UserName user={d.created_by} />
        </p>
      </PageHeader>
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
      {published && d.finding_id !== undefined && (
        <Notice>
          {t('assessments.drafts.isPublished')}{' '}
          <Link
            to="/findings/$findingId"
            params={{ findingId: String(d.finding_id) }}
            className={linkClass}
          >
            {t('assessments.drafts.publishedFinding')}
          </Link>
        </Notice>
      )}
      {editing ? (
        <section className={sectionClass}>
          <DraftForm
            assessment={a}
            draft={d}
            onDone={() => {
              setEditing(false);
            }}
            onCancel={() => {
              setEditing(false);
            }}
          />
        </section>
      ) : (
        <ManualContentView content={d.content} files={files.data} />
      )}
      <section className="space-y-2">
        <h2 className="text-lg font-semibold">{t('attachments.title')}</h2>
        <p className="max-w-prose text-xs text-slate-500 dark:text-slate-400">
          {t('assessments.files.draftHint', { example: '![screenshot](attachment:ID)' })}
        </p>
        <OwnerFiles owner={{ type: 'draft', id: d.id }} canUpload={writable} canDelete={writable} />
      </section>
    </div>
  );
}
