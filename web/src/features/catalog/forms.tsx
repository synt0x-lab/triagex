import { useQuery } from '@tanstack/react-query';
import { type ReactNode, type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { CheckboxField, SelectField, TextAreaField, TextField } from '@/components/fields';
import { ErrorAlert } from '@/components/feedback';
import { primaryButtonClass, secondaryButtonClass } from '@/components/styles';
import {
  type Asset,
  type AssetCriticality,
  assetCriticalities,
  type AssetType,
  assetTypes,
  criticalities,
  type Criticality,
  type Environment,
  environments,
  type Exposure,
  exposures,
  type Product,
  type Team,
  teamOptionsQuery,
  useCreateAsset,
  useCreateProduct,
  useCreateTeam,
  useCreateVersion,
  useUpdateAsset,
  useUpdateProduct,
  useUpdateTeam,
  versionedAssetTypes,
  type VersionKind,
  versionKinds,
} from '@/features/catalog/api';
import { usePermissions } from '@/features/auth/permissions';
import { useCatalogErrorMessage } from '@/features/catalog/errors';
import { formatGiB, gibPattern, parseGiB } from '@/features/catalog/quota';
import { TagPicker } from '@/features/catalog/tags';

/** Whether two tag lists differ (both sorted). */
const tagsChanged = (a: readonly string[], b: readonly string[]) =>
  a.length !== b.length || a.some((tag, i) => tag !== b[i]);

/** Slugs: lowercase letters, digits and inner hyphens (validated again by the server). */
const slugPattern = '[a-z0-9](?:[a-z0-9\\-]{0,62}[a-z0-9])?';

interface FormShellProps {
  onSubmit: () => void;
  onCancel?: (() => void) | undefined;
  pending: boolean;
  error: unknown;
  canSubmit: boolean;
  submitLabel: string;
  pendingLabel: string;
  children: ReactNode;
}

function FormShell(props: FormShellProps) {
  const { t } = useTranslation();
  const message = useCatalogErrorMessage();
  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    props.onSubmit();
  }
  return (
    <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
      {props.error !== null && <ErrorAlert>{message(props.error)}</ErrorAlert>}
      {props.children}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={props.pending || !props.canSubmit}
          className={primaryButtonClass}
        >
          {props.pending ? props.pendingLabel : props.submitLabel}
        </button>
        {props.onCancel && (
          <button type="button" onClick={props.onCancel} className={secondaryButtonClass}>
            {t('common.cancel')}
          </button>
        )}
      </div>
    </form>
  );
}

/** Labels of the submit button of create and edit forms. */
function useSubmitLabels(editing: boolean) {
  const { t } = useTranslation();
  return editing
    ? { submitLabel: t('common.save'), pendingLabel: t('common.saving') }
    : { submitLabel: t('common.create'), pendingLabel: t('common.creating') };
}

interface TeamFormProps {
  /** The team to edit; a new team is created without it. */
  team?: Team | undefined;
  onDone: (team: Team) => void;
  onCancel?: (() => void) | undefined;
}

export function TeamForm({ team, onDone, onCancel }: TeamFormProps) {
  const { t } = useTranslation();
  const [slug, setSlug] = useState(team?.slug ?? '');
  const [name, setName] = useState(team?.name ?? '');
  const [description, setDescription] = useState(team?.description ?? '');
  const create = useCreateTeam();
  const update = useUpdateTeam(team?.id ?? 0);
  const mutation = team ? update : create;

  return (
    <FormShell
      {...useSubmitLabels(Boolean(team))}
      onSubmit={() => {
        mutation.mutate({ slug, name, description }, { onSuccess: onDone });
      }}
      onCancel={onCancel}
      pending={mutation.isPending}
      error={mutation.error}
      canSubmit={slug.trim() !== '' && name.trim() !== ''}
    >
      <TextField
        label={t('catalog.fields.name')}
        value={name}
        onChange={setName}
        required
        maxLength={128}
      />
      <TextField
        label={t('catalog.fields.slug')}
        value={slug}
        onChange={setSlug}
        hint={t('catalog.hints.teamSlug')}
        required
        maxLength={64}
        pattern={slugPattern}
        mono
      />
      <TextAreaField
        label={t('catalog.fields.description')}
        value={description}
        onChange={setDescription}
        maxLength={2000}
      />
    </FormShell>
  );
}

interface ProductFormProps {
  product?: Product | undefined;
  /** Team of a new product; without it the user picks one. */
  teamId?: number | undefined;
  onDone: (product: Product) => void;
  onCancel?: (() => void) | undefined;
}

export function ProductForm({ product, teamId, onDone, onCancel }: ProductFormProps) {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const pickTeam = !product && teamId === undefined;
  const teams = useQuery({ ...teamOptionsQuery, enabled: pickTeam });
  const [selectedTeam, setSelectedTeam] = useState<number>(0);
  const [slug, setSlug] = useState(product?.slug ?? '');
  const [name, setName] = useState(product?.name ?? '');
  const [description, setDescription] = useState(product?.description ?? '');
  const [criticality, setCriticality] = useState<Criticality>(product?.criticality ?? 'medium');
  const [autoCreateAssets, setAutoCreateAssets] = useState(product?.auto_create_assets ?? true);
  const [tags, setTags] = useState<string[]>(product?.tags ?? []);
  // The report quota is set by global catalog managers only, so that a team cannot
  // raise its own; empty means the instance default.
  const manageQuota = product !== undefined && can('catalog.manage');
  const initialQuota = product?.report_quota ? formatGiB(product.report_quota) : '';
  const [quota, setQuota] = useState(initialQuota);
  const quotaBytes = parseGiB(quota);
  const create = useCreateProduct();
  const update = useUpdateProduct(product?.id ?? 0);

  // Only teams the user may create products in.
  const teamList = (teams.data ?? []).filter((tm) => can('catalog.manage', { teamId: tm.id }));
  const team = teamId ?? (selectedTeam > 0 ? selectedTeam : (teamList[0]?.id ?? 0));
  const pending = create.isPending || update.isPending;
  const fields = { slug, name, description, criticality, auto_create_assets: autoCreateAssets };
  // Sent only when changed: the server checks the permission whenever it is given.
  const quotaChange =
    manageQuota && quota.trim() !== initialQuota && quotaBytes !== undefined
      ? { report_quota: quotaBytes }
      : {};
  // New products send tags only when they have some; edits only when they changed.
  const tagChange = (product ? tagsChanged(product.tags, tags) : tags.length > 0) ? { tags } : {};

  return (
    <FormShell
      {...useSubmitLabels(Boolean(product))}
      onSubmit={() => {
        if (product) {
          update.mutate({ ...fields, ...quotaChange, ...tagChange }, { onSuccess: onDone });
        } else {
          create.mutate({ ...fields, ...tagChange, team_id: team }, { onSuccess: onDone });
        }
      }}
      onCancel={onCancel}
      pending={pending}
      error={product ? update.error : create.error}
      canSubmit={
        slug.trim() !== '' &&
        name.trim() !== '' &&
        (product !== undefined || team > 0) &&
        (!manageQuota || quotaBytes !== undefined)
      }
    >
      {pickTeam && teamList.length > 0 && (
        <SelectField
          label={t('catalog.fields.team')}
          value={team}
          options={teamList.map((tm) => tm.id)}
          optionLabel={(id) => teamList.find((tm) => tm.id === id)?.name ?? ''}
          onChange={setSelectedTeam}
        />
      )}
      <TextField
        label={t('catalog.fields.name')}
        value={name}
        onChange={setName}
        required
        maxLength={128}
      />
      <TextField
        label={t('catalog.fields.slug')}
        value={slug}
        onChange={setSlug}
        hint={t('catalog.hints.productSlug')}
        required
        maxLength={64}
        pattern={slugPattern}
        mono
      />
      <SelectField
        label={t('catalog.fields.criticality')}
        value={criticality}
        options={criticalities}
        optionLabel={(c) => t(`catalog.criticality.${c}`)}
        onChange={setCriticality}
      />
      <TagPicker value={tags} onChange={setTags} hint={t('catalog.hints.productTags')} />
      <CheckboxField
        label={t('catalog.fields.autoCreateAssets')}
        checked={autoCreateAssets}
        onChange={setAutoCreateAssets}
        hint={t('catalog.hints.autoCreateAssets')}
      />
      {manageQuota && (
        <TextField
          label={t('catalog.fields.reportQuota')}
          value={quota}
          onChange={setQuota}
          hint={t('catalog.hints.reportQuota')}
          pattern={gibPattern}
          placeholder={t('catalog.defaultQuota')}
          mono
        />
      )}
      <TextAreaField
        label={t('catalog.fields.description')}
        value={description}
        onChange={setDescription}
        maxLength={2000}
      />
    </FormShell>
  );
}

interface AssetFormProps {
  asset?: Asset | undefined;
  /** Product of a new asset. */
  productId?: number | undefined;
  /** Tags of the new asset's product, which it inherits. */
  productTags?: readonly string[] | undefined;
  onDone: (asset: Asset) => void;
  onCancel?: (() => void) | undefined;
}

export function AssetForm({ asset, productId, productTags, onDone, onCancel }: AssetFormProps) {
  const { t } = useTranslation();
  const [type, setType] = useState<AssetType>(asset?.type ?? 'repository');
  const [identifier, setIdentifier] = useState(asset?.identity_key ?? '');
  const [name, setName] = useState(asset?.name ?? '');
  const [environment, setEnvironment] = useState<Environment>(asset?.environment ?? 'none');
  const [exposure, setExposure] = useState<Exposure>(asset?.exposure ?? 'unknown');
  const [criticality, setCriticality] = useState<AssetCriticality>(asset?.criticality ?? 'inherit');
  const [defaultVersion, setDefaultVersion] = useState('');
  const [tags, setTags] = useState<string[]>(asset?.tags ?? []);
  const create = useCreateAsset();
  const update = useUpdateAsset(asset?.id ?? 0);

  const common = { identifier, environment, exposure, criticality };
  return (
    <FormShell
      {...useSubmitLabels(Boolean(asset))}
      onSubmit={() => {
        if (asset) {
          update.mutate(
            {
              ...common,
              name: name.trim() || asset.identity_key,
              ...(tagsChanged(asset.tags, tags) ? { tags } : {}),
            },
            { onSuccess: onDone },
          );
          return;
        }
        create.mutate(
          {
            ...common,
            product_id: productId ?? 0,
            type,
            ...(tags.length > 0 ? { tags } : {}),
            ...(name.trim() ? { name } : {}),
            ...(defaultVersion.trim() && versionedAssetTypes.includes(type)
              ? { default_version: { name: defaultVersion } }
              : {}),
          },
          { onSuccess: onDone },
        );
      }}
      onCancel={onCancel}
      pending={create.isPending || update.isPending}
      error={asset ? update.error : create.error}
      canSubmit={identifier.trim() !== ''}
    >
      {!asset && (
        <SelectField
          label={t('catalog.fields.type')}
          value={type}
          options={assetTypes}
          optionLabel={(v) => t(`catalog.assetType.${v}`)}
          onChange={setType}
        />
      )}
      <TextField
        label={t('catalog.fields.identifier')}
        value={identifier}
        onChange={setIdentifier}
        hint={t('catalog.hints.identifier')}
        required
        maxLength={2048}
        mono
      />
      <TextField
        label={t('catalog.fields.name')}
        value={name}
        onChange={setName}
        hint={t('catalog.hints.assetName')}
        maxLength={255}
      />
      {!asset && versionedAssetTypes.includes(type) && (
        <TextField
          label={t('catalog.fields.defaultVersion')}
          value={defaultVersion}
          onChange={setDefaultVersion}
          hint={t('catalog.hints.defaultVersion')}
          maxLength={255}
          mono
        />
      )}
      <SelectField
        label={t('catalog.fields.environment')}
        value={environment}
        options={environments}
        optionLabel={(v) => t(`catalog.environment.${v}`)}
        onChange={setEnvironment}
      />
      <SelectField
        label={t('catalog.fields.exposure')}
        value={exposure}
        options={exposures}
        optionLabel={(v) => t(`catalog.exposure.${v}`)}
        onChange={setExposure}
      />
      <SelectField
        label={t('catalog.fields.criticality')}
        value={criticality}
        options={assetCriticalities}
        optionLabel={(v) => t(`catalog.criticality.${v}`)}
        onChange={setCriticality}
      />
      <TagPicker
        value={tags}
        onChange={setTags}
        inherited={asset?.product_tags ?? productTags}
        hint={t('catalog.hints.assetTags')}
      />
    </FormShell>
  );
}

interface VersionFormProps {
  assetId: number;
  assetType: AssetType;
  onDone: () => void;
  onCancel?: (() => void) | undefined;
}

export function VersionForm({ assetId, assetType, onDone, onCancel }: VersionFormProps) {
  const { t } = useTranslation();
  const [name, setName] = useState('');
  const [kind, setKind] = useState<VersionKind>(assetType === 'repository' ? 'branch' : 'release');
  const create = useCreateVersion(assetId);

  return (
    <FormShell
      {...useSubmitLabels(false)}
      onSubmit={() => {
        create.mutate({ name, kind }, { onSuccess: onDone });
      }}
      onCancel={onCancel}
      pending={create.isPending}
      error={create.error}
      canSubmit={name.trim() !== ''}
    >
      <TextField
        label={t('catalog.fields.name')}
        value={name}
        onChange={setName}
        required
        maxLength={255}
        placeholder="release/2.x"
        mono
      />
      <SelectField
        label={t('catalog.fields.kind')}
        value={kind}
        options={versionKinds}
        optionLabel={(v) => t(`catalog.versionKind.${v}`)}
        onChange={setKind}
      />
    </FormShell>
  );
}
