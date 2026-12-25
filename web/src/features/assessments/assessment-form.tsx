import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { SelectField, TextField } from '@/components/fields';
import { ErrorAlert, Loading } from '@/components/feedback';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import { UserPicker } from '@/features/access/user-picker';
import {
  type Assessment,
  type AssessmentInput,
  type AssessmentStatus,
  type AssessmentTesterInput,
  type AssessmentType,
  assessmentLimits,
  assessmentStatuses,
  assessmentTypes,
} from '@/features/assessments/api';
import { usePermissions } from '@/features/auth/permissions';
import { type Product, assetsQuery, productOptionsQuery } from '@/features/catalog/api';
import { MarkdownField } from '@/features/manual/content-form';

/** A tester of the form: a TriageX user (with their name for display) or a name. */
interface TesterValue {
  userId?: number;
  label: string;
}

/** An asset the scope is narrowed to, with its product. */
interface ScopeAsset {
  id: number;
  productId: number;
}

/** The assets of a product to narrow the scope to; none means the whole product. */
function ProductAssets({
  product,
  value,
  onChange,
}: {
  product: Product;
  value: readonly ScopeAsset[];
  onChange: (next: ScopeAsset[]) => void;
}) {
  const { t } = useTranslation();
  const assets = useInfiniteQuery(assetsQuery({ q: '', includeArchived: false }, product.id));
  const items = assets.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <fieldset className="space-y-1 rounded-md border border-slate-200 p-3 dark:border-slate-800">
      <legend className="px-1 text-sm font-medium">{product.name}</legend>
      {items.length === 0 ? (
        <p className="text-xs text-slate-500">{t('assessments.form.noAssets')}</p>
      ) : (
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
          {items.map((a) => (
            <label key={a.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={value.some((v) => v.id === a.id)}
                onChange={(event) => {
                  onChange(
                    event.target.checked
                      ? [...value, { id: a.id, productId: product.id }]
                      : value.filter((v) => v.id !== a.id),
                  );
                }}
              />
              <span className="break-all">{a.name}</span>
            </label>
          ))}
        </div>
      )}
      <p className="text-xs text-slate-500 dark:text-slate-400">
        {t('assessments.form.assetsHint')}
      </p>
    </fieldset>
  );
}

/**
 * The fields of an assessment: what is tested and by whom. The products
 * offered are those where the caller manages assessments.
 */
export function AssessmentForm({
  initial,
  submitLabel,
  pending,
  error,
  onSubmit,
  onCancel,
}: {
  initial?: Assessment | undefined;
  submitLabel: string;
  pending: boolean;
  error: string | null;
  onSubmit: (input: AssessmentInput) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const ids = { start: useId(), end: useId() };
  const { can, canSomewhere } = usePermissions();
  const products = useQuery(productOptionsQuery);
  const [name, setName] = useState(initial?.name ?? '');
  const [type, setType] = useState<AssessmentType>(initial?.type ?? 'pentest');
  const [status, setStatus] = useState<AssessmentStatus>(initial?.status ?? 'planned');
  const [startsOn, setStartsOn] = useState(initial?.starts_on ?? '');
  const [endsOn, setEndsOn] = useState(initial?.ends_on ?? '');
  const [scope, setScope] = useState(initial?.scope ?? '');
  const [rules, setRules] = useState(initial?.rules ?? '');
  const [productIds, setProductIds] = useState<number[]>(initial?.products.map((p) => p.id) ?? []);
  const [assets, setAssets] = useState<ScopeAsset[]>(
    initial?.assets.map((a) => ({ id: a.id, productId: a.product_id })) ?? [],
  );
  const [testers, setTesters] = useState<TesterValue[]>(
    initial?.testers.map((tt) =>
      tt.user
        ? { userId: tt.user.id, label: tt.user.display_name || tt.user.username }
        : { label: tt.name ?? '' },
    ) ?? [],
  );
  const [picked, setPicked] = useState<{ id: number; label: string }>({ id: 0, label: '' });
  const [external, setExternal] = useState('');

  if (products.isPending) {
    return <Loading />;
  }
  // The products the caller manages, and those already chosen (a manager of some of
  // them keeps the others).
  const offered = (products.data ?? []).filter(
    (p) =>
      productIds.includes(p.id) || can('assessment.manage', { teamId: p.team.id, productId: p.id }),
  );
  const chosen = offered.filter((p) => productIds.includes(p.id));

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    onSubmit({
      name: name.trim(),
      type,
      status,
      ...(startsOn ? { starts_on: startsOn } : {}),
      ...(endsOn ? { ends_on: endsOn } : {}),
      scope,
      rules,
      product_ids: productIds,
      // Assets of products no longer chosen are dropped.
      asset_ids: assets.filter((a) => productIds.includes(a.productId)).map((a) => a.id),
      testers: testers.map((tt): AssessmentTesterInput =>
        tt.userId ? { user_id: tt.userId } : { name: tt.label },
      ),
    });
  }

  return (
    <form onSubmit={submit} className="max-w-3xl space-y-4">
      <TextField
        label={t('assessments.fields.name')}
        value={name}
        onChange={setName}
        required
        maxLength={assessmentLimits.name}
      />
      <div className="grid gap-4 sm:grid-cols-2">
        <SelectField<AssessmentType>
          label={t('assessments.fields.type')}
          value={type}
          options={assessmentTypes}
          optionLabel={(v) => t(`assessments.type.${v}`)}
          onChange={setType}
        />
        <SelectField<AssessmentStatus>
          label={t('assessments.fields.status')}
          value={status}
          options={assessmentStatuses}
          optionLabel={(v) => t(`assessments.status.${v}`)}
          onChange={setStatus}
          hint={t('assessments.form.statusHint')}
        />
        <div className="space-y-1">
          <label htmlFor={ids.start} className="block text-sm font-medium">
            {t('assessments.fields.startsOn')}
          </label>
          <input
            id={ids.start}
            type="date"
            value={startsOn}
            onChange={(event) => {
              setStartsOn(event.target.value);
            }}
            className={inputClass}
          />
        </div>
        <div className="space-y-1">
          <label htmlFor={ids.end} className="block text-sm font-medium">
            {t('assessments.fields.endsOn')}
          </label>
          <input
            id={ids.end}
            type="date"
            value={endsOn}
            min={startsOn || undefined}
            onChange={(event) => {
              setEndsOn(event.target.value);
            }}
            className={inputClass}
          />
        </div>
      </div>

      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">{t('assessments.fields.products')}</legend>
        {offered.length === 0 ? (
          <p className="text-sm text-slate-500">{t('assessments.form.noProducts')}</p>
        ) : (
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
            {offered.map((p) => (
              <label key={p.id} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={productIds.includes(p.id)}
                  disabled={
                    !productIds.includes(p.id) && productIds.length >= assessmentLimits.products
                  }
                  onChange={(event) => {
                    setProductIds(
                      event.target.checked
                        ? [...productIds, p.id]
                        : productIds.filter((id) => id !== p.id),
                    );
                  }}
                />
                {p.name}
              </label>
            ))}
          </div>
        )}
      </fieldset>
      {chosen.map((p) => (
        <ProductAssets key={p.id} product={p} value={assets} onChange={setAssets} />
      ))}

      <MarkdownField label={t('assessments.fields.scope')} value={scope} onChange={setScope} />
      <MarkdownField
        label={t('assessments.fields.rules')}
        value={rules}
        onChange={setRules}
        rows={4}
      />

      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">{t('assessments.fields.testers')}</legend>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('assessments.form.testersHint')}
        </p>
        {testers.length > 0 && (
          <ul className="space-y-1 text-sm">
            {testers.map((tt, i) => (
              // Testers have no stable ID in the form; the list is edited in place.
              <li
                key={`${String(tt.userId ?? '')}:${tt.label}:${String(i)}`}
                className="flex gap-2"
              >
                <span>
                  {tt.label}
                  {!tt.userId && (
                    <span className="ml-1 text-xs text-slate-500">
                      ({t('assessments.form.external')})
                    </span>
                  )}
                </span>
                <button
                  type="button"
                  className={linkClass}
                  onClick={() => {
                    setTesters(testers.filter((_, j) => j !== i));
                  }}
                >
                  {t('attachments.remove')}
                  <span className="sr-only"> {tt.label}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
        {testers.length < assessmentLimits.testers && (
          <div className="grid gap-3 sm:grid-cols-2">
            {canSomewhere('user.view') && (
              <div className="space-y-2">
                <UserPicker
                  value={picked.id}
                  onChange={(id, user) => {
                    setPicked({ id, label: user ? user.display_name || user.username : '' });
                  }}
                />
                <button
                  type="button"
                  className={secondaryButtonClass}
                  disabled={picked.id === 0 || testers.some((tt) => tt.userId === picked.id)}
                  onClick={() => {
                    setTesters([...testers, { userId: picked.id, label: picked.label }]);
                  }}
                >
                  {t('assessments.form.addUser')}
                </button>
              </div>
            )}
            <div className="space-y-2">
              <TextField
                label={t('assessments.form.externalName')}
                value={external}
                onChange={setExternal}
                maxLength={assessmentLimits.testerName}
              />
              <button
                type="button"
                className={secondaryButtonClass}
                disabled={external.trim() === ''}
                onClick={() => {
                  setTesters([...testers, { label: external.trim() }]);
                  setExternal('');
                }}
              >
                {t('assessments.form.addExternal')}
              </button>
            </div>
          </div>
        )}
      </fieldset>

      {error && <ErrorAlert>{error}</ErrorAlert>}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={pending || productIds.length === 0}
          className={primaryButtonClass}
        >
          {submitLabel}
        </button>
        <button type="button" className={secondaryButtonClass} onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
