import { useQuery } from '@tanstack/react-query';
import { useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import {
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { LoadFailed } from '@/features/catalog/load-failed';
import { UserName } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';
import { usePolicyErrorMessage } from '@/features/findings/errors';
import {
  type LicenseCategory,
  type LicensePolicy,
  type LicensePolicyDocument,
  type SPDXLicense,
  licenseCategories,
  licensePolicyQuery,
  maxLicenseEntries,
  spdxLicensesQuery,
  useSetLicensePolicy,
} from '@/features/licenses/api';

/** A LicenseRef- the policy may rate (license.refPattern). */
const licenseRef = /^LicenseRef-[A-Za-z0-9.-]{1,100}$/;

/**
 * The instance license policy: Security Leads (risk_policy.manage) edit
 * it; everybody who views findings reads it, to see why a license finding exists.
 */
export function LicensePolicyPage() {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const policy = useQuery(licensePolicyQuery);
  const spdx = useQuery(spdxLicensesQuery);
  const set = useSetLicensePolicy();
  const message = usePolicyErrorMessage();
  const [saved, setSaved] = useState(false);
  const editable = can('risk_policy.manage');

  if (policy.isPending || spdx.isPending) {
    return <Loading />;
  }
  if (policy.isError) {
    return <LoadFailed error={policy.error} />;
  }
  if (spdx.isError) {
    return <LoadFailed error={spdx.error} />;
  }
  const p = policy.data;
  return (
    <div className="max-w-4xl space-y-6">
      <PageHeader title={t('licensePolicy.title')}>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('licensePolicy.intro')}
        </p>
        <LicensePolicyMeta policy={p} />
      </PageHeader>
      {saved && <Notice>{t('licensePolicy.saved')}</Notice>}
      <LicensePolicyForm
        // A new revision (saved here or reloaded after a conflict) restarts the form.
        key={p.revision}
        initial={p.document}
        licenses={spdx.data.licenses}
        listVersion={spdx.data.list_version}
        editable={editable}
        pending={set.isPending}
        error={set.isError ? message(set.error) : undefined}
        onSave={(document) => {
          setSaved(false);
          set.mutate(
            { document, revision: p.revision },
            {
              onSuccess: () => {
                setSaved(true);
              },
            },
          );
        }}
      />
    </div>
  );
}

function LicensePolicyMeta({ policy }: { policy: LicensePolicy }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  return (
    <>
      {policy.updated_by && policy.updated_at && (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('policy.updatedBy')} <UserName user={policy.updated_by} /> · {date(policy.updated_at)}
        </p>
      )}
      {policy.evaluation_pending && <Notice>{t('licensePolicy.evaluationPending')}</Notice>}
    </>
  );
}

function CategorySelect({
  id,
  value,
  disabled,
  onChange,
  label,
}: {
  id?: string;
  value: LicenseCategory;
  disabled: boolean;
  onChange: (value: LicenseCategory) => void;
  label?: string;
}) {
  const { t } = useTranslation();
  return (
    <select
      id={id}
      aria-label={label}
      className={inputClass}
      value={value}
      disabled={disabled}
      onChange={(event) => {
        onChange(event.target.value as LicenseCategory);
      }}
    >
      {licenseCategories.map((c) => (
        <option key={c} value={c}>
          {t(`licensePolicy.category.${c}`)}
        </option>
      ))}
    </select>
  );
}

/** Edits a copy of a document; onSave gets the edited document. */
function LicensePolicyForm({
  initial,
  licenses,
  listVersion,
  editable,
  pending,
  error,
  onSave,
}: {
  initial: LicensePolicyDocument;
  licenses: SPDXLicense[];
  listVersion: string;
  editable: boolean;
  pending: boolean;
  error: string | undefined;
  onSave: (document: LicensePolicyDocument) => void;
}) {
  const { t } = useTranslation();
  const ids = {
    default: useId(),
    unrecognized: useId(),
    notReported: useId(),
    os: useId(),
    filter: useId(),
    add: useId(),
    addCategory: useId(),
    spdx: useId(),
  };
  const [document, setDocument] = useState(initial);
  const [filter, setFilter] = useState('');
  const [adding, setAdding] = useState('');
  const [addCategory, setAddCategory] = useState<LicenseCategory>('denied');
  const [addError, setAddError] = useState<string>();
  const names = useMemo(() => new Map(licenses.map((l) => [l.id, l.name])), [licenses]);
  const byLower = useMemo(
    () => new Map(licenses.map((l) => [l.id.toLowerCase(), l.id])),
    [licenses],
  );
  const listed = new Set(document.licenses.map((e) => e.id));
  const needle = filter.trim().toLowerCase();
  const shown = document.licenses.filter(
    (e) =>
      !needle ||
      e.id.toLowerCase().includes(needle) ||
      (names.get(e.id) ?? '').toLowerCase().includes(needle),
  );
  const update = (change: Partial<LicensePolicyDocument>) => {
    setDocument((d) => ({ ...d, ...change }));
  };
  const add = () => {
    const text = adding.trim();
    // The SPDX list's spelling, whatever the case typed.
    const id = byLower.get(text.toLowerCase()) ?? text;
    if (!names.has(id) && !licenseRef.test(id)) {
      setAddError(t('licensePolicy.errors.unknown', { id: text }));
      return;
    }
    if (listed.has(id)) {
      setAddError(t('licensePolicy.errors.listed', { id }));
      return;
    }
    if (document.licenses.length >= maxLicenseEntries) {
      setAddError(t('licensePolicy.errors.tooMany', { max: maxLicenseEntries }));
      return;
    }
    update({
      licenses: [...document.licenses, { id, category: addCategory }].sort((a, b) =>
        a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
      ),
    });
    setAdding('');
    setAddError(undefined);
  };

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        onSave(document);
      }}
      className="space-y-6"
    >
      <fieldset disabled={!editable || pending} className="space-y-4">
        <legend className="mb-2 font-medium">{t('licensePolicy.fallbacks')}</legend>
        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <label htmlFor={ids.default} className="block text-sm font-medium">
              {t('licensePolicy.default')}
            </label>
            <CategorySelect
              id={ids.default}
              value={document.default}
              disabled={!editable}
              onChange={(v) => {
                update({ default: v });
              }}
            />
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {t('licensePolicy.defaultHint')}
            </p>
          </div>
          <div>
            <label htmlFor={ids.unrecognized} className="block text-sm font-medium">
              {t('licensePolicy.unrecognized')}
            </label>
            <CategorySelect
              id={ids.unrecognized}
              value={document.unrecognized}
              disabled={!editable}
              onChange={(v) => {
                update({ unrecognized: v });
              }}
            />
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {t('licensePolicy.unrecognizedHint')}
            </p>
          </div>
          <div>
            <label htmlFor={ids.notReported} className="block text-sm font-medium">
              {t('licensePolicy.notReported')}
            </label>
            <CategorySelect
              id={ids.notReported}
              value={document.not_reported}
              disabled={!editable}
              onChange={(v) => {
                update({ not_reported: v });
              }}
            />
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {t('licensePolicy.notReportedHint')}
            </p>
          </div>
        </div>
        <div className="flex items-start gap-2">
          <input
            id={ids.os}
            type="checkbox"
            className="mt-1"
            checked={document.include_os_packages}
            onChange={(event) => {
              update({ include_os_packages: event.target.checked });
            }}
          />
          <label htmlFor={ids.os} className="text-sm">
            <span className="font-medium">{t('licensePolicy.includeOS')}</span>
            <span className="block text-xs text-slate-500 dark:text-slate-400">
              {t('licensePolicy.includeOSHint')}
            </span>
          </label>
        </div>
      </fieldset>

      <fieldset disabled={pending} className="space-y-3">
        <legend className="mb-2 font-medium">
          {t('licensePolicy.licenses', { count: document.licenses.length })}
        </legend>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('licensePolicy.listVersion', { version: listVersion })}
        </p>
        <div>
          <label htmlFor={ids.filter} className="sr-only">
            {t('licensePolicy.filter')}
          </label>
          <input
            id={ids.filter}
            type="search"
            className={inputClass}
            placeholder={t('licensePolicy.filter')}
            value={filter}
            onChange={(event) => {
              setFilter(event.target.value);
            }}
          />
        </div>
        {editable && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="grow">
              <label htmlFor={ids.add} className="block text-sm font-medium">
                {t('licensePolicy.add')}
              </label>
              <input
                id={ids.add}
                className={inputClass}
                list={ids.spdx}
                placeholder={t('licensePolicy.addPlaceholder')}
                value={adding}
                onChange={(event) => {
                  setAdding(event.target.value);
                  setAddError(undefined);
                }}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') {
                    event.preventDefault();
                    add();
                  }
                }}
              />
              <datalist id={ids.spdx}>
                {licenses
                  .filter((l) => !listed.has(l.id))
                  .map((l) => (
                    <option key={l.id} value={l.id}>
                      {l.name}
                    </option>
                  ))}
              </datalist>
            </div>
            <div>
              <label htmlFor={ids.addCategory} className="block text-sm font-medium">
                {t('licensePolicy.categoryLabel')}
              </label>
              <CategorySelect
                id={ids.addCategory}
                value={addCategory}
                disabled={false}
                onChange={setAddCategory}
              />
            </div>
            <button
              type="button"
              className={secondaryButtonClass}
              disabled={!adding.trim()}
              onClick={add}
            >
              {t('licensePolicy.addButton')}
            </button>
          </div>
        )}
        {addError && <ErrorAlert>{addError}</ErrorAlert>}
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('licensePolicy.license')}</th>
              <th className={thClass}>{t('licensePolicy.name')}</th>
              <th className={thClass}>{t('licensePolicy.categoryLabel')}</th>
              {editable && (
                <th className={thClass}>
                  <span className="sr-only">{t('licensePolicy.remove')}</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => (
              <tr key={e.id}>
                <td className={`${tdClass} font-mono text-xs`}>{e.id}</td>
                <td className={tdClass}>{names.get(e.id) ?? '—'}</td>
                <td className={tdClass}>
                  <CategorySelect
                    value={e.category}
                    disabled={!editable}
                    label={t('licensePolicy.categoryOf', { id: e.id })}
                    onChange={(v) => {
                      update({
                        licenses: document.licenses.map((x) =>
                          x.id === e.id ? { ...x, category: v } : x,
                        ),
                      });
                    }}
                  />
                </td>
                {editable && (
                  <td className={tdClass}>
                    <button
                      type="button"
                      className={secondaryButtonClass}
                      aria-label={t('licensePolicy.removeOf', { id: e.id })}
                      onClick={() => {
                        update({ licenses: document.licenses.filter((x) => x.id !== e.id) });
                      }}
                    >
                      {t('licensePolicy.remove')}
                    </button>
                  </td>
                )}
              </tr>
            ))}
            {shown.length === 0 && (
              <tr>
                <td className={tdClass} colSpan={editable ? 4 : 3}>
                  {t('licensePolicy.none')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </fieldset>
      {error && <ErrorAlert>{error}</ErrorAlert>}
      {editable && (
        <button type="submit" className={primaryButtonClass} disabled={pending}>
          {pending ? t('licensePolicy.saving') : t('licensePolicy.save')}
        </button>
      )}
    </form>
  );
}
