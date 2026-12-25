import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import {
  type ArchivingMode,
  type Product,
  type ProductArchiving,
  type VersionArchiving,
  useSetProductArchiving,
  useSetVersionArchiving,
  versionArchivingPreviewQuery,
  versionArchivingQuery,
} from '@/features/catalog/api';
import { useCatalogErrorMessage } from '@/features/catalog/errors';
import { useDateFormat } from '@/features/findings/date-format';

const modes: readonly ArchivingMode[] = ['dry_run', 'enabled', 'disabled'];
const maxDays = 3650;

/** Parses a number of days from a form field; undefined when it is not one. */
function parseDays(value: string): number | undefined {
  if (!/^\d{1,4}$/.test(value.trim())) {
    return undefined;
  }
  const n = Number(value);
  return n <= maxDays ? n : undefined;
}

function DaysField({
  id,
  label,
  value,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const invalid = parseDays(value) === undefined;
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
      </label>
      <input
        id={id}
        inputMode="numeric"
        value={value}
        aria-invalid={invalid}
        aria-describedby={`${id}-hint`}
        onChange={(event) => {
          onChange(event.target.value);
        }}
        className={`${inputClass} w-28`}
      />
      <p id={`${id}-hint`} className="text-xs text-slate-600 dark:text-slate-400">
        {t('catalog.archiving.daysHint', { max: maxDays })}
      </p>
    </div>
  );
}

/**
 * The instance setting of automatic version archiving and what the job would archive
 * now, for the Instance Admin (settings.manage). Until it is enabled, the
 * job only counts (dry run).
 */
export function VersionArchivingSection() {
  const { t } = useTranslation();
  const preview = useQuery(versionArchivingPreviewQuery);
  return (
    <section aria-labelledby="version-archiving" className={sectionClass}>
      <div className="space-y-1">
        <h2 id="version-archiving" className="text-lg font-medium">
          {t('catalog.archiving.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('catalog.archiving.intro')}
        </p>
      </div>
      {preview.isPending ? (
        <Loading />
      ) : preview.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : (
        <>
          <ArchivingForm
            key={JSON.stringify(preview.data.setting)}
            current={preview.data.setting}
          />
          <ArchivingPreview />
        </>
      )}
    </section>
  );
}

function ArchivingForm({ current }: { current: VersionArchiving }) {
  const { t } = useTranslation();
  const id = useId();
  const message = useCatalogErrorMessage();
  const [mode, setMode] = useState<ArchivingMode>(current.mode);
  const [branch, setBranch] = useState(String(current.branch_days));
  const [release, setRelease] = useState(String(current.release_days));
  const update = useSetVersionArchiving();
  const branchDays = parseDays(branch);
  const releaseDays = parseDays(release);
  const valid = branchDays !== undefined && releaseDays !== undefined;
  const changed =
    mode !== current.mode ||
    branchDays !== current.branch_days ||
    releaseDays !== current.release_days;

  return (
    <form
      className="space-y-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (valid) {
          update.mutate({ mode, branch_days: branchDays, release_days: releaseDays });
        }
      }}
    >
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">{t('catalog.archiving.mode')}</legend>
        {modes.map((m) => (
          <label key={m} className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name={`${id}-mode`}
              value={m}
              checked={mode === m}
              onChange={() => {
                setMode(m);
              }}
              className="mt-1"
            />
            <span>
              <span className="font-medium">{t(`catalog.archiving.modes.${m}.label`)}</span>
              <br />
              <span className="text-slate-600 dark:text-slate-400">
                {t(`catalog.archiving.modes.${m}.description`)}
              </span>
            </span>
          </label>
        ))}
      </fieldset>
      <div className="flex flex-wrap gap-6">
        <DaysField
          id={`${id}-branch`}
          label={t('catalog.archiving.branchDays')}
          value={branch}
          onChange={setBranch}
        />
        <DaysField
          id={`${id}-release`}
          label={t('catalog.archiving.releaseDays')}
          value={release}
          onChange={setRelease}
        />
      </div>
      {mode === 'enabled' && current.mode !== 'enabled' && (
        <p className="max-w-prose text-sm text-amber-800 dark:text-amber-300">
          {t('catalog.archiving.enableWarning')}
        </p>
      )}
      {update.isError && <ErrorAlert>{message(update.error)}</ErrorAlert>}
      {update.isSuccess && !changed && (
        <p
          role="status"
          className="rounded-md bg-green-50 p-3 text-sm text-green-800 dark:bg-green-950 dark:text-green-200"
        >
          {t('catalog.archiving.saved')}
        </p>
      )}
      <button
        type="submit"
        disabled={!valid || !changed || update.isPending}
        className={primaryButtonClass}
      >
        {update.isPending ? t('common.saving') : t('common.save')}
      </button>
    </form>
  );
}

function ArchivingPreview() {
  const { t } = useTranslation();
  const date = useDateFormat();
  const preview = useQuery(versionArchivingPreviewQuery);
  if (!preview.data) {
    return null;
  }
  const { last_run: lastRun, total, versions, setting } = preview.data;
  return (
    <div className="space-y-3">
      <h3 className="font-medium">{t('catalog.archiving.preview.title')}</h3>
      <p className="text-sm">
        {lastRun
          ? t(`catalog.archiving.preview.lastRun.${lastRun.mode}`, {
              stale: lastRun.stale,
              archived: lastRun.archived,
              remaining: lastRun.remaining,
            })
          : t('catalog.archiving.preview.noRun')}{' '}
        {lastRun && (
          <span className="text-slate-600 dark:text-slate-400">({date(lastRun.at)})</span>
        )}
      </p>
      {setting.mode === 'disabled' ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {t('catalog.archiving.preview.disabled')}
        </p>
      ) : total === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {t('catalog.archiving.preview.none')}
        </p>
      ) : (
        <>
          <p className="text-sm">
            {t(
              setting.mode === 'enabled'
                ? 'catalog.archiving.preview.nextEnabled'
                : 'catalog.archiving.preview.nextDryRun',
              { count: total, shown: versions.length },
            )}
          </p>
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('catalog.fields.product')}</th>
                <th className={thClass}>{t('catalog.archiving.asset')}</th>
                <th className={thClass}>{t('catalog.fields.version')}</th>
                <th className={thClass}>{t('catalog.fields.kind')}</th>
                <th className={thClass}>{t('catalog.archiving.lastScan')}</th>
                <th className={thClass}>{t('catalog.archiving.threshold')}</th>
              </tr>
            </thead>
            <tbody>
              {versions.map((v) => (
                <tr key={v.id}>
                  <td className={tdClass}>
                    <Link
                      to="/products/$productId"
                      params={{ productId: String(v.product.id) }}
                      className={linkClass}
                    >
                      {v.product.name}
                    </Link>
                  </td>
                  <td className={tdClass}>
                    <Link
                      to="/assets/$assetId"
                      params={{ assetId: String(v.asset.id) }}
                      className={linkClass}
                    >
                      {v.asset.name}
                    </Link>
                  </td>
                  <td className={`${tdClass} font-mono`}>{v.name}</td>
                  <td className={tdClass}>{t(`catalog.versionKind.${v.kind}`)}</td>
                  <td className={tdClass}>
                    {v.last_scan_at ? (
                      date(v.last_scan_at)
                    ) : (
                      <span>
                        {t('catalog.archiving.neverScanned')} · {date(v.created_at)}
                      </span>
                    )}
                  </td>
                  <td className={tdClass}>
                    {t('catalog.archiving.days', { count: v.threshold_days })}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}

/** A threshold as text: days, never, or the instance's. */
function useThresholdText() {
  const { t } = useTranslation();
  return (own: number | undefined, instance: number | undefined) => {
    const days = own ?? instance;
    const value =
      days === undefined
        ? '–'
        : days === 0
          ? t('catalog.archiving.never')
          : t('catalog.archiving.days', { count: days });
    return own === undefined ? t('catalog.archiving.instanceValue', { value }) : value;
  };
}

/**
 * A product's thresholds of automatic version archiving: its own or the
 * instance's; editable with catalog.manage on the product.
 */
export function ProductArchivingSection({
  product,
  canManage,
}: {
  product: Product;
  canManage: boolean;
}) {
  const { t } = useTranslation();
  const instance = useQuery(versionArchivingQuery);
  const text = useThresholdText();
  const [editing, setEditing] = useState(false);
  const own = product.version_archiving;
  const writable = canManage && !product.archived && !product.team.archived;

  return (
    <section aria-labelledby="product-archiving" className="space-y-3">
      <h2 id="product-archiving" className="text-lg font-medium">
        {t('catalog.archiving.productTitle')}
      </h2>
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('catalog.archiving.productIntro')}
        {instance.data && instance.data.mode !== 'enabled' && (
          <> {t(`catalog.archiving.instanceMode.${instance.data.mode}`)}</>
        )}
      </p>
      {editing ? (
        <ProductArchivingForm
          product={product}
          instance={instance.data}
          onDone={() => {
            setEditing(false);
          }}
        />
      ) : (
        <div className="flex flex-wrap items-end gap-6">
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
            <dt className="text-slate-500">{t('catalog.archiving.branchDays')}</dt>
            <dd>{text(own.branch_days, instance.data?.branch_days)}</dd>
            <dt className="text-slate-500">{t('catalog.archiving.releaseDays')}</dt>
            <dd>{text(own.release_days, instance.data?.release_days)}</dd>
          </dl>
          {writable && (
            <button
              type="button"
              onClick={() => {
                setEditing(true);
              }}
              className={secondaryButtonClass}
            >
              {t('catalog.archiving.change')}
            </button>
          )}
        </div>
      )}
    </section>
  );
}

function ProductArchivingForm({
  product,
  instance,
  onDone,
}: {
  product: Product;
  instance: VersionArchiving | undefined;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const message = useCatalogErrorMessage();
  const own = product.version_archiving;
  const [branchOwn, setBranchOwn] = useState(own.branch_days !== undefined);
  const [releaseOwn, setReleaseOwn] = useState(own.release_days !== undefined);
  const [branch, setBranch] = useState(String(own.branch_days ?? instance?.branch_days ?? 30));
  const [release, setRelease] = useState(String(own.release_days ?? instance?.release_days ?? 0));
  const update = useSetProductArchiving(product.id);
  const branchDays = parseDays(branch);
  const releaseDays = parseDays(release);
  const valid =
    (!branchOwn || branchDays !== undefined) && (!releaseOwn || releaseDays !== undefined);

  const rows = [
    {
      key: 'branch',
      label: t('catalog.archiving.branchDays'),
      checked: branchOwn,
      setChecked: setBranchOwn,
      value: branch,
      setValue: setBranch,
    },
    {
      key: 'release',
      label: t('catalog.archiving.releaseDays'),
      checked: releaseOwn,
      setChecked: setReleaseOwn,
      value: release,
      setValue: setRelease,
    },
  ];

  return (
    <form
      className="space-y-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (!valid) {
          return;
        }
        const body: ProductArchiving = {};
        if (branchOwn && branchDays !== undefined) {
          body.branch_days = branchDays;
        }
        if (releaseOwn && releaseDays !== undefined) {
          body.release_days = releaseDays;
        }
        update.mutate(body, { onSuccess: onDone });
      }}
    >
      {rows.map((row) => (
        <fieldset key={row.key} className="space-y-2">
          <legend className="text-sm font-medium">{row.label}</legend>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={!row.checked}
              onChange={(event) => {
                row.setChecked(!event.target.checked);
              }}
            />
            {t('catalog.archiving.useInstance')}
          </label>
          {row.checked && (
            <DaysField
              id={`${id}-${row.key}`}
              label={t('catalog.archiving.ownDays')}
              value={row.value}
              onChange={row.setValue}
            />
          )}
        </fieldset>
      ))}
      {update.isError && <ErrorAlert>{message(update.error)}</ErrorAlert>}
      <div className="flex gap-2">
        <button type="submit" disabled={!valid || update.isPending} className={primaryButtonClass}>
          {update.isPending ? t('common.saving') : t('common.save')}
        </button>
        <button type="button" onClick={onDone} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
