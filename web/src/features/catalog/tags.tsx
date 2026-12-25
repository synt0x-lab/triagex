import { useQuery } from '@tanstack/react-query';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import { inputClass } from '@/components/styles';
import { tagsQuery } from '@/features/catalog/api';

/** The most own tags of a product or asset (catalog.MaxTagsPerSubject). */
export const maxTagsPerSubject = 20;

const chipClass =
  'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-xs ' +
  'border-slate-300 dark:border-slate-700';
const inheritedChipClass =
  'inline-flex items-center gap-1 rounded-full border border-dashed px-2 py-0.5 font-mono text-xs ' +
  'border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-400';

/**
 * The tags of a product or asset as chips. Inherited tags (an asset's
 * product tags) are drawn dashed and say where they come from.
 */
export function TagChips({
  tags,
  inherited = [],
}: {
  tags: readonly string[];
  inherited?: readonly string[] | undefined;
}) {
  const { t } = useTranslation();
  // A tag the asset has itself is shown once, as its own.
  const fromProduct = inherited.filter((name) => !tags.includes(name));
  if (tags.length === 0 && fromProduct.length === 0) {
    return null;
  }
  return (
    <ul className="flex flex-wrap gap-1" aria-label={t('catalog.fields.tags')}>
      {tags.map((name) => (
        <li key={name} className={chipClass}>
          {name}
        </li>
      ))}
      {fromProduct.map((name) => (
        <li key={name} className={inheritedChipClass} title={t('catalog.tags.inheritedHint')}>
          {name}
          <span className="sr-only">({t('catalog.tags.inherited')})</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * Picks the own tags of a product or asset from the tag catalog: the chosen ones as
 * removable chips and a select to add another. Tags are created in the catalog
 * (Security Lead), never here.
 */
export function TagPicker({
  value,
  onChange,
  inherited = [],
  hint,
}: {
  value: readonly string[];
  onChange: (tags: string[]) => void;
  /** Tags that apply anyway (the product's, on an asset form). */
  inherited?: readonly string[] | undefined;
  hint?: string | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  const catalog = useQuery(tagsQuery);
  const available = (catalog.data ?? []).filter(
    (tag) => !value.includes(tag.name) && !inherited.includes(tag.name),
  );
  const full = value.length >= maxTagsPerSubject;
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">
        {t('catalog.fields.tags')}
        <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
          ({t('common.optional')})
        </span>
      </label>
      {(value.length > 0 || inherited.length > 0) && (
        <ul className="flex flex-wrap gap-1">
          {value.map((name) => (
            <li key={name} className={chipClass}>
              {name}
              <button
                type="button"
                aria-label={t('catalog.tags.remove', { name })}
                onClick={() => {
                  onChange(value.filter((v) => v !== name));
                }}
                className="rounded-full px-1 hover:bg-slate-100 focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:outline-none dark:hover:bg-slate-800"
              >
                ×
              </button>
            </li>
          ))}
          {inherited.map((name) => (
            <li key={name} className={inheritedChipClass} title={t('catalog.tags.inheritedHint')}>
              {name}
              <span className="sr-only">({t('catalog.tags.inherited')})</span>
            </li>
          ))}
        </ul>
      )}
      <select
        id={id}
        value=""
        disabled={full || available.length === 0}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(event) => {
          if (event.target.value) {
            onChange([...value, event.target.value].sort());
          }
        }}
        className={inputClass}
      >
        <option value="">
          {catalog.data?.length === 0
            ? t('catalog.tags.catalogEmpty')
            : full
              ? t('catalog.tags.full', { count: maxTagsPerSubject })
              : t('catalog.tags.add')}
        </option>
        {available.map((tag) => (
          <option key={tag.id} value={tag.name}>
            {tag.description ? `${tag.name} – ${tag.description}` : tag.name}
          </option>
        ))}
      </select>
      {hint && (
        <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
          {hint}
        </p>
      )}
    </div>
  );
}

/**
 * A filter of one tag from the catalog (lists, findings, dashboards); "" is every
 * tag. Hidden while the catalog is empty, unless a tag is selected (e.g. by a link).
 */
export function TagFilter({
  value,
  onChange,
  label,
  allLabel,
  compact,
}: {
  value: string | undefined;
  onChange: (tag: string | undefined) => void;
  label?: string | undefined;
  allLabel?: string | undefined;
  /** The smaller inputs of filter bars. */
  compact?: boolean | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  const catalog = useQuery(tagsQuery);
  const names = (catalog.data ?? []).map((tag) => tag.name);
  if (value && !names.includes(value)) {
    // A deleted or unknown tag from a link or saved filter stays visible.
    names.unshift(value);
  }
  if (names.length === 0) {
    return null;
  }
  return (
    <div className="space-y-1">
      <label
        htmlFor={id}
        className={
          compact
            ? 'block text-xs font-medium text-slate-600 dark:text-slate-400'
            : 'block text-sm font-medium'
        }
      >
        {label ?? t('catalog.fields.tag')}
      </label>
      <select
        id={id}
        value={value ?? ''}
        onChange={(event) => {
          onChange(event.target.value || undefined);
        }}
        className={`${inputClass} ${compact ? 'py-1.5' : ''}`}
      >
        <option value="">{allLabel ?? t('catalog.tags.allTags')}</option>
        {names.map((name) => (
          <option key={name} value={name}>
            {name}
          </option>
        ))}
      </select>
    </div>
  );
}
