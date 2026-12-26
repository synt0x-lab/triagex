import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { inputClass } from '@/components/styles';
import {
  type Finding,
  type FindingDetail,
  duplicateCandidatesQuery,
  findingQuery,
} from '@/features/findings/api';
import { useDebouncedValue } from '@/lib/use-debounced-value';

const noFindings: readonly Finding[] = [];

/** The finding ID in a typed number (#42) or a pasted address (…/findings/42); 0: none. */
function findingIdIn(text: string): number {
  const id =
    /^#?(\d{1,15})$/.exec(text)?.[1] ?? /\/findings\/(\d{1,15})(?:[/?#]|$)/.exec(text)?.[1];
  return Number(id ?? 0);
}

/**
 * Picks the original of a duplicate: a search box (title, vulnerability ID, finding ID
 * or address) and a list of matches, which offers the active findings of the product. The
 * finding of a typed ID is picked as it is; the server decides whether it is suitable.
 */
export function DuplicatePicker({
  finding,
  value,
  onChange,
}: {
  finding: FindingDetail;
  value: Finding | undefined;
  onChange: (original: Finding | undefined) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [q, setQ] = useState('');
  const search = useDebouncedValue(q.trim());
  const typedId = findingIdIn(search);
  const candidates = useQuery({
    ...duplicateCandidatesQuery(finding.product.id, search),
    placeholderData: keepPreviousData,
  });
  const typed = useQuery({ ...findingQuery(typedId), enabled: typedId > 0, retry: false });

  const byId =
    typedId > 0 && typedId !== finding.id && typed.data?.product.id === finding.product.id
      ? typed.data
      : undefined;
  useEffect(() => {
    if (byId) {
      onChange(byId);
    }
  }, [byId, onChange]);

  const matches: readonly Finding[] = [
    ...(byId ? [byId] : []),
    ...(candidates.data ?? noFindings).filter((f) => f.id !== typedId && f.id !== finding.id),
  ];
  // What is picked stays visible when another search does not find it.
  const options = value && !matches.some((f) => f.id === value.id) ? [value, ...matches] : matches;
  const loading = candidates.isPending || (typedId > 0 && typed.isPending);

  return (
    <div className="space-y-1">
      <label htmlFor={`${id}-q`} className="block text-sm font-medium">
        {t('findings.fields.duplicateOf')}
      </label>
      <input
        id={`${id}-q`}
        type="search"
        value={q}
        maxLength={256}
        placeholder={t('findings.duplicateSearch')}
        aria-describedby={`${id}-hint`}
        onChange={(event) => {
          setQ(event.target.value);
        }}
        className={inputClass}
      />
      {options.length > 0 && (
        <select
          aria-label={t('findings.fields.duplicateOf')}
          required
          value={value ? String(value.id) : ''}
          onChange={(event) => {
            onChange(options.find((f) => String(f.id) === event.target.value));
          }}
          className={inputClass}
        >
          <option value="">{t('findings.duplicateChoose')}</option>
          {options.map((f) => (
            // The title comes last: it is what a narrow list cuts off.
            <option key={f.id} value={String(f.id)}>
              {`#${String(f.id)} · ${t(`findings.severity.${f.severity}`)} · ${f.asset.name} · ${f.title}`}
            </option>
          ))}
        </select>
      )}
      <p role="status" className="text-xs text-slate-500 dark:text-slate-400">
        {!loading &&
          matches.length === 0 &&
          (candidates.isError ? t('common.loadError') : t('findings.duplicateNone'))}
      </p>
      <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
        {t('findings.duplicateHint')}
      </p>
    </div>
  );
}
