import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { SelectField, TextField } from '@/components/fields';
import { MarkdownText } from '@/components/markdown';
import { inputClass, secondaryButtonClass } from '@/components/styles';
import { SeverityBadge } from '@/features/findings/badges';
import {
  type ManualKind,
  type ManualSeverity,
  cvssScoreQuery,
  manualKinds,
  manualLimits,
  manualSeverities,
} from '@/features/manual/api';
import {
  type CVSSVersion,
  type MetricValues,
  cvssMetrics,
  defaultValues,
  formatVector,
  parseVector,
} from '@/features/manual/cvss';
import { type ContentValues } from '@/features/manual/content-values';
import { useDebouncedValue } from '@/lib/use-debounced-value';

/** A Markdown field with a preview. */
export function MarkdownField({
  label,
  value,
  onChange,
  rows = 8,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  rows?: number;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [preview, setPreview] = useState(false);
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2">
        <label htmlFor={id} className="block text-sm font-medium">
          {label}
          <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
            ({t('common.optional')})
          </span>
        </label>
        <button
          type="button"
          className={secondaryButtonClass}
          aria-pressed={preview}
          onClick={() => {
            setPreview(!preview);
          }}
        >
          {preview ? t('manual.edit') : t('manual.preview')}
        </button>
      </div>
      {preview ? (
        <div className="min-h-24 rounded-md border border-slate-200 p-3 dark:border-slate-800">
          {value.trim() ? (
            <MarkdownText text={value} />
          ) : (
            <p className="text-sm text-slate-500">{t('manual.nothingToPreview')}</p>
          )}
        </div>
      ) : (
        <textarea
          id={id}
          value={value}
          rows={rows}
          maxLength={manualLimits.markdown}
          aria-describedby={`${id}-hint`}
          onChange={(event) => {
            onChange(event.target.value);
          }}
          className={`${inputClass} font-mono`}
        />
      )}
      <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
        {t('manual.markdownHint')}
      </p>
    </div>
  );
}

/** One metric of the calculator as a group of radio buttons. */
function MetricPicker({
  version,
  metric,
  values,
  value,
  onChange,
}: {
  version: CVSSVersion;
  metric: string;
  values: readonly string[];
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const name = useId();
  return (
    <fieldset className="space-y-1">
      <legend className="text-xs font-medium">
        {t(`cvss.metric.${version === '4.0' ? '4' : '3'}.${metric}` as 'cvss.metric.3.AV')}{' '}
        <span className="font-mono text-slate-500">({metric})</span>
      </legend>
      <div className="flex flex-wrap gap-1">
        {values.map((v) => (
          <label
            key={v}
            className="cursor-pointer rounded border border-slate-300 px-2 py-0.5 text-xs has-checked:border-brand-600 has-checked:bg-brand-600 has-checked:text-white has-focus-visible:ring-2 has-focus-visible:ring-brand-500 dark:border-slate-700"
          >
            <input
              type="radio"
              name={name}
              value={v}
              checked={value === v}
              className="sr-only"
              onChange={() => {
                onChange(v);
              }}
            />
            {t(`cvss.value.${version === '4.0' ? '4' : '3'}.${metric}.${v}` as 'cvss.value.3.AV.N')}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

/** The score of a vector, from the server, while the vector changes. */
function Score({ vector }: { vector: string }) {
  const { t } = useTranslation();
  const debounced = useDebouncedValue(vector.trim(), 200);
  const score = useQuery({ ...cvssScoreQuery(debounced), enabled: debounced !== '' });
  if (debounced === '') {
    return null;
  }
  if (score.isError) {
    return (
      <p role="status" className="text-sm text-red-700 dark:text-red-300">
        {t('cvss.invalid')}
      </p>
    );
  }
  if (!score.data) {
    return null;
  }
  return (
    <p role="status" className="flex items-center gap-2 text-sm">
      <span className="font-medium">{t('cvss.score', { score: score.data.score.toFixed(1) })}</span>
      <SeverityBadge severity={score.data.severity} />
    </p>
  );
}

/** The CVSS 3.1 / 4.0 calculator: metrics and the vector, kept in step. */
function CVSSCalculator({
  vector,
  onChange,
}: {
  vector: string;
  onChange: (vector: string) => void;
}) {
  const { t } = useTranslation();
  const parsed = parseVector(vector);
  // The last vector the calculator understood, so that typing an incomplete
  // vector does not reset the metrics.
  const [last, setLast] = useState(
    parsed ?? { version: '3.1' as CVSSVersion, values: defaultValues('3.1') },
  );
  const shown = parsed ?? last;
  const set = (version: CVSSVersion, values: MetricValues) => {
    setLast({ version, values });
    onChange(formatVector(version, values));
  };
  return (
    <div className="space-y-3 rounded-md border border-slate-200 p-3 dark:border-slate-800">
      <SelectField<CVSSVersion>
        label={t('cvss.version')}
        value={shown.version}
        options={['3.1', '4.0']}
        optionLabel={(v) => `CVSS ${v}`}
        onChange={(v) => {
          if (v !== shown.version) {
            set(v, defaultValues(v));
          }
        }}
      />
      {cvssMetrics[shown.version].map((group) => (
        <fieldset key={group.name} className="space-y-2">
          <legend className="text-sm font-medium">{t(`cvss.group.${group.name}`)}</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {group.metrics.map((m) => (
              <MetricPicker
                key={m.key}
                version={shown.version}
                metric={m.key}
                values={m.values}
                value={shown.values[m.key] ?? ''}
                onChange={(v) => {
                  set(shown.version, { ...shown.values, [m.key]: v });
                }}
              />
            ))}
          </div>
        </fieldset>
      ))}
      <TextField
        label={t('cvss.vector')}
        value={vector}
        onChange={(v) => {
          const p = parseVector(v);
          if (p) {
            setLast(p);
          }
          onChange(v);
        }}
        required
        mono
        maxLength={256}
        hint={t('cvss.vectorHint')}
      />
      <Score vector={vector} />
    </div>
  );
}

/** The fields of a manual finding or draft. */
export function ContentFields({
  value,
  onChange,
  kindLocked,
}: {
  value: ContentValues;
  onChange: (next: ContentValues) => void;
  /** The kind of a published finding cannot change (it is part of its identity). */
  kindLocked?: boolean;
}) {
  const { t } = useTranslation();
  const set = <K extends keyof ContentValues>(key: K, v: ContentValues[K]) => {
    onChange({ ...value, [key]: v });
  };
  return (
    <div className="space-y-4">
      {kindLocked ? (
        <p className="text-sm">
          <span className="font-medium">{t('findings.fields.kind')}: </span>
          {t(`findings.kindOne.${value.kind}`)}
        </p>
      ) : (
        <SelectField<ManualKind>
          label={t('findings.fields.kind')}
          value={value.kind}
          options={manualKinds}
          optionLabel={(k) => t(`findings.kindOne.${k}`)}
          onChange={(k) => {
            set('kind', k);
          }}
        />
      )}
      <TextField
        label={t('manual.fields.title')}
        value={value.title}
        onChange={(v) => {
          set('title', v);
        }}
        required
        maxLength={manualLimits.title}
      />
      <MarkdownField
        label={t('manual.fields.description')}
        value={value.description}
        onChange={(v) => {
          set('description', v);
        }}
      />
      <MarkdownField
        label={t('findings.remediation')}
        value={value.remediation}
        rows={4}
        onChange={(v) => {
          set('remediation', v);
        }}
      />
      <ListField
        label={t('manual.fields.references')}
        hint={t('manual.referencesHint', { max: manualLimits.references })}
        value={value.references}
        onChange={(v) => {
          set('references', v);
        }}
      />
      <TextField
        label={t('findings.cwes')}
        value={value.cwes}
        onChange={(v) => {
          set('cwes', v);
        }}
        placeholder="CWE-89, CWE-79"
        mono
        hint={t('manual.cwesHint', { max: manualLimits.cwes })}
      />
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">{t('manual.fields.rating')}</legend>
        <div className="flex flex-wrap gap-4 text-sm">
          {(['cvss', 'severity'] as const).map((r) => (
            <label key={r} className="flex items-center gap-2">
              <input
                type="radio"
                name="rating"
                checked={value.rating === r}
                onChange={() => {
                  set('rating', r);
                }}
              />
              {t(`manual.rating.${r}`)}
            </label>
          ))}
        </div>
        {value.rating === 'cvss' ? (
          <CVSSCalculator
            vector={value.vector}
            onChange={(v) => {
              set('vector', v);
            }}
          />
        ) : (
          <SelectField<ManualSeverity>
            label={t('findings.fields.severity')}
            value={value.severity}
            options={manualSeverities}
            optionLabel={(s) => t(`findings.severity.${s}`)}
            onChange={(s) => {
              set('severity', s);
            }}
          />
        )}
      </fieldset>
    </div>
  );
}

/** A textarea for one item per line. */
function ListField({
  label,
  hint,
  value,
  onChange,
}: {
  label: string;
  hint: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
        <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
          ({t('common.optional')})
        </span>
      </label>
      <textarea
        id={id}
        value={value}
        rows={3}
        aria-describedby={`${id}-hint`}
        spellCheck={false}
        onChange={(event) => {
          onChange(event.target.value);
        }}
        className={`${inputClass} font-mono`}
      />
      <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
        {hint}
      </p>
    </div>
  );
}
