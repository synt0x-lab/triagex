import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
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
import { environments, exposures, tagsQuery } from '@/features/catalog/api';
import { LoadFailed } from '@/features/catalog/load-failed';
import { findingSeverities } from '@/features/findings/api';
import { UserName } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';
import { usePolicyErrorMessage } from '@/features/findings/errors';
import {
  type RiskPolicy,
  type RiskPolicyDocument,
  maxRiskTags,
  riskPolicyQuery,
  useSetRiskPolicy,
} from '@/features/risk/api';

/** The product criticalities the multipliers weigh (an asset's inherit resolves to one). */
const criticalities = ['critical', 'high', 'medium', 'low'] as const;

/**
 * The instance risk policy: Security Leads (risk_policy.manage) tune the
 * weights of the risk score; everybody who views findings reads them, to see how
 * scores come about.
 */
export function RiskPolicyPage() {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const policy = useQuery(riskPolicyQuery);
  const editable = can('risk_policy.manage');
  const tags = useQuery({ ...tagsQuery, enabled: editable });
  const set = useSetRiskPolicy();
  const message = usePolicyErrorMessage();
  const [saved, setSaved] = useState(false);

  if (policy.isPending) {
    return <Loading />;
  }
  if (policy.isError) {
    return <LoadFailed error={policy.error} />;
  }
  const p = policy.data;
  return (
    <div className="max-w-4xl space-y-6">
      <PageHeader title={t('risk.policy.title')}>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('risk.policy.intro')}
        </p>
        <p className="font-mono text-xs text-slate-600 dark:text-slate-400">
          {t('risk.policy.formula', { version: p.formula_version })}
        </p>
        <RiskPolicyMeta policy={p} />
      </PageHeader>
      {saved && <Notice>{t('risk.policy.saved')}</Notice>}
      <RiskPolicyForm
        // A new revision (saved here or reloaded after a conflict) restarts the form.
        key={p.revision}
        initial={p.document}
        tagNames={tags.data?.map((tag) => tag.name) ?? []}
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

function RiskPolicyMeta({ policy }: { policy: RiskPolicy }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  return (
    <>
      {policy.updated_by && policy.updated_at && (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('policy.updatedBy')} <UserName user={policy.updated_by} /> · {date(policy.updated_at)}
        </p>
      )}
      {policy.pending_products > 0 && (
        <Notice>{t('risk.policy.pending', { count: policy.pending_products })}</Notice>
      )}
    </>
  );
}

/**
 * A number input of the form: whole points, or factors with two decimals. It keeps
 * what is typed, so that a field can be cleared and retyped; the document gets the
 * number when there is one, and an empty field stops the form (required).
 */
function NumberField({
  label,
  value,
  min,
  max,
  step,
  onChange,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  step: number;
  onChange: (value: number) => void;
}) {
  const id = useId();
  const [text, setText] = useState(String(value));
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
      </label>
      <input
        id={id}
        type="number"
        className={`${inputClass} w-24 tabular-nums`}
        value={text}
        min={min}
        max={max}
        step={step}
        required
        onChange={(event) => {
          setText(event.target.value);
          const n = event.target.valueAsNumber;
          if (Number.isFinite(n)) {
            onChange(n);
          }
        }}
      />
    </div>
  );
}

/** Edits a copy of a document; onSave gets the edited document. */
function RiskPolicyForm({
  initial,
  tagNames,
  editable,
  pending,
  error,
  onSave,
}: {
  initial: RiskPolicyDocument;
  tagNames: string[];
  editable: boolean;
  pending: boolean;
  error: string | undefined;
  onSave: (document: RiskPolicyDocument) => void;
}) {
  const { t } = useTranslation();
  const ids = { tag: useId(), modifier: useId(), tagList: useId() };
  const [document, setDocument] = useState(initial);
  const [tag, setTag] = useState('');
  const [modifierText, setModifierText] = useState('10');
  const modifier = Number(modifierText);
  const [tagError, setTagError] = useState<string>();
  const update = (change: Partial<RiskPolicyDocument>) => {
    setDocument((d) => ({ ...d, ...change }));
  };
  const weighed = new Set(document.tags.map((x) => x.tag));
  const addTag = () => {
    const name = tag.trim().toLowerCase();
    if (!tagNames.includes(name)) {
      setTagError(t('risk.policy.errors.unknownTag', { tag: name }));
      return;
    }
    if (weighed.has(name)) {
      setTagError(t('risk.policy.errors.listedTag', { tag: name }));
      return;
    }
    if (document.tags.length >= maxRiskTags) {
      setTagError(t('risk.policy.errors.tooManyTags', { max: maxRiskTags }));
      return;
    }
    if (
      modifierText.trim() === '' ||
      !Number.isInteger(modifier) ||
      modifier === 0 ||
      Math.abs(modifier) > 20
    ) {
      setTagError(t('risk.policy.errors.modifier'));
      return;
    }
    update({
      tags: [...document.tags, { tag: name, modifier }].sort((a, b) =>
        a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0,
      ),
    });
    setTag('');
    setTagError(undefined);
  };

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        onSave(document);
      }}
      className="space-y-6"
    >
      <fieldset disabled={!editable || pending} className="space-y-3">
        <legend className="mb-2 font-medium">{t('risk.policy.base')}</legend>
        <p className="text-xs text-slate-500 dark:text-slate-400">{t('risk.policy.baseHint')}</p>
        <div className="flex flex-wrap gap-4">
          {findingSeverities.map((s) => (
            <NumberField
              key={s}
              label={t(`findings.severity.${s}`)}
              value={document.severity[s]}
              min={0}
              max={100}
              step={1}
              onChange={(v) => {
                update({ severity: { ...document.severity, [s]: v } });
              }}
            />
          ))}
        </div>
      </fieldset>

      <fieldset disabled={!editable || pending} className="space-y-3">
        <legend className="mb-2 font-medium">{t('risk.policy.threat')}</legend>
        <p className="text-xs text-slate-500 dark:text-slate-400">{t('risk.policy.threatHint')}</p>
        <div className="flex flex-wrap gap-4">
          <NumberField
            label={t('risk.policy.kev')}
            value={document.kev}
            min={0}
            max={100}
            step={1}
            onChange={(kev) => {
              update({ kev });
            }}
          />
          <NumberField
            label={t('risk.policy.epssPoints')}
            value={document.epss.points}
            min={0}
            max={100}
            step={1}
            onChange={(points) => {
              update({ epss: { ...document.epss, points } });
            }}
          />
          <NumberField
            label={t('risk.policy.epssFullAt')}
            value={document.epss.full_at}
            min={0.01}
            max={1}
            step={0.01}
            onChange={(fullAt) => {
              update({ epss: { ...document.epss, full_at: fullAt } });
            }}
          />
        </div>
      </fieldset>

      <fieldset disabled={!editable || pending} className="space-y-3">
        <legend className="mb-2 font-medium">{t('risk.policy.context')}</legend>
        <p className="text-xs text-slate-500 dark:text-slate-400">{t('risk.policy.contextHint')}</p>
        <h3 className="text-sm font-medium">{t('risk.policy.criticality')}</h3>
        <div className="flex flex-wrap gap-4">
          {criticalities.map((c) => (
            <NumberField
              key={c}
              label={t(`catalog.criticality.${c}`)}
              value={document.criticality[c]}
              min={0}
              max={2}
              step={0.01}
              onChange={(v) => {
                update({ criticality: { ...document.criticality, [c]: v } });
              }}
            />
          ))}
        </div>
        <h3 className="text-sm font-medium">{t('risk.policy.exposure')}</h3>
        <div className="flex flex-wrap gap-4">
          {exposures.map((e) => (
            <NumberField
              key={e}
              label={t(`catalog.exposure.${e}`)}
              value={document.exposure[e]}
              min={0}
              max={2}
              step={0.01}
              onChange={(v) => {
                update({ exposure: { ...document.exposure, [e]: v } });
              }}
            />
          ))}
        </div>
        <h3 className="text-sm font-medium">{t('risk.policy.environment')}</h3>
        <div className="flex flex-wrap gap-4">
          {environments.map((e) => (
            <NumberField
              key={e}
              label={t(`catalog.environment.${e}`)}
              value={document.environment[e]}
              min={0}
              max={2}
              step={0.01}
              onChange={(v) => {
                update({ environment: { ...document.environment, [e]: v } });
              }}
            />
          ))}
        </div>
      </fieldset>

      <fieldset disabled={pending} className="space-y-3">
        <legend className="mb-2 font-medium">
          {t('risk.policy.tags', { count: document.tags.length })}
        </legend>
        <p className="text-xs text-slate-500 dark:text-slate-400">{t('risk.policy.tagsHint')}</p>
        {editable && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="grow">
              <label htmlFor={ids.tag} className="block text-sm font-medium">
                {t('risk.policy.tag')}
              </label>
              <input
                id={ids.tag}
                className={inputClass}
                list={ids.tagList}
                value={tag}
                onChange={(event) => {
                  setTag(event.target.value);
                  setTagError(undefined);
                }}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') {
                    event.preventDefault();
                    addTag();
                  }
                }}
              />
              <datalist id={ids.tagList}>
                {tagNames
                  .filter((n) => !weighed.has(n))
                  .map((n) => (
                    <option key={n} value={n} />
                  ))}
              </datalist>
            </div>
            <div>
              <label htmlFor={ids.modifier} className="block text-sm font-medium">
                {t('risk.policy.modifier')}
              </label>
              <input
                id={ids.modifier}
                type="number"
                className={`${inputClass} w-24`}
                min={-20}
                max={20}
                step={1}
                value={modifierText}
                onChange={(event) => {
                  setModifierText(event.target.value);
                }}
              />
            </div>
            <button
              type="button"
              className={secondaryButtonClass}
              disabled={!tag.trim()}
              onClick={addTag}
            >
              {t('risk.policy.addTag')}
            </button>
          </div>
        )}
        {tagError && <ErrorAlert>{tagError}</ErrorAlert>}
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('risk.policy.tag')}</th>
              <th className={thClass}>{t('risk.policy.modifier')}</th>
              {editable && (
                <th className={thClass}>
                  <span className="sr-only">{t('risk.policy.remove')}</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {document.tags.map((x) => (
              <tr key={x.tag}>
                <td className={`${tdClass} font-mono text-xs`}>{x.tag}</td>
                <td className={`${tdClass} tabular-nums`}>
                  {(x.modifier > 0 ? '+' : '') + String(x.modifier)}
                </td>
                {editable && (
                  <td className={tdClass}>
                    <button
                      type="button"
                      className={secondaryButtonClass}
                      aria-label={t('risk.policy.removeOf', { tag: x.tag })}
                      onClick={() => {
                        update({ tags: document.tags.filter((y) => y.tag !== x.tag) });
                      }}
                    >
                      {t('risk.policy.remove')}
                    </button>
                  </td>
                )}
              </tr>
            ))}
            {document.tags.length === 0 && (
              <tr>
                <td className={tdClass} colSpan={editable ? 3 : 2}>
                  {t('risk.policy.noTags')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </fieldset>

      <fieldset disabled={!editable || pending} className="space-y-3">
        <legend className="mb-2 font-medium">{t('risk.policy.priorities')}</legend>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('risk.policy.prioritiesHint')}
        </p>
        <div className="flex flex-wrap gap-4">
          {(['p1', 'p2', 'p3'] as const).map((p) => (
            <NumberField
              key={p}
              label={t('risk.policy.threshold', { priority: t(`risk.priority.${p}`) })}
              value={document.priorities[p]}
              min={1}
              max={100}
              step={1}
              onChange={(v) => {
                update({ priorities: { ...document.priorities, [p]: v } });
              }}
            />
          ))}
        </div>
      </fieldset>

      {error && <ErrorAlert>{error}</ErrorAlert>}
      {editable && (
        <button type="submit" className={primaryButtonClass} disabled={pending}>
          {pending ? t('risk.policy.saving') : t('risk.policy.save')}
        </button>
      )}
    </form>
  );
}
