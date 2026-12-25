import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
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
import {
  type PolicyChange,
  type PolicyThreshold,
  type TriagePolicy,
  type TriagePolicyDocument,
  type TriagePolicyRule,
  instancePolicyQuery,
  policyChanges,
  policyModes,
  policySeverities,
  policyThresholds,
  productPolicyQuery,
  triageLimits,
  useDeleteProductPolicy,
  useSetInstancePolicy,
  useSetProductPolicy,
  withMode,
} from '@/features/findings/api';
import { UserName } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';
import { usePolicyErrorMessage } from '@/features/findings/errors';

const maxDays = triageLimits.riskAcceptanceYears * 365;

function ThresholdSelect({
  label,
  value,
  onChange,
}: {
  label: string;
  value: PolicyThreshold;
  onChange: (value: PolicyThreshold) => void;
}) {
  const { t } = useTranslation();
  return (
    <select
      aria-label={label}
      value={value}
      onChange={(event) => {
        onChange(policyThresholds.find((s) => s === event.target.value) ?? 'none');
      }}
      className={inputClass}
    >
      {policyThresholds.map((s) => (
        <option key={s} value={s}>
          {t(`policy.threshold.${s}`)}
        </option>
      ))}
    </select>
  );
}

/** One change's rule: as text, or as inputs when onChange is given. */
function RuleRow({
  change,
  rule,
  onChange,
}: {
  change: PolicyChange;
  rule: TriagePolicyRule;
  onChange?: ((rule: TriagePolicyRule) => void) | undefined;
}) {
  const { t } = useTranslation();
  const name = t(`policy.change.${change}`);
  const threshold = (value: PolicyThreshold | undefined) =>
    value ? t(`policy.threshold.${value}`) : '–';
  if (!onChange) {
    return (
      <tr>
        <th scope="row" className={`${tdClass} text-left font-medium`}>
          {name}
        </th>
        <td className={tdClass}>{t(`policy.mode.${rule.mode}`)}</td>
        <td className={tdClass}>{threshold(rule.self_service_max_severity)}</td>
        <td className={tdClass}>{threshold(rule.champion_max_severity)}</td>
      </tr>
    );
  }
  return (
    <tr>
      <th scope="row" className={`${tdClass} text-left font-medium`}>
        {name}
      </th>
      <td className={tdClass}>
        <select
          aria-label={t('policy.fieldOf', { field: t('policy.fields.mode'), change: name })}
          value={rule.mode}
          onChange={(event) => {
            const mode = policyModes.find((m) => m === event.target.value);
            if (mode) onChange(withMode(rule, mode));
          }}
          className={inputClass}
        >
          {policyModes.map((m) => (
            <option key={m} value={m}>
              {t(`policy.mode.${m}`)}
            </option>
          ))}
        </select>
      </td>
      <td className={tdClass}>
        {rule.self_service_max_severity ? (
          <ThresholdSelect
            label={t('policy.fieldOf', { field: t('policy.fields.selfService'), change: name })}
            value={rule.self_service_max_severity}
            onChange={(v) => {
              onChange({ ...rule, self_service_max_severity: v });
            }}
          />
        ) : (
          '–'
        )}
      </td>
      <td className={tdClass}>
        {rule.champion_max_severity ? (
          <ThresholdSelect
            label={t('policy.fieldOf', { field: t('policy.fields.champion'), change: name })}
            value={rule.champion_max_severity}
            onChange={(v) => {
              onChange({ ...rule, champion_max_severity: v });
            }}
          />
        ) : (
          '–'
        )}
      </td>
    </tr>
  );
}

/**
 * A policy document: the rule of each change and the risk-acceptance limits.
 * Read-only without onChange.
 */
export function PolicyDocumentView({
  document,
  onChange,
}: {
  document: TriagePolicyDocument;
  onChange?: ((document: TriagePolicyDocument) => void) | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h3 className="font-medium">{t('policy.rulesHeading')}</h3>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('policy.rulesIntro')}
        </p>
        <div className="overflow-x-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('policy.fields.change')}</th>
                <th className={thClass}>{t('policy.fields.mode')}</th>
                <th className={thClass}>{t('policy.fields.selfService')}</th>
                <th className={thClass}>{t('policy.fields.champion')}</th>
              </tr>
            </thead>
            <tbody>
              {policyChanges.map((c) => (
                <RuleRow
                  key={c}
                  change={c}
                  rule={document.rules[c]}
                  onChange={
                    onChange &&
                    ((rule) => {
                      onChange({ ...document, rules: { ...document.rules, [c]: rule } });
                    })
                  }
                />
              ))}
            </tbody>
          </table>
        </div>
        <ul className="max-w-prose list-inside list-disc text-xs text-slate-500 dark:text-slate-400">
          {policyModes.map((m) => (
            <li key={m}>
              <span className="font-medium">{t(`policy.mode.${m}`)}</span>:{' '}
              {t(`policy.modeHint.${m}`)}
            </li>
          ))}
        </ul>
      </div>
      <div className="space-y-2">
        <h3 className="font-medium">{t('policy.riskHeading')}</h3>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('policy.riskIntro', { max: maxDays })}
        </p>
        <dl className="grid max-w-sm grid-cols-[auto_1fr] items-center gap-x-6 gap-y-2 text-sm">
          {policySeverities.map((s) => (
            <div key={s} className="contents">
              <dt>
                <label htmlFor={`${id}-${s}`}>{t(`findings.severity.${s}`)}</label>
              </dt>
              <dd>
                {onChange ? (
                  <input
                    id={`${id}-${s}`}
                    type="number"
                    required
                    min={1}
                    max={maxDays}
                    value={String(document.max_risk_acceptance_days[s])}
                    onChange={(event) => {
                      onChange({
                        ...document,
                        max_risk_acceptance_days: {
                          ...document.max_risk_acceptance_days,
                          [s]: Number(event.target.value),
                        },
                      });
                    }}
                    className={`${inputClass} w-28`}
                  />
                ) : (
                  <span id={`${id}-${s}`}>
                    {t('policy.days', { count: document.max_risk_acceptance_days[s] })}
                  </span>
                )}
              </dd>
            </div>
          ))}
        </dl>
      </div>
      <MitigationHoldView document={document} onChange={onChange} />
    </div>
  );
}

/**
 * When a scan's mitigations are unusual and wait for a second person:
 * at least min_percent and at least min_count of the open findings of a scanned
 * tool and version at once.
 */
function MitigationHoldView({
  document,
  onChange,
}: {
  document: TriagePolicyDocument;
  onChange?: ((document: TriagePolicyDocument) => void) | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  const hold = document.mitigation_hold;
  const set = (patch: Partial<typeof hold>) => {
    onChange?.({ ...document, mitigation_hold: { ...hold, ...patch } });
  };
  return (
    <div className="space-y-2">
      <h3 className="font-medium">{t('policy.holdHeading')}</h3>
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('policy.holdIntro')}
      </p>
      {onChange ? (
        <div className="space-y-2 text-sm">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={hold.enabled}
              onChange={(event) => {
                set({ enabled: event.target.checked });
              }}
            />
            {t('policy.holdEnabled')}
          </label>
          <dl className="grid max-w-sm grid-cols-[auto_1fr] items-center gap-x-6 gap-y-2">
            <dt>
              <label htmlFor={`${id}-percent`}>{t('policy.holdMinPercent')}</label>
            </dt>
            <dd>
              <input
                id={`${id}-percent`}
                type="number"
                required
                min={1}
                max={100}
                value={String(hold.min_percent)}
                onChange={(event) => {
                  set({ min_percent: Number(event.target.value) });
                }}
                className={`${inputClass} w-28`}
              />
            </dd>
            <dt>
              <label htmlFor={`${id}-count`}>{t('policy.holdMinCount')}</label>
            </dt>
            <dd>
              <input
                id={`${id}-count`}
                type="number"
                required
                min={1}
                max={triageLimits.maxMitigationHoldCount}
                value={String(hold.min_count)}
                onChange={(event) => {
                  set({ min_count: Number(event.target.value) });
                }}
                className={`${inputClass} w-28`}
              />
            </dd>
          </dl>
        </div>
      ) : (
        <p className="text-sm">
          {hold.enabled
            ? t('policy.holdRule', { percent: hold.min_percent, count: hold.min_count })
            : t('policy.holdOff')}
        </p>
      )}
    </div>
  );
}

/** Who changed a policy when; nothing for the default installed with TriageX. */
function PolicyMeta({ policy }: { policy: TriagePolicy }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  return (
    policy.updated_by && (
      <p className="text-xs text-slate-500 dark:text-slate-400">
        {t('policy.updatedBy')} <UserName user={policy.updated_by} /> · {date(policy.updated_at)}
      </p>
    )
  );
}

/** Edits a copy of a document; onSave gets the edited document. */
function PolicyForm({
  initial,
  submitLabel,
  pending,
  error,
  onSave,
  onCancel,
}: {
  initial: TriagePolicyDocument;
  submitLabel: string;
  pending: boolean;
  error: string | undefined;
  onSave: (document: TriagePolicyDocument) => void;
  onCancel?: (() => void) | undefined;
}) {
  const { t } = useTranslation();
  const [document, setDocument] = useState(initial);
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        onSave(document);
      }}
      className="space-y-4"
    >
      <PolicyDocumentView document={document} onChange={setDocument} />
      {error && <ErrorAlert>{error}</ErrorAlert>}
      <div className="flex flex-wrap gap-2">
        <button type="submit" disabled={pending} className={primaryButtonClass}>
          {submitLabel}
        </button>
        {onCancel && (
          <button type="button" onClick={onCancel} className={secondaryButtonClass}>
            {t('common.cancel')}
          </button>
        )}
      </div>
    </form>
  );
}

/**
 * The approval policy of a product: its own or the inherited instance default.
 * Holders of triage_policy.manage customize it or return to the default.
 */
export function ProductPolicySection({ productId }: { productId: number }) {
  const { t } = useTranslation();
  const headingId = useId();
  const { can } = usePermissions();
  const policy = useQuery(productPolicyQuery(productId));
  const set = useSetProductPolicy(productId);
  const remove = useDeleteProductPolicy(productId);
  const message = usePolicyErrorMessage();
  const [editing, setEditing] = useState(false);
  // The policy is managed instance-wide: only a global grant changes it.
  const canManage = can('triage_policy.manage');

  let content;
  if (policy.isPending) {
    content = <Loading />;
  } else if (policy.isError) {
    content = <ErrorAlert>{t('common.loadError')}</ErrorAlert>;
  } else {
    const p = policy.data;
    content = editing ? (
      <PolicyForm
        initial={p.document}
        submitLabel={t('common.save')}
        pending={set.isPending}
        error={set.isError ? message(set.error) : undefined}
        onSave={(document) => {
          set.mutate(
            { document, revision: p.inherited ? 0 : p.revision },
            {
              onSuccess: () => {
                setEditing(false);
              },
            },
          );
        }}
        onCancel={() => {
          setEditing(false);
        }}
      />
    ) : (
      <>
        <div className="space-y-1">
          <p className="text-sm">{p.inherited ? t('policy.inherited') : t('policy.own')}</p>
          {!p.inherited && <PolicyMeta policy={p} />}
        </div>
        {canManage && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                set.reset();
                setEditing(true);
              }}
              className={primaryButtonClass}
            >
              {p.inherited ? t('policy.customize') : t('common.edit')}
            </button>
            {!p.inherited && (
              <ConfirmButton
                label={t('policy.useDefault')}
                question={t('policy.confirmUseDefault')}
                confirmLabel={t('policy.confirmUseDefaultYes')}
                disabled={remove.isPending}
                onConfirm={() => {
                  remove.mutate();
                }}
              />
            )}
          </div>
        )}
        {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
        <PolicyDocumentView document={p.document} />
      </>
    );
  }
  return (
    <section aria-labelledby={headingId} className="space-y-4">
      <div className="space-y-1">
        <h2 id={headingId} className="text-lg font-medium">
          {t('policy.productHeading')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('policy.productIntro')}
        </p>
      </div>
      {content}
    </section>
  );
}

/** The instance default policy of products without their own (triage_policy.manage). */
export function InstancePolicyPage() {
  const { t } = useTranslation();
  const policy = useQuery(instancePolicyQuery);
  const set = useSetInstancePolicy();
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
      <PageHeader title={t('policy.instanceTitle')}>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('policy.instanceIntro')}
        </p>
        <PolicyMeta policy={p} />
      </PageHeader>
      {saved && <Notice>{t('policy.saved')}</Notice>}
      <PolicyForm
        // A new revision (saved here or reloaded after a conflict) restarts the form.
        key={p.revision}
        initial={p.document}
        submitLabel={t('common.save')}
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
