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
  type FindingSLA,
  type SLACriticality,
  type SLAPolicy,
  type SLAPolicyDocument,
  type SLASeverity,
  instanceSLAPolicyQuery,
  productSLAPolicyQuery,
  slaCriticalities,
  slaLimits,
  slaSeverities,
  useDeleteProductSLAPolicy,
  useSetInstanceSLAPolicy,
  useSetProductSLAPolicy,
} from '@/features/findings/api';
import { UserName } from '@/features/findings/badges';
import { type DateFormat, useDateFormat } from '@/features/findings/date-format';
import { usePolicyErrorMessage } from '@/features/findings/errors';

const statusClasses: Record<FindingSLA['status'], string> = {
  overdue: 'font-medium text-red-700 dark:text-red-400',
  due_soon: 'font-medium text-amber-700 dark:text-amber-400',
  on_track: '',
  none: 'text-slate-500 dark:text-slate-400',
};

/**
 * A finding's deadline on its page: the status and due date, how it came
 * about (days from first seen, or a grace period after a risk acceptance ended), or
 * why there is none.
 */
export function SLASummary({ sla, date }: { sla: FindingSLA; date: DateFormat }) {
  const { t } = useTranslation();
  if (!sla.due_at) {
    return <span className={statusClasses.none}>{t('sla.detail.noSLA')}</span>;
  }
  const grace = sla.grace_until !== undefined && sla.grace_until === sla.due_at;
  return (
    <span>
      <span className={statusClasses[sla.status]}>
        {sla.status === 'none' ? t('sla.detail.inactive') : t(`sla.status.${sla.status}`)}
      </span>{' '}
      · {date(sla.due_at)}{' '}
      <span className="text-slate-500 dark:text-slate-400">
        ({grace ? t('sla.detail.grace') : t('sla.detail.days', { count: sla.days })})
      </span>
    </span>
  );
}

/** One cell of the matrix: days, or empty for no SLA. */
function DaysInput({
  label,
  value,
  onChange,
}: {
  label: string;
  value: number | null | undefined;
  onChange: (value: number | null) => void;
}) {
  const { t } = useTranslation();
  return (
    <input
      type="number"
      aria-label={label}
      min={1}
      max={slaLimits.maxDays}
      placeholder={t('sla.noSLA')}
      value={value ?? ''}
      onChange={(event) => {
        onChange(event.target.value === '' ? null : Number(event.target.value));
      }}
      className={`${inputClass} w-24`}
    />
  );
}

/** A labeled number field of the policy, or its value as text. */
function DaysField({
  label,
  value,
  min,
  max,
  onChange,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  onChange?: ((value: number) => void) | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <>
      <dt>
        <label htmlFor={id}>{label}</label>
      </dt>
      <dd>
        {onChange ? (
          <input
            id={id}
            type="number"
            required
            min={min}
            max={max}
            value={String(value)}
            onChange={(event) => {
              onChange(Number(event.target.value));
            }}
            className={`${inputClass} w-28`}
          />
        ) : (
          <span id={id}>{t('policy.days', { count: value })}</span>
        )}
      </dd>
    </>
  );
}

/**
 * An SLA policy document: days per effective severity and criticality, the
 * assessment, grace and warning periods. Read-only without onChange.
 */
export function SLADocumentView({
  document,
  onChange,
}: {
  document: SLAPolicyDocument;
  onChange?: ((document: SLAPolicyDocument) => void) | undefined;
}) {
  const { t } = useTranslation();
  const cell = (s: SLASeverity, c: SLACriticality) => document.days[s][c];
  const setCell = (s: SLASeverity, c: SLACriticality, value: number | null) => {
    onChange?.({
      ...document,
      days: { ...document.days, [s]: { ...document.days[s], [c]: value } },
    });
  };
  const set = (patch: Partial<SLAPolicyDocument>) => {
    onChange?.({ ...document, ...patch });
  };
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h3 className="font-medium">{t('sla.matrixHeading')}</h3>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('sla.matrixIntro')}
        </p>
        <div className="overflow-x-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('sla.severityCriticality')}</th>
                {slaCriticalities.map((c) => (
                  <th key={c} className={thClass}>
                    {t(`catalog.criticality.${c}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {slaSeverities.map((s) => (
                <tr key={s}>
                  <th scope="row" className={`${tdClass} text-left font-medium`}>
                    {t(`findings.severity.${s}`)}
                  </th>
                  {slaCriticalities.map((c) => (
                    <td key={c} className={tdClass}>
                      {onChange ? (
                        <DaysInput
                          label={t('sla.cellLabel', {
                            severity: t(`findings.severity.${s}`),
                            criticality: t(`catalog.criticality.${c}`),
                          })}
                          value={cell(s, c)}
                          onChange={(value) => {
                            setCell(s, c, value);
                          }}
                        />
                      ) : (
                        (() => {
                          const days = cell(s, c);
                          return typeof days === 'number'
                            ? t('policy.days', { count: days })
                            : t('sla.noSLA');
                        })()
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div className="space-y-2">
        <h3 className="font-medium">{t('sla.periodsHeading')}</h3>
        <dl className="grid max-w-xl grid-cols-[auto_1fr] items-center gap-x-6 gap-y-2 text-sm">
          <DaysField
            label={t('sla.fields.assessment')}
            value={document.assessment_days}
            min={1}
            max={slaLimits.maxAssessmentDays}
            onChange={
              onChange &&
              ((assessment_days) => {
                set({ assessment_days });
              })
            }
          />
          <DaysField
            label={t('sla.fields.grace')}
            value={document.grace_days}
            min={0}
            max={slaLimits.maxGraceDays}
            onChange={
              onChange &&
              ((grace_days) => {
                set({ grace_days });
              })
            }
          />
          <DaysField
            label={t('sla.fields.warning')}
            value={document.warning_days}
            min={0}
            max={slaLimits.maxWarningDays}
            onChange={
              onChange &&
              ((warning_days) => {
                set({ warning_days });
              })
            }
          />
        </dl>
        <ul className="max-w-prose list-inside list-disc text-xs text-slate-500 dark:text-slate-400">
          <li>{t('sla.hints.assessment')}</li>
          <li>{t('sla.hints.grace')}</li>
          <li>{t('sla.hints.warning')}</li>
        </ul>
      </div>
    </div>
  );
}

/** Who changed a policy when, and whether due dates are still being updated. */
function SLAPolicyMeta({ policy, own }: { policy: SLAPolicy; own: boolean }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  return (
    <>
      {own && policy.updated_by && (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('policy.updatedBy')} <UserName user={policy.updated_by} /> · {date(policy.updated_at)}
        </p>
      )}
      {policy.recompute_pending && <Notice>{t('sla.recomputePending')}</Notice>}
    </>
  );
}

/** Edits a copy of a document; onSave gets the edited document. */
function SLAPolicyForm({
  initial,
  pending,
  error,
  onSave,
  onCancel,
}: {
  initial: SLAPolicyDocument;
  pending: boolean;
  error: string | undefined;
  onSave: (document: SLAPolicyDocument) => void;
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
      <SLADocumentView document={document} onChange={setDocument} />
      {error && <ErrorAlert>{error}</ErrorAlert>}
      <div className="flex flex-wrap gap-2">
        <button type="submit" disabled={pending} className={primaryButtonClass}>
          {t('common.save')}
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
 * The SLA policy of a product: its own or the inherited instance policy. Holders
 * of sla_policy.manage customize it or return to the instance policy.
 */
export function ProductSLAPolicySection({ productId }: { productId: number }) {
  const { t } = useTranslation();
  const headingId = useId();
  const { can } = usePermissions();
  const policy = useQuery(productSLAPolicyQuery(productId));
  const set = useSetProductSLAPolicy(productId);
  const remove = useDeleteProductSLAPolicy(productId);
  const message = usePolicyErrorMessage();
  const [editing, setEditing] = useState(false);
  // The policy is managed instance-wide: only a global grant changes it.
  const canManage = can('sla_policy.manage');

  let content;
  if (policy.isPending) {
    content = <Loading />;
  } else if (policy.isError) {
    content = <ErrorAlert>{t('common.loadError')}</ErrorAlert>;
  } else {
    const p = policy.data;
    content = editing ? (
      <SLAPolicyForm
        initial={p.document}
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
          <p className="text-sm">{p.inherited ? t('sla.inherited') : t('sla.own')}</p>
          <SLAPolicyMeta policy={p} own={!p.inherited} />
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
                label={t('sla.useInstance')}
                question={t('sla.confirmUseInstance')}
                confirmLabel={t('sla.confirmUseInstanceYes')}
                disabled={remove.isPending}
                onConfirm={() => {
                  remove.mutate();
                }}
              />
            )}
          </div>
        )}
        {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
        <SLADocumentView document={p.document} />
      </>
    );
  }
  return (
    <section aria-labelledby={headingId} className="space-y-4">
      <div className="space-y-1">
        <h2 id={headingId} className="text-lg font-medium">
          {t('sla.productHeading')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('sla.productIntro')}
        </p>
      </div>
      {content}
    </section>
  );
}

/** The instance SLA policy of products without their own (sla_policy.manage). */
export function InstanceSLAPolicyPage() {
  const { t } = useTranslation();
  const policy = useQuery(instanceSLAPolicyQuery);
  const set = useSetInstanceSLAPolicy();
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
      <PageHeader title={t('sla.instanceTitle')}>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('sla.instanceIntro')}
        </p>
        <SLAPolicyMeta policy={p} own />
      </PageHeader>
      {saved && <Notice>{t('sla.saved')}</Notice>}
      <SLAPolicyForm
        // A new revision (saved here or reloaded after a conflict) restarts the form.
        key={p.revision}
        initial={p.document}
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
