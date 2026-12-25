import { useTranslation } from 'react-i18next';

import type {
  FindingSLA,
  FindingSeverity,
  FindingStatus,
  FindingUser,
  FixState,
  TriageState,
} from '@/features/findings/api';

const severityClasses: Record<FindingSeverity, string> = {
  critical: 'bg-red-700 text-white dark:bg-red-600',
  high: 'bg-orange-100 text-orange-900 dark:bg-orange-950 dark:text-orange-200',
  medium: 'bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-200',
  low: 'bg-sky-50 text-sky-900 dark:bg-sky-950 dark:text-sky-200',
  info: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
  unknown:
    'border border-dashed border-slate-400 text-slate-700 dark:border-slate-500 dark:text-slate-300',
};

/** The severity as a colored label (the text carries the meaning, not only the color). */
export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  const { t } = useTranslation();
  return (
    <span
      className={`inline-block rounded px-2 py-0.5 text-xs font-medium whitespace-nowrap ${severityClasses[severity]}`}
    >
      {t(`findings.severity.${severity}`)}
    </span>
  );
}

const statusClasses: Record<FindingStatus, string> = {
  open: 'bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-200',
  mitigated: 'bg-green-50 text-green-800 dark:bg-green-950 dark:text-green-200',
};

export function StatusBadge({ status }: { status: FindingStatus }) {
  const { t } = useTranslation();
  return (
    <span
      className={`inline-block rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap ${statusClasses[status]}`}
    >
      {t(`findings.status.${status}`)}
    </span>
  );
}

// Needs work (new, confirmed) stands out; closed states are muted.
const triageClasses: Record<TriageState, string> = {
  new: 'border border-slate-400 text-slate-800 dark:border-slate-500 dark:text-slate-200',
  confirmed: 'bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-200',
  false_positive: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
  risk_accepted: 'bg-violet-50 text-violet-900 dark:bg-violet-950 dark:text-violet-200',
  not_applicable: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
  duplicate: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
};

export function TriageBadge({ state }: { state: TriageState }) {
  const { t } = useTranslation();
  return (
    <span
      className={`inline-block rounded px-2 py-0.5 text-xs font-medium whitespace-nowrap ${triageClasses[state]}`}
    >
      {t(`findings.triage.${state}`)}
    </span>
  );
}

const slaClasses: Record<'overdue' | 'due_soon', string> = {
  overdue: 'bg-red-700 text-white dark:bg-red-600',
  due_soon: 'bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-200',
};

/**
 * When a finding is due: overdue and due soon stand out with their date,
 * on track shows the date only, and a finding without a deadline shows a dash.
 */
export function SLABadge({ sla, date }: { sla: FindingSLA; date: Intl.DateTimeFormat }) {
  const { t } = useTranslation();
  if (sla.status === 'none' || !sla.due_at) {
    return (
      <span className="text-slate-500 dark:text-slate-400" title={t('sla.status.none')}>
        –
      </span>
    );
  }
  const due = (
    <time dateTime={sla.due_at} className="whitespace-nowrap">
      {date.format(new Date(sla.due_at))}
    </time>
  );
  if (sla.status === 'on_track') {
    return <span title={t('sla.status.on_track')}>{due}</span>;
  }
  return (
    <span className="inline-flex flex-col items-start gap-0.5">
      <span
        className={`inline-block rounded px-2 py-0.5 text-xs font-medium whitespace-nowrap ${slaClasses[sla.status]}`}
      >
        {t(`sla.status.${sla.status}`)}
      </span>
      <span className="text-xs">{due}</span>
    </span>
  );
}

const fixClasses: Record<FixState, string> = {
  available: 'bg-emerald-50 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200',
  none: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
  unknown:
    'border border-dashed border-slate-400 text-slate-700 dark:border-slate-500 dark:text-slate-300',
};

/** Whether a tool reports a fixed version. */
export function FixBadge({ state }: { state: FixState }) {
  const { t } = useTranslation();
  return (
    <span
      className={`inline-block rounded px-2 py-0.5 text-xs font-medium whitespace-nowrap ${fixClasses[state]}`}
    >
      {t(`fix.state.${state}`)}
    </span>
  );
}

/** A person on a finding; disabled accounts are marked. */
export function UserName({ user }: { user: FindingUser }) {
  const { t } = useTranslation();
  return (
    <span title={user.username} className="whitespace-nowrap">
      {user.display_name}
      {user.disabled && (
        <span className="ml-1 text-xs text-slate-500 dark:text-slate-400">
          ({t('findings.userDisabled')})
        </span>
      )}
    </span>
  );
}
