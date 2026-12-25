import { useTranslation } from 'react-i18next';

import type { Finding, Priority } from '@/features/findings/api';

export type FindingRisk = NonNullable<Finding['risk']>;

const priorityClass: Record<Priority, string> = {
  p1: 'bg-red-700 text-white dark:bg-red-600',
  p2: 'bg-orange-500 text-white dark:bg-orange-600',
  p3: 'bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-200',
  p4: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
};

/** The risk score of a finding with its priority band. */
export function RiskBadge({ risk }: { risk: FindingRisk | undefined }) {
  const { t } = useTranslation();
  if (!risk) {
    return <span className="text-slate-500 dark:text-slate-400">–</span>;
  }
  return (
    <span
      title={t('risk.badgeTitle', {
        score: risk.score,
        priority: t(`risk.priority.${risk.priority}`),
      })}
      className={`inline-flex items-baseline gap-1 rounded px-2 py-0.5 text-xs font-semibold whitespace-nowrap tabular-nums ${priorityClass[risk.priority]}`}
    >
      <span>{t(`risk.priorityShort.${risk.priority}`)}</span>
      <span className="font-normal">{risk.score}</span>
    </span>
  );
}
