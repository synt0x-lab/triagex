import { useTranslation } from 'react-i18next';

import type { Notification } from '@/features/notifications/api';

/** The sentence of a notification in the UI language. */
export function useNotificationText() {
  const { t } = useTranslation();
  return (n: Notification): string => {
    const p = n.params;
    const actor = p.actor ?? t('notifications.system');
    const values = {
      actor,
      count: n.count,
      title: p.title ?? '',
      product: p.product ?? '',
      held: p.held ?? 0,
      version: p.version ?? '',
      asset: p.asset ?? '',
      team: p.team ?? '',
      open: p.open ?? 0,
      overdue: p.overdue ?? 0,
      days: p.days ?? 0,
    };
    switch (n.kind) {
      case 'proposal_decided':
        return t(`notifications.text.proposal_decided.${p.outcome ?? 'approved'}`, values);
      case 'account_security':
        return t('notifications.text.account_security', {
          action: p.action
            ? t(`notifications.actions.${p.action}`, { defaultValue: p.action })
            : t('notifications.kinds.account_security'),
        });
      case 'archived':
        return t(`notifications.text.archived.${p.object ?? 'product'}`, values);
      case 'digest':
        return t('notifications.text.digest', values);
      case 'intel_problem':
        return t(
          `notifications.text.intel_problem.${p.intel ?? 'kev'}.${p.problem ?? 'stale'}`,
          values,
        );
      default:
        return t(`notifications.text.${n.kind}`, values);
    }
  };
}
