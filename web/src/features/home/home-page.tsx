import { useTranslation } from 'react-i18next';

import { PageHeader } from '@/components/page-header';
import { usePermissions } from '@/features/auth/permissions';
import { TaggedDashboard } from '@/features/dashboards/tagged-dashboard';

/**
 * The start page: the global dashboard over every product the user may view
 * findings of. The server version is in the footer.
 */
export function HomePage() {
  const { t } = useTranslation();
  const { canSomewhere } = usePermissions();
  return (
    <div className="space-y-6">
      <PageHeader title={t('dashboard.title')}>
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('dashboard.intro')}</p>
      </PageHeader>
      {canSomewhere('finding.view') ? (
        <TaggedDashboard idPrefix="global" />
      ) : (
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('dashboard.noAccess')}
        </p>
      )}
    </div>
  );
}
