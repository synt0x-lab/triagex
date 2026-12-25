import { useTranslation } from 'react-i18next';

import { AssignmentList } from '@/features/access/role-assignments';
import { ChangePasswordForm } from '@/features/auth/change-password-form';
import { MFASection } from '@/features/auth/mfa-section';
import { useSession } from '@/features/auth/session';
import { NotificationSettings } from '@/features/notifications/notification-settings';

export function AccountPage() {
  const { t } = useTranslation();
  const { data: user } = useSession();

  return (
    <div className="space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight">{t('auth.account.title')}</h1>
        {user && (
          <dl className="grid max-w-md grid-cols-[auto_1fr] gap-x-4 text-sm">
            <dt className="text-slate-500">{t('auth.account.displayName')}</dt>
            <dd>{user.display_name}</dd>
            <dt className="text-slate-500">{t('auth.account.username')}</dt>
            <dd className="font-mono">{user.username}</dd>
          </dl>
        )}
      </div>

      {user && (
        <section aria-labelledby="your-roles-title" className="space-y-4">
          <h2 id="your-roles-title" className="text-lg font-medium">
            {t('access.assignments.yours')}
          </h2>
          <AssignmentList
            filter={{ userId: user.id }}
            showScope
            emptyText={t('access.assignments.emptyYours')}
          />
        </section>
      )}

      <section aria-labelledby="change-password-title" className="space-y-4">
        <h2 id="change-password-title" className="text-lg font-medium">
          {t('auth.password.title')}
        </h2>
        <ChangePasswordForm />
      </section>

      {user && (
        <section aria-labelledby="mfa-title" className="space-y-4">
          <h2 id="mfa-title" className="text-lg font-medium">
            {t('auth.mfa.title')}
          </h2>
          <MFASection username={user.username} />
        </section>
      )}

      {user && (
        <section
          id="notification-settings"
          aria-labelledby="notification-settings-title"
          className="space-y-4"
        >
          <h2 id="notification-settings-title" className="text-lg font-medium">
            {t('notifications.settings.title')}
          </h2>
          <NotificationSettings />
        </section>
      )}
    </div>
  );
}
