import { useQueryClient } from '@tanstack/react-query';
import { useRouter } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { ChangePasswordForm } from '@/features/auth/change-password-form';
import { MFASetup } from '@/features/auth/mfa-setup';
import { sessionQueryKey, useSession } from '@/features/auth/session';

/**
 * Reads the session again once the restriction is done: a second restriction
 * (a required second factor after the password change) leads to its page, and
 * otherwise the router guard lets the user in.
 */
function useRestrictionDone() {
  const queryClient = useQueryClient();
  const router = useRouter();
  return async () => {
    await queryClient.invalidateQueries({ queryKey: sessionQueryKey });
    await router.navigate({ to: '/' });
  };
}

export function PasswordSetupPage() {
  const { t } = useTranslation();
  const done = useRestrictionDone();
  return (
    <div className="mx-auto max-w-md space-y-6 pt-8">
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight">{t('auth.setup.passwordTitle')}</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {t('auth.setup.passwordIntro')}
        </p>
      </div>
      <ChangePasswordForm onSuccess={() => void done()} />
    </div>
  );
}

export function MFASetupPage() {
  const { t } = useTranslation();
  const { data: user } = useSession();
  const done = useRestrictionDone();
  return (
    <div className="mx-auto max-w-xl space-y-6 pt-8">
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight">{t('auth.setup.mfaTitle')}</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('auth.setup.mfaIntro')}</p>
      </div>
      {user && (
        <MFASetup
          username={user.username}
          enrolled={user.mfa?.enrolled ?? false}
          onDone={() => void done()}
        />
      )}
    </div>
  );
}
