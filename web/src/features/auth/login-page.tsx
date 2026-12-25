import { useQuery } from '@tanstack/react-query';
import { useRouter, useSearch } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { LoginForm } from '@/features/auth/login-form';
import { safeRedirect } from '@/features/auth/safe-redirect';
import { authConfigQuery, type SSOErrorReason, ssoStartHref } from '@/features/auth/sso';
import { linkClass, primaryButtonClass } from '@/components/styles';

export function LoginPage() {
  const { redirect, sso_error: ssoError } = useSearch({ from: '/login' });
  const router = useRouter();
  const target = safeRedirect(redirect);
  return (
    <LoginView
      target={target}
      ssoError={ssoError}
      onSuccess={() => {
        router.history.push(target);
      }}
    />
  );
}

interface LoginViewProps {
  /** The local path to go to after the login. */
  target: string;
  ssoError?: SSOErrorReason | undefined;
  onSuccess: () => void;
}

/**
 * The login page: the single sign-on button when configured, the reason
 * of a failed SSO login, and the password form.
 */
export function LoginView({ target, ssoError, onSuccess }: LoginViewProps) {
  const { t } = useTranslation();
  const { data: config } = useQuery(authConfigQuery);
  const [showLocal, setShowLocal] = useState(false);

  const sso = config?.sso.enabled === true;
  // Once single sign-on is rolled out, only instance administrators use the form
  // (break glass): it stays behind a link.
  const localHidden = sso && config.local_login === 'instance_admins_only' && !showLocal;

  return (
    <div className="mx-auto max-w-sm space-y-6 pt-8">
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight">{t('auth.login.title')}</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {sso ? t('auth.sso.intro') : t('auth.login.intro')}
        </p>
      </div>
      {ssoError && (
        <p
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950 dark:text-red-200"
        >
          {t(`auth.sso.errors.${ssoError}`)}
        </p>
      )}
      {sso && (
        <a href={ssoStartHref(target)} className={`${primaryButtonClass} block w-full text-center`}>
          {config.sso.label ?? t('auth.sso.button')}
        </a>
      )}
      {sso && !localHidden && (
        <p className="text-center text-xs text-slate-500 dark:text-slate-400">{t('auth.sso.or')}</p>
      )}
      {localHidden ? (
        <p className="text-center text-sm">
          <button
            type="button"
            className={linkClass}
            onClick={() => {
              setShowLocal(true);
            }}
          >
            {t('auth.sso.adminLogin')}
          </button>
        </p>
      ) : (
        <LoginForm onSuccess={onSuccess} />
      )}
    </div>
  );
}
