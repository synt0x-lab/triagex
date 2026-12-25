import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { inputClass, sectionClass } from '@/components/styles';
import {
  type AuthSettings,
  authSettingsQuery,
  type LocalLogin,
  type MFAPolicy,
  useUpdateAuthSettings,
} from '@/features/access/api';
import { FormShell } from '@/features/access/user-forms';

const policies: readonly MFAPolicy[] = ['optional', 'required_for_privileged', 'required_for_all'];
const localLogins: readonly LocalLogin[] = ['everyone', 'instance_admins_only'];
/** The bound of auth.sso_inactive_days. */
const maxInactiveDays = 3650;

/**
 * The instance's authentication settings (user.manage in the global scope): who
 * must use a second factor and, with single sign-on, who may still log
 * in with a password and after how many days without a single sign-on
 * login people are disabled.
 */
export function AuthSettingsSection() {
  const { t } = useTranslation();
  const settings = useQuery(authSettingsQuery);
  return (
    <section aria-labelledby="auth-settings" className={sectionClass}>
      <div className="space-y-1">
        <h2 id="auth-settings" className="text-lg font-medium">
          {t('access.authSettings.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('access.authSettings.intro')}
        </p>
      </div>
      {settings.isPending ? (
        <Loading />
      ) : settings.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : (
        <AuthSettingsForm
          key={`${settings.data.mfa}-${settings.data.local_login}-${String(settings.data.sso_inactive_days)}`}
          current={settings.data}
        />
      )}
    </section>
  );
}

function AuthSettingsForm({ current }: { current: AuthSettings }) {
  const { t } = useTranslation();
  const id = useId();
  const [mfa, setMFA] = useState<MFAPolicy>(current.mfa);
  const [localLogin, setLocalLogin] = useState<LocalLogin>(current.local_login);
  const [inactiveDays, setInactiveDays] = useState(String(current.sso_inactive_days));
  const update = useUpdateAuthSettings();
  const days = Number(inactiveDays);
  const daysValid =
    inactiveDays !== '' && Number.isInteger(days) && days >= 0 && days <= maxInactiveDays;
  const changed =
    mfa !== current.mfa ||
    localLogin !== current.local_login ||
    (daysValid && days !== current.sso_inactive_days);

  return (
    <FormShell
      submitLabel={t('common.save')}
      pendingLabel={t('common.saving')}
      onSubmit={() => {
        update.mutate(
          current.sso_enabled
            ? { mfa, local_login: localLogin, ...(daysValid ? { sso_inactive_days: days } : {}) }
            : { mfa },
        );
      }}
      pending={update.isPending}
      error={update.error}
      canSubmit={changed}
      status={
        update.isSuccess && (
          <p
            role="status"
            className="rounded-md bg-green-50 p-3 text-sm text-green-800 dark:bg-green-950 dark:text-green-200"
          >
            {t('access.authSettings.saved')}
          </p>
        )
      }
    >
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">{t('access.authSettings.mfa')}</legend>
        {policies.map((p) => (
          <label key={p} className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name={`${id}-mfa`}
              value={p}
              checked={mfa === p}
              onChange={() => {
                setMFA(p);
              }}
              className="mt-1"
            />
            <span>
              <span className="font-medium">{t(`access.authSettings.policies.${p}.label`)}</span>
              <br />
              <span className="text-slate-600 dark:text-slate-400">
                {t(`access.authSettings.policies.${p}.description`)}
              </span>
            </span>
          </label>
        ))}
      </fieldset>
      {mfa !== 'optional' && mfa !== current.mfa && (
        <p className="max-w-prose text-sm text-amber-800 dark:text-amber-300">
          {t('access.authSettings.enrollWarning')}
        </p>
      )}
      {current.sso_enabled && (
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">{t('access.authSettings.localLogin')}</legend>
          {localLogins.map((l) => (
            <label key={l} className="flex items-start gap-2 text-sm">
              <input
                type="radio"
                name={`${id}-local`}
                value={l}
                checked={localLogin === l}
                onChange={() => {
                  setLocalLogin(l);
                }}
                className="mt-1"
              />
              <span>
                <span className="font-medium">
                  {t(`access.authSettings.localLogins.${l}.label`)}
                </span>
                <br />
                <span className="text-slate-600 dark:text-slate-400">
                  {t(`access.authSettings.localLogins.${l}.description`)}
                </span>
              </span>
            </label>
          ))}
        </fieldset>
      )}
      {current.sso_enabled && (
        <div className="space-y-1">
          <label htmlFor={`${id}-inactive`} className="block text-sm font-medium">
            {t('access.authSettings.inactiveDays')}
          </label>
          <input
            id={`${id}-inactive`}
            type="number"
            min={0}
            max={maxInactiveDays}
            step={1}
            required
            value={inactiveDays}
            aria-describedby={`${id}-inactive-hint`}
            aria-invalid={!daysValid}
            onChange={(event) => {
              setInactiveDays(event.target.value);
            }}
            className={`${inputClass} w-28`}
          />
          <p
            id={`${id}-inactive-hint`}
            className="max-w-prose text-sm text-slate-600 dark:text-slate-400"
          >
            {t('access.authSettings.inactiveDaysHint')}
          </p>
        </div>
      )}
    </FormShell>
  );
}
