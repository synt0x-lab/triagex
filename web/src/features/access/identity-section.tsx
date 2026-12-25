import { useQuery } from '@tanstack/react-query';
import { type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { TextField } from '@/components/fields';
import { ErrorAlert } from '@/components/feedback';
import { primaryButtonClass } from '@/components/styles';
import { type User, useLinkIdentity, useUnlinkIdentity } from '@/features/access/api';
import { useAccessErrorMessage } from '@/features/access/errors';
import { authConfigQuery } from '@/features/auth/sso';

/**
 * The single sign-on identity of a user: shown when linked; an
 * administrator can link an account to a subject before the person's first login,
 * or unlink it, which ends the person's sessions and takes the roles of group
 * mappings. Shown only with single sign-on configured or an existing link.
 */
export function IdentitySection({ user, self }: { user: User; self: boolean }) {
  const { t, i18n } = useTranslation();
  const message = useAccessErrorMessage();
  const config = useQuery(authConfigQuery);
  const link = useLinkIdentity(user.id);
  const unlink = useUnlinkIdentity(user.id);
  const [subject, setSubject] = useState('');
  const identity = user.admin?.identity;
  const ssoEnabled = config.data?.sso.enabled === true;

  if (!identity && !ssoEnabled) {
    return null;
  }
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = subject.trim();
    if (value === '') {
      return;
    }
    link.mutate(value, {
      onSuccess: () => {
        setSubject('');
      },
    });
  }

  return (
    <section aria-labelledby="user-identity" className="space-y-4">
      <div className="space-y-1">
        <h2 id="user-identity" className="text-lg font-medium">
          {t('access.identity.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {identity ? t('access.identity.linkedIntro') : t('access.identity.unlinkedIntro')}
        </p>
      </div>
      {link.isError && <ErrorAlert>{message(link.error)}</ErrorAlert>}
      {unlink.isError && <ErrorAlert>{message(unlink.error)}</ErrorAlert>}
      {identity ? (
        <>
          <dl className="grid max-w-2xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
            <dt className="text-slate-500">{t('access.fields.issuer')}</dt>
            <dd className="font-mono break-all">{identity.issuer}</dd>
            <dt className="text-slate-500">{t('access.fields.subject')}</dt>
            <dd className="font-mono break-all">{identity.subject}</dd>
            <dt className="text-slate-500">{t('access.fields.lastSSOLogin')}</dt>
            <dd>
              {identity.last_login_at
                ? date.format(new Date(identity.last_login_at))
                : t('access.users.never')}
            </dd>
          </dl>
          {/* Unlinking yourself would end your own session (409 self). */}
          {!self && (
            <ConfirmButton
              label={t('access.identity.unlink')}
              question={t('access.identity.confirmUnlink')}
              confirmLabel={t('access.identity.confirmUnlinkYes')}
              disabled={unlink.isPending}
              onConfirm={() => {
                unlink.mutate();
              }}
            />
          )}
        </>
      ) : (
        <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
          <TextField
            label={t('access.fields.subject')}
            value={subject}
            onChange={setSubject}
            maxLength={255}
            required
            mono
            hint={t('access.identity.subjectHint')}
          />
          <button
            type="submit"
            disabled={link.isPending || subject.trim() === ''}
            className={primaryButtonClass}
          >
            {t('access.identity.link')}
          </button>
        </form>
      )}
    </section>
  );
}
