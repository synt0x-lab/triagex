import { useQuery, useQueryClient } from '@tanstack/react-query';
import { type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { dangerButtonClass, primaryButtonClass, secondaryButtonClass } from '@/components/styles';
import {
  type Credentials,
  emptyProof,
  mfaErrorMessage,
  mfaStatusQuery,
  useRegenerateRecoveryCodes,
  type Proof,
  proofFields,
  useRemoveMFA,
} from '@/features/auth/mfa';
import {
  CurrentPasswordField,
  ErrorText,
  MFASetup,
  ProofField,
  RecoveryCodesView,
} from '@/features/auth/mfa-setup';
import { sessionQueryKey } from '@/features/auth/session';

/** Few enough unused recovery codes to suggest new ones. */
const fewRecoveryCodes = 3;

type Action = 'setup' | 'replace' | 'recovery-codes' | 'remove';

/** The own two-factor authentication on the account page. */
export function MFASection({ username }: { username: string }) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const status = useQuery(mfaStatusQuery);
  const [action, setAction] = useState<Action>();
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
  const close = () => {
    setAction(undefined);
  };

  if (status.isPending) {
    return <Loading />;
  }
  if (status.isError) {
    return <ErrorAlert>{t('common.loadError')}</ErrorAlert>;
  }
  const s = status.data;

  if (action === 'setup' || action === 'replace') {
    return (
      <MFASetup
        username={username}
        enrolled={s.enrolled}
        onCancel={close}
        onDone={() => {
          close();
          void queryClient.invalidateQueries({ queryKey: sessionQueryKey });
        }}
      />
    );
  }
  if (action === 'recovery-codes') {
    return <RegenerateRecoveryCodes username={username} onClose={close} />;
  }
  if (action === 'remove') {
    return <RemoveMFA onClose={close} />;
  }

  if (!s.enrolled) {
    return (
      <div className="space-y-3">
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {s.required ? t('auth.mfa.notEnrolledRequired') : t('auth.mfa.notEnrolled')}
        </p>
        <button
          type="button"
          className={primaryButtonClass}
          onClick={() => {
            setAction('setup');
          }}
        >
          {t('auth.mfa.setUp')}
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <dl className="grid max-w-md grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-slate-500">{t('auth.mfa.status')}</dt>
        <dd>{t('auth.mfa.statusEnrolled')}</dd>
        {s.since && (
          <>
            <dt className="text-slate-500">{t('auth.mfa.since')}</dt>
            <dd>{date.format(new Date(s.since))}</dd>
          </>
        )}
        {s.last_used_at && (
          <>
            <dt className="text-slate-500">{t('auth.mfa.lastUsed')}</dt>
            <dd>{date.format(new Date(s.last_used_at))}</dd>
          </>
        )}
        <dt className="text-slate-500">{t('auth.mfa.recoveryCodesLeft')}</dt>
        <dd>{s.recovery_codes_left}</dd>
      </dl>
      {s.recovery_codes_left <= fewRecoveryCodes && (
        <p
          role="status"
          className="max-w-prose rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200"
        >
          {t('auth.mfa.fewRecoveryCodes', { count: s.recovery_codes_left })}
        </p>
      )}
      <div className="flex flex-wrap gap-3">
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => {
            setAction('replace');
          }}
        >
          {t('auth.mfa.replace')}
        </button>
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => {
            setAction('recovery-codes');
          }}
        >
          {t('auth.mfa.newRecoveryCodes')}
        </button>
        {/* The setting may require a factor; then it can only be replaced. */}
        {!s.required && (
          <button
            type="button"
            className={dangerButtonClass}
            onClick={() => {
              setAction('remove');
            }}
          >
            {t('auth.mfa.remove')}
          </button>
        )}
      </div>
      {s.required && (
        <p className="max-w-prose text-sm text-slate-500 dark:text-slate-400">
          {t('auth.mfa.requiredNote')}
        </p>
      )}
    </div>
  );
}

/** The current password and a code, for the operations on an existing factor. */
function CredentialsForm({
  intro,
  submitLabel,
  danger,
  pending,
  error,
  onSubmit,
  onCancel,
}: {
  intro: string;
  submitLabel: string;
  danger?: boolean;
  pending: boolean;
  error: unknown;
  onSubmit: (c: Credentials, reset: () => void) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const [password, setPassword] = useState('');
  const [proof, setProof] = useState<Proof>(emptyProof);

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    onSubmit({ current_password: password, ...proofFields(proof) }, () => {
      setPassword('');
      setProof(emptyProof);
    });
  }

  return (
    <form onSubmit={submit} className="max-w-sm space-y-4" noValidate>
      <p className="text-sm text-slate-600 dark:text-slate-400">{intro}</p>
      {error !== null && error !== undefined && <ErrorText>{mfaErrorMessage(error, t)}</ErrorText>}
      <CurrentPasswordField value={password} onChange={setPassword} />
      <ProofField value={proof} onChange={setProof} />
      <div className="flex gap-3">
        <button
          type="submit"
          disabled={pending || password === '' || proof.value.trim() === ''}
          className={danger ? dangerButtonClass : primaryButtonClass}
        >
          {submitLabel}
        </button>
        <button type="button" className={secondaryButtonClass} onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function RegenerateRecoveryCodes({ username, onClose }: { username: string; onClose: () => void }) {
  const { t } = useTranslation();
  const regenerate = useRegenerateRecoveryCodes();

  if (regenerate.data) {
    return (
      <div className="space-y-4">
        <RecoveryCodesView codes={regenerate.data} username={username} />
        <button type="button" className={primaryButtonClass} onClick={onClose}>
          {t('auth.mfa.finish')}
        </button>
      </div>
    );
  }
  return (
    <CredentialsForm
      intro={t('auth.mfa.newRecoveryCodesIntro')}
      submitLabel={t('auth.mfa.newRecoveryCodes')}
      pending={regenerate.isPending}
      error={regenerate.error}
      onSubmit={(c, reset) => {
        regenerate.mutate(c, { onSettled: reset });
      }}
      onCancel={onClose}
    />
  );
}

function RemoveMFA({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const remove = useRemoveMFA();
  return (
    <CredentialsForm
      intro={t('auth.mfa.removeIntro')}
      submitLabel={t('auth.mfa.remove')}
      danger
      pending={remove.isPending}
      error={remove.error}
      onSubmit={(c, reset) => {
        remove.mutate(c, { onSettled: reset, onSuccess: onClose });
      }}
      onCancel={onClose}
    />
  );
}
