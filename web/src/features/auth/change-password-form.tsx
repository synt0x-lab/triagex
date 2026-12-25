import { useMutation } from '@tanstack/react-query';
import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { api, ApiError, expectOk, problemDetailValue } from '@/api/client';
import { inputClass, primaryButtonClass } from '@/components/styles';

type Field = 'current' | 'next' | 'confirm';

interface ChangePasswordFormProps {
  /** Called after the password was changed. */
  onSuccess?: (() => void) | undefined;
}

export function ChangePasswordForm({ onSuccess }: ChangePasswordFormProps = {}) {
  const { t } = useTranslation();
  const id = useId();
  const [values, setValues] = useState<Record<Field, string>>({
    current: '',
    next: '',
    confirm: '',
  });
  const [mismatch, setMismatch] = useState(false);

  const change = useMutation({
    mutationKey: ['auth', 'change-password'],
    mutationFn: async (body: { current_password: string; new_password: string }) => {
      expectOk(await api.POST('/auth/password', { body }));
    },
    onSuccess: () => onSuccess?.(),
    onSettled: () => {
      setValues({ current: '', next: '', confirm: '' });
    },
  });

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (values.next !== values.confirm) {
      setMismatch(true);
      return;
    }
    setMismatch(false);
    change.mutate({ current_password: values.current, new_password: values.next });
  }

  function errorMessage(): string | undefined {
    if (mismatch) {
      return t('auth.password.mismatch');
    }
    if (!change.isError) {
      return undefined;
    }
    if (change.error instanceof ApiError && change.error.status === 429) {
      return t('auth.password.reasons.throttled');
    }
    const reason = problemDetailValue(change.error, 'reason');
    const minLength = problemDetailValue(change.error, 'min_length');
    switch (reason) {
      case 'wrong_password':
        return t('auth.password.reasons.wrong_password');
      case 'too_short':
        return t('auth.password.reasons.too_short', {
          count: typeof minLength === 'number' ? minLength : 0,
        });
      case 'too_long':
        return t('auth.password.reasons.too_long');
      case 'contains_username':
        return t('auth.password.reasons.contains_username');
      case 'breached':
        return t('auth.password.reasons.breached');
      case 'unchanged':
        return t('auth.password.reasons.unchanged');
      default:
        return t('auth.password.error');
    }
  }

  const message = errorMessage();
  const field = (name: Field, label: string, autoComplete: string) => (
    <div className="space-y-1">
      <label htmlFor={`${id}-${name}`} className="block text-sm font-medium">
        {label}
      </label>
      <input
        id={`${id}-${name}`}
        type="password"
        autoComplete={autoComplete}
        required
        value={values[name]}
        onChange={(event) => {
          setValues((v) => ({ ...v, [name]: event.target.value }));
        }}
        className={inputClass}
      />
    </div>
  );

  return (
    <form onSubmit={submit} className="max-w-sm space-y-4" noValidate>
      {message && (
        <p
          role="alert"
          className="rounded-md bg-red-50 p-3 text-sm text-red-800 dark:bg-red-950 dark:text-red-200"
        >
          {message}
        </p>
      )}
      {change.isSuccess && !mismatch && (
        <p
          role="status"
          className="rounded-md bg-green-50 p-3 text-sm text-green-800 dark:bg-green-950 dark:text-green-200"
        >
          {t('auth.password.success')}
        </p>
      )}

      {field('current', t('auth.password.current'), 'current-password')}
      {field('next', t('auth.password.new'), 'new-password')}
      {field('confirm', t('auth.password.confirm'), 'new-password')}
      <p className="text-sm text-slate-500 dark:text-slate-400">{t('auth.password.hint')}</p>

      <button
        type="submit"
        disabled={change.isPending || Object.values(values).some((v) => v === '')}
        className={primaryButtonClass}
      >
        {change.isPending ? t('auth.password.submitting') : t('auth.password.submit')}
      </button>
    </form>
  );
}
