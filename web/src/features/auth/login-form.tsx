import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { TFunction } from 'i18next';
import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { api, ApiError, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { type CurrentUser, sessionQueryKey, sessionUser } from '@/features/auth/session';
import { inputClass, linkClass, primaryButtonClass } from '@/components/styles';

type LoginResponse = components['schemas']['LoginResponse'];

interface LoginFormProps {
  /** Called after a successful login, e.g. to navigate away. */
  onSuccess: () => void;
}

/** Explains a failed login: rejected credentials, a throttled client or anything else. */
function loginErrorMessage(error: unknown, t: TFunction): string {
  if (error instanceof ApiError && error.status === 401) {
    return t('auth.login.invalid');
  }
  if (error instanceof ApiError && error.status === 429) {
    return t('auth.login.throttled');
  }
  return t('auth.login.error');
}

/** Explains a failed second step: a wrong code or an ended challenge look the same. */
function mfaErrorMessage(error: unknown, t: TFunction): string {
  if (error instanceof ApiError && error.status === 401) {
    return t('auth.mfaLogin.invalid');
  }
  return loginErrorMessage(error, t);
}

function ErrorText({ id, children }: { id: string; children: string }) {
  return (
    <p
      id={id}
      role="alert"
      className="rounded-md bg-red-50 p-3 text-sm text-red-800 dark:bg-red-950 dark:text-red-200"
    >
      {children}
    </p>
  );
}

/** The session of a finished login, or undefined when a second factor is asked for. */
function loggedIn(response: LoginResponse): CurrentUser | undefined {
  return response.status === 'authenticated' && response.session
    ? sessionUser(response.session)
    : undefined;
}

/**
 * The login: username and password, then, for users with a second factor, a code
 * of the authenticator app or a recovery code. The second step is tied
 * to the password step by an HttpOnly challenge cookie valid for five minutes.
 */
export function LoginForm({ onSuccess }: LoginFormProps) {
  const [step, setStep] = useState<'password' | 'mfa'>('password');
  const queryClient = useQueryClient();
  const done = (user: CurrentUser) => {
    queryClient.setQueryData(sessionQueryKey, user);
    onSuccess();
  };

  return step === 'password' ? (
    <PasswordStep
      onSession={done}
      onSecondFactor={() => {
        setStep('mfa');
      }}
    />
  ) : (
    <SecondFactorStep
      onSession={done}
      onRestart={() => {
        setStep('password');
      }}
    />
  );
}

function PasswordStep({
  onSession,
  onSecondFactor,
}: {
  onSession: (user: CurrentUser) => void;
  onSecondFactor: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');

  const login = useMutation({
    // Keys starting with "auth" are excluded from the global 401 handling.
    mutationKey: ['auth', 'login'],
    mutationFn: async (body: { username: string; password: string }) =>
      unwrap(await api.POST('/auth/login', { body })),
    onSuccess: (response) => {
      const user = loggedIn(response);
      if (user) {
        onSession(user);
      } else {
        onSecondFactor();
      }
    },
    onError: () => {
      setPassword('');
    },
  });

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    login.mutate({ username, password });
  }

  const errorId = `${id}-error`;
  const failed = login.isError;

  return (
    <form
      onSubmit={submit}
      className="space-y-4"
      noValidate
      aria-describedby={failed ? errorId : undefined}
    >
      {failed && <ErrorText id={errorId}>{loginErrorMessage(login.error, t)}</ErrorText>}

      <div className="space-y-1">
        <label htmlFor={`${id}-username`} className="block text-sm font-medium">
          {t('auth.login.username')}
        </label>
        <input
          id={`${id}-username`}
          name="username"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          required
          value={username}
          onChange={(event) => {
            setUsername(event.target.value);
          }}
          className={inputClass}
        />
      </div>

      <div className="space-y-1">
        <label htmlFor={`${id}-password`} className="block text-sm font-medium">
          {t('auth.login.password')}
        </label>
        <input
          id={`${id}-password`}
          name="password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(event) => {
            setPassword(event.target.value);
          }}
          className={inputClass}
        />
      </div>

      <button
        type="submit"
        disabled={login.isPending || username === '' || password === ''}
        className={`${primaryButtonClass} w-full`}
      >
        {login.isPending ? t('auth.login.submitting') : t('auth.login.submit')}
      </button>
    </form>
  );
}

function SecondFactorStep({
  onSession,
  onRestart,
}: {
  onSession: (user: CurrentUser) => void;
  onRestart: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [recovery, setRecovery] = useState(false);
  const [value, setValue] = useState('');

  const verify = useMutation({
    mutationKey: ['auth', 'login-mfa'],
    mutationFn: async (body: { code: string } | { recovery_code: string }) =>
      unwrap(await api.POST('/auth/login/mfa', { body })),
    onSuccess: (response) => {
      const user = loggedIn(response);
      if (user) {
        onSession(user);
      }
    },
    onError: () => {
      setValue('');
    },
  });

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    verify.mutate(recovery ? { recovery_code: value } : { code: value });
  }

  const errorId = `${id}-error`;
  const inputId = `${id}-code`;

  return (
    <form
      onSubmit={submit}
      className="space-y-4"
      noValidate
      aria-describedby={verify.isError ? errorId : undefined}
    >
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {recovery ? t('auth.mfaLogin.recoveryIntro') : t('auth.mfaLogin.intro')}
      </p>
      {verify.isError && <ErrorText id={errorId}>{mfaErrorMessage(verify.error, t)}</ErrorText>}

      <div className="space-y-1">
        <label htmlFor={inputId} className="block text-sm font-medium">
          {recovery ? t('auth.mfa.recoveryCode') : t('auth.mfa.code')}
        </label>
        {recovery ? (
          <input
            key="recovery"
            id={inputId}
            name="recovery_code"
            autoComplete="off"
            autoCapitalize="characters"
            spellCheck={false}
            required
            autoFocus
            maxLength={64}
            value={value}
            onChange={(event) => {
              setValue(event.target.value);
            }}
            className={`${inputClass} font-mono`}
          />
        ) : (
          <input
            key="code"
            id={inputId}
            name="code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9 ]*"
            required
            autoFocus
            maxLength={16}
            value={value}
            onChange={(event) => {
              setValue(event.target.value);
            }}
            className={`${inputClass} font-mono tracking-widest`}
          />
        )}
      </div>

      <button
        type="submit"
        disabled={verify.isPending || value.trim() === ''}
        className={`${primaryButtonClass} w-full`}
      >
        {verify.isPending ? t('auth.mfaLogin.submitting') : t('auth.mfaLogin.submit')}
      </button>

      <div className="flex justify-between gap-4 text-sm">
        <button
          type="button"
          className={linkClass}
          onClick={() => {
            setRecovery(!recovery);
            setValue('');
            verify.reset();
          }}
        >
          {recovery ? t('auth.mfaLogin.useCode') : t('auth.mfaLogin.useRecoveryCode')}
        </button>
        <button type="button" className={linkClass} onClick={onRestart}>
          {t('auth.mfaLogin.restart')}
        </button>
      </div>
    </form>
  );
}
