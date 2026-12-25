import { type ReactNode, type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { TextField } from '@/components/fields';
import { ErrorAlert } from '@/components/feedback';
import { primaryButtonClass, secondaryButtonClass } from '@/components/styles';
import { type User, useCreateUser, useResetPassword, useUpdateUser } from '@/features/access/api';
import { useAccessErrorMessage } from '@/features/access/errors';

/** Usernames: as validated by the server (internal/user), checked early for a better hint. */
export const usernamePattern = '[a-z0-9][a-z0-9._\\-]{1,63}';

interface FormShellProps {
  onSubmit: () => void;
  onCancel?: (() => void) | undefined;
  pending: boolean;
  error: unknown;
  canSubmit: boolean;
  submitLabel: string;
  pendingLabel: string;
  /** Shown above the fields, e.g. a success message. */
  status?: ReactNode;
  children: ReactNode;
}

/** A form of the access pages: error, status, fields, submit and cancel buttons. */
export function FormShell(props: FormShellProps) {
  const { t } = useTranslation();
  const message = useAccessErrorMessage();
  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    props.onSubmit();
  }
  return (
    <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
      {props.error !== null && <ErrorAlert>{message(props.error)}</ErrorAlert>}
      {props.status}
      {props.children}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={props.pending || !props.canSubmit}
          className={primaryButtonClass}
        >
          {props.pending ? props.pendingLabel : props.submitLabel}
        </button>
        {props.onCancel && (
          <button type="button" onClick={props.onCancel} className={secondaryButtonClass}>
            {t('common.cancel')}
          </button>
        )}
      </div>
    </form>
  );
}

interface CreateUserFormProps {
  onDone: (user: User) => void;
  onCancel?: (() => void) | undefined;
}

/** Creates a local user with an initial password (requires user.manage). */
export function CreateUserForm({ onDone, onCancel }: CreateUserFormProps) {
  const { t } = useTranslation();
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const create = useCreateUser();

  return (
    <FormShell
      submitLabel={t('common.create')}
      pendingLabel={t('common.creating')}
      onSubmit={() => {
        create.mutate(
          {
            username: username.trim(),
            display_name: displayName.trim(),
            ...(email.trim() ? { email: email.trim() } : {}),
            password,
          },
          { onSuccess: onDone },
        );
      }}
      onCancel={onCancel}
      pending={create.isPending}
      error={create.error}
      canSubmit={username.trim() !== '' && displayName.trim() !== '' && password !== ''}
    >
      <TextField
        label={t('access.fields.username')}
        value={username}
        onChange={setUsername}
        hint={t('access.hints.username')}
        required
        maxLength={64}
        pattern={usernamePattern}
        autoComplete="off"
        mono
      />
      <TextField
        label={t('access.fields.displayName')}
        value={displayName}
        onChange={setDisplayName}
        required
        maxLength={128}
        autoComplete="off"
      />
      <TextField
        label={t('access.fields.email')}
        value={email}
        onChange={setEmail}
        type="email"
        maxLength={254}
        autoComplete="off"
      />
      <TextField
        label={t('access.fields.initialPassword')}
        value={password}
        onChange={setPassword}
        hint={t('access.hints.initialPassword')}
        type="password"
        required
        maxLength={1024}
        autoComplete="new-password"
      />
    </FormShell>
  );
}

interface EditUserFormProps {
  user: User;
  onDone: () => void;
  onCancel: () => void;
}

/** Changes a user's name and e-mail address (requires user.manage). */
export function EditUserForm({ user, onDone, onCancel }: EditUserFormProps) {
  const { t } = useTranslation();
  const [displayName, setDisplayName] = useState(user.display_name);
  const [email, setEmail] = useState(user.email ?? '');
  const update = useUpdateUser(user.id);

  return (
    <FormShell
      submitLabel={t('common.save')}
      pendingLabel={t('common.saving')}
      onSubmit={() => {
        // An empty string removes the address.
        update.mutate(
          { display_name: displayName.trim(), email: email.trim() },
          { onSuccess: onDone },
        );
      }}
      onCancel={onCancel}
      pending={update.isPending}
      error={update.error}
      canSubmit={displayName.trim() !== ''}
    >
      <TextField
        label={t('access.fields.displayName')}
        value={displayName}
        onChange={setDisplayName}
        required
        maxLength={128}
        autoComplete="off"
      />
      <TextField
        label={t('access.fields.email')}
        value={email}
        onChange={setEmail}
        type="email"
        maxLength={254}
        autoComplete="off"
      />
    </FormShell>
  );
}

/**
 * Sets a new password for another user and ends their sessions (requires
 * user.manage). The administrator passes the password on over a secure channel.
 */
export function ResetPasswordForm({ user }: { user: User }) {
  const { t } = useTranslation();
  const [password, setPassword] = useState('');
  const reset = useResetPassword(user.id);

  return (
    <FormShell
      submitLabel={t('access.password.submit')}
      pendingLabel={t('access.password.submitting')}
      onSubmit={() => {
        reset.mutate(password, {
          onSettled: () => {
            setPassword('');
          },
        });
      }}
      pending={reset.isPending}
      error={reset.error}
      canSubmit={password !== ''}
      status={
        reset.isSuccess && (
          <p
            role="status"
            className="rounded-md bg-green-50 p-3 text-sm text-green-800 dark:bg-green-950 dark:text-green-200"
          >
            {t('access.password.success')}
          </p>
        )
      }
    >
      <TextField
        label={t('access.fields.newPassword')}
        value={password}
        onChange={setPassword}
        hint={t('access.password.hint')}
        type="password"
        required
        maxLength={1024}
        autoComplete="new-password"
      />
    </FormShell>
  );
}
