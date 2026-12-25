import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';

/** Conflict reasons returned by the user and role API (see internal/access/access.go). */
const conflictReasons = [
  'username_taken',
  'email_taken',
  'assignment_exists',
  'last_admin',
  'self',
  'scope_archived',
  'token_name_taken',
  'sso_disabled',
  'managed_by_sso',
  'identity_taken',
  'identity_exists',
  'mapping_exists',
] as const;

type ConflictReason = (typeof conflictReasons)[number];

const isConflictReason = (value: unknown): value is ConflictReason =>
  conflictReasons.includes(value as ConflictReason);

/** Password policy violations (see internal/auth/password policy). */
const passwordReasons = ['too_short', 'too_long', 'contains_username', 'breached'] as const;

type PasswordReason = (typeof passwordReasons)[number];

const isPasswordReason = (value: unknown): value is PasswordReason =>
  passwordReasons.includes(value as PasswordReason);

/** Input fields the API may report as invalid, mapped to their labels. */
const fieldLabels = {
  username: 'access.fields.username',
  display_name: 'access.fields.displayName',
  email: 'access.fields.email',
  password: 'access.fields.password',
  user_id: 'access.fields.user',
  role: 'access.fields.role',
  scope_type: 'access.fields.scope',
  scope_id: 'access.fields.scope',
  team_id: 'access.fields.team',
  name: 'access.fields.tokenName',
  expires_at: 'access.fields.expiresAt',
  group: 'access.fields.group',
  subject: 'access.fields.subject',
} as const;

const isField = (value: unknown): value is keyof typeof fieldLabels =>
  typeof value === 'string' && Object.hasOwn(fieldLabels, value);

/**
 * Returns a function that explains a failed user or role change in the user's
 * language, based on the reason codes and field names in the problem details.
 */
export function useAccessErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('access.errors.generic');
    }
    const reason = problemDetailValue(error, 'reason');
    if (error.status === 409 && isConflictReason(reason)) {
      return t(`access.errors.${reason}`);
    }
    if (error.status === 422) {
      if (isPasswordReason(reason)) {
        const minLength = problemDetailValue(error, 'min_length');
        switch (reason) {
          case 'too_short':
            return t('access.errors.password.too_short', {
              count: typeof minLength === 'number' ? minLength : 0,
            });
          case 'too_long':
            return t('access.errors.password.too_long');
          case 'contains_username':
            return t('access.errors.password.contains_username');
          case 'breached':
            return t('access.errors.password.breached');
        }
      }
      const field =
        problemDetailValue(error, 'field') ??
        error.problem?.errors?.[0]?.location?.split('.').pop();
      return isField(field)
        ? t('access.errors.invalid', { field: t(fieldLabels[field]) })
        : t('access.errors.generic');
    }
    switch (error.status) {
      case 403:
        return t('access.errors.forbidden');
      case 404:
        return t('access.errors.notFound');
      default:
        return t('access.errors.generic');
    }
  };
}
