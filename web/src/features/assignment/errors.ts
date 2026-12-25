import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';

/** Conflict reasons of the assignment operations (internal/assign/service.go). */
const conflictReasons = ['archived', 'apply_running'] as const;

const includes = <T extends string>(list: readonly T[], value: unknown): value is T =>
  list.includes(value as T);

/** Matches rules[3].pattern and body.rules[3].pattern. */
const ruleField = /rules\[(\d+)\]\.(pattern|assignee_id|asset_id)$/;

/** Labels of the other fields the operations may report as invalid. */
const fieldLabels = {
  path: 'assignment.test.path',
  package_name: 'assignment.test.packageName',
  package_url: 'assignment.test.packageUrl',
  asset_id: 'assignment.fields.asset',
  rules: 'assignment.title',
} as const;

/**
 * Returns a function that explains a failed assignment operation in the user's
 * language. Invalid rules are named by their position and field, with the server's
 * reason, which explains the pattern syntax.
 */
export function useAssignmentErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('assignment.errors.generic');
    }
    switch (error.status) {
      case 409: {
        const reason = problemDetailValue(error, 'reason');
        return includes(conflictReasons, reason)
          ? t(`assignment.errors.${reason}`)
          : t('assignment.errors.generic');
      }
      case 422: {
        const detail = error.problem?.errors?.[0];
        const field =
          (problemDetailValue(error, 'field') as string | undefined) ?? detail?.location ?? '';
        // The server's reason (English) explains what is wrong with a pattern.
        const reason = detail?.message ?? '';
        const rule = ruleField.exec(field);
        if (rule) {
          return t(`assignment.errors.rule.${rule[2] as 'pattern' | 'assignee_id' | 'asset_id'}`, {
            position: Number(rule[1]) + 1,
            reason,
          });
        }
        const name = field.split('.').pop() ?? '';
        return Object.hasOwn(fieldLabels, name)
          ? t('assignment.errors.invalid', {
              field: t(fieldLabels[name as keyof typeof fieldLabels]),
            })
          : t('assignment.errors.generic');
      }
      case 403:
        return t('assignment.errors.forbidden');
      case 404:
        return t('assignment.errors.notFound');
      default:
        return t('assignment.errors.generic');
    }
  };
}
