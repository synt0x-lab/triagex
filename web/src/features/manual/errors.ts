import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';

/** Conflict reasons of manual findings and assessments. */
const conflictReasons = [
  'stale_revision',
  'has_published',
  'product_has_drafts',
  'assessment_completed',
  'draft_published',
  'limit_reached',
] as const;

type ConflictReason = (typeof conflictReasons)[number];

function isConflictReason(v: unknown): v is ConflictReason {
  return conflictReasons.includes(v as ConflictReason);
}

/** Explains a failed change of a manual finding, assessment or draft. */
export function useManualErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('manual.errors.generic');
    }
    switch (error.status) {
      case 403:
        return t('manual.errors.forbidden');
      case 404:
        return t('manual.errors.notFound');
      case 409: {
        const reason = problemDetailValue(error, 'reason');
        return isConflictReason(reason)
          ? t(`manual.errors.conflict.${reason}`)
          : t('manual.errors.generic');
      }
      case 422: {
        // The server names the field and why it was refused.
        const detail = error.problem?.errors?.[0];
        return detail
          ? t('manual.errors.invalid', {
              field: detail.location?.replace(/^body\./, '') ?? '',
              reason: detail.message ?? '',
            })
          : t('manual.errors.generic');
      }
      case 429:
        return t('manual.errors.busy');
      default:
        return t('manual.errors.generic');
    }
  };
}
