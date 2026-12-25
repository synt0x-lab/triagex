import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';

/** Explains a failed upload, deletion or purge in the user's language. */
export function useAttachmentErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('attachments.errors.generic');
    }
    const reason = problemDetailValue(error, 'reason');
    switch (error.status) {
      case 413:
        return t('attachments.errors.tooLarge');
      case 409:
        if (reason === 'quota_exceeded') {
          return t('attachments.errors.quota');
        }
        if (reason === 'limit_reached') {
          return t('attachments.errors.limit');
        }
        if (reason === 'attachment_kept') {
          return t('attachments.errors.kept');
        }
        return t('attachments.errors.generic');
      case 422: {
        // The server says why a file was refused (type, content, name).
        const detail = error.problem?.errors?.[0]?.message;
        return detail
          ? t('attachments.errors.refusedBecause', { reason: detail })
          : t('attachments.errors.refused');
      }
      case 429:
        return t('attachments.errors.busy');
      case 403:
        return t('attachments.errors.forbidden');
      case 404:
      case 410:
        return t('attachments.errors.gone');
      default:
        return t('attachments.errors.generic');
    }
  };
}
