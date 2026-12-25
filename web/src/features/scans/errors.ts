import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';

/** Conflict reasons of an upload (see internal/importer/upload.go). */
const conflictReasons = [
  'asset_not_found',
  'archived',
  'parent_archived',
  'quota_exceeded',
] as const;

type ConflictReason = (typeof conflictReasons)[number];

const isConflictReason = (value: unknown): value is ConflictReason =>
  conflictReasons.includes(value as ConflictReason);

/** Reasons of a 429: a limit that frees up by itself. */
const limitReasons = ['queue_full', 'too_many_uploads', 'busy'] as const;

type LimitReason = (typeof limitReasons)[number];

const isLimitReason = (value: unknown): value is LimitReason =>
  limitReasons.includes(value as LimitReason);

/** Form fields the API may report as invalid, mapped to their labels. */
const fieldLabels = {
  product: 'scans.fields.product',
  format: 'scans.fields.format',
  asset_type: 'scans.fields.assetType',
  asset: 'scans.fields.asset',
  version: 'scans.fields.version',
  version_kind: 'scans.fields.versionKind',
  file: 'scans.fields.file',
  codeowners: 'scans.fields.codeowners',
} as const;

const isField = (value: unknown): value is keyof typeof fieldLabels =>
  typeof value === 'string' && Object.hasOwn(fieldLabels, value);

/**
 * Returns a function that explains a rejected upload in the user's language. A
 * report that is accepted but cannot be processed is not an upload error: the
 * scan fails later and carries its own error code.
 */
export function useUploadErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('scans.uploadErrors.generic');
    }
    const reason = problemDetailValue(error, 'reason');
    if (error.status === 409 && isConflictReason(reason)) {
      return t(`scans.uploadErrors.${reason}`);
    }
    if (error.status === 422) {
      const field =
        problemDetailValue(error, 'field') ??
        error.problem?.errors?.[0]?.location?.split('.').pop();
      return isField(field)
        ? t('scans.uploadErrors.invalid', { field: t(fieldLabels[field]) })
        : t('scans.uploadErrors.generic');
    }
    switch (error.status) {
      case 403:
        return reason === 'full_scan'
          ? t('scans.uploadErrors.full_scan')
          : t('scans.uploadErrors.forbidden');
      case 404:
        return t('scans.uploadErrors.notFound');
      case 413:
        return t('scans.uploadErrors.tooLarge');
      case 429:
        return isLimitReason(reason)
          ? t(`scans.uploadErrors.${reason}`)
          : t('scans.uploadErrors.generic');
      default:
        return t('scans.uploadErrors.generic');
    }
  };
}
