import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';

/** Conflict reasons returned by the catalog API (see internal/catalog/catalog.go). */
const conflictReasons = [
  'slug_taken',
  'name_taken',
  'identity_taken',
  'version_exists',
  'archived',
  'parent_archived',
  'not_empty',
  'default_version',
  'not_versioned',
  'inactive_version',
  'limit_reached',
  'too_many_tags',
  'tag_in_risk_policy',
] as const;

type ConflictReason = (typeof conflictReasons)[number];

const isConflictReason = (value: unknown): value is ConflictReason =>
  conflictReasons.includes(value as ConflictReason);

/** Input fields the API may report as invalid, mapped to their labels. */
const fieldLabels = {
  slug: 'catalog.fields.slug',
  name: 'catalog.fields.name',
  description: 'catalog.fields.description',
  team_id: 'catalog.fields.team',
  product_id: 'catalog.fields.product',
  criticality: 'catalog.fields.criticality',
  type: 'catalog.fields.type',
  identifier: 'catalog.fields.identifier',
  environment: 'catalog.fields.environment',
  exposure: 'catalog.fields.exposure',
  default_version: 'catalog.fields.defaultVersion',
  default_version_id: 'catalog.fields.defaultVersion',
  kind: 'catalog.fields.kind',
  state: 'catalog.fields.state',
  report_quota: 'catalog.fields.reportQuota',
  tags: 'catalog.fields.tags',
} as const;

const isField = (value: unknown): value is keyof typeof fieldLabels =>
  typeof value === 'string' && Object.hasOwn(fieldLabels, value);

/**
 * Returns a function that explains a failed catalog change in the user's language,
 * based on the reason codes and field names in the API's problem details.
 */
export function useCatalogErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('catalog.errors.generic');
    }
    const reason = problemDetailValue(error, 'reason');
    if (error.status === 409 && isConflictReason(reason)) {
      return t(`catalog.errors.${reason}`);
    }
    if (error.status === 422) {
      // Schema violations carry the location ("body.slug"); domain validation
      // errors also name the field.
      const field =
        problemDetailValue(error, 'field') ??
        error.problem?.errors?.[0]?.location?.split('.').pop();
      return isField(field)
        ? t('catalog.errors.invalid', { field: t(fieldLabels[field]) })
        : t('catalog.errors.generic');
    }
    switch (error.status) {
      case 403:
        // Lowering a criticality lengthens deadlines: the security team does it.
        return reason === 'criticality_lowered'
          ? t('catalog.errors.criticality_lowered')
          : t('catalog.errors.forbidden');
      case 404:
        return t('catalog.errors.notFound');
      case 503:
        return reason === 'busy' ? t('catalog.errors.busy') : t('catalog.errors.generic');
      default:
        return t('catalog.errors.generic');
    }
  };
}
