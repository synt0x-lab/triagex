import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';
import type { BulkResult } from '@/features/findings/api';

/** Input fields the triage API may report as invalid, mapped to their labels. */
const fieldLabels = {
  state: 'findings.fields.triage',
  justification: 'findings.fields.justification',
  expires_at: 'findings.fields.expiresAt',
  duplicate_of: 'findings.fields.duplicateOf',
  version_scope: 'findings.fields.versionScope',
  version_ids: 'findings.fields.versions',
  severity: 'findings.fields.severity',
  user_id: 'findings.fields.assignee',
  body: 'findings.fields.comment',
  reason: 'findings.fields.reason',
  attachment_ids: 'findings.fields.attachments',
} as const;

const isField = (value: unknown): value is keyof typeof fieldLabels =>
  typeof value === 'string' && Object.hasOwn(fieldLabels, value);

/** Conflict reasons with a message of their own. */
const conflictMessages = {
  stale_revision: 'findings.errors.stale',
  proposal_pending: 'findings.errors.proposalPending',
  proposal_resolved: 'findings.errors.proposalResolved',
  limit_reached: 'findings.errors.commentLimit',
} as const;

const isConflict = (value: unknown): value is keyof typeof conflictMessages =>
  typeof value === 'string' && Object.hasOwn(conflictMessages, value);

/**
 * Returns a function that explains a failed triage change in the user's language,
 * based on the reason codes and field names in the API's problem details.
 */
export function useTriageErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('findings.errors.generic');
    }
    const reason = problemDetailValue(error, 'reason');
    if (error.status === 409 && isConflict(reason)) {
      return t(conflictMessages[reason]);
    }
    if (error.status === 422) {
      // Domain validation errors name the field; schema violations carry its
      // location. Approving a proposal reports its fields as proposal.<field>.
      const field =
        problemDetailValue(error, 'field') ??
        error.problem?.errors?.[0]?.location
          ?.split('.')
          .pop()
          ?.replace(/\[\d+\]$/, '');
      if (!isField(field)) {
        return t('findings.errors.generic');
      }
      const message = t('findings.errors.invalid', { field: t(fieldLabels[field]) });
      // Why the server rejects a risk acceptance (e.g. beyond the policy's limit) or an
      // original finding is not obvious from the form.
      switch (field) {
        case 'expires_at':
          return `${message} ${t('findings.errors.expiresAt')}`;
        case 'duplicate_of':
          return `${message} ${t('findings.errors.duplicateOf')}`;
        default:
          return message;
      }
    }
    switch (error.status) {
      case 403:
        return t('findings.errors.forbidden');
      case 404:
        return t('findings.errors.notFound');
      default:
        return t('findings.errors.generic');
    }
  };
}

/**
 * Returns a function that explains a failed policy change: a stale revision, an
 * invalid document (the server's message names the rule) or missing rights.
 */
export function usePolicyErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('policy.errors.generic');
    }
    switch (error.status) {
      case 409:
        return t('policy.errors.stale');
      case 422: {
        const detail = error.problem?.errors?.[0];
        const where = detail?.location?.replace(/^body\.document\./, '');
        return t('policy.errors.invalid', {
          detail: [where, detail?.message].filter(Boolean).join(': '),
        });
      }
      case 403:
        return t('policy.errors.forbidden');
      case 404:
        return t('policy.errors.notFound');
      default:
        return t('policy.errors.generic');
    }
  };
}

/**
 * Returns a function that explains why a bulk action did not change a finding,
 * from the outcome and the reason or field the server reports for it.
 */
export function useBulkResultMessage() {
  const { t } = useTranslation();
  return (result: BulkResult): string => {
    switch (result.outcome) {
      case 'conflict':
        return isConflict(result.reason)
          ? t(conflictMessages[result.reason])
          : t('findings.errors.generic');
      case 'invalid': {
        if (!isField(result.field)) {
          return t('findings.errors.generic');
        }
        const message = t('findings.errors.invalid', { field: t(fieldLabels[result.field]) });
        return result.field === 'expires_at'
          ? `${message} ${t('findings.errors.expiresAt')}`
          : message;
      }
      case 'forbidden':
        return t('findings.errors.forbidden');
      case 'not_found':
        return t('findings.errors.notFound');
      default:
        return t(`bulk.outcome.${result.outcome}`);
    }
  };
}
