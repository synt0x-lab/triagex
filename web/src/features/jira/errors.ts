import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';
import type { JiraIssueResult } from '@/features/jira/api';

/** Conflict reasons of the Jira operations (internal/jira/service.go). */
const conflictReasons = [
  'name_taken',
  'connection_in_use',
  'connection_disabled',
  'not_mapped',
  'archived',
  'already_linked',
  'token_required',
] as const;

/** Classifications of a failed request to Jira (RemoteError reasons). */
const remoteReasons = [
  'refused_by_policy',
  'dns',
  'connect',
  'tls',
  'timeout',
  'redirect',
  'unauthorized',
  'forbidden',
  'not_found',
  'rate_limited',
  'rejected',
  'server_error',
  'invalid_response',
  'invalid_url',
  'token_unreadable',
] as const;

/** Fields the Jira operations may report as invalid, mapped to their labels. */
const fieldLabels = {
  name: 'jira.fields.name',
  base_url: 'jira.fields.baseUrl',
  kind: 'jira.fields.kind',
  account_email: 'jira.fields.accountEmail',
  token: 'jira.fields.token',
  connection_id: 'jira.fields.connection',
  project_key: 'jira.fields.project',
  project: 'jira.fields.project',
  issue_type_id: 'jira.fields.issueType',
  done_status: 'jira.fields.doneStatus',
  finding_ids: 'jira.fields.findings',
  summary: 'jira.fields.summary',
  key: 'jira.fields.key',
} as const;

const includes = <T extends string>(list: readonly T[], value: unknown): value is T =>
  list.includes(value as T);

/**
 * Returns a function that explains a failed Jira operation in the user's language:
 * conflicts and invalid fields by their codes, a failed request to Jira by its
 * classification (Jira's own answer never reaches the browser).
 */
export function useJiraErrorMessage() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (!(error instanceof ApiError)) {
      return t('jira.errors.generic');
    }
    const reason = problemDetailValue(error, 'reason');
    switch (error.status) {
      case 409:
        return includes(conflictReasons, reason)
          ? t(`jira.errors.${reason}`)
          : t('jira.errors.generic');
      case 422: {
        const field =
          problemDetailValue(error, 'field') ??
          error.problem?.errors?.[0]?.location?.split('.').pop();
        const label =
          typeof field === 'string' && Object.hasOwn(fieldLabels, field)
            ? t(fieldLabels[field as keyof typeof fieldLabels])
            : undefined;
        return label ? t('jira.errors.invalid', { field: label }) : t('jira.errors.generic');
      }
      case 502: {
        const remote = problemDetailValue(error, 'remote');
        return includes(remoteReasons, remote)
          ? t('jira.errors.remote', { reason: t(`jira.remote.${remote}`) })
          : t('jira.errors.generic');
      }
      case 403:
        return t('jira.errors.forbidden');
      case 404:
        return t('jira.errors.notFound');
      default:
        return t('jira.errors.generic');
    }
  };
}

/** Explains an outcome of an issue request other than queued. */
export function useOutcomeMessage() {
  const { t } = useTranslation();
  return (r: JiraIssueResult): string | undefined => {
    switch (r.outcome) {
      case 'queued':
        return undefined;
      case 'exists':
        return r.issue_key
          ? t('jira.outcome.existsKey', { key: r.issue_key })
          : t('jira.outcome.exists');
      case 'conflict':
        return r.reason === 'archived' ? t('jira.errors.archived') : t('jira.outcome.conflict');
      default:
        return t(`jira.outcome.${r.outcome}`);
    }
  };
}
