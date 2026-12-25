import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert } from '@/components/feedback';
import { CheckboxField, TextField } from '@/components/fields';
import { linkClass, primaryButtonClass, secondaryButtonClass } from '@/components/styles';
import type { Finding } from '@/features/findings/api';
import { type JiraIssueResult, type JiraOutcome, useCreateJiraIssues } from '@/features/jira/api';
import { useJiraErrorMessage, useOutcomeMessage } from '@/features/jira/errors';

/** The most findings of one issue request (internal/jira MaxTicketFindings). */
export const maxJiraFindings = 100;

const outcomes: readonly JiraOutcome[] = [
  'queued',
  'exists',
  'forbidden',
  'not_found',
  'conflict',
  'not_mapped',
  'connection_disabled',
];

function Results({
  results,
  findings,
  onClose,
}: {
  results: readonly JiraIssueResult[];
  findings: readonly Finding[];
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const message = useOutcomeMessage();
  const failed = results.filter((r) => r.outcome !== 'queued');
  const title = (id: number) => findings.find((f) => f.id === id)?.title ?? `#${String(id)}`;
  return (
    <div className="space-y-4">
      <p role="status" className="text-sm">
        {outcomes
          .map((o) => [o, results.filter((r) => r.outcome === o).length] as const)
          .filter(([, n]) => n > 0)
          .map(([o, n]) => t(`jira.bulk.counts.${o}`, { count: n }))
          .join(' · ')}
      </p>
      {failed.length > 0 && (
        <ul className="max-h-64 space-y-2 overflow-y-auto text-sm">
          {failed.map((r) => (
            <li key={r.finding_id}>
              <Link
                to="/findings/$findingId"
                params={{ findingId: String(r.finding_id) }}
                className={linkClass}
              >
                {title(r.finding_id)}
              </Link>
              <span className="block text-slate-600 dark:text-slate-400">{message(r)}</span>
            </li>
          ))}
        </ul>
      )}
      <button type="button" onClick={onClose} className={primaryButtonClass}>
        {t('common.close')}
      </button>
    </div>
  );
}

/**
 * Requests Jira issues for the selected findings: one per finding, or one
 * for all of them (findings of one product; the request then fails as a whole when
 * one of them cannot be linked). Jobs create the issues.
 *
 * onClose gets the findings to keep selected: those without a requested issue.
 */
export function JiraBulkForm({
  findings,
  onClose,
}: {
  findings: readonly Finding[];
  onClose: (keep: readonly number[]) => void;
}) {
  const { t } = useTranslation();
  const message = useJiraErrorMessage();
  const create = useCreateJiraIssues();
  const [grouped, setGrouped] = useState(false);
  const [summary, setSummary] = useState('');
  const products = new Set(findings.map((f) => f.product.id));
  const canGroup = findings.length > 1 && products.size === 1;
  const group = grouped && canGroup;

  if (create.isSuccess) {
    return (
      <Results
        results={create.data}
        findings={findings}
        onClose={() => {
          onClose(create.data.filter((r) => r.outcome !== 'queued').map((r) => r.finding_id));
        }}
      />
    );
  }
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        create.mutate({
          finding_ids: findings.map((f) => f.id),
          ...(group ? { grouped: true, summary: summary.trim() } : {}),
        });
      }}
      className="space-y-4"
    >
      <p className="text-sm text-slate-600 dark:text-slate-400">{t('jira.bulk.intro')}</p>
      {canGroup ? (
        <CheckboxField
          label={t('jira.bulk.grouped')}
          checked={group}
          onChange={setGrouped}
          hint={t('jira.bulk.groupedHint')}
        />
      ) : (
        findings.length > 1 && (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {t('jira.bulk.groupedOneProduct')}
          </p>
        )
      )}
      {group && (
        <TextField
          label={t('jira.fields.summary')}
          value={summary}
          onChange={setSummary}
          required
          maxLength={255}
        />
      )}
      {create.isError && <ErrorAlert>{message(create.error)}</ErrorAlert>}
      <div className="flex flex-wrap gap-2">
        <button
          type="submit"
          disabled={create.isPending || (group && summary.trim() === '')}
          className={primaryButtonClass}
        >
          {group
            ? t('jira.bulk.submitGrouped', { count: findings.length })
            : t('jira.bulk.submit', { count: findings.length })}
        </button>
        <button
          type="button"
          onClick={() => {
            onClose(findings.map((f) => f.id));
          }}
          className={secondaryButtonClass}
        >
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
