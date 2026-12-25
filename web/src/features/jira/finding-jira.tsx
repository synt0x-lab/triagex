import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { Badge, ErrorAlert, Notice } from '@/components/feedback';
import { TextField } from '@/components/fields';
import { linkClass, secondaryButtonClass, sectionClass } from '@/components/styles';
import type { FindingDetail } from '@/features/findings/api';
import { useDateFormat } from '@/features/findings/date-format';
import {
  type JiraIssue,
  findingJiraIssuesQuery,
  productJiraQuery,
  useCreateJiraIssues,
  useLinkJiraIssue,
  useUnlinkJiraIssue,
} from '@/features/jira/api';
import { useJiraErrorMessage, useOutcomeMessage } from '@/features/jira/errors';

function IssueRow({
  issue,
  findingId,
  canTicket,
}: {
  issue: JiraIssue;
  findingId: number;
  canTicket: boolean;
}) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const message = useJiraErrorMessage();
  const unlink = useUnlinkJiraIssue(findingId);
  const i = issue;
  return (
    <li className="space-y-1 border-b border-slate-100 pb-2 last:border-0 dark:border-slate-900">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {i.state === 'created' ? (
          <a
            href={i.url}
            target="_blank"
            rel="noopener noreferrer"
            className={`${linkClass} font-mono`}
          >
            {i.key}
          </a>
        ) : (
          <Badge>{t(`jira.state.${i.state}`)}</Badge>
        )}
        {i.state === 'created' && i.status && (
          <Badge>
            {i.status}
            {i.status_category && ` · ${t(`jira.category.${i.status_category}`)}`}
          </Badge>
        )}
        {i.missing && <Badge>{t('jira.issue.missing')}</Badge>}
        {i.grouped && <Badge>{t('jira.issue.grouped', { count: i.finding_count })}</Badge>}
        <span className="text-slate-500 dark:text-slate-400">{i.connection_name}</span>
        {i.assignee && (
          <span className="text-slate-500 dark:text-slate-400">
            {t('jira.issue.assignee', { name: i.assignee })}
          </span>
        )}
      </div>
      {i.grouped && i.summary && <p className="text-sm">{i.summary}</p>}
      <p className="text-xs text-slate-500 dark:text-slate-400">
        {t('jira.issue.requested', { name: i.created_by })} {date(i.created_at)}
        {i.synced_at && (
          <>
            {' · '}
            {t('jira.issue.synced')} {date(i.synced_at)}
          </>
        )}
        {i.reported_state === 'mitigated' && ` · ${t('jira.issue.reportedMitigated')}`}
      </p>
      {i.last_error && (
        <p className="text-xs text-red-700 dark:text-red-300">
          {t('jira.issue.lastError', { error: i.last_error })}
        </p>
      )}
      {i.sync_error && (
        <p className="text-xs text-amber-700 dark:text-amber-300">
          {t('jira.issue.syncError', { error: i.sync_error })}
        </p>
      )}
      {i.state === 'failed' && canTicket && (
        <p className="text-xs text-slate-600 dark:text-slate-400">{t('jira.issue.failedHint')}</p>
      )}
      {unlink.isError && <ErrorAlert>{message(unlink.error)}</ErrorAlert>}
      {canTicket && (
        <ConfirmButton
          label={t('jira.issue.unlink')}
          question={
            i.finding_count > 1
              ? t('jira.issue.confirmUnlinkGrouped', { count: i.finding_count })
              : t('jira.issue.confirmUnlink')
          }
          confirmLabel={t('jira.issue.unlink')}
          disabled={unlink.isPending}
          onConfirm={() => {
            unlink.mutate(i.id);
          }}
        />
      )}
    </li>
  );
}

/**
 * Links an existing Jira issue by its key: one opened by hand, or the one
 * that a failed request may have created.
 */
function LinkIssueForm({ findingId, project }: { findingId: number; project: string }) {
  const { t } = useTranslation();
  const message = useJiraErrorMessage();
  const link = useLinkJiraIssue(findingId);
  const [open, setOpen] = useState(false);
  const [key, setKey] = useState('');
  if (!open) {
    return (
      <button
        type="button"
        onClick={() => {
          setOpen(true);
        }}
        className={secondaryButtonClass}
      >
        {t('jira.issue.link')}
      </button>
    );
  }
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        link.mutate(key.trim(), {
          onSuccess: () => {
            setOpen(false);
            setKey('');
          },
        });
      }}
      className="space-y-2"
    >
      <TextField
        label={t('jira.fields.key')}
        value={key}
        onChange={setKey}
        required
        maxLength={64}
        mono
        hint={t('jira.issue.linkHint', { project })}
      />
      {link.isError && <ErrorAlert>{message(link.error)}</ErrorAlert>}
      <div className="flex flex-wrap gap-2">
        <button
          type="submit"
          disabled={link.isPending || key.trim() === ''}
          className={secondaryButtonClass}
        >
          {link.isPending ? t('jira.issue.linking') : t('jira.issue.linkSubmit')}
        </button>
        <button
          type="button"
          onClick={() => {
            setOpen(false);
            link.reset();
          }}
          className={secondaryButtonClass}
        >
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/**
 * The Jira issues of a finding, with Jira's status as of the last
 * synchronization; the status is shown, never applied to the finding. Holders of
 * finding.ticket request, link and unlink issues. Hidden while there is nothing to show
 * or do.
 */
export function FindingJiraPanel({ finding }: { finding: FindingDetail }) {
  const { t } = useTranslation();
  const message = useJiraErrorMessage();
  const outcomeMessage = useOutcomeMessage();
  const canTicket = finding.allowed_actions.includes('ticket');
  const issues = useQuery(findingJiraIssuesQuery(finding.id));
  const product = useQuery({ ...productJiraQuery(finding.product.id), enabled: canTicket });
  const create = useCreateJiraIssues();
  const list = issues.data ?? [];
  const mapping = product.data?.mapping;
  const mapped = canTicket && mapping?.connection_enabled === true;
  const current = list.find((i) => i.connection_id === mapping?.connection_id);
  const canCreate = mapped && current === undefined;
  // An existing issue can be linked instead of requesting one, and in place of a
  // failed request.
  const canLink = mapped && (current === undefined || current.state === 'failed');
  if (!issues.isSuccess || (list.length === 0 && !canCreate)) {
    return issues.isError ? <ErrorAlert>{t('common.loadError')}</ErrorAlert> : null;
  }
  const result = create.data?.[0];
  const notice = result ? outcomeMessage(result) : undefined;
  return (
    <section aria-labelledby="finding-jira" className={sectionClass}>
      <h2 id="finding-jira" className="text-lg font-medium">
        {t('jira.issue.title')}
      </h2>
      {list.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('jira.issue.none')}</p>
      ) : (
        <ul className="space-y-2">
          {list.map((i) => (
            <IssueRow key={i.id} issue={i} findingId={finding.id} canTicket={canTicket} />
          ))}
        </ul>
      )}
      {create.isError && <ErrorAlert>{message(create.error)}</ErrorAlert>}
      {notice && <Notice>{notice}</Notice>}
      {canCreate && (
        <button
          type="button"
          disabled={create.isPending}
          onClick={() => {
            create.mutate({ finding_ids: [finding.id] });
          }}
          className={secondaryButtonClass}
        >
          {create.isPending
            ? t('jira.issue.creating')
            : t('jira.issue.create', { project: mapping.project_key })}
        </button>
      )}
      {canLink && <LinkIssueForm findingId={finding.id} project={mapping.project_key} />}
    </section>
  );
}
