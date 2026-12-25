import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { type ReactNode, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import {
  type Attachment,
  type AttachmentParent,
  byParent,
  findingAttachmentsQuery,
  parentKey,
} from '@/features/attachments/api';
import { AttachmentList, AttachmentPicker } from '@/features/attachments/attachments';
import { usePermissions } from '@/features/auth/permissions';
import { useSession } from '@/features/auth/session';
import {
  type FindingComment,
  type FindingDetail,
  type FindingEvent,
  type FindingSeverity,
  type TriageState,
  findingEventsQuery,
  findingSeverities,
  triageLimits,
  triageStates,
  useAddComment,
  useDeleteComment,
  useEditComment,
} from '@/features/findings/api';
import { UserName } from '@/features/findings/badges';
import { useTriageErrorMessage } from '@/features/findings/errors';
import { type DateFormat, useDateFormat } from '@/features/findings/date-format';
import { PlainText } from '@/features/findings/format';
import { MentionTextarea } from '@/features/notifications/mention-textarea';

function text(details: FindingEvent['details'], key: string): string | undefined {
  const value = details[key];
  return typeof value === 'string' ? value : undefined;
}

function oneOf<T extends string>(allowed: readonly T[], value: unknown): T | undefined {
  return allowed.find((a) => a === value);
}

export function CommentEditor({
  initial,
  label,
  submitLabel,
  pending,
  error,
  onSubmit,
  onCancel,
  mentionsFor,
  attachTo,
}: {
  initial: string;
  label: string;
  submitLabel: string;
  pending: boolean;
  error: ReactNode;
  onSubmit: (body: string, attachmentIds: number[], reset: () => void) => void;
  onCancel?: (() => void) | undefined;
  /** Suggest people to mention (@username) who can see this finding. */
  mentionsFor?: number | undefined;
  /** Offer attaching files of this finding. */
  attachTo?: number | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [body, setBody] = useState(initial);
  const [files, setFiles] = useState<Attachment[]>([]);
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit(
          body.trim(),
          files.map((f) => f.id),
          () => {
            setBody('');
            setFiles([]);
          },
        );
      }}
      className="space-y-2"
    >
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
      </label>
      {mentionsFor === undefined ? (
        <textarea
          id={id}
          value={body}
          rows={3}
          required
          maxLength={triageLimits.comment}
          onChange={(event) => {
            setBody(event.target.value);
          }}
          className={inputClass}
        />
      ) : (
        <MentionTextarea
          id={id}
          findingId={mentionsFor}
          value={body}
          onChange={setBody}
          maxLength={triageLimits.comment}
          className={inputClass}
        />
      )}
      {attachTo !== undefined && (
        <AttachmentPicker findingId={attachTo} value={files} onChange={setFiles} />
      )}
      {error}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={pending || body.trim() === ''}
          className={primaryButtonClass}
        >
          {submitLabel}
        </button>
        {onCancel && (
          <button type="button" onClick={onCancel} className={secondaryButtonClass}>
            {t('common.cancel')}
          </button>
        )}
      </div>
    </form>
  );
}

function CommentView({
  findingId,
  comment,
  mine,
  date,
  files,
  canPurge,
}: {
  findingId: number;
  comment: FindingComment;
  mine: boolean;
  date: DateFormat;
  files: readonly Attachment[];
  canPurge: boolean;
}) {
  const { t } = useTranslation();
  const edit = useEditComment(findingId);
  const remove = useDeleteComment(findingId);
  const message = useTriageErrorMessage();
  const [editing, setEditing] = useState(false);

  if (comment.deleted) {
    return (
      <p className="text-sm text-slate-500 italic dark:text-slate-400">
        {t('findings.commentDeleted')}
      </p>
    );
  }
  if (editing) {
    return (
      <CommentEditor
        initial={comment.body ?? ''}
        label={t('findings.fields.comment')}
        submitLabel={t('common.save')}
        pending={edit.isPending}
        error={edit.isError && <ErrorAlert>{message(edit.error)}</ErrorAlert>}
        attachTo={findingId}
        onSubmit={(body, attachmentIds) => {
          edit.mutate(
            { id: comment.id, body, attachmentIds },
            {
              onSuccess: () => {
                setEditing(false);
              },
            },
          );
        }}
        onCancel={() => {
          setEditing(false);
        }}
      />
    );
  }
  return (
    <div className="space-y-2 rounded-md bg-slate-50 p-3 dark:bg-slate-900">
      <PlainText text={comment.body ?? ''} />
      <AttachmentList
        findingId={findingId}
        attachments={files}
        canDelete={mine}
        canPurge={canPurge}
      />
      {comment.edited_at && (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('findings.edited')} {date(comment.edited_at)}
        </p>
      )}
      {mine && (
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setEditing(true);
            }}
            className={secondaryButtonClass}
          >
            {t('common.edit')}
          </button>
          <ConfirmButton
            label={t('common.delete')}
            disabled={remove.isPending}
            onConfirm={() => {
              remove.mutate(comment.id);
            }}
          />
        </div>
      )}
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
    </div>
  );
}

/** What happened in an event, in a sentence (the actor is shown separately). */
function Description({ event, finding }: { event: FindingEvent; finding: FindingDetail }) {
  const { t } = useTranslation();
  const d = event.details;
  const state = (key: string) => {
    const s: TriageState | undefined = oneOf(triageStates, d[key]);
    return s ? t(`findings.triage.${s}`) : '';
  };
  const severity = (key: string) => {
    const s: FindingSeverity | undefined = oneOf(findingSeverities, d[key]);
    return s ? t(`findings.severity.${s}`) : '';
  };
  const version = event.version?.name ?? '';
  const scan = typeof d.scan_id === 'number' ? d.scan_id : undefined;
  const scanLink = scan !== undefined && (
    <>
      {' '}
      (
      <Link to="/scans/$scanId" params={{ scanId: String(scan) }} className={linkClass}>
        {t('findings.scanNumber', { id: scan })}
      </Link>
      )
    </>
  );
  switch (event.type) {
    case 'decision_applied': {
      const ids = Array.isArray(d.version_ids) ? d.version_ids : [];
      const names = ids
        .map(
          (v) =>
            finding.occurrences.find((o) => o.version.id === v)?.version.name ?? `#${String(v)}`,
        )
        .join(', ');
      return (
        <>
          {t('findings.events.decided', { state: state('state') })}
          {names && ` ${t('findings.inVersions', { versions: names })}`}
        </>
      );
    }
    case 'proposal_created':
      if (d.kind === 'decision') {
        return <>{t('findings.events.proposedState', { state: state('state') })}</>;
      }
      return d.severity ? (
        <>{t('findings.events.proposedSeverity', { severity: severity('severity') })}</>
      ) : (
        <>{t('findings.events.proposedRemoval')}</>
      );
    case 'proposal_rejected':
      return <>{t('findings.events.proposalRejected')}</>;
    case 'proposal_withdrawn':
      return <>{t('findings.events.proposalWithdrawn')}</>;
    case 'proposal_superseded':
      return <>{t('findings.events.proposalSuperseded')}</>;
    case 'risk_acceptance_expired':
      return <>{t('findings.events.expired')}</>;
    case 'severity_override_set':
      return <>{t('findings.events.overrideSet', { severity: severity('severity') })}</>;
    case 'severity_override_removed':
      return <>{t('findings.events.overrideRemoved')}</>;
    case 'assignee_changed':
      return event.to_user ? (
        <>
          {t('findings.events.assigned', { name: event.to_user.display_name })}
          <RuleNote details={event.details} />
        </>
      ) : (
        <>{t('findings.events.unassigned')}</>
      );
    case 'comment_added':
      return <>{t('findings.events.commented')}</>;
    case 'comment_edited':
      return <>{t('findings.events.commentEdited')}</>;
    case 'comment_deleted':
      return <>{t('findings.events.commentDeleted')}</>;
    case 'occurrence_mitigated':
      return (
        <>
          {d.held === true
            ? t('findings.events.mitigatedConfirmed', { version })
            : d.reason === 'license_policy'
              ? t('findings.events.mitigatedLicensePolicy', { version })
              : t('findings.events.mitigated', { version })}
          {scanLink}
        </>
      );
    case 'attachment_removed': {
      const name = text(d, 'file_name') ?? '';
      return (
        <>
          {d.removal === 'purged'
            ? t('findings.events.attachmentPurged', { name })
            : t('findings.events.attachmentDeleted', { name })}
        </>
      );
    }
    // Manual findings.
    case 'manual_edited':
      return d.previous_severity && d.severity ? (
        <>
          {t('findings.events.manualEditedSeverity', {
            from: severity('previous_severity'),
            to: severity('severity'),
          })}
        </>
      ) : (
        <>{t('findings.events.manualEdited')}</>
      );
    case 'retested': {
      const id = typeof d.version_id === 'number' ? d.version_id : 0;
      const name =
        finding.occurrences.find((o) => o.version.id === id)?.version.name ?? `#${String(id)}`;
      const note = text(d, 'note');
      return (
        <>
          {d.result === 'fixed'
            ? t('findings.events.retestedFixed', { version: name })
            : t('findings.events.retestedPresent', { version: name })}
          {note && <span className="block whitespace-pre-line">{note}</span>}
        </>
      );
    }
    case 'occurrence_reopened':
      return (
        <>
          {d.reason === 'license_policy'
            ? t('findings.events.reopenedLicensePolicy', { version })
            : t('findings.events.reopened', { version })}
          {scanLink}
        </>
      );
  }
}

/** The files bound to the comment, decision or proposal of an event. */
function eventFiles(event: FindingEvent, files: Map<string, Attachment[]>): Attachment[] {
  const id = (key: string) => {
    const v = event.details[key];
    return typeof v === 'number' ? v : undefined;
  };
  const of = (type: AttachmentParent['type'], key: string) => {
    const v = id(key);
    return v === undefined ? [] : (files.get(parentKey(type, v)) ?? []);
  };
  switch (event.type) {
    case 'comment_added':
      return of('comment', 'comment_id');
    case 'proposal_created':
      return of('proposal', 'proposal_id');
    case 'decision_applied':
      // An approved decision shows the files of its proposal.
      return [...of('decision', 'decision_id'), ...of('proposal', 'proposal_id')];
    default:
      return [];
  }
}

function EventItem({
  event,
  finding,
  myId,
  canComment,
  canPurge,
  files,
  date,
}: {
  event: FindingEvent;
  finding: FindingDetail;
  myId: number | undefined;
  canComment: boolean;
  canPurge: boolean;
  files: Map<string, Attachment[]>;
  date: DateFormat;
}) {
  const { t } = useTranslation();
  const justification = text(event.details, 'justification') ?? text(event.details, 'reason');
  const previous = text(event.details, 'previous_body');
  const expires = text(event.details, 'expires_at');
  // Applied through a proposal: the actor approved it.
  const approved =
    event.type !== 'proposal_created' && typeof event.details.proposed_by === 'number';
  const actor = event.actor ? (
    <UserName user={event.actor} />
  ) : event.type.startsWith('occurrence_') ? (
    t('findings.events.import')
  ) : (
    t('findings.events.system')
  );
  return (
    <li className="space-y-2 border-b border-slate-100 pb-3 dark:border-slate-900">
      <p className="text-sm">
        <span className="font-medium">{actor}</span> <Description event={event} finding={finding} />
        {approved && (
          <span className="text-slate-600 dark:text-slate-400">
            {' '}
            {t('findings.events.byApproval')}
          </span>
        )}
        <span className="ml-2 text-xs text-slate-500 dark:text-slate-400">
          {date(event.created_at)}
        </span>
      </p>
      {(event.type === 'decision_applied' || event.type === 'proposal_created') && expires && (
        <p className="text-xs text-slate-600 dark:text-slate-400">
          {t('findings.until')} {date(expires)}
        </p>
      )}
      {justification && (
        <blockquote className="border-l-2 border-slate-200 pl-3 dark:border-slate-700">
          <PlainText text={justification} />
        </blockquote>
      )}
      {event.type === 'comment_added' && event.comment && (
        <CommentView
          findingId={finding.id}
          comment={event.comment}
          mine={canComment && event.comment.author.id === myId}
          date={date}
          files={eventFiles(event, files)}
          canPurge={canPurge}
        />
      )}
      {(event.type === 'decision_applied' || event.type === 'proposal_created') && (
        <AttachmentList
          findingId={finding.id}
          attachments={eventFiles(event, files)}
          canDelete={false}
          canPurge={canPurge}
        />
      )}
      {event.type === 'comment_edited' && previous !== undefined && (
        <details className="text-sm">
          <summary className="cursor-pointer text-slate-600 dark:text-slate-400">
            {t('findings.previousText')}
          </summary>
          <PlainText text={previous} />
        </details>
      )}
    </li>
  );
}

/** Comments and the history of a finding, newest first. */
export function Activity({ finding }: { finding: FindingDetail }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const session = useSession();
  const events = useInfiniteQuery(findingEventsQuery(finding.id));
  const add = useAddComment(finding.id);
  const message = useTriageErrorMessage();
  const { can } = usePermissions();
  const attachments = useQuery(findingAttachmentsQuery(finding.id));
  const files = byParent(attachments.data ?? []);
  const canComment = finding.allowed_actions.includes('comment');
  // Purges need finding.triage in the global scope.
  const canPurge = can('finding.triage');
  const items = events.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="max-w-3xl space-y-6">
      {canComment && (
        <CommentEditor
          initial=""
          label={t('findings.addComment')}
          submitLabel={t('findings.actions.comment')}
          mentionsFor={finding.id}
          attachTo={finding.id}
          pending={add.isPending}
          error={add.isError && <ErrorAlert>{message(add.error)}</ErrorAlert>}
          onSubmit={(body, attachmentIds, reset) => {
            add.mutate({ body, attachmentIds }, { onSuccess: reset });
          }}
        />
      )}
      {events.isPending ? (
        <Loading />
      ) : events.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t('findings.noActivity')}</p>
      ) : (
        <ul className="space-y-3">
          {items.map((e) => (
            <EventItem
              key={e.id}
              event={e}
              finding={finding}
              myId={session.data?.id}
              canComment={canComment}
              canPurge={canPurge}
              files={files}
              date={date}
            />
          ))}
        </ul>
      )}
      <LoadMore
        hasNextPage={events.hasNextPage}
        isFetching={events.isFetchingNextPage}
        onLoadMore={() => void events.fetchNextPage()}
      />
    </div>
  );
}

/** Names the assignment rule that set an assignee. */
function RuleNote({ details }: { details: Record<string, unknown> }) {
  const { t } = useTranslation();
  const rule = details.rule;
  if (typeof rule !== 'object' || rule === null) {
    return null;
  }
  const { source, pattern } = rule as { source?: unknown; pattern?: unknown };
  if (typeof pattern !== 'string') {
    return null;
  }
  return (
    <span className="text-slate-600 dark:text-slate-400">
      {' '}
      {t(source === 'codeowners' ? 'findings.events.byCodeowners' : 'findings.events.byRule', {
        pattern,
      })}
    </span>
  );
}
