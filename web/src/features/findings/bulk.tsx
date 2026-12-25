import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { type SyntheticEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Dialog } from '@/components/dialog';
import { ErrorAlert, Notice } from '@/components/feedback';
import { SelectField } from '@/components/fields';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import {
  type BulkDecisionBody,
  type BulkOutput,
  type Finding,
  assignableUsersQuery,
  bulkOutcomes,
  bulkStates,
  maxBulkItems,
  triageLimits,
  useBulkAssign,
  useBulkComment,
  useBulkDecide,
} from '@/features/findings/api';
import { useBulkResultMessage, useTriageErrorMessage } from '@/features/findings/errors';
import { useBulkPermissions } from '@/features/findings/bulk-permissions';
import { dateInput, endOfDay } from '@/features/findings/dates';
import { LongText } from '@/features/findings/triage';
import { JiraBulkForm, maxJiraFindings } from '@/features/jira/bulk-jira';
import { useDebouncedValue } from '@/lib/use-debounced-value';

export type BulkState = (typeof bulkStates)[number];

/** The open bulk dialog; a decision may start with a state (from a shortcut). */
export type BulkDialog =
  | { name: 'decide'; state?: BulkState | undefined }
  | { name: 'assign' }
  | { name: 'comment' }
  | { name: 'jira' };

/** Outcomes that leave the finding as it is, so it stays selected. */
const changed = new Set(['applied', 'proposed', 'unchanged']);

/**
 * What a bulk action did: the outcomes counted, and every finding it did not change
 * with the reason.
 */
function BulkResults({
  output,
  findings,
  onClose,
}: {
  output: BulkOutput;
  findings: readonly Finding[];
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const message = useBulkResultMessage();
  const failed = output.results.filter((r) => !changed.has(r.outcome));
  const title = (id: number) => findings.find((f) => f.id === id)?.title ?? `#${String(id)}`;
  return (
    <div className="space-y-4">
      <p role="status" className="text-sm">
        {bulkOutcomes
          .filter((o) => output.counts[o] > 0)
          .map((o) => t(`bulk.counts.${o}`, { count: output.counts[o] }))
          .join(' · ')}
      </p>
      {failed.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-medium">{t('bulk.notChanged')}</h3>
          <ul className="max-h-64 space-y-2 overflow-y-auto text-sm">
            {failed.map((r) => (
              <li key={r.id}>
                <Link
                  to="/findings/$findingId"
                  params={{ findingId: String(r.id) }}
                  className={linkClass}
                >
                  {title(r.id)}
                </Link>
                <span className="block text-slate-600 dark:text-slate-400">{message(r)}</span>
              </li>
            ))}
          </ul>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('bulk.staySelected')}</p>
        </div>
      )}
      <button type="button" onClick={onClose} className={primaryButtonClass}>
        {t('common.close')}
      </button>
    </div>
  );
}

function Buttons({
  label,
  pending,
  disabled,
  onCancel,
}: {
  label: string;
  pending: boolean;
  disabled?: boolean;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-wrap gap-2">
      <button type="submit" disabled={pending || disabled} className={primaryButtonClass}>
        {label}
      </button>
      <button type="button" onClick={onCancel} className={secondaryButtonClass}>
        {t('common.cancel')}
      </button>
    </div>
  );
}

interface FormProps {
  findings: readonly Finding[];
  onCancel: () => void;
  onDone: (output: BulkOutput) => void;
}

const items = (findings: readonly Finding[]) =>
  findings.map((f) => ({ id: f.id, revision: f.triage_revision }));

function DecideForm({
  findings,
  initial,
  onCancel,
  onDone,
}: FormProps & { initial?: BulkState | undefined }) {
  const { t } = useTranslation();
  const id = useId();
  const decide = useBulkDecide();
  const message = useTriageErrorMessage();
  const lastDay = triageLimits.riskAcceptanceYears * 365 - 1;
  const [state, setState] = useState<BulkState>(initial ?? 'confirmed');
  const [justification, setJustification] = useState('');
  const [expires, setExpires] = useState(dateInput(90));

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    const body: BulkDecisionBody = { state, mode: 'auto', items: items(findings) };
    const text = justification.trim();
    if (text) body.justification = text;
    if (state === 'risk_accepted') body.expires_at = endOfDay(expires);
    decide.mutate(body, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <SelectField
        label={t('findings.fields.triage')}
        value={state}
        options={bulkStates}
        optionLabel={(s) => t(`findings.triage.${s}`)}
        onChange={setState}
        hint={t(`findings.triageHint.${state}`)}
      />
      {state === 'risk_accepted' && (
        <div className="space-y-1">
          <label htmlFor={`${id}-expires`} className="block text-sm font-medium">
            {t('findings.fields.expiresAt')}
          </label>
          <input
            id={`${id}-expires`}
            type="date"
            required
            value={expires}
            min={dateInput(1)}
            max={dateInput(lastDay)}
            aria-describedby={`${id}-expires-hint`}
            onChange={(event) => {
              setExpires(event.target.value);
            }}
            className={inputClass}
          />
          <p id={`${id}-expires-hint`} className="text-xs text-slate-500 dark:text-slate-400">
            {t('bulk.riskLimit')}
          </p>
        </div>
      )}
      <LongText
        label={t('findings.fields.justification')}
        value={justification}
        onChange={setJustification}
        required={state !== 'confirmed'}
        maxLength={triageLimits.justification}
      />
      <Notice>{t('bulk.autoNotice')}</Notice>
      {decide.isError && <ErrorAlert>{message(decide.error)}</ErrorAlert>}
      <Buttons
        label={t('bulk.decideSubmit', { count: findings.length })}
        pending={decide.isPending}
        onCancel={onCancel}
      />
    </form>
  );
}

function AssignForm({ findings, onCancel, onDone }: FormProps) {
  const { t } = useTranslation();
  const id = useId();
  const assign = useBulkAssign();
  const message = useTriageErrorMessage();
  const [q, setQ] = useState('');
  const search = useDebouncedValue(q.trim());
  // There is no assignable list for many findings: offer the people who can see the
  // first one; the server checks the others and reports who cannot see a finding.
  const first = findings[0]?.id ?? 0;
  const users = useQuery({
    ...assignableUsersQuery(first, search),
    enabled: first > 0,
    placeholderData: keepPreviousData,
  });
  const matches = users.data ?? [];
  const [picked, setPicked] = useState(0);
  const selected = matches.some((u) => u.id === picked) ? picked : (matches[0]?.id ?? 0);
  const run = (userId: number | null) => {
    assign.mutate({ items: items(findings), userId }, { onSuccess: onDone });
  };

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        run(selected);
      }}
      className="space-y-4"
    >
      <div className="space-y-1">
        <label htmlFor={`${id}-q`} className="block text-sm font-medium">
          {t('findings.fields.assignee')}
        </label>
        <input
          id={`${id}-q`}
          type="search"
          value={q}
          maxLength={128}
          placeholder={t('findings.assigneeSearch')}
          aria-describedby={`${id}-hint`}
          onChange={(event) => {
            setQ(event.target.value);
          }}
          className={inputClass}
        />
        {matches.length > 0 ? (
          <select
            aria-label={t('findings.fields.assignee')}
            value={String(selected)}
            onChange={(event) => {
              setPicked(Number(event.target.value));
            }}
            className={inputClass}
          >
            {matches.map((u) => (
              <option key={u.id} value={String(u.id)}>
                {u.display_name} ({u.username})
              </option>
            ))}
          </select>
        ) : (
          !users.isPending && (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {users.isError ? t('common.loadError') : t('findings.noAssignable')}
            </p>
          )
        )}
        <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
          {t('bulk.assignHint')}
        </p>
      </div>
      {assign.isError && <ErrorAlert>{message(assign.error)}</ErrorAlert>}
      <div className="flex flex-wrap gap-2">
        <button
          type="submit"
          disabled={assign.isPending || selected === 0}
          className={primaryButtonClass}
        >
          {t('bulk.assignSubmit', { count: findings.length })}
        </button>
        <button
          type="button"
          disabled={assign.isPending}
          onClick={() => {
            run(null);
          }}
          className={secondaryButtonClass}
        >
          {t('findings.actions.unassign')}
        </button>
        <button type="button" onClick={onCancel} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function CommentForm({ findings, onCancel, onDone }: FormProps) {
  const { t } = useTranslation();
  const comment = useBulkComment();
  const message = useTriageErrorMessage();
  const [body, setBody] = useState('');
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        comment.mutate(
          { ids: findings.map((f) => f.id), body: body.trim() },
          { onSuccess: onDone },
        );
      }}
      className="space-y-4"
    >
      <LongText
        label={t('findings.fields.comment')}
        value={body}
        onChange={setBody}
        required
        maxLength={triageLimits.comment}
        hint={t('bulk.commentHint')}
      />
      {comment.isError && <ErrorAlert>{message(comment.error)}</ErrorAlert>}
      <Buttons
        label={t('bulk.commentSubmit', { count: findings.length })}
        pending={comment.isPending}
        disabled={body.trim() === ''}
        onCancel={onCancel}
      />
    </form>
  );
}

/**
 * The actions on the selected findings: a decision (applied where the
 * policy allows it, proposed elsewhere), an assignee or a comment. Each finding is
 * checked and changed on its own; the result lists those that were not changed,
 * which stay selected.
 */
export function BulkActions({
  selected,
  dialog,
  onDialogChange,
  onClear,
  onKeep,
}: {
  selected: readonly Finding[];
  dialog: BulkDialog | null;
  onDialogChange: (dialog: BulkDialog | null) => void;
  onClear: () => void;
  /** Keeps only these findings selected (after a bulk action). */
  onKeep: (ids: readonly number[]) => void;
}) {
  const { t } = useTranslation();
  const allowed = useBulkPermissions();
  const [output, setOutput] = useState<BulkOutput | null>(null);
  // The findings the action ran on, for the result (the selection changes after it).
  const [ran, setRan] = useState<readonly Finding[]>([]);
  const tooMany = selected.length > maxBulkItems;

  const close = () => {
    if (output) {
      onKeep(output.results.filter((r) => !changed.has(r.outcome)).map((r) => r.id));
    }
    setOutput(null);
    onDialogChange(null);
  };
  const done = (result: BulkOutput) => {
    setRan(selected);
    setOutput(result);
  };
  const form = { findings: selected, onCancel: close, onDone: done };
  const titles = {
    decide: t('bulk.decide'),
    assign: t('bulk.assign'),
    comment: t('bulk.comment'),
    jira: t('jira.bulk.title'),
  } as const;

  return (
    <div
      role="region"
      aria-label={t('bulk.label')}
      className="flex flex-wrap items-center gap-2 rounded-md border border-brand-200 bg-brand-50 px-3 py-2 text-sm dark:border-brand-800 dark:bg-brand-950"
    >
      <span className="font-medium" aria-live="polite">
        {t('bulk.selected', { count: selected.length })}
      </span>
      {allowed.decide && (
        <button
          type="button"
          disabled={tooMany}
          onClick={() => {
            onDialogChange({ name: 'decide' });
          }}
          className={secondaryButtonClass}
        >
          {t('bulk.decide')}
        </button>
      )}
      {allowed.assign && (
        <button
          type="button"
          disabled={tooMany}
          onClick={() => {
            onDialogChange({ name: 'assign' });
          }}
          className={secondaryButtonClass}
        >
          {t('bulk.assign')}
        </button>
      )}
      {allowed.comment && (
        <button
          type="button"
          disabled={tooMany}
          onClick={() => {
            onDialogChange({ name: 'comment' });
          }}
          className={secondaryButtonClass}
        >
          {t('bulk.comment')}
        </button>
      )}
      {allowed.ticket && (
        <button
          type="button"
          disabled={selected.length > maxJiraFindings}
          title={
            selected.length > maxJiraFindings
              ? t('jira.bulk.tooMany', { max: maxJiraFindings })
              : undefined
          }
          onClick={() => {
            onDialogChange({ name: 'jira' });
          }}
          className={secondaryButtonClass}
        >
          {t('jira.bulk.title')}
        </button>
      )}
      <button type="button" onClick={onClear} className={`${linkClass} ml-auto`}>
        {t('bulk.clear')}
      </button>
      {tooMany && (
        <p className="w-full text-amber-800 dark:text-amber-300">
          {t('bulk.tooMany', { max: maxBulkItems })}
        </p>
      )}
      <Dialog open={dialog !== null} title={dialog ? titles[dialog.name] : ''} onClose={close}>
        {output ? (
          <BulkResults output={output} findings={ran} onClose={close} />
        ) : dialog?.name === 'decide' ? (
          <DecideForm {...form} initial={dialog.state} />
        ) : dialog?.name === 'jira' ? (
          <JiraBulkForm
            findings={selected}
            onClose={(keep) => {
              onKeep(keep);
              onDialogChange(null);
            }}
          />
        ) : dialog?.name === 'assign' ? (
          <AssignForm {...form} />
        ) : (
          <CommentForm {...form} />
        )}
      </Dialog>
    </div>
  );
}
