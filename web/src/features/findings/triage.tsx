import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import type { TFunction } from 'i18next';
import { type ReactNode, type SyntheticEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Dialog } from '@/components/dialog';
import { ErrorAlert, Notice } from '@/components/feedback';
import { SelectField } from '@/components/fields';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
  sectionClass,
} from '@/components/styles';
import {
  type DecidedState,
  type DecisionBody,
  type FindingDecision,
  type FindingDetail,
  type FindingSeverity,
  type FindingUser,
  type Proposal,
  type TriageOptions,
  type TriageOutcome,
  type VersionScope,
  assignableUsersQuery,
  decidedStates,
  findingSeverities,
  triageLimits,
  useAddComment,
  useDecide,
  usePropose,
  useRemoveSeverityOverride,
  useSetAssignee,
  useSetSeverityOverride,
} from '@/features/findings/api';
import type { Attachment } from '@/features/attachments/api';
import { AttachmentPicker } from '@/features/attachments/attachments';
import { CommentEditor } from '@/features/findings/activity';
import { SeverityBadge, TriageBadge, UserName } from '@/features/findings/badges';
import { useTriageErrorMessage } from '@/features/findings/errors';
import { type DateFormat, useDateFormat } from '@/features/findings/date-format';
import { dateInput, endOfDay } from '@/features/findings/dates';
import { PlainText, Row } from '@/features/findings/format';
import { ProposalActions, ProposalSummary } from '@/features/findings/proposals';
import { useDebouncedValue } from '@/lib/use-debounced-value';
import { useShortcuts } from '@/lib/use-shortcuts';

/**
 * The last day a risk acceptance may end: the server allows it up to the
 * policy's limit for the finding's severity (or 3 × 365 days for those who may
 * exceed it) ahead of now, and the last selectable day ends before that.
 */
function lastRiskAcceptanceDay(options: TriageOptions): number {
  return (options.max_risk_acceptance_days ?? triageLimits.riskAcceptanceYears * 365) - 1;
}

/** The label of an option the caller may only propose. */
function proposeLabel(label: string, outcome: TriageOutcome, t: TFunction): string {
  return outcome === 'propose' ? t('proposals.needsApproval', { label }) : label;
}

/** Explains that the change needs approval, or that it replaces a pending proposal. */
function OutcomeNotice({ finding, outcome }: { finding: FindingDetail; outcome: TriageOutcome }) {
  const { t } = useTranslation();
  if (outcome === 'propose') {
    return (
      <Notice>
        {finding.pending_proposal ? t('proposals.alreadyPending') : t('proposals.proposeNotice')}
      </Notice>
    );
  }
  return finding.pending_proposal ? <Notice>{t('proposals.supersedeNotice')}</Notice> : null;
}

export function LongText({
  label,
  value,
  onChange,
  required,
  maxLength,
  hint,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  required: boolean;
  maxLength: number;
  hint?: string | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
        {!required && (
          <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
            ({t('common.optional')})
          </span>
        )}
      </label>
      <textarea
        id={id}
        value={value}
        rows={4}
        required={required}
        maxLength={maxLength}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(event) => {
          onChange(event.target.value);
        }}
        className={inputClass}
      />
      {hint && (
        <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
          {hint}
        </p>
      )}
    </div>
  );
}

function FormButtons({
  submitLabel,
  pending,
  disabled,
  onCancel,
  extra,
}: {
  submitLabel: string;
  pending: boolean;
  disabled?: boolean | undefined;
  onCancel: () => void;
  extra?: ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-wrap items-center gap-2">
      <button type="submit" disabled={pending || disabled} className={primaryButtonClass}>
        {submitLabel}
      </button>
      <button type="button" onClick={onCancel} className={secondaryButtonClass}>
        {t('common.cancel')}
      </button>
      {extra}
    </div>
  );
}

function DecideForm({
  finding,
  initial,
  onDone,
}: {
  finding: FindingDetail;
  initial?: DecidedState | undefined;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const decide = useDecide(finding.id);
  const propose = usePropose(finding.id);
  const message = useTriageErrorMessage();
  const options = finding.triage_options;
  const states = decidedStates.filter((s) => options.decisions[s] !== 'forbidden');
  const lastDay = lastRiskAcceptanceDay(options);
  const [state, setState] = useState<DecidedState>(
    states.find((s) => s === initial) ??
      states.find((s) => s === finding.triage_state) ??
      states[0] ??
      'confirmed',
  );
  const [scope, setScope] = useState<VersionScope>('all');
  const [versions, setVersions] = useState<readonly number[]>([]);
  const [justification, setJustification] = useState('');
  const [expires, setExpires] = useState(dateInput(Math.min(90, lastDay)));
  const [duplicateOf, setDuplicateOf] = useState('');
  const [files, setFiles] = useState<Attachment[]>([]);

  const outcome = options.decisions[state];
  const proposing = outcome === 'propose';
  const scoped = finding.occurrences.length > 1 && state !== 'duplicate';
  const partial = scoped && scope === 'versions';
  const needsJustification = state !== 'confirmed' && state !== 'duplicate';
  const replacesVersionDecisions =
    !partial && finding.decisions.some((d) => d.version_scope === 'versions');
  const mutation = proposing ? propose : decide;

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    const body: DecisionBody = { state, revision: finding.triage_revision };
    const text = justification.trim();
    if (text) body.justification = text;
    if (state === 'risk_accepted') body.expires_at = endOfDay(expires);
    if (state === 'duplicate') body.duplicate_of = Number(duplicateOf);
    if (partial) {
      body.version_scope = 'versions';
      body.version_ids = [...versions];
    }
    if (files.length > 0) body.attachment_ids = files.map((f) => f.id);
    if (proposing) {
      propose.mutate({ kind: 'decision', ...body }, { onSuccess: onDone });
    } else {
      decide.mutate(body, { onSuccess: onDone });
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <SelectField
        label={t('findings.fields.triage')}
        value={state}
        options={states}
        optionLabel={(s) => proposeLabel(t(`findings.triage.${s}`), options.decisions[s], t)}
        onChange={setState}
        hint={t(`findings.triageHint.${state}`)}
      />
      {scoped && (
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">{t('findings.fields.versionScope')}</legend>
          {(['all', 'versions'] as const).map((s) => (
            <label key={s} className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name={`${id}-scope`}
                checked={scope === s}
                onChange={() => {
                  setScope(s);
                }}
              />
              {t(`findings.versionScope.${s}`)}
            </label>
          ))}
          {partial && (
            <div className="ml-6 space-y-1">
              {finding.occurrences.map((o) => (
                <label key={o.version.id} className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={versions.includes(o.version.id)}
                    onChange={(event) => {
                      setVersions(
                        event.target.checked
                          ? [...versions, o.version.id]
                          : versions.filter((v) => v !== o.version.id),
                      );
                    }}
                  />
                  <span className="font-mono">{o.version.name}</span>
                  <TriageBadge state={o.triage_state} />
                </label>
              ))}
            </div>
          )}
        </fieldset>
      )}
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
            aria-describedby={options.max_risk_acceptance_days ? `${id}-expires-hint` : undefined}
            onChange={(event) => {
              setExpires(event.target.value);
            }}
            className={inputClass}
          />
          {options.max_risk_acceptance_days && (
            <p id={`${id}-expires-hint`} className="text-xs text-slate-500 dark:text-slate-400">
              {t('proposals.riskLimit', {
                count: options.max_risk_acceptance_days,
                severity: t(`findings.severity.${finding.severity}`),
              })}
            </p>
          )}
        </div>
      )}
      {state === 'duplicate' && (
        <div className="space-y-1">
          <label htmlFor={`${id}-duplicate`} className="block text-sm font-medium">
            {t('findings.fields.duplicateOf')}
          </label>
          <input
            id={`${id}-duplicate`}
            type="number"
            required
            min={1}
            value={duplicateOf}
            aria-describedby={`${id}-duplicate-hint`}
            onChange={(event) => {
              setDuplicateOf(event.target.value);
            }}
            className={inputClass}
          />
          <p id={`${id}-duplicate-hint`} className="text-xs text-slate-500 dark:text-slate-400">
            {t('findings.duplicateHint')}
          </p>
        </div>
      )}
      <LongText
        label={t('findings.fields.justification')}
        value={justification}
        onChange={setJustification}
        required={needsJustification}
        maxLength={triageLimits.justification}
      />
      <AttachmentPicker findingId={finding.id} value={files} onChange={setFiles} />
      {replacesVersionDecisions && <Notice>{t('findings.replacesVersionDecisions')}</Notice>}
      <OutcomeNotice finding={finding} outcome={outcome} />
      {mutation.isError && <ErrorAlert>{message(mutation.error)}</ErrorAlert>}
      <FormButtons
        submitLabel={
          proposing ? t('proposals.actions.proposeDecision') : t('findings.actions.saveDecision')
        }
        pending={mutation.isPending}
        disabled={(partial && versions.length === 0) || (proposing && !!finding.pending_proposal)}
        onCancel={onDone}
      />
    </form>
  );
}

/** Reports whether the caller may set or remove the severity override at all. */
function canChangeSeverity(options: TriageOptions): boolean {
  return (
    findingSeverities.some((s) => options.severity[s] !== 'forbidden') ||
    options.remove_override !== 'forbidden'
  );
}

function SeverityForm({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const { t } = useTranslation();
  const set = useSetSeverityOverride(finding.id);
  const remove = useRemoveSeverityOverride(finding.id);
  const propose = usePropose(finding.id);
  const message = useTriageErrorMessage();
  const options = finding.triage_options;
  const severities = findingSeverities.filter((s) => options.severity[s] !== 'forbidden');
  const [severity, setSeverity] = useState<FindingSeverity | undefined>(
    severities.find((s) => s === finding.severity) ?? severities[0],
  );
  const [justification, setJustification] = useState('');
  const error = set.error ?? remove.error ?? propose.error;
  const pending = set.isPending || remove.isPending || propose.isPending;
  const outcome = severity ? options.severity[severity] : 'forbidden';
  const removal = finding.severity_override ? options.remove_override : 'forbidden';
  const blocked = (o: TriageOutcome) => o === 'propose' && !!finding.pending_proposal;

  const removeOverride = () => {
    const text = justification.trim();
    const revision = finding.triage_revision;
    if (removal === 'propose') {
      propose.mutate(
        { kind: 'severity', revision, ...(text ? { justification: text } : {}) },
        { onSuccess: onDone },
      );
    } else {
      remove.mutate({ revision, ...(text ? { justification: text } : {}) }, { onSuccess: onDone });
    }
  };

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (!severity) {
          return;
        }
        const body = {
          severity,
          justification: justification.trim(),
          revision: finding.triage_revision,
        };
        if (outcome === 'propose') {
          propose.mutate({ kind: 'severity', ...body }, { onSuccess: onDone });
        } else {
          set.mutate(body, { onSuccess: onDone });
        }
      }}
      className="space-y-4"
    >
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {t('findings.resolvedSeverity', {
          severity: t(`findings.severity.${finding.resolved_severity}`),
        })}
      </p>
      {severity && (
        <SelectField
          label={t('findings.fields.severity')}
          value={severity}
          options={severities}
          optionLabel={(s) => proposeLabel(t(`findings.severity.${s}`), options.severity[s], t)}
          onChange={setSeverity}
        />
      )}
      <LongText
        label={t('findings.fields.justification')}
        value={justification}
        onChange={setJustification}
        required={severity !== undefined}
        maxLength={triageLimits.justification}
      />
      <OutcomeNotice finding={finding} outcome={severity ? outcome : removal} />
      {error && <ErrorAlert>{message(error)}</ErrorAlert>}
      <FormButtons
        submitLabel={
          outcome === 'propose'
            ? t('proposals.actions.proposeOverride')
            : t('findings.actions.saveOverride')
        }
        pending={pending}
        disabled={!severity || blocked(outcome)}
        onCancel={onDone}
        extra={
          removal !== 'forbidden' && (
            <button
              type="button"
              disabled={pending || blocked(removal)}
              onClick={removeOverride}
              className={secondaryButtonClass}
            >
              {removal === 'propose'
                ? t('proposals.actions.proposeRemoval')
                : t('findings.actions.removeOverride')}
            </button>
          )
        }
      />
    </form>
  );
}

function AssigneeForm({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const { t } = useTranslation();
  const id = useId();
  const assign = useSetAssignee(finding.id);
  const message = useTriageErrorMessage();
  const [q, setQ] = useState('');
  const search = useDebouncedValue(q.trim());
  const users = useQuery({
    ...assignableUsersQuery(finding.id, search),
    placeholderData: keepPreviousData,
  });
  const matches = users.data ?? [];
  const [picked, setPicked] = useState(0);
  // The first match is preselected until the user picks one.
  const selected = matches.some((u) => u.id === picked) ? picked : (matches[0]?.id ?? 0);

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        assign.mutate(
          { userId: selected, revision: finding.triage_revision },
          { onSuccess: onDone },
        );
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
      </div>
      {assign.isError && <ErrorAlert>{message(assign.error)}</ErrorAlert>}
      <FormButtons
        submitLabel={t('findings.actions.assign')}
        pending={assign.isPending}
        disabled={selected === 0 || selected === finding.assignee?.id}
        onCancel={onDone}
        extra={
          finding.assignee && (
            <button
              type="button"
              disabled={assign.isPending}
              onClick={() => {
                assign.mutate(
                  { userId: null, revision: finding.triage_revision },
                  { onSuccess: onDone },
                );
              }}
              className={secondaryButtonClass}
            >
              {t('findings.actions.unassign')}
            </button>
          )
        }
      />
    </form>
  );
}

function DecisionItem({
  decision,
  finding,
  date,
}: {
  decision: FindingDecision;
  finding: FindingDetail;
  date: DateFormat;
}) {
  const { t } = useTranslation();
  const names = (decision.version_ids ?? [])
    .map((v) => finding.occurrences.find((o) => o.version.id === v)?.version.name)
    .filter(Boolean)
    .join(', ');
  return (
    <li className="space-y-1 border-t border-slate-100 pt-3 first:border-t-0 first:pt-0 dark:border-slate-900">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <TriageBadge state={decision.state} />
        <span>
          {decision.version_scope === 'all'
            ? t('findings.versionScope.all')
            : t('findings.inVersions', { versions: names })}
        </span>
        {decision.expires_at && (
          <span className="text-slate-600 dark:text-slate-400">
            {t('findings.until')} {date(decision.expires_at)}
          </span>
        )}
        {decision.duplicate_of && (
          <span>
            {t('findings.duplicateOfLabel')}{' '}
            <Link
              to="/findings/$findingId"
              params={{ findingId: String(decision.duplicate_of.id) }}
              className={linkClass}
            >
              {decision.duplicate_of.title}
            </Link>
          </span>
        )}
      </div>
      {decision.justification && <PlainText text={decision.justification} />}
      <p className="text-xs text-slate-500 dark:text-slate-400">
        <UserName user={decision.decided_by} />
        <ApprovedBy user={decision.approved_by} /> · {date(decision.created_at)}
      </p>
    </li>
  );
}

/** ", approved by …" for changes made through a proposal. */
function ApprovedBy({ user }: { user?: FindingUser | undefined }) {
  const { t } = useTranslation();
  return (
    user && (
      <>
        , {t('proposals.approvedBy')} <UserName user={user} />
      </>
    )
  );
}

/** The proposal waiting for approval, with what the caller may do with it. */
function PendingProposal({
  finding,
  proposal,
  date,
}: {
  finding: FindingDetail;
  proposal: Proposal;
  date: DateFormat;
}) {
  const { t } = useTranslation();
  const headingId = useId();
  return (
    <section
      aria-labelledby={headingId}
      className="space-y-3 rounded-md border border-amber-300 bg-amber-50 p-3 dark:border-amber-700 dark:bg-amber-950"
    >
      <h3 id={headingId} className="text-sm font-medium">
        {t('proposals.pendingHeading')}
      </h3>
      <ProposalSummary
        proposal={proposal}
        date={date}
        versionName={(v) => finding.occurrences.find((o) => o.version.id === v)?.version.name}
      />
      <ProposalActions proposal={proposal} />
    </section>
  );
}

type DialogName = 'decide' | 'severity' | 'assignee' | 'comment';

/** A comment from the keyboard (m), in a dialog like the other shortcuts. */
function CommentForm({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const { t } = useTranslation();
  const add = useAddComment(finding.id);
  const message = useTriageErrorMessage();
  return (
    <CommentEditor
      initial=""
      label={t('findings.addComment')}
      submitLabel={t('findings.actions.comment')}
      pending={add.isPending}
      error={add.isError && <ErrorAlert>{message(add.error)}</ErrorAlert>}
      attachTo={finding.id}
      onSubmit={(body, attachmentIds) => {
        add.mutate({ body, attachmentIds }, { onSuccess: onDone });
      }}
      onCancel={onDone}
    />
  );
}

/**
 * The triage of a finding: its state, assignee, severity override and the
 * decisions in effect, with the changes the caller may make (allowed_actions).
 */
export function TriagePanel({ finding }: { finding: FindingDetail }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const headingId = useId();
  const [dialog, setDialog] = useState<DialogName | null>(null);
  const [initialState, setInitialState] = useState<DecidedState | undefined>();
  const close = () => {
    setDialog(null);
    setInitialState(undefined);
  };
  const canTriage = finding.allowed_actions.includes('triage');
  const canDecide =
    canTriage && decidedStates.some((s) => finding.triage_options.decisions[s] !== 'forbidden');
  const canOverride = canTriage && canChangeSeverity(finding.triage_options);
  const canAssign = finding.allowed_actions.includes('assign');
  const override = finding.severity_override;
  const decideAs = (state: DecidedState) => () => {
    if (canDecide && finding.triage_options.decisions[state] !== 'forbidden') {
      setInitialState(state);
      setDialog('decide');
    }
  };
  // The detail page's shortcuts open the same dialogs as the buttons.
  useShortcuts({
    c: decideAs('confirmed'),
    f: decideAs('false_positive'),
    r: decideAs('risk_accepted'),
    a: () => {
      if (canAssign) setDialog('assignee');
    },
    m: () => {
      if (finding.allowed_actions.includes('comment')) setDialog('comment');
    },
  });
  return (
    <section aria-labelledby={headingId} className={`${sectionClass} max-w-3xl`}>
      <h2 id={headingId} className="font-medium">
        {t('findings.triageHeading')}
      </h2>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
        <Row label={t('findings.fields.triage')}>
          <TriageBadge state={finding.triage_state} />
          {finding.triage_mixed && (
            <span className="ml-2 text-slate-500 dark:text-slate-400">
              {t('findings.triageMixed')}
            </span>
          )}
          <span className="block text-xs text-slate-500 dark:text-slate-400">
            {t('findings.activeIn', {
              active: finding.active_count,
              count: finding.occurrence_count,
            })}
          </span>
        </Row>
        <Row label={t('findings.fields.assignee')}>
          {finding.assignee ? <UserName user={finding.assignee} /> : t('findings.unassigned')}
        </Row>
        {override && (
          <Row label={t('findings.fields.severityOverride')}>
            <span className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={override.severity} />
              <span className="text-slate-600 dark:text-slate-400">
                {t('findings.resolvedSeverity', {
                  severity: t(`findings.severity.${finding.resolved_severity}`),
                })}
              </span>
            </span>
            <PlainText text={override.justification} />
            <span className="text-xs text-slate-500 dark:text-slate-400">
              <UserName user={override.by} />
              <ApprovedBy user={override.approved_by} /> · {date(override.at)}
            </span>
          </Row>
        )}
      </dl>
      {finding.pending_proposal && (
        <PendingProposal finding={finding} proposal={finding.pending_proposal} date={date} />
      )}
      {finding.decisions.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-medium">{t('findings.decisionsHeading')}</h3>
          <ul className="space-y-3">
            {finding.decisions.map((d) => (
              <DecisionItem key={d.id} decision={d} finding={finding} date={date} />
            ))}
          </ul>
        </div>
      )}
      {(canDecide || canOverride || canAssign) && (
        <div className="flex flex-wrap gap-2">
          {canDecide && (
            <button
              type="button"
              onClick={() => {
                setDialog('decide');
              }}
              className={primaryButtonClass}
            >
              {t('findings.actions.decide')}
            </button>
          )}
          {canAssign && (
            <button
              type="button"
              onClick={() => {
                setDialog('assignee');
              }}
              className={secondaryButtonClass}
            >
              {finding.assignee ? t('findings.actions.reassign') : t('findings.actions.assign')}
            </button>
          )}
          {canOverride && (
            <button
              type="button"
              onClick={() => {
                setDialog('severity');
              }}
              className={secondaryButtonClass}
            >
              {t('findings.actions.overrideSeverity')}
            </button>
          )}
        </div>
      )}
      <Dialog open={dialog === 'decide'} title={t('findings.actions.decide')} onClose={close}>
        <DecideForm finding={finding} initial={initialState} onDone={close} />
      </Dialog>
      <Dialog
        open={dialog === 'severity'}
        title={t('findings.actions.overrideSeverity')}
        onClose={close}
      >
        <SeverityForm finding={finding} onDone={close} />
      </Dialog>
      <Dialog open={dialog === 'assignee'} title={t('findings.actions.assign')} onClose={close}>
        <AssigneeForm finding={finding} onDone={close} />
      </Dialog>
      <Dialog open={dialog === 'comment'} title={t('findings.actions.comment')} onClose={close}>
        <CommentForm finding={finding} onDone={close} />
      </Dialog>
    </section>
  );
}
