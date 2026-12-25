import { Link } from '@tanstack/react-router';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { Dialog } from '@/components/dialog';
import { ErrorAlert } from '@/components/feedback';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import {
  type Proposal,
  triageLimits,
  useApproveProposal,
  useRejectProposal,
  useWithdrawProposal,
} from '@/features/findings/api';
import { SeverityBadge, TriageBadge, UserName } from '@/features/findings/badges';
import type { DateFormat } from '@/features/findings/date-format';
import { useTriageErrorMessage } from '@/features/findings/errors';
import { PlainText } from '@/features/findings/format';

/**
 * What a proposal would change: the decision with its versions, expiry and
 * original, or the severity override; with the justification. versionName names
 * versions of the finding (the inbox knows only their IDs).
 */
export function ProposalSummary({
  proposal,
  date,
  versionName,
}: {
  proposal: Proposal;
  date: DateFormat;
  versionName?: ((id: number) => string | undefined) | undefined;
}) {
  const { t } = useTranslation();
  const versions = (proposal.version_ids ?? [])
    .map((v) => versionName?.(v) ?? `#${String(v)}`)
    .join(', ');
  return (
    <div className="space-y-1">
      <p className="flex flex-wrap items-center gap-2 text-sm">
        {proposal.kind === 'decision' && proposal.state ? (
          <>
            <span>{t('proposals.proposesState')}</span>
            <TriageBadge state={proposal.state} />
            {proposal.version_scope === 'versions' && (
              <span>{t('findings.inVersions', { versions })}</span>
            )}
            {proposal.expires_at && (
              <span className="text-slate-600 dark:text-slate-400">
                {t('findings.until')} {date(proposal.expires_at)}
              </span>
            )}
            {proposal.duplicate_of && (
              <span>
                {t('findings.duplicateOfLabel')}{' '}
                <Link
                  to="/findings/$findingId"
                  params={{ findingId: String(proposal.duplicate_of.id) }}
                  className={linkClass}
                >
                  {proposal.duplicate_of.title}
                </Link>
              </span>
            )}
          </>
        ) : proposal.severity ? (
          <>
            <span>{t('proposals.proposesSeverity')}</span>
            <SeverityBadge severity={proposal.severity} />
          </>
        ) : (
          <span>{t('proposals.proposesRemoval')}</span>
        )}
      </p>
      {proposal.justification && <PlainText text={proposal.justification} />}
      <p className="text-xs text-slate-500 dark:text-slate-400">
        {t('proposals.proposedBy')} <UserName user={proposal.proposed_by} /> ·{' '}
        {date(proposal.created_at)}
      </p>
    </div>
  );
}

/**
 * Approve, reject (with a reason) and withdraw, as far as the caller may
 * (can_approve, can_reject, can_withdraw). onDone runs after a successful action.
 */
export function ProposalActions({
  proposal,
  onDone,
}: {
  proposal: Proposal;
  onDone?: (() => void) | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  const findingId = proposal.finding.id;
  const approve = useApproveProposal(findingId);
  const reject = useRejectProposal(findingId);
  const withdraw = useWithdrawProposal(findingId);
  const message = useTriageErrorMessage();
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState('');
  const pending = approve.isPending || reject.isPending || withdraw.isPending;
  const error = approve.error ?? withdraw.error;
  const done = () => {
    onDone?.();
  };

  if (!proposal.can_approve && !proposal.can_reject && !proposal.can_withdraw) {
    return null;
  }
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {proposal.can_approve && (
          <button
            type="button"
            disabled={pending}
            onClick={() => {
              approve.mutate(proposal.id, { onSuccess: done });
            }}
            className={primaryButtonClass}
          >
            {t('proposals.approve')}
          </button>
        )}
        {proposal.can_reject && (
          <button
            type="button"
            disabled={pending}
            onClick={() => {
              setRejecting(true);
            }}
            className={secondaryButtonClass}
          >
            {t('proposals.reject')}
          </button>
        )}
        {proposal.can_withdraw && (
          <ConfirmButton
            label={t('proposals.withdraw')}
            question={t('proposals.confirmWithdraw')}
            confirmLabel={t('proposals.confirmWithdrawYes')}
            disabled={pending}
            onConfirm={() => {
              withdraw.mutate(proposal.id, { onSuccess: done });
            }}
          />
        )}
      </div>
      {error && <ErrorAlert>{message(error)}</ErrorAlert>}
      <Dialog
        open={rejecting}
        title={t('proposals.reject')}
        onClose={() => {
          setRejecting(false);
        }}
      >
        <form
          onSubmit={(event) => {
            event.preventDefault();
            reject.mutate(
              { id: proposal.id, reason: reason.trim() },
              {
                onSuccess: () => {
                  setRejecting(false);
                  done();
                },
              },
            );
          }}
          className="space-y-4"
        >
          <div className="space-y-1">
            <label htmlFor={`${id}-reason`} className="block text-sm font-medium">
              {t('findings.fields.reason')}
            </label>
            <textarea
              id={`${id}-reason`}
              value={reason}
              rows={4}
              required
              maxLength={triageLimits.reason}
              aria-describedby={`${id}-reason-hint`}
              onChange={(event) => {
                setReason(event.target.value);
              }}
              className={inputClass}
            />
            <p id={`${id}-reason-hint`} className="text-xs text-slate-500 dark:text-slate-400">
              {t('proposals.reasonHint')}
            </p>
          </div>
          {reject.isError && <ErrorAlert>{message(reject.error)}</ErrorAlert>}
          <div className="flex flex-wrap gap-2">
            <button
              type="submit"
              disabled={pending || reason.trim() === ''}
              className={primaryButtonClass}
            >
              {t('proposals.reject')}
            </button>
            <button
              type="button"
              onClick={() => {
                setRejecting(false);
              }}
              className={secondaryButtonClass}
            >
              {t('common.cancel')}
            </button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
