import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Badge, ErrorAlert, Loading } from '@/components/feedback';
import { SelectField } from '@/components/fields';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import { linkClass } from '@/components/styles';
import { Tabs } from '@/components/tabs';
import {
  type Proposal,
  type ProposalStatus,
  type ProposalView,
  proposalStatuses,
  proposalsQuery,
} from '@/features/findings/api';
import { SeverityBadge, UserName } from '@/features/findings/badges';
import { type DateFormat, useDateFormat } from '@/features/findings/date-format';
import { PlainText } from '@/features/findings/format';
import { ProposalActions, ProposalSummary } from '@/features/findings/proposals';
import { ScanList } from '@/features/scans/scan-list';
import { usePermissions } from '@/features/auth/permissions';

function ProposalItem({
  proposal,
  view,
  date,
}: {
  proposal: Proposal;
  view: ProposalView;
  date: DateFormat;
}) {
  const { t } = useTranslation();
  const f = proposal.finding;
  return (
    <li className="space-y-3 rounded-lg border border-slate-200 p-4 dark:border-slate-800">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={f.severity} />
        <Link
          to="/findings/$findingId"
          params={{ findingId: String(f.id) }}
          className={`${linkClass} font-medium`}
        >
          {f.title}
        </Link>
        <span className="text-sm text-slate-500 dark:text-slate-400">{f.product.name}</span>
        {proposal.status !== 'pending' && <Badge>{t(`proposals.status.${proposal.status}`)}</Badge>}
      </div>
      <ProposalSummary proposal={proposal} date={date} />
      {proposal.status !== 'pending' && (
        <div className="space-y-1 text-xs text-slate-500 dark:text-slate-400">
          <p>
            {proposal.resolved_by ? (
              <>
                {t(`proposals.resolvedBy.${proposal.status}`)}{' '}
                <UserName user={proposal.resolved_by} />
              </>
            ) : (
              t(`proposals.resolvedBy.${proposal.status}`)
            )}
            {proposal.resolved_at && <> · {date(proposal.resolved_at)}</>}
          </p>
          {proposal.reason && (
            <blockquote className="border-l-2 border-slate-200 pl-3 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-300">
              <PlainText text={proposal.reason} />
            </blockquote>
          )}
        </div>
      )}
      {/* In the review inbox, proposals above one's limit show without actions. */}
      {view === 'review' && !proposal.can_approve && (
        <p className="text-xs text-slate-500 dark:text-slate-400">{t('proposals.cannotApprove')}</p>
      )}
      <ProposalActions proposal={proposal} />
    </li>
  );
}

function ProposalList({ view }: { view: ProposalView }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  // The review inbox lists pending proposals; one's own list can be filtered.
  const [status, setStatus] = useState<ProposalStatus | ''>('');
  const proposals = useInfiniteQuery(proposalsQuery(view, status || undefined));
  const items = proposals.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="max-w-4xl space-y-4">
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t(`proposals.intro.${view}`)}
      </p>
      {view === 'mine' && (
        <div className="max-w-xs">
          <SelectField
            label={t('proposals.fields.status')}
            value={status}
            options={['', ...proposalStatuses] as const}
            optionLabel={(s) => (s ? t(`proposals.status.${s}`) : t('proposals.anyStatus'))}
            onChange={setStatus}
          />
        </div>
      )}
      {proposals.isPending ? (
        <Loading />
      ) : proposals.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t(`proposals.empty.${view}`)}</p>
      ) : (
        <ul className="space-y-3">
          {items.map((p) => (
            <ProposalItem key={p.id} proposal={p} view={view} date={date} />
          ))}
        </ul>
      )}
      <LoadMore
        hasNextPage={proposals.hasNextPage}
        isFetching={proposals.isFetchingNextPage}
        onLoadMore={() => void proposals.fetchNextPage()}
      />
    </div>
  );
}

/** Scans whose unusual mitigations wait for a second person. */
function HeldScans() {
  const { t } = useTranslation();
  return (
    <div className="max-w-5xl space-y-4">
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('proposals.intro.held')}
      </p>
      <ScanList filter={{ held: 'held' }} showProduct empty={t('proposals.empty.held')} />
    </div>
  );
}

/**
 * Triage proposals: those waiting for the caller's approval and the caller's own;
 * for those who decide about findings, also scans with held mitigations.
 */
export function ProposalsPage() {
  const { t } = useTranslation();
  const { canSomewhere } = usePermissions();
  const decides = canSomewhere('finding.triage') || canSomewhere('finding.triage.approve');
  return (
    <div className="space-y-6">
      <PageHeader title={t('proposals.title')} />
      <Tabs
        label={t('proposals.title')}
        tabs={[
          {
            id: 'review',
            label: t('proposals.tabs.review'),
            content: <ProposalList view="review" />,
          },
          { id: 'mine', label: t('proposals.tabs.mine'), content: <ProposalList view="mine" /> },
          ...(decides
            ? [{ id: 'held', label: t('proposals.tabs.held'), content: <HeldScans /> }]
            : []),
        ]}
      />
    </div>
  );
}
