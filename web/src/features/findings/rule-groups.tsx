import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';
import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { linkClass, tableClass, tdClass, thClass } from '@/components/styles';
import { type FindingFilter, type FindingGroup, findingGroupsQuery } from '@/features/findings/api';
import { SeverityBadge } from '@/features/findings/badges';

interface RuleGroupsProps {
  filter: FindingFilter;
  /** Lists the findings of a group. */
  onPick: (group: FindingGroup) => void;
}

/**
 * Grouping reads every matching finding, so the server groups one product, asset or
 * version only.
 */
const groupable = (filter: FindingFilter) =>
  filter.productIds?.length === 1 || filter.assetId !== undefined || filter.versionId !== undefined;

/**
 * The findings of the list's filters grouped by tool and rule: a DAST
 * scan reports a site-wide issue, such as a missing header, once per URL. Picking a
 * group lists its findings, where they can be triaged together.
 */
export function RuleGroups({ filter, onPick }: RuleGroupsProps) {
  const { t } = useTranslation();
  const scoped = groupable(filter);
  const query = useQuery({ ...findingGroupsQuery(filter), enabled: scoped });
  if (!scoped) {
    return <Notice>{t('findings.groups.needsProduct')}</Notice>;
  }
  if (query.isPending) {
    return <Loading />;
  }
  if (query.isError) {
    const reason =
      query.error instanceof ApiError && query.error.status === 503
        ? problemDetailValue(query.error, 'reason')
        : undefined;
    return (
      <ErrorAlert>
        {reason === 'query_timeout'
          ? t('findings.queryTimeout')
          : reason === 'search_busy'
            ? t('findings.searchBusy')
            : t('common.loadError')}
      </ErrorAlert>
    );
  }
  const { groups, truncated } = query.data;
  if (groups.length === 0) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">{t('findings.noMatches')}</p>;
  }
  return (
    <div className="space-y-2">
      {truncated && <Notice>{t('findings.groups.truncated')}</Notice>}
      <div className="overflow-x-auto">
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('findings.groups.severity')}</th>
              <th className={thClass}>{t('findings.groups.rule')}</th>
              <th className={thClass}>{t('findings.groups.tool')}</th>
              <th className={`${thClass} text-right`}>{t('findings.groups.findings')}</th>
              <th className={`${thClass} text-right`}>{t('findings.groups.assets')}</th>
            </tr>
          </thead>
          <tbody>
            {groups.map((g) => (
              <tr key={`${g.tool}\u0000${g.kind}\u0000${g.rule_id}`}>
                <td className={tdClass}>
                  <SeverityBadge severity={g.severity} />
                </td>
                <td className={tdClass}>
                  {/* Without a rule ID the group cannot be filtered by its rule. */}
                  {g.rule_id ? (
                    <button
                      type="button"
                      className={`${linkClass} text-left`}
                      onClick={() => {
                        onPick(g);
                      }}
                    >
                      {g.title}
                    </button>
                  ) : (
                    g.title
                  )}
                  {g.rule_id && (
                    <span className="block font-mono text-xs break-all text-slate-500 dark:text-slate-400">
                      {g.rule_id}
                    </span>
                  )}
                </td>
                <td className={tdClass}>{g.tool}</td>
                <td className={`${tdClass} text-right tabular-nums`}>{g.findings}</td>
                <td className={`${tdClass} text-right tabular-nums`}>{g.assets}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
