import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading } from '@/components/feedback';
import { inputClass, linkClass, tableClass, tdClass, thClass } from '@/components/styles';
import { unavailableReason } from '@/features/dashboards/api';
import {
  type Remediation,
  type RemediationGroup,
  findingSeverities,
  productRemediationQuery,
  versionRemediationQuery,
} from '@/features/findings/api';
import { SeverityBadge } from '@/features/findings/badges';
import type { FindingsSearch } from '@/features/findings/search';

/** Where a remediation view comes from: a version of an asset, or a product. */
export type RemediationScope =
  | { kind: 'version'; productId: number; assetId: number; versionId: number }
  | { kind: 'product'; productId: number };

/** The findings list of a group: its active vulnerabilities with a fix. */
function groupSearch(scope: RemediationScope, group: RemediationGroup): FindingsSearch {
  return {
    product: scope.productId,
    ...(scope.kind === 'version' ? { asset: scope.assetId, version: scope.versionId } : {}),
    package: group.package,
    fix: ['available'],
  };
}

/**
 * What upgrading which package fixes: the active vulnerabilities whose
 * tools report a fixed version, grouped by package, installed version and fixed
 * versions, most critical first. Versions are shown as the tools report them; none
 * are compared.
 */
export function RemediationView({ scope }: { scope: RemediationScope }) {
  const { t } = useTranslation();
  const query = useQuery(
    scope.kind === 'version'
      ? versionRemediationQuery(scope.versionId)
      : productRemediationQuery(scope.productId),
  );
  if (query.isPending) {
    return <Loading />;
  }
  if (query.isError) {
    return (
      <ErrorAlert>
        {unavailableReason(query.error) === 'query_timeout'
          ? t('remediation.queryTimeout')
          : t('remediation.loadFailed')}
      </ErrorAlert>
    );
  }
  return <RemediationTable scope={scope} data={query.data} />;
}

export function RemediationTable({ scope, data }: { scope: RemediationScope; data: Remediation }) {
  const { t } = useTranslation();
  const totals = data.totals;
  return (
    <div className="space-y-3">
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('remediation.totals', {
          available: totals.available,
          none: totals.none,
          unknown: totals.unknown,
        })}
      </p>
      {data.groups.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t('remediation.empty')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('remediation.package')}</th>
                <th className={thClass}>{t('remediation.installed')}</th>
                <th className={thClass}>{t('remediation.fixed')}</th>
                <th className={thClass}>{t('remediation.findings')}</th>
                {scope.kind === 'product' && <th className={thClass}>{t('remediation.assets')}</th>}
              </tr>
            </thead>
            <tbody>
              {data.groups.map((g) => (
                <tr
                  key={`${g.package}\u0000${g.installed_version}\u0000${g.fixed_versions.join(',')}`}
                >
                  <td className={`${tdClass} font-mono break-all`}>{g.package || '–'}</td>
                  <td className={`${tdClass} font-mono`}>{g.installed_version || '–'}</td>
                  <td className={`${tdClass} font-mono`}>{g.fixed_versions.join(', ')}</td>
                  <td className={tdClass}>
                    <Link to="/findings" search={groupSearch(scope, g)} className={linkClass}>
                      {t('remediation.findingCount', { count: g.findings })}
                    </Link>
                    <span className="mt-1 flex flex-wrap gap-1">
                      {findingSeverities
                        .filter((s) => g.by_severity[s] > 0)
                        .map((s) => (
                          <span key={s} className="inline-flex items-center gap-1 text-xs">
                            <SeverityBadge severity={s} />
                            {g.by_severity[s]}
                          </span>
                        ))}
                    </span>
                  </td>
                  {scope.kind === 'product' && <td className={tdClass}>{g.assets}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data.truncated && (
        <p className="text-sm text-slate-500 dark:text-slate-400">
          {t('remediation.truncated', { count: data.groups.length })}
        </p>
      )}
    </div>
  );
}

/** The remediation view of an asset's versions, starting with the default version. */
export function AssetRemediation({
  productId,
  assetId,
  defaultVersionId,
  versions,
}: {
  productId: number;
  assetId: number;
  defaultVersionId: number;
  versions: readonly { id: number; name: string }[] | undefined;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [versionId, setVersionId] = useState(defaultVersionId);
  return (
    <div className="space-y-3">
      {versions && versions.length > 1 && (
        <div className="space-y-1">
          <label
            htmlFor={id}
            className="block text-xs font-medium text-slate-600 dark:text-slate-400"
          >
            {t('findings.fields.version')}
          </label>
          <select
            id={id}
            value={versionId}
            onChange={(event) => {
              setVersionId(Number(event.target.value));
            }}
            className={`${inputClass} w-auto py-1.5`}
          >
            {versions.map((v) => (
              <option key={v.id} value={v.id}>
                {v.id === defaultVersionId
                  ? t('remediation.defaultVersion', { name: v.name })
                  : v.name}
              </option>
            ))}
          </select>
        </div>
      )}
      <RemediationView scope={{ kind: 'version', productId, assetId, versionId }} />
    </div>
  );
}
