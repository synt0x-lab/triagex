import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import { linkClass, sectionClass, tableClass, tdClass, thClass } from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { productQuery } from '@/features/catalog/api';
import { LoadFailed } from '@/features/catalog/load-failed';
import {
  type Scan,
  type ScanApplied,
  findingKinds,
  isFinished,
  reportUrl,
  scanErrorCodes,
  scanQuery,
  severities,
} from '@/features/scans/api';
import { formatBytes } from '@/features/scans/format';
import { HeldPanel, ScanMitigations } from '@/features/scans/held';
import { ScanStatusBadge, ScanTarget } from '@/features/scans/scan-list';

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-slate-500">{label}</dt>
      <dd>{children}</dd>
    </>
  );
}

/** A small table of counts, e.g. findings by severity. */
function Counts({
  caption,
  entries,
}: {
  caption: string;
  entries: readonly (readonly [string, number])[];
}) {
  return (
    <table className={`${tableClass} max-w-xs`}>
      <caption className="mb-1 text-left text-sm font-medium">{caption}</caption>
      <tbody>
        {entries.map(([label, n]) => (
          <tr key={label}>
            <th scope="row" className={`${tdClass} font-normal`}>
              {label}
            </th>
            <td className={`${tdClass} text-right tabular-nums`}>{n}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Results({ scan }: { scan: Scan }) {
  const { t } = useTranslation();
  const stats = scan.stats;
  if (!stats) {
    return null;
  }
  const changes = stats.changes;
  const skipped = Object.entries(stats.skipped).filter(([, n]) => n > 0);
  return (
    <section aria-labelledby="scan-results" className="space-y-4">
      <h2 id="scan-results" className="text-lg font-medium">
        {t('scans.results', { count: stats.findings })}
      </h2>
      {stats.asset_created && <Notice>{t('scans.assetCreated')}</Notice>}
      {!stats.asset_created && stats.version_created && (
        <Notice>{t('scans.versionCreated')}</Notice>
      )}
      {stats.version_reactivated && <Notice>{t('scans.versionReactivated')}</Notice>}
      <div className="flex flex-wrap gap-8">
        {changes && (
          <Counts
            caption={t('scans.changes.title')}
            entries={[
              [t('scans.changes.new'), changes.new],
              [t('scans.changes.reopened'), changes.reopened],
              [t('scans.changes.unchanged'), changes.unchanged],
              [t('scans.changes.mitigated'), changes.mitigated],
              ...(changes.held > 0 ? [[t('scans.changes.held'), changes.held] as const] : []),
              [t('scans.changes.duplicates'), changes.duplicates],
              ...(changes.assigned > 0
                ? [[t('scans.changes.assigned'), changes.assigned] as const]
                : []),
            ]}
          />
        )}
        {stats.components && (
          <Counts
            caption={t('components.scanStats')}
            entries={[
              [t('components.scanReported'), stats.components.reported],
              [t('components.scanAdded'), stats.components.added],
              [t('components.scanRemoved'), stats.components.removed],
            ]}
          />
        )}
        <Counts
          caption={t('scans.bySeverity')}
          entries={severities.map((s) => [t(`scans.severity.${s}`), stats.by_severity[s]] as const)}
        />
        <Counts
          caption={t('scans.byKind')}
          entries={findingKinds.map((k) => [t(`scans.kind.${k}`), stats.by_kind[k]] as const)}
        />
        {skipped.length > 0 && (
          <Counts
            caption={t('scans.skipped.title')}
            entries={skipped.map(
              ([reason, n]) => [t(`scans.skipped.${reason}`, { defaultValue: reason }), n] as const,
            )}
          />
        )}
      </div>
      {stats.assignment && <AssignmentNotes assignment={stats.assignment} />}
      {!changes && scan.status === 'superseded' && (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('scans.noChanges')}</p>
      )}
      {stats.targets.length > 1 && (
        <div className="space-y-1">
          <h3 className="text-sm font-medium">{t('scans.targets')}</h3>
          <ul className="list-inside list-disc text-sm">
            {stats.targets.map((target) => (
              <li key={`${target.asset_type ?? ''}:${target.asset ?? ''}:${target.version ?? ''}`}>
                <span className="break-all">{target.asset}</span>
                {target.version && <span className="font-mono"> @ {target.version}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

/** What the assignment rules skipped: owners who are not TriageX people, teams. */
function AssignmentNotes({
  assignment,
}: {
  assignment: NonNullable<NonNullable<Scan['stats']>['assignment']>;
}) {
  const { t } = useTranslation();
  const skipped = Object.values(assignment.skipped_owners).reduce((a, b) => a + b, 0);
  if (skipped === 0 && assignment.codeowners_invalid_lines === 0) {
    return null;
  }
  return (
    <div className="space-y-1 text-sm text-slate-600 dark:text-slate-400">
      {skipped > 0 && (
        <p>
          {t('scans.assignmentSkipped', {
            count: skipped,
            owners: assignment.unresolved_owners.join(', ') || '–',
          })}
        </p>
      )}
      {assignment.codeowners_invalid_lines > 0 && (
        <p>{t('scans.codeownersInvalid', { count: assignment.codeowners_invalid_lines })}</p>
      )}
    </div>
  );
}

/** The assets and versions a report with several scan targets was imported into. */
function AppliedTargets({
  targets,
  closeMissing,
}: {
  targets: ScanApplied[];
  closeMissing: boolean;
}) {
  const { t } = useTranslation();
  return (
    <section aria-labelledby="scan-applied" className="space-y-2">
      <h2 id="scan-applied" className="text-lg font-medium">
        {t('scans.applied.title', { count: targets.length })}
      </h2>
      <table className={tableClass}>
        <thead>
          <tr>
            <th scope="col" className={thClass}>
              {t('scans.fields.asset')}
            </th>
            <th scope="col" className={thClass}>
              {t('scans.fields.version')}
            </th>
            <th scope="col" className={`${thClass} text-right`}>
              {t('scans.fields.findings')}
            </th>
            <th scope="col" className={`${thClass} text-right`}>
              {t('scans.changes.new')}
            </th>
            <th scope="col" className={`${thClass} text-right`}>
              {t('scans.changes.mitigated')}
            </th>
            <th scope="col" className={thClass}>
              {t('scans.fields.status')}
            </th>
          </tr>
        </thead>
        <tbody>
          {targets.map((target) => (
            <tr key={target.version.id}>
              <td className={tdClass}>
                <Link
                  to="/assets/$assetId"
                  params={{ assetId: String(target.asset.id) }}
                  className={`${linkClass} break-all`}
                >
                  {target.asset.name}
                </Link>
              </td>
              <td className={`${tdClass} font-mono`}>{target.version.name}</td>
              <td className={`${tdClass} text-right tabular-nums`}>{target.findings}</td>
              <td className={`${tdClass} text-right tabular-nums`}>{target.changes?.new ?? '–'}</td>
              <td className={`${tdClass} text-right tabular-nums`}>
                {target.changes?.mitigated ?? '–'}
              </td>
              <td className={tdClass}>
                {target.status === 'applied' && target.partial && closeMissing
                  ? t('scans.applied.partial')
                  : t(`scans.applied.${target.status}`)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/** Problems of the scan that the report reveals, such as failed credentialed checks. */
function Warnings({ scan }: { scan: Scan }) {
  const { t } = useTranslation();
  const warnings = scan.stats?.warnings ?? [];
  const named = warnings.filter((w) => w.code === 'unknown_target').length;
  const more = Math.max((scan.stats?.unknown_targets ?? 0) - named, 0);
  if (warnings.length === 0 && more === 0) {
    return null;
  }
  return (
    <div
      role="status"
      className="rounded border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/40 dark:text-amber-200"
    >
      <ul className="space-y-1">
        {warnings.map((w) => (
          <li key={`${w.code}:${w.asset_type ?? ''}:${w.asset ?? ''}`}>
            {t(`scans.warnings.${w.code}`, { asset: w.asset ?? '' })}
          </li>
        ))}
        {more > 0 && <li>{t('scans.warnings.moreUnknown', { count: more })}</li>}
      </ul>
    </div>
  );
}

function ScanError({ scan }: { scan: Scan }) {
  const { t } = useTranslation();
  if (!scan.error) {
    return null;
  }
  const code = scan.error.code;
  return (
    <ErrorAlert>
      {scanErrorCodes.includes(code) ? t(`scans.errorCodes.${code}`) : t('scans.failed')}
      <span className="mt-1 block font-mono text-xs break-words">{scan.error.message}</span>
    </ErrorAlert>
  );
}

export function ScanPage({ scanId }: { scanId: number }) {
  const { t, i18n } = useTranslation();
  const { can } = usePermissions();
  const scan = useQuery(scanQuery(scanId));
  // The team of the product, for team-wide grants of the report permissions.
  const product = useQuery({ ...productQuery(scan.data?.product.id ?? 0), enabled: !!scan.data });

  if (scan.isPending) {
    return <Loading />;
  }
  if (scan.isError) {
    return <LoadFailed error={scan.error} />;
  }
  const data = scan.data;
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'medium' });
  const time = (value: string) => <time dateTime={value}>{date.format(new Date(value))}</time>;
  const scope = { teamId: product.data?.team.id, productId: data.product.id };
  // Reports with secrets, and reports whose content is not known yet, need
  // scan.report.read_sensitive; the API answers 403 contains_secrets.
  const secrets = data.report.contains_secrets;
  const sensitive = secrets !== false;
  const canRead = !data.report.deleted_at && can('scan.report.read', scope);
  const canDownload = canRead && (!sensitive || can('scan.report.read_sensitive', scope));
  const requested = data.requested;
  const canViewFindings = can('finding.view', scope);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('scans.scanTitle', { id: data.id })}
        breadcrumbs={[
          <Link key="scans" to="/scans" className={linkClass}>
            {t('nav.scans')}
          </Link>,
          <Link
            key="product"
            to="/products/$productId"
            params={{ productId: String(data.product.id) }}
            className={linkClass}
          >
            {data.product.name}
          </Link>,
        ]}
        badges={<ScanStatusBadge status={data.status} />}
      />

      {!isFinished(data.status) && (
        <p role="status" className="text-sm text-slate-600 dark:text-slate-400">
          {t('scans.processingNotice')}
        </p>
      )}
      {data.status === 'failed' && <ScanError scan={data} />}
      {data.status === 'superseded' && <Notice>{t('scans.supersededNotice')}</Notice>}
      {data.status === 'succeeded' && data.target_count === 0 && (
        <Notice>{t('scans.noTargetNotice')}</Notice>
      )}
      {data.format === 'burp-xml' && !data.requested.asset && isFinished(data.status) && (
        <Notice>{t('scans.burpCleanHosts')}</Notice>
      )}
      <Warnings scan={data} />
      <HeldPanel scan={data} scope={scope} />

      <dl className="grid max-w-3xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
        <Row label={t('scans.fields.target')}>
          <ScanTarget scan={data} />
        </Row>
        {[requested.asset, requested.version].some(Boolean) && data.asset && (
          <Row label={t('scans.fields.requested')}>
            <span className="break-all">
              {requested.asset_type && `${t(`catalog.assetType.${requested.asset_type}`)}: `}
              {requested.asset}
              {requested.version && <span className="font-mono"> @ {requested.version}</span>}
            </span>
          </Row>
        )}
        <Row label={t('scans.fields.tool')}>
          {data.stats && data.stats.tools.length > 0
            ? data.stats.tools.map((tool) => [tool.name, tool.version].join(' ').trim()).join(', ')
            : (data.tool?.name ?? '–')}
        </Row>
        <Row label={t('scans.fields.format')}>{t(`scans.format.${data.format}`)}</Row>
        <Row label={t('scans.fields.mode')}>
          {data.close_missing ? t('scans.mode.full') : t('scans.mode.partial')}
        </Row>
        <Row label={t('scans.fields.uploadedAt')}>{time(data.uploaded_at)}</Row>
        <Row label={t('scans.fields.uploader')}>
          {data.uploader.name}
          {data.uploader.token_id !== undefined && (
            <span className="text-slate-500 dark:text-slate-400">
              {' '}
              (
              {data.uploader.token_name
                ? t('scans.viaToken', { name: data.uploader.token_name })
                : t('audit.viaToken', { id: data.uploader.token_id })}
              )
            </span>
          )}
        </Row>
        {data.started_at && <Row label={t('scans.fields.startedAt')}>{time(data.started_at)}</Row>}
        {data.finished_at && (
          <Row label={t('scans.fields.finishedAt')}>{time(data.finished_at)}</Row>
        )}
        <Row label={t('scans.fields.report')}>
          {formatBytes(data.report.size, i18n.language)}
          {data.report.compressed && ` (${t('scans.compressed')})`}
          {secrets === true && (
            <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-xs font-medium text-amber-900 dark:bg-amber-900/40 dark:text-amber-200">
              {t('scans.containsSecrets')}
            </span>
          )}
          {data.report.deleted_at ? (
            <span className="block text-slate-500 dark:text-slate-400">
              {data.report.deleted_reason === 'secret_retention'
                ? t('scans.reportDeletedSecrets')
                : t('scans.reportDeleted')}{' '}
              {time(data.report.deleted_at)}
            </span>
          ) : canDownload ? (
            <>
              {' · '}
              <a href={reportUrl(data.id)} download className={linkClass}>
                {t('scans.download')}
              </a>
            </>
          ) : (
            canRead && (
              <span className="block text-slate-500 dark:text-slate-400">
                {t(
                  secrets === true ? 'scans.sensitive.contains_secrets' : 'scans.sensitive.unknown',
                )}
              </span>
            )
          )}
          <span className="block font-mono text-xs break-all text-slate-500 dark:text-slate-400">
            SHA-256 {data.report.sha256}
          </span>
        </Row>
      </dl>

      {data.stats && (
        <div className={sectionClass}>
          <Results scan={data} />
        </div>
      )}
      {data.target_count > 1 && data.targets && (
        <div className={sectionClass}>
          <AppliedTargets targets={data.targets} closeMissing={data.close_missing} />
        </div>
      )}
      {canViewFindings && data.held && (
        <div className={sectionClass}>
          <ScanMitigations scanId={data.id} view="held" />
        </div>
      )}
      {canViewFindings &&
        ((data.stats?.changes?.mitigated ?? 0) > 0 || data.held?.status === 'confirmed') && (
          <div className={sectionClass}>
            <ScanMitigations scanId={data.id} view="mitigated" />
          </div>
        )}
    </div>
  );
}
