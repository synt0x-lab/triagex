import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { Badge, Loading } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import { linkClass, tableClass, tdClass, thClass } from '@/components/styles';
import { Tabs } from '@/components/tabs';
import { LoadFailed } from '@/features/catalog/load-failed';
import {
  type FindingDetail,
  type FindingOccurrence,
  type FindingSource,
  findingQuery,
} from '@/features/findings/api';
import { Activity } from '@/features/findings/activity';
import {
  FixBadge,
  SeverityBadge,
  StatusBadge,
  TriageBadge,
  UserName,
} from '@/features/findings/badges';
import { type DateFormat, useDateFormat } from '@/features/findings/date-format';
import { ExternalLink, Row } from '@/features/findings/format';
import { SLASummary } from '@/features/findings/sla';
import { TriagePanel } from '@/features/findings/triage';
import { EPSSBadge, KEVBadge } from '@/features/intel/badges';
import { FindingIntelPanel } from '@/features/intel/finding-intel';
import { FindingRiskPanel } from '@/features/risk/finding-risk';
import { FindingJiraPanel } from '@/features/jira/finding-jira';
import { ManualFindingPanel } from '@/features/manual/manual-panel';
import { ScanStatusBadge } from '@/features/scans/scan-list';

function Location({ source }: { source: FindingSource }) {
  const { t } = useTranslation();
  const l = source.location;
  const lines =
    l.start_line && l.end_line && l.end_line !== l.start_line
      ? `${String(l.start_line)}–${String(l.end_line)}`
      : l.start_line
        ? String(l.start_line)
        : '';
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
      {l.path && (
        <Row label={t('findings.location.path')}>
          <span className="font-mono break-all">
            {l.path}
            {lines && `:${lines}`}
          </span>
        </Row>
      )}
      {l.url && (
        <Row label={t('findings.location.request')}>
          <span className="font-mono break-all">
            {l.method && `${l.method} `}
            {l.url}
          </span>
        </Row>
      )}
      {l.parameter && (
        <Row label={t('findings.location.parameter')}>
          <span className="font-mono break-all">{l.parameter}</span>
        </Row>
      )}
      {l.port !== undefined && (
        <Row label={t('findings.location.port')}>
          <span className="font-mono">
            {l.port}
            {l.protocol && `/${l.protocol}`}
          </span>
        </Row>
      )}
      {l.resource && (
        <Row label={t('findings.location.resource')}>
          <span className="font-mono">{l.resource}</span>
        </Row>
      )}
      {(l.package_url ?? l.package_name) && (
        <Row label={t('findings.location.package')}>
          <span className="font-mono break-all">{l.package_url ?? l.package_name}</span>
        </Row>
      )}
      {l.installed_version && (
        <Row label={t('findings.location.installedVersion')}>
          <span className="font-mono">{l.installed_version}</span>
        </Row>
      )}
      {l.fixed_versions && l.fixed_versions.length > 0 && (
        <Row label={t('findings.location.fixedVersions')}>
          <span className="font-mono">{l.fixed_versions.join(', ')}</span>
        </Row>
      )}
      {l.snippet && (
        <Row label={t(l.path ? 'findings.location.snippet' : 'findings.location.evidence')}>
          <pre className="max-w-full overflow-x-auto rounded bg-slate-50 p-2 text-xs dark:bg-slate-900">
            {l.snippet}
          </pre>
        </Row>
      )}
    </dl>
  );
}

/** What each tool reports: description, remediation, references and location. */
function Details({ finding }: { finding: FindingDetail }) {
  const { t } = useTranslation();
  // The most recently reporting tool first.
  const sources = [...finding.sources].sort((a, b) => b.last_seen_at.localeCompare(a.last_seen_at));
  return (
    <div className="space-y-6">
      {sources.map((s) => (
        <article
          key={s.id}
          aria-labelledby={`source-${String(s.id)}`}
          className="space-y-3 rounded-lg border border-slate-200 p-4 dark:border-slate-800"
        >
          <h3
            id={`source-${String(s.id)}`}
            className="flex flex-wrap items-center gap-2 font-medium"
          >
            {s.tool}
            <Badge>{t(`scans.format.${s.format}`)}</Badge>
            {s.rule_id && <span className="font-mono text-sm text-slate-500">{s.rule_id}</span>}
          </h3>
          {/* A manual source's Markdown is rendered by the manual panel. */}
          {s.description && s.format !== 'manual' && (
            <p className="max-w-prose text-sm whitespace-pre-line">{s.description}</p>
          )}
          {s.remediation && s.format !== 'manual' && (
            <div className="space-y-1">
              <h4 className="text-sm font-medium">{t('findings.remediation')}</h4>
              <p className="max-w-prose text-sm whitespace-pre-line">{s.remediation}</p>
            </div>
          )}
          <Location source={s} />
          {s.cwes && s.cwes.length > 0 && (
            <p className="text-sm">
              <span className="text-slate-500">{t('findings.cwes')}: </span>
              {s.cwes.map((c) => `CWE-${String(c)}`).join(', ')}
            </p>
          )}
          {s.references && s.references.length > 0 && (
            <div className="space-y-1">
              <h4 className="text-sm font-medium">{t('findings.references')}</h4>
              <ul className="list-inside list-disc space-y-0.5 text-sm">
                {s.references.map((r) => (
                  <li key={r}>
                    <ExternalLink url={r} />
                  </li>
                ))}
              </ul>
            </div>
          )}
        </article>
      ))}
    </div>
  );
}

function Sources({ finding, date }: { finding: FindingDetail; date: DateFormat }) {
  const { t } = useTranslation();
  return (
    <div className="overflow-x-auto">
      <table className={tableClass}>
        <thead>
          <tr>
            <th className={thClass}>{t('findings.fields.tool')}</th>
            <th className={thClass}>{t('findings.fields.severity')}</th>
            <th className={thClass}>{t('findings.fields.cvss')}</th>
            <th className={thClass}>{t('findings.fields.confidence')}</th>
            <th className={thClass}>{t('findings.fields.firstSeen')}</th>
            <th className={thClass}>{t('findings.fields.lastSeen')}</th>
          </tr>
        </thead>
        <tbody>
          {finding.sources.map((s) => (
            <tr key={s.id}>
              <td className={tdClass}>
                {s.tool}
                <span className="block text-xs text-slate-500">
                  {t(`scans.format.${s.format}`)}
                </span>
              </td>
              <td className={tdClass}>
                <SeverityBadge severity={s.severity} />
                {s.tool_severity && (
                  <span className="block font-mono text-xs text-slate-500">{s.tool_severity}</span>
                )}
              </td>
              <td className={tdClass}>
                {s.cvss ? (
                  <>
                    {s.cvss.score.toFixed(1)}
                    {s.cvss.vector && (
                      <span className="block font-mono text-xs break-all text-slate-500">
                        {s.cvss.vector}
                      </span>
                    )}
                  </>
                ) : (
                  '–'
                )}
              </td>
              <td className={tdClass}>
                {s.confidence ? t(`findings.confidence.${s.confidence}`) : '–'}
              </td>
              <td className={`${tdClass} whitespace-nowrap`}>{date(s.first_seen_at)}</td>
              <td className={`${tdClass} whitespace-nowrap`}>{date(s.last_seen_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ScanLink({ id }: { id: number }) {
  const { t } = useTranslation();
  return (
    <Link to="/scans/$scanId" params={{ scanId: String(id) }} className={linkClass}>
      {t('findings.scanNumber', { id })}
    </Link>
  );
}

/**
 * Which scan mitigated an occurrence, who uploaded it and, for held mitigations,
 * who confirmed them: a mitigation is only as trustworthy as its upload.
 */
function MitigatedBy({
  finding,
  occurrence,
}: {
  finding: FindingDetail;
  occurrence: FindingOccurrence;
}) {
  const { t } = useTranslation();
  const id = occurrence.mitigated_scan_id;
  if (id === undefined) {
    return null;
  }
  const scan = finding.scans.find((s) => s.id === id);
  return (
    <span className="block text-xs text-slate-500 dark:text-slate-400">
      {t('findings.mitigatedBy')} <ScanLink id={id} />
      {scan && (
        <>
          {' · '}
          {scan.uploader}
          {scan.token_name && ` (${t('scans.viaToken', { name: scan.token_name })})`}
        </>
      )}
      {occurrence.mitigation_confirmed_by && (
        <>
          {' · '}
          {t('findings.confirmedBy')} <UserName user={occurrence.mitigation_confirmed_by} />
        </>
      )}
    </span>
  );
}

/**
 * What each tool last reported about the fix in a version; sources that
 * no longer report the finding there are muted.
 */
function VersionFix({
  finding,
  occurrence,
}: {
  finding: FindingDetail;
  occurrence: FindingOccurrence;
}) {
  const { t } = useTranslation();
  return (
    <>
      <FixBadge state={occurrence.fix_state} />
      {occurrence.sources.map((s) => {
        const tool = finding.sources.find((src) => src.id === s.source_id)?.tool ?? '';
        return (
          <span
            key={s.source_id}
            className={`block text-xs ${s.present ? 'text-slate-700 dark:text-slate-300' : 'text-slate-500 line-through dark:text-slate-400'}`}
            title={s.present ? undefined : t('fix.notReported')}
          >
            {t('fix.reported', {
              tool,
              installed: s.installed_version ?? '?',
              fixed:
                s.fixed_versions.length > 0
                  ? s.fixed_versions.join(', ')
                  : t(`fix.state.${s.fix_state}`),
            })}
          </span>
        );
      })}
    </>
  );
}

function Versions({ finding, date }: { finding: FindingDetail; date: DateFormat }) {
  const { t } = useTranslation();
  const vulnerability = finding.kind === 'vulnerability';
  const row = (o: FindingOccurrence) => (
    <tr key={o.id}>
      <td className={tdClass}>
        <span className="font-mono">{o.version.name}</span>
        {o.version.state !== 'active' && (
          <span className="block text-xs text-slate-500">
            {t(`catalog.versionState.${o.version.state}`)}
          </span>
        )}
      </td>
      <td className={tdClass}>
        <TriageBadge state={o.triage_state} />
      </td>
      <td className={tdClass}>
        <StatusBadge status={o.status} />
        {o.reopen_count > 0 && (
          <span className="block text-xs whitespace-nowrap text-slate-500">
            {t('findings.reopened', { count: o.reopen_count })}
          </span>
        )}
      </td>
      {vulnerability && (
        <td className={tdClass}>
          <VersionFix finding={finding} occurrence={o} />
        </td>
      )}
      <td className={`${tdClass} whitespace-nowrap`}>{date(o.first_seen_at)}</td>
      <td className={`${tdClass} whitespace-nowrap`}>{date(o.last_seen_at)}</td>
      <td className={tdClass}>
        <span className="whitespace-nowrap">
          {o.status === 'mitigated'
            ? date(o.mitigated_at)
            : o.reopened_at
              ? date(o.reopened_at)
              : '–'}
        </span>
        {o.status === 'mitigated' && <MitigatedBy finding={finding} occurrence={o} />}
      </td>
      <td className={`${tdClass} whitespace-nowrap`}>
        <ScanLink id={o.first_scan_id} />
        {o.last_scan_id !== o.first_scan_id && (
          <>
            {' → '}
            <ScanLink id={o.last_scan_id} />
          </>
        )}
      </td>
    </tr>
  );
  return (
    <div className="overflow-x-auto">
      <table className={tableClass}>
        <thead>
          <tr>
            <th className={thClass}>{t('findings.fields.version')}</th>
            <th className={thClass}>{t('findings.fields.triage')}</th>
            <th className={thClass}>{t('findings.fields.status')}</th>
            {vulnerability && <th className={thClass}>{t('findings.fields.fix')}</th>}
            <th className={thClass}>{t('findings.fields.firstSeen')}</th>
            <th className={thClass}>{t('findings.fields.lastSeen')}</th>
            <th className={thClass}>{t('findings.fields.statusChanged')}</th>
            <th className={thClass}>{t('findings.fields.scans')}</th>
          </tr>
        </thead>
        <tbody>{finding.occurrences.map(row)}</tbody>
      </table>
    </div>
  );
}

function Scans({ finding, date }: { finding: FindingDetail; date: DateFormat }) {
  const { t } = useTranslation();
  return (
    <div className="space-y-2">
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('findings.scansIntro')}
      </p>
      <div className="overflow-x-auto">
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('scans.fields.uploadedAt')}</th>
              <th className={thClass}>{t('scans.fields.status')}</th>
              <th className={thClass}>{t('findings.fields.version')}</th>
              <th className={thClass}>{t('scans.fields.tool')}</th>
            </tr>
          </thead>
          <tbody>
            {finding.scans.map((s) => (
              <tr key={s.id}>
                <td className={`${tdClass} whitespace-nowrap`}>
                  <Link to="/scans/$scanId" params={{ scanId: String(s.id) }} className={linkClass}>
                    {date(s.uploaded_at)}
                  </Link>
                </td>
                <td className={tdClass}>
                  <ScanStatusBadge status={s.status} />
                </td>
                <td className={`${tdClass} font-mono`}>{s.version?.name ?? '–'}</td>
                <td className={tdClass}>
                  {s.tool ?? '–'}{' '}
                  <span className="text-xs text-slate-500">{t(`scans.format.${s.format}`)}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** A finding with its triage, what each tool reports, its state per version, its scans and its history. */
export function FindingPage({ findingId }: { findingId: number }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const finding = useQuery(findingQuery(findingId));

  if (finding.isPending) {
    return <Loading />;
  }
  if (finding.isError) {
    return <LoadFailed error={finding.error} />;
  }
  const f = finding.data;
  return (
    <div className="space-y-6">
      <PageHeader
        title={f.title}
        breadcrumbs={[
          <Link key="findings" to="/findings" className={linkClass}>
            {t('nav.findings')}
          </Link>,
          <Link
            key="product"
            to="/products/$productId"
            params={{ productId: String(f.product.id) }}
            className={linkClass}
          >
            {f.product.name}
          </Link>,
          <Link
            key="asset"
            to="/assets/$assetId"
            params={{ assetId: String(f.asset.id) }}
            className={`${linkClass} break-all`}
          >
            {f.asset.name}
          </Link>,
        ]}
        badges={
          <>
            <SeverityBadge severity={f.severity} />
            <TriageBadge state={f.triage_state} />
            <StatusBadge status={f.status} />
            {f.kev && <KEVBadge />}
            {f.epss && <EPSSBadge score={f.epss.score} percentile={f.epss.percentile} />}
          </>
        }
      />

      <dl className="grid max-w-3xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
        {f.vulnerability_id && (
          <Row label={t('findings.fields.vulnerabilityId')}>
            <span className="font-mono">{f.vulnerability_id}</span>
          </Row>
        )}
        {f.package && (
          <Row label={t('findings.fields.package')}>
            <span className="font-mono break-all">{f.package}</span>
          </Row>
        )}
        {f.rule_id && f.rule_id !== f.vulnerability_id && (
          <Row label={t('findings.fields.rule')}>
            <span className="font-mono break-all">{f.rule_id}</span>
          </Row>
        )}
        <Row label={t('findings.fields.kind')}>{t(`findings.kindOne.${f.kind}`)}</Row>
        <Row label={t('findings.fields.severity')}>
          {t(`findings.severity.${f.severity}`)}{' '}
          <span className="text-slate-500">
            ({t(`findings.severitySource.${f.severity_source}`)})
          </span>
        </Row>
        <Row label={t('findings.fields.versions')}>
          {t('findings.openIn', { open: f.open_count, count: f.occurrence_count })}
        </Row>
        <Row label={t('findings.fields.firstSeen')}>{date(f.first_seen_at)}</Row>
        <Row label={t('findings.fields.lastSeen')}>{date(f.last_seen_at)}</Row>
        <Row label={t('findings.fields.due')}>
          <SLASummary sla={f.sla} date={date} />
        </Row>
      </dl>

      <ManualFindingPanel finding={f} />
      <FindingRiskPanel finding={f} />
      <FindingIntelPanel finding={f} />
      <TriagePanel finding={f} />
      <FindingJiraPanel finding={f} />

      <Tabs
        label={t('findings.tabs.label')}
        tabs={[
          { id: 'details', label: t('findings.tabs.details'), content: <Details finding={f} /> },
          {
            id: 'sources',
            label: t('findings.tabs.sources', { count: f.sources.length }),
            content: <Sources finding={f} date={date} />,
          },
          {
            id: 'versions',
            label: t('findings.tabs.versions', { count: f.occurrences.length }),
            content: <Versions finding={f} date={date} />,
          },
          {
            id: 'scans',
            label: t('findings.tabs.scans', { count: f.scans.length }),
            content: <Scans finding={f} date={date} />,
          },
          { id: 'activity', label: t('findings.tabs.activity'), content: <Activity finding={f} /> },
        ]}
      />
    </div>
  );
}
