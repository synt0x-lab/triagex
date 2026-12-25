import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { MarkdownText } from '@/components/markdown';
import { PageHeader } from '@/components/page-header';
import {
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import { Tabs } from '@/components/tabs';
import {
  type Assessment,
  assessmentFindingsQuery,
  assessmentLimits,
  assessmentQuery,
  draftsQuery,
  useDeleteAssessment,
  usePublishDrafts,
  useUpdateAssessment,
} from '@/features/assessments/api';
import { AssessmentForm } from '@/features/assessments/assessment-form';
import { AssessmentStatusBadge } from '@/features/assessments/assessments-page';
import { OwnerFiles } from '@/features/assessments/files';
import { LoadFailed } from '@/features/catalog/load-failed';
import { SeverityBadge, UserName } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';
import { useManualErrorMessage } from '@/features/manual/errors';
import { useDayFormat } from '@/features/manual/format';

/** The drafts the caller writes, with publishing for managers. */
function Drafts({ assessment }: { assessment: Assessment }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const drafts = useQuery(draftsQuery(assessment.id));
  const publish = usePublishDrafts(assessment.id);
  const message = useManualErrorMessage();
  const [selected, setSelected] = useState<number[]>([]);
  const completed = assessment.status === 'completed';

  if (drafts.isPending) {
    return <Loading />;
  }
  if (drafts.isError) {
    return <LoadFailed error={drafts.error} />;
  }
  const open = drafts.data.filter((d) => !d.finding_id);
  const publishable = open.filter((d) => assessment.access.manage_in.includes(d.product_id));

  return (
    <div className="space-y-4">
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('assessments.drafts.intro')}
      </p>
      <div className="flex flex-wrap gap-2">
        {!completed && (
          <Link
            to="/assessments/$assessmentId/drafts/new"
            params={{ assessmentId: String(assessment.id) }}
            className={secondaryButtonClass}
          >
            {t('assessments.drafts.new')}
          </Link>
        )}
        {publishable.length > 0 && (
          <button
            type="button"
            className={primaryButtonClass}
            disabled={selected.length === 0 || publish.isPending}
            onClick={() => {
              publish.mutate(selected, {
                onSuccess: () => {
                  setSelected([]);
                },
              });
            }}
          >
            {t('assessments.drafts.publish', { count: selected.length })}
          </button>
        )}
      </div>
      {completed && <Notice>{t('assessments.drafts.completed')}</Notice>}
      {publish.isError && <ErrorAlert>{message(publish.error)}</ErrorAlert>}
      {publish.isSuccess && (
        <Notice>
          {t('assessments.drafts.published', { count: publish.data.published.length })}
        </Notice>
      )}
      {drafts.data.length === 0 ? (
        <p className="text-sm text-slate-500">{t('assessments.drafts.none')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>
                  <span className="sr-only">{t('assessments.drafts.select')}</span>
                </th>
                <th className={thClass}>{t('manual.fields.title')}</th>
                <th className={thClass}>{t('findings.fields.severity')}</th>
                <th className={thClass}>{t('findings.fields.asset')}</th>
                <th className={thClass}>{t('assessments.drafts.author')}</th>
                <th className={thClass}>{t('assessments.drafts.updated')}</th>
                <th className={thClass}>{t('attachments.title')}</th>
              </tr>
            </thead>
            <tbody>
              {drafts.data.map((d) => (
                <tr key={d.id}>
                  <td className={tdClass}>
                    {publishable.some((p) => p.id === d.id) && (
                      <input
                        type="checkbox"
                        aria-label={t('assessments.drafts.selectOne', { title: d.title })}
                        checked={selected.includes(d.id)}
                        disabled={
                          !selected.includes(d.id) && selected.length >= assessmentLimits.publish
                        }
                        onChange={(event) => {
                          setSelected(
                            event.target.checked
                              ? [...selected, d.id]
                              : selected.filter((id) => id !== d.id),
                          );
                        }}
                      />
                    )}
                  </td>
                  <td className={tdClass}>
                    <Link
                      to="/drafts/$draftId"
                      params={{ draftId: String(d.id) }}
                      className={linkClass}
                    >
                      {d.title}
                    </Link>
                    {d.finding_id && (
                      <>
                        {' · '}
                        <Link
                          to="/findings/$findingId"
                          params={{ findingId: String(d.finding_id) }}
                          className={linkClass}
                        >
                          {t('assessments.drafts.publishedFinding')}
                        </Link>
                      </>
                    )}
                  </td>
                  <td className={tdClass}>
                    <SeverityBadge severity={d.severity} />
                    {d.cvss_score !== undefined && (
                      <span className="ml-1 text-xs text-slate-500">{d.cvss_score.toFixed(1)}</span>
                    )}
                  </td>
                  <td className={`${tdClass} break-all`}>{d.asset_name}</td>
                  <td className={tdClass}>
                    <UserName user={d.created_by} />
                  </td>
                  <td className={`${tdClass} whitespace-nowrap`}>{date(d.updated_at)}</td>
                  <td className={tdClass}>{d.files}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** The findings published from the assessment that the caller sees. */
function Findings({ assessmentId }: { assessmentId: number }) {
  const { t } = useTranslation();
  const day = useDayFormat();
  const findings = useQuery(assessmentFindingsQuery(assessmentId));
  if (findings.isPending) {
    return <Loading />;
  }
  if (findings.isError) {
    return <LoadFailed error={findings.error} />;
  }
  if (findings.data.length === 0) {
    return <p className="text-sm text-slate-500">{t('assessments.findings.none')}</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className={tableClass}>
        <thead>
          <tr>
            <th className={thClass}>{t('manual.fields.title')}</th>
            <th className={thClass}>{t('findings.fields.severity')}</th>
            <th className={thClass}>{t('findings.fields.status')}</th>
            <th className={thClass}>{t('manual.fields.discoveredOn')}</th>
          </tr>
        </thead>
        <tbody>
          {findings.data.map((f) => (
            <tr key={f.id}>
              <td className={tdClass}>
                <Link
                  to="/findings/$findingId"
                  params={{ findingId: String(f.id) }}
                  className={linkClass}
                >
                  {f.title}
                </Link>
              </td>
              <td className={tdClass}>
                <SeverityBadge severity={f.effective_severity} />
              </td>
              <td className={tdClass}>
                {f.open_count > 0
                  ? t('assessments.findings.open', { count: f.open_count })
                  : t('assessments.findings.mitigated')}
              </td>
              <td className={`${tdClass} whitespace-nowrap`}>{day(f.discovered_on)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** What an assessment covers: dates, products and assets, testers, scope and rules. */
function Overview({ assessment: a }: { assessment: Assessment }) {
  const { t } = useTranslation();
  const day = useDayFormat();
  return (
    <div className="space-y-4">
      <dl className="grid max-w-3xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
        <dt className="text-slate-500">{t('assessments.fields.type')}</dt>
        <dd>{t(`assessments.type.${a.type}`)}</dd>
        <dt className="text-slate-500">{t('assessments.fields.period')}</dt>
        <dd>
          {day(a.starts_on)} – {day(a.ends_on)}
        </dd>
        <dt className="text-slate-500">{t('assessments.fields.products')}</dt>
        <dd>
          <ul>
            {a.products.map((p) => {
              const assets = a.assets.filter((x) => x.product_id === p.id);
              return (
                <li key={p.id}>
                  <Link
                    to="/products/$productId"
                    params={{ productId: String(p.id) }}
                    className={linkClass}
                  >
                    {p.name}
                  </Link>
                  {assets.length > 0 ? (
                    <span className="text-slate-600 dark:text-slate-400">
                      {': '}
                      {assets.map((x) => x.name).join(', ')}
                    </span>
                  ) : (
                    <span className="text-slate-500"> ({t('assessments.wholeProduct')})</span>
                  )}
                </li>
              );
            })}
          </ul>
        </dd>
        <dt className="text-slate-500">{t('assessments.fields.testers')}</dt>
        <dd>
          {a.testers.length === 0
            ? '–'
            : a.testers.map((tt, i) => (
                // Testers have no ID of their own; the order is stable.
                <span key={i}>
                  {i > 0 && ', '}
                  {tt.user ? <UserName user={tt.user} /> : tt.name}
                </span>
              ))}
        </dd>
        <dt className="text-slate-500">{t('assessments.drafts.author')}</dt>
        <dd>
          <UserName user={a.created_by} />
        </dd>
      </dl>
      {a.scope && (
        <section className="space-y-1">
          <h3 className="font-medium">{t('assessments.fields.scope')}</h3>
          <MarkdownText text={a.scope} />
        </section>
      )}
      {a.rules && (
        <section className="space-y-1">
          <h3 className="font-medium">{t('assessments.fields.rules')}</h3>
          <MarkdownText text={a.rules} />
        </section>
      )}
    </div>
  );
}

/** An assessment: its overview, drafts, published findings and files. */
export function AssessmentPage({ assessmentId }: { assessmentId: number }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const assessment = useQuery(assessmentQuery(assessmentId));
  const update = useUpdateAssessment(assessmentId);
  const remove = useDeleteAssessment(assessmentId);
  const message = useManualErrorMessage();
  const [editing, setEditing] = useState(false);

  if (assessment.isPending) {
    return <Loading />;
  }
  if (assessment.isError) {
    return <LoadFailed error={assessment.error} />;
  }
  const a = assessment.data;
  const writes = a.access.write_in.length > 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title={a.name}
        breadcrumbs={[
          <Link key="list" to="/assessments" className={linkClass}>
            {t('nav.assessments')}
          </Link>,
        ]}
        badges={<AssessmentStatusBadge status={a.status} />}
        actions={
          a.access.manage &&
          !editing && (
            <>
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() => {
                  setEditing(true);
                }}
              >
                {t('common.edit')}
              </button>
              {a.published === 0 && (
                <ConfirmButton
                  label={t('common.delete')}
                  disabled={remove.isPending}
                  onConfirm={() => {
                    remove.mutate(undefined, {
                      onSuccess: () => void navigate({ to: '/assessments' }),
                    });
                  }}
                />
              )}
            </>
          )
        }
      />
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
      {editing ? (
        <section className={sectionClass}>
          <AssessmentForm
            initial={a}
            submitLabel={t('common.save')}
            pending={update.isPending}
            error={update.isError ? message(update.error) : null}
            onSubmit={(input) => {
              update.mutate(
                { ...input, revision: a.revision },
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
        </section>
      ) : (
        <Overview assessment={a} />
      )}
      <Tabs
        label={t('assessments.tabs.label')}
        tabs={[
          ...(writes
            ? [
                {
                  id: 'drafts',
                  label: t('assessments.tabs.drafts'),
                  content: <Drafts assessment={a} />,
                },
              ]
            : []),
          {
            id: 'findings',
            label: t('assessments.tabs.findings', { count: a.published }),
            content: <Findings assessmentId={a.id} />,
          },
          {
            id: 'files',
            label: t('assessments.tabs.files'),
            content: (
              <OwnerFiles
                owner={{ type: 'assessment', id: a.id }}
                canUpload={a.access.manage}
                canDelete={a.access.manage}
              />
            ),
          },
        ]}
      />
    </div>
  );
}
