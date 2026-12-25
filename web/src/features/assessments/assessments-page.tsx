import { useInfiniteQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { SelectField } from '@/components/fields';
import { Badge, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import { linkClass, primaryButtonClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type AssessmentStatus,
  assessmentStatuses,
  assessmentsQuery,
  useCreateAssessment,
} from '@/features/assessments/api';
import { AssessmentForm } from '@/features/assessments/assessment-form';
import { usePermissions } from '@/features/auth/permissions';
import { LoadFailed } from '@/features/catalog/load-failed';
import { useManualErrorMessage } from '@/features/manual/errors';
import { useDayFormat } from '@/features/manual/format';

/** The status of an assessment as a badge. */
export function AssessmentStatusBadge({ status }: { status: AssessmentStatus }) {
  const { t } = useTranslation();
  return <Badge>{t(`assessments.status.${status}`)}</Badge>;
}

/** Penetration tests, code reviews and other assessments. */
export function AssessmentsPage() {
  const { t } = useTranslation();
  const day = useDayFormat();
  const { canSomewhere } = usePermissions();
  const [status, setStatus] = useState<AssessmentStatus | ''>('');
  const list = useInfiniteQuery(assessmentsQuery({ status: status || undefined }));
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('assessments.title')}
        actions={
          canSomewhere('assessment.manage') && (
            <Link to="/assessments/new" className={primaryButtonClass}>
              {t('assessments.new')}
            </Link>
          )
        }
      >
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('assessments.intro')}
        </p>
      </PageHeader>
      <div className="max-w-xs">
        <SelectField<AssessmentStatus | ''>
          label={t('assessments.fields.status')}
          value={status}
          options={['', ...assessmentStatuses]}
          optionLabel={(s) => (s ? t(`assessments.status.${s}`) : t('assessments.allStatuses'))}
          onChange={setStatus}
        />
      </div>
      {list.isPending ? (
        <Loading />
      ) : list.isError ? (
        <LoadFailed error={list.error} />
      ) : items.length === 0 ? (
        <p className="text-sm text-slate-500">{t('assessments.none')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>{t('assessments.fields.name')}</th>
                <th className={thClass}>{t('assessments.fields.type')}</th>
                <th className={thClass}>{t('assessments.fields.status')}</th>
                <th className={thClass}>{t('assessments.fields.period')}</th>
                <th className={thClass}>{t('assessments.fields.drafts')}</th>
                <th className={thClass}>{t('assessments.fields.published')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.id}>
                  <td className={tdClass}>
                    <Link
                      to="/assessments/$assessmentId"
                      params={{ assessmentId: String(a.id) }}
                      className={linkClass}
                    >
                      {a.name}
                    </Link>
                  </td>
                  <td className={tdClass}>{t(`assessments.type.${a.type}`)}</td>
                  <td className={tdClass}>
                    <AssessmentStatusBadge status={a.status} />
                  </td>
                  <td className={`${tdClass} whitespace-nowrap`}>
                    {day(a.starts_on)} – {day(a.ends_on)}
                  </td>
                  <td className={tdClass}>{a.drafts}</td>
                  <td className={tdClass}>{a.published}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <LoadMore
        hasNextPage={list.hasNextPage}
        isFetching={list.isFetchingNextPage}
        onLoadMore={() => void list.fetchNextPage()}
      />
    </div>
  );
}

/** Creates an assessment and opens it. */
export function NewAssessmentPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const create = useCreateAssessment();
  const message = useManualErrorMessage();
  return (
    <div className="space-y-6">
      <PageHeader
        title={t('assessments.new')}
        breadcrumbs={[
          <Link key="list" to="/assessments" className={linkClass}>
            {t('nav.assessments')}
          </Link>,
        ]}
      />
      <AssessmentForm
        submitLabel={t('assessments.create')}
        pending={create.isPending}
        error={create.isError ? message(create.error) : null}
        onSubmit={(input) => {
          create.mutate(input, {
            onSuccess: (id) =>
              void navigate({
                to: '/assessments/$assessmentId',
                params: { assessmentId: String(id) },
              }),
          });
        }}
        onCancel={() => void navigate({ to: '/assessments' })}
      />
    </div>
  );
}
