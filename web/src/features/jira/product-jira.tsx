import { useQuery } from '@tanstack/react-query';
import { type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { SelectField } from '@/components/fields';
import { primaryButtonClass, secondaryButtonClass, sectionClass } from '@/components/styles';
import {
  type JiraMapping,
  type ProductJira,
  jiraIssueTypesQuery,
  jiraProjectsQuery,
  productJiraQuery,
  useDeleteProductJira,
  usePutProductJira,
} from '@/features/jira/api';
import { useJiraErrorMessage } from '@/features/jira/errors';

/**
 * The form that maps a product to a Jira project. Projects, issue types and the
 * statuses of their workflows are asked from Jira while the user picks them; the
 * server checks the choice with Jira again when it is saved.
 */
function MappingForm({
  productId,
  data,
  onDone,
}: {
  productId: number;
  data: ProductJira;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const message = useJiraErrorMessage();
  const put = usePutProductJira(productId);
  const m = data.mapping;
  const connectionIds = data.connections.map((c) => c.id);
  const [connectionId, setConnectionId] = useState(
    m && connectionIds.includes(m.connection_id) ? m.connection_id : (connectionIds[0] ?? 0),
  );
  const [project, setProject] = useState(m?.project_key ?? '');
  const [issueType, setIssueType] = useState(m?.issue_type_id ?? '');
  const [doneStatus, setDoneStatus] = useState(m?.done_status ?? '');
  const projects = useQuery(jiraProjectsQuery(productId, connectionId));
  const types = useQuery(jiraIssueTypesQuery(productId, connectionId, project));

  const projectKeys = ['', ...(projects.data ?? []).map((p) => p.key)];
  const typeIds = ['', ...(types.data ?? []).map((it) => it.id)];
  const statuses = ['', ...((types.data ?? []).find((it) => it.id === issueType)?.statuses ?? [])];
  const lookupError = projects.isError ? projects.error : types.isError ? types.error : null;

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    put.mutate(
      {
        connection_id: connectionId,
        project_key: project,
        issue_type_id: issueType,
        ...(doneStatus ? { done_status: doneStatus } : {}),
      },
      { onSuccess: onDone },
    );
  }

  return (
    <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
      {put.isError && <ErrorAlert>{message(put.error)}</ErrorAlert>}
      {lookupError !== null && <ErrorAlert>{message(lookupError)}</ErrorAlert>}
      <SelectField
        label={t('jira.fields.connection')}
        value={connectionId}
        options={connectionIds}
        optionLabel={(id) => data.connections.find((c) => c.id === id)?.name ?? ''}
        onChange={(id) => {
          setConnectionId(id);
          setProject('');
          setIssueType('');
          setDoneStatus('');
        }}
      />
      {projects.isFetching ? (
        <Loading />
      ) : (
        <SelectField
          label={t('jira.fields.project')}
          value={project}
          options={projectKeys}
          optionLabel={(key) => {
            const p = projects.data?.find((x) => x.key === key);
            return p ? `${p.key} – ${p.name}` : t('jira.mapping.choose');
          }}
          onChange={(key) => {
            setProject(key);
            setIssueType('');
            setDoneStatus('');
          }}
        />
      )}
      {project !== '' &&
        (types.isFetching ? (
          <Loading />
        ) : (
          <>
            <SelectField
              label={t('jira.fields.issueType')}
              value={issueType}
              options={typeIds}
              optionLabel={(id) =>
                types.data?.find((it) => it.id === id)?.name ?? t('jira.mapping.choose')
              }
              onChange={(id) => {
                setIssueType(id);
                setDoneStatus('');
              }}
            />
            {issueType !== '' && (
              <SelectField
                label={t('jira.fields.doneStatus')}
                value={doneStatus}
                options={statuses}
                optionLabel={(s) => s || t('jira.mapping.commentOnly')}
                onChange={setDoneStatus}
                hint={t('jira.mapping.doneStatusHint')}
              />
            )}
          </>
        ))}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={put.isPending || connectionId === 0 || project === '' || issueType === ''}
          className={primaryButtonClass}
        >
          {put.isPending ? t('common.saving') : t('common.save')}
        </button>
        <button type="button" onClick={onDone} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function MappingSummary({ mapping }: { mapping: JiraMapping }) {
  const { t } = useTranslation();
  return (
    <dl className="grid max-w-xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
      <dt className="text-slate-500 dark:text-slate-400">{t('jira.fields.connection')}</dt>
      <dd>{mapping.connection_name}</dd>
      <dt className="text-slate-500 dark:text-slate-400">{t('jira.fields.project')}</dt>
      <dd>
        <span className="font-mono">{mapping.project_key}</span> {mapping.project_name}
      </dd>
      <dt className="text-slate-500 dark:text-slate-400">{t('jira.fields.issueType')}</dt>
      <dd>{mapping.issue_type_name}</dd>
      <dt className="text-slate-500 dark:text-slate-400">{t('jira.fields.doneStatus')}</dt>
      <dd>{mapping.done_status || t('jira.mapping.commentOnly')}</dd>
    </dl>
  );
}

/**
 * The Jira project of a product: shown to everyone who sees the product
 * once it is mapped, changed by those who manage it (catalog.manage). Hidden while
 * there is nothing to show or do.
 */
export function ProductJiraSection({
  productId,
  canManage,
  readOnly,
}: {
  productId: number;
  canManage: boolean;
  readOnly: boolean;
}) {
  const { t } = useTranslation();
  const message = useJiraErrorMessage();
  const jira = useQuery(productJiraQuery(productId));
  const remove = useDeleteProductJira(productId);
  const [editing, setEditing] = useState(false);
  if (!jira.isSuccess) {
    return null;
  }
  const data = jira.data;
  const manage = canManage && !readOnly && data.connections.length > 0;
  if (!data.mapping && !manage) {
    return null;
  }
  return (
    <section aria-labelledby="product-jira" className={sectionClass}>
      <div className="space-y-1">
        <h2 id="product-jira" className="text-lg font-medium">
          {t('jira.mapping.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('jira.mapping.intro')}
        </p>
      </div>
      {data.mapping && !data.mapping.connection_enabled && (
        <Notice>{t('jira.mapping.connectionDisabled')}</Notice>
      )}
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
      {editing ? (
        <MappingForm
          productId={productId}
          data={data}
          onDone={() => {
            setEditing(false);
          }}
        />
      ) : (
        <>
          {data.mapping ? (
            <MappingSummary mapping={data.mapping} />
          ) : (
            <p className="text-sm text-slate-600 dark:text-slate-400">{t('jira.mapping.none')}</p>
          )}
          {manage && (
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setEditing(true);
                }}
                className={secondaryButtonClass}
              >
                {data.mapping ? t('common.edit') : t('jira.mapping.map')}
              </button>
              {data.mapping && (
                <ConfirmButton
                  label={t('jira.mapping.remove')}
                  question={t('jira.mapping.confirmRemove')}
                  disabled={remove.isPending}
                  onConfirm={() => {
                    remove.mutate();
                  }}
                />
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
