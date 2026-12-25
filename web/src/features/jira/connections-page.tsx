import { useQuery } from '@tanstack/react-query';
import { type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { CheckboxField, SelectField, TextField } from '@/components/fields';
import { PageHeader } from '@/components/page-header';
import {
  primaryButtonClass,
  secondaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import { useDateFormat } from '@/features/findings/date-format';
import {
  type JiraConnection,
  type JiraConnectionInput,
  type JiraKind,
  jiraConnectionsQuery,
  useCreateJiraConnection,
  useDeleteJiraConnection,
  useTestJiraConnection,
  useUpdateJiraConnection,
} from '@/features/jira/api';
import { useJiraErrorMessage } from '@/features/jira/errors';

const kinds: readonly JiraKind[] = ['cloud', 'data_center'];

/**
 * The connection form. On a change, the token field stays empty to keep the stored
 * token; the server asks for it again when the address, kind or account changes
 * (409 token_required), so that a token only ever goes where it was entered for.
 */
function ConnectionForm({
  connection,
  onDone,
}: {
  connection?: JiraConnection | undefined;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const message = useJiraErrorMessage();
  const create = useCreateJiraConnection();
  const update = useUpdateJiraConnection(connection?.id ?? 0);
  const mutation = connection ? update : create;
  const [name, setName] = useState(connection?.name ?? '');
  const [baseUrl, setBaseUrl] = useState(connection?.base_url ?? '');
  const [kind, setKind] = useState<JiraKind>(connection?.kind ?? 'cloud');
  const [email, setEmail] = useState(connection?.account_email ?? '');
  const [token, setToken] = useState('');
  const [descriptions, setDescriptions] = useState(connection?.include_descriptions ?? false);
  const [enabled, setEnabled] = useState(connection?.enabled ?? true);

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const body: JiraConnectionInput = {
      name,
      base_url: baseUrl.trim(),
      kind,
      enabled,
      include_descriptions: descriptions,
      ...(kind === 'cloud' ? { account_email: email.trim() } : {}),
      ...(token ? { token } : {}),
    };
    mutation.mutate(body, {
      onSuccess: () => {
        setToken('');
        onDone();
      },
    });
  }

  return (
    <form onSubmit={submit} className={`${sectionClass} max-w-xl`} noValidate>
      <h2 className="text-lg font-medium">
        {connection
          ? t('jira.connections.edit', { name: connection.name })
          : t('jira.connections.new')}
      </h2>
      {mutation.isError && <ErrorAlert>{message(mutation.error)}</ErrorAlert>}
      <TextField
        label={t('jira.fields.name')}
        value={name}
        onChange={setName}
        required
        maxLength={100}
      />
      <SelectField
        label={t('jira.fields.kind')}
        value={kind}
        options={kinds}
        optionLabel={(k) => t(`jira.kind.${k}`)}
        onChange={setKind}
      />
      <TextField
        label={t('jira.fields.baseUrl')}
        value={baseUrl}
        onChange={setBaseUrl}
        hint={t('jira.connections.baseUrlHint')}
        required
        maxLength={500}
        placeholder={
          kind === 'cloud' ? 'https://example.atlassian.net' : 'https://jira.example.com'
        }
        mono
      />
      {kind === 'cloud' && (
        <TextField
          label={t('jira.fields.accountEmail')}
          value={email}
          onChange={setEmail}
          type="email"
          required
          maxLength={254}
          mono
        />
      )}
      <TextField
        label={t('jira.fields.token')}
        value={token}
        onChange={setToken}
        type="password"
        autoComplete="new-password"
        hint={
          connection
            ? t('jira.connections.tokenKeepHint')
            : kind === 'cloud'
              ? t('jira.connections.tokenCloudHint')
              : t('jira.connections.tokenDataCenterHint')
        }
        required={!connection}
        maxLength={1024}
        mono
      />
      <CheckboxField
        label={t('jira.fields.includeDescriptions')}
        checked={descriptions}
        onChange={setDescriptions}
        hint={t('jira.connections.includeDescriptionsHint')}
      />
      <CheckboxField
        label={t('jira.fields.enabled')}
        checked={enabled}
        onChange={setEnabled}
        hint={t('jira.connections.enabledHint')}
      />
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={
            mutation.isPending ||
            name.trim() === '' ||
            baseUrl.trim() === '' ||
            (!connection && !token)
          }
          className={primaryButtonClass}
        >
          {mutation.isPending ? t('common.saving') : t('common.save')}
        </button>
        <button type="button" onClick={onDone} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function ConnectionRow({ connection, onEdit }: { connection: JiraConnection; onEdit: () => void }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const message = useJiraErrorMessage();
  const test = useTestJiraConnection();
  const remove = useDeleteJiraConnection();
  const c = connection;
  const failed = test.isError ? test.error : remove.isError ? remove.error : null;
  return (
    <tr>
      <td className={tdClass}>
        <div className="font-medium">{c.name}</div>
        <div className="font-mono text-xs break-all text-slate-500 dark:text-slate-400">
          {c.base_url}
        </div>
      </td>
      <td className={tdClass}>{t(`jira.kind.${c.kind}`)}</td>
      <td className={tdClass}>
        {c.enabled ? t('jira.connections.enabled') : t('jira.connections.disabled')}
      </td>
      <td className={`${tdClass} text-sm`}>
        {c.last_error ? (
          <span className="text-red-700 dark:text-red-300">
            {t('jira.connections.lastError', { error: c.last_error })} {date(c.last_error_at)}
          </span>
        ) : c.account_name ? (
          <span>
            {t('jira.connections.account', { name: c.account_name })}
            {c.last_sync_at && (
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                {t('jira.connections.lastSync')} {date(c.last_sync_at)}
              </span>
            )}
          </span>
        ) : (
          <span className="text-slate-500 dark:text-slate-400">
            {t('jira.connections.untested')}
          </span>
        )}
        {test.isSuccess && !test.data.last_error && (
          <p role="status" className="text-xs text-green-700 dark:text-green-300">
            {t('jira.connections.testOk', { name: test.data.account_name })}
          </p>
        )}
        {failed !== null && <ErrorAlert>{message(failed)}</ErrorAlert>}
      </td>
      <td className={tdClass}>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={test.isPending}
            onClick={() => {
              test.mutate(c.id);
            }}
            className={secondaryButtonClass}
          >
            {test.isPending ? t('jira.connections.testing') : t('jira.connections.test')}
          </button>
          <button
            type="button"
            onClick={onEdit}
            className={secondaryButtonClass}
            aria-label={t('jira.connections.edit', { name: c.name })}
          >
            {t('common.edit')}
          </button>
          <ConfirmButton
            label={t('common.delete')}
            disabled={remove.isPending}
            question={t('jira.connections.confirmDelete', { name: c.name })}
            onConfirm={() => {
              remove.mutate(c.id);
            }}
          />
        </div>
      </td>
    </tr>
  );
}

/**
 * The Jira connections of the instance, for the Instance Admin
 * (integration.manage). Tokens are write-only: the page never sees one again.
 */
export function JiraConnectionsPage() {
  const { t } = useTranslation();
  const connections = useQuery(jiraConnectionsQuery);
  // 0: none, -1: a new connection, else the connection being changed.
  const [editing, setEditing] = useState(0);
  const done = () => {
    setEditing(0);
  };
  const current = connections.data?.find((c) => c.id === editing);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('jira.connections.title')}
        actions={
          editing === 0 && (
            <button
              type="button"
              onClick={() => {
                setEditing(-1);
              }}
              className={primaryButtonClass}
            >
              {t('jira.connections.new')}
            </button>
          )
        }
      >
        <p className="max-w-prose text-slate-600 dark:text-slate-400">
          {t('jira.connections.intro')}
        </p>
      </PageHeader>
      <Notice>{t('jira.connections.networkNotice')}</Notice>
      {editing === -1 && <ConnectionForm onDone={done} />}
      {current && <ConnectionForm key={current.id} connection={current} onDone={done} />}
      {connections.isPending ? (
        <Loading />
      ) : connections.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : connections.data.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('jira.connections.empty')}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('jira.fields.name')}</th>
              <th className={thClass}>{t('jira.fields.kind')}</th>
              <th className={thClass}>{t('jira.fields.state')}</th>
              <th className={thClass}>{t('jira.fields.health')}</th>
              <th className={thClass}>{t('catalog.fields.actions')}</th>
            </tr>
          </thead>
          <tbody>
            {connections.data.map((c) => (
              <ConnectionRow
                key={c.id}
                connection={c}
                onEdit={() => {
                  setEditing(c.id);
                }}
              />
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
