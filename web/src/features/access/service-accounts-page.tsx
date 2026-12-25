import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { SelectField, TextField } from '@/components/fields';
import { Badge, ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { PageHeader } from '@/components/page-header';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import {
  type ServiceAccount,
  type ServiceAccountFilter,
  serviceAccountsQuery,
  useCreateServiceAccount,
} from '@/features/access/api';
import { FormShell, usernamePattern } from '@/features/access/user-forms';
import { usePermissions } from '@/features/auth/permissions';
import { teamOptionsQuery } from '@/features/catalog/api';
import { useDebouncedValue } from '@/lib/use-debounced-value';

/** The owner of a service account: its team, or the instance. */
export function OwnerLabel({ account }: { account: ServiceAccount }) {
  const { t } = useTranslation();
  if (!account.team) {
    return <>{t('access.serviceAccounts.instanceLevel')}</>;
  }
  return (
    <Link to="/teams/$teamId" params={{ teamId: String(account.team.id) }} className={linkClass}>
      {account.team.name}
    </Link>
  );
}

/**
 * Teams the caller can create service accounts for, plus 0 for an instance-level
 * service account if the caller manages them everywhere.
 */
function useOwnerOptions() {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const teams = useQuery(teamOptionsQuery);
  const options = (teams.data ?? [])
    .filter((tm) => can('service_account.manage', { teamId: tm.id }))
    .map((tm) => ({ id: tm.id, label: tm.name }));
  if (can('service_account.manage')) {
    options.unshift({ id: 0, label: t('access.serviceAccounts.instanceLevel') });
  }
  return { options, isPending: teams.isPending };
}

interface CreateServiceAccountFormProps {
  /** Preselected owning team. */
  teamId: number;
  onDone: (account: ServiceAccount) => void;
  onCancel: () => void;
}

/** Creates a service account of a team or of the instance. */
function CreateServiceAccountForm({ teamId, onDone, onCancel }: CreateServiceAccountFormProps) {
  const { t } = useTranslation();
  const owners = useOwnerOptions();
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [owner, setOwner] = useState(teamId);
  const create = useCreateServiceAccount();

  if (owners.isPending) {
    return <Loading />;
  }
  const chosen = owners.options.find((o) => o.id === owner) ?? owners.options[0];
  if (!chosen) {
    return <ErrorAlert>{t('access.serviceAccounts.noTeams')}</ErrorAlert>;
  }

  return (
    <FormShell
      submitLabel={t('common.create')}
      pendingLabel={t('common.creating')}
      onSubmit={() => {
        create.mutate(
          {
            username: username.trim(),
            display_name: displayName.trim(),
            ...(chosen.id ? { team_id: chosen.id } : {}),
          },
          { onSuccess: onDone },
        );
      }}
      onCancel={onCancel}
      pending={create.isPending}
      error={create.error}
      canSubmit={username.trim() !== '' && displayName.trim() !== ''}
    >
      <SelectField
        label={t('access.fields.owner')}
        value={chosen.id}
        options={owners.options.map((o) => o.id)}
        optionLabel={(id) => owners.options.find((o) => o.id === id)?.label ?? ''}
        hint={t('access.serviceAccounts.ownerHint')}
        onChange={setOwner}
      />
      <TextField
        label={t('access.fields.username')}
        value={username}
        onChange={setUsername}
        hint={t('access.hints.username')}
        required
        maxLength={64}
        pattern={usernamePattern}
        autoComplete="off"
        mono
      />
      <TextField
        label={t('access.fields.displayName')}
        value={displayName}
        onChange={setDisplayName}
        hint={t('access.serviceAccounts.displayNameHint')}
        required
        maxLength={128}
        autoComplete="off"
      />
    </FormShell>
  );
}

function ServiceAccountFilterControls({
  value,
  onChange,
}: {
  value: ServiceAccountFilter;
  onChange: (value: ServiceAccountFilter) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const teams = useQuery(teamOptionsQuery);
  return (
    <div className="flex flex-wrap items-center gap-4">
      <label htmlFor={`${id}-q`} className="sr-only">
        {t('common.search')}
      </label>
      <input
        id={`${id}-q`}
        type="search"
        value={value.q}
        maxLength={128}
        placeholder={t('access.serviceAccounts.searchPlaceholder')}
        onChange={(event) => {
          onChange({ ...value, q: event.target.value });
        }}
        className={`${inputClass} max-w-xs`}
      />
      <label htmlFor={`${id}-team`} className="sr-only">
        {t('access.fields.team')}
      </label>
      <select
        id={`${id}-team`}
        value={String(value.teamId)}
        onChange={(event) => {
          onChange({ ...value, teamId: Number(event.target.value) });
        }}
        className={`${inputClass} max-w-xs`}
      >
        <option value="0">{t('access.serviceAccounts.allTeams')}</option>
        {(teams.data ?? []).map((tm) => (
          <option key={tm.id} value={String(tm.id)}>
            {tm.name}
          </option>
        ))}
      </select>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={value.includeDisabled}
          onChange={(event) => {
            onChange({ ...value, includeDisabled: event.target.checked });
          }}
        />
        {t('access.users.includeDisabled')}
      </label>
    </div>
  );
}

function ServiceAccountList({
  filter,
  onFilterChange,
}: {
  filter: ServiceAccountFilter;
  onFilterChange: (value: ServiceAccountFilter) => void;
}) {
  const { t } = useTranslation();
  const accounts = useInfiniteQuery(serviceAccountsQuery(useDebouncedValue(filter)));
  const rows = accounts.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <div className="space-y-4">
      <ServiceAccountFilterControls value={filter} onChange={onFilterChange} />
      {accounts.isPending ? (
        <Loading />
      ) : accounts.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : rows.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">
          {t('access.serviceAccounts.empty')}
        </p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('access.fields.displayName')}</th>
              <th className={thClass}>{t('access.fields.username')}</th>
              <th className={thClass}>{t('access.fields.owner')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((sa) => (
              <tr key={sa.id}>
                <td className={tdClass}>
                  <Link
                    to="/service-accounts/$serviceAccountId"
                    params={{ serviceAccountId: String(sa.id) }}
                    className={linkClass}
                  >
                    {sa.display_name}
                  </Link>{' '}
                  {sa.disabled && <Badge>{t('access.users.disabled')}</Badge>}
                </td>
                <td className={`${tdClass} font-mono`}>{sa.username}</td>
                <td className={tdClass}>
                  <OwnerLabel account={sa} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={accounts.hasNextPage}
        isFetching={accounts.isFetchingNextPage}
        onLoadMore={() => void accounts.fetchNextPage()}
      />
    </div>
  );
}

/** Service accounts the caller manages; teamId (from ?team=) preselects a team. */
export function ServiceAccountsPage({ teamId }: { teamId: number }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [creating, setCreating] = useState(false);
  const [filter, setFilter] = useState<ServiceAccountFilter>({
    q: '',
    teamId,
    includeDisabled: false,
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('access.serviceAccounts.title')}
        actions={
          !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('access.serviceAccounts.new')}
            </button>
          )
        }
      >
        <p className="max-w-prose text-slate-600 dark:text-slate-400">
          {t('access.serviceAccounts.intro')}
        </p>
      </PageHeader>

      {creating && (
        <section aria-labelledby="new-service-account" className={sectionClass}>
          <h2 id="new-service-account" className="text-lg font-medium">
            {t('access.serviceAccounts.new')}
          </h2>
          <CreateServiceAccountForm
            teamId={filter.teamId}
            onDone={(account) =>
              void navigate({
                to: '/service-accounts/$serviceAccountId',
                params: { serviceAccountId: String(account.id) },
              })
            }
            onCancel={() => {
              setCreating(false);
            }}
          />
        </section>
      )}

      <ServiceAccountList filter={filter} onFilterChange={setFilter} />
    </div>
  );
}
