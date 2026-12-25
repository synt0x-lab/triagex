import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { TextField } from '@/components/fields';
import { Badge, ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import { linkClass, secondaryButtonClass, sectionClass } from '@/components/styles';
import {
  type ServiceAccount,
  serviceAccountQuery,
  useDeleteServiceAccount,
  useUpdateServiceAccount,
} from '@/features/access/api';
import { useAccessErrorMessage } from '@/features/access/errors';
import { AssignmentList, GrantRoleForm } from '@/features/access/role-assignments';
import { OwnerLabel } from '@/features/access/service-accounts-page';
import { TokenSection } from '@/features/access/tokens';
import { FormShell } from '@/features/access/user-forms';
import { usePermissions } from '@/features/auth/permissions';
import { LoadFailed } from '@/features/catalog/load-failed';

function EditServiceAccountForm({
  account,
  onDone,
}: {
  account: ServiceAccount;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const [displayName, setDisplayName] = useState(account.display_name);
  const update = useUpdateServiceAccount(account.id);
  return (
    <FormShell
      submitLabel={t('common.save')}
      pendingLabel={t('common.saving')}
      onSubmit={() => {
        update.mutate({ display_name: displayName.trim() }, { onSuccess: onDone });
      }}
      onCancel={onDone}
      pending={update.isPending}
      error={update.error}
      canSubmit={displayName.trim() !== ''}
    >
      <TextField
        label={t('access.fields.displayName')}
        value={displayName}
        onChange={setDisplayName}
        required
        maxLength={128}
        autoComplete="off"
      />
    </FormShell>
  );
}

/**
 * A service account: its details, API tokens and roles. The server answers 404
 * to callers who do not manage it, so everything here is manageable.
 */
export function ServiceAccountPage({ serviceAccountId }: { serviceAccountId: number }) {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const { can } = usePermissions();
  const message = useAccessErrorMessage();
  const account = useQuery(serviceAccountQuery(serviceAccountId));
  const update = useUpdateServiceAccount(serviceAccountId);
  const remove = useDeleteServiceAccount(serviceAccountId);
  const [editing, setEditing] = useState(false);

  if (account.isPending) {
    return <Loading />;
  }
  if (account.isError) {
    return <LoadFailed error={account.error} />;
  }
  const data = account.data;
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
  const busy = update.isPending || remove.isPending;

  return (
    <div className="space-y-6">
      <PageHeader
        title={data.display_name}
        breadcrumbs={[
          <Link key="service-accounts" to="/service-accounts" className={linkClass}>
            {t('nav.serviceAccounts')}
          </Link>,
        ]}
        badges={
          <>
            <Badge>{t('access.serviceAccounts.badge')}</Badge>
            {data.disabled && <Badge>{t('access.users.disabled')}</Badge>}
          </>
        }
        actions={
          <>
            {!editing && (
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setEditing(true);
                }}
                className={secondaryButtonClass}
              >
                {t('common.edit')}
              </button>
            )}
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                update.mutate({ disabled: !data.disabled });
              }}
              className={secondaryButtonClass}
            >
              {data.disabled ? t('access.users.enable') : t('access.users.disable')}
            </button>
            <ConfirmButton
              label={t('common.delete')}
              question={t('access.serviceAccounts.confirmDelete')}
              disabled={busy}
              onConfirm={() => {
                remove.mutate(undefined, {
                  onSuccess: () => void navigate({ to: '/service-accounts' }),
                });
              }}
            />
          </>
        }
      />
      {update.isError && <ErrorAlert>{message(update.error)}</ErrorAlert>}
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
      {data.disabled && <Notice>{t('access.serviceAccounts.disabledNotice')}</Notice>}

      {editing ? (
        <section className={sectionClass}>
          <EditServiceAccountForm
            account={data}
            onDone={() => {
              setEditing(false);
            }}
          />
        </section>
      ) : (
        <dl className="grid max-w-2xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
          <dt className="text-slate-500">{t('access.fields.username')}</dt>
          <dd className="font-mono">{data.username}</dd>
          <dt className="text-slate-500">{t('access.fields.owner')}</dt>
          <dd>
            <OwnerLabel account={data} />
          </dd>
          <dt className="text-slate-500">{t('access.fields.createdAt')}</dt>
          <dd>{date.format(new Date(data.created_at))}</dd>
        </dl>
      )}

      {can('audit.view') && (
        <p className="text-sm">
          <Link to="/audit" search={{ actor: data.id }} className={linkClass}>
            {t('audit.actorLink')}
          </Link>
        </p>
      )}

      <TokenSection serviceAccountId={data.id} />

      <section aria-labelledby="service-account-roles" className="space-y-4">
        <div className="space-y-1">
          <h2 id="service-account-roles" className="text-lg font-medium">
            {t('access.assignments.title')}
          </h2>
          <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
            {data.team
              ? t('access.serviceAccounts.rolesTeamIntro')
              : t('access.serviceAccounts.rolesIntro')}
          </p>
        </div>
        <AssignmentList
          filter={{ userId: data.id }}
          showScope
          emptyText={t('access.serviceAccounts.noRoles')}
        />
        <GrantRoleForm serviceAccount={data} />
      </section>
    </div>
  );
}
