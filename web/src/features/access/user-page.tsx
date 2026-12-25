import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import { linkClass, secondaryButtonClass, sectionClass } from '@/components/styles';
import { userQuery, useResetMFA, useUpdateUser } from '@/features/access/api';
import { ConfirmButton } from '@/components/confirm-button';
import { useAccessErrorMessage } from '@/features/access/errors';
import { IdentitySection } from '@/features/access/identity-section';
import { AssignmentList, GrantRoleForm } from '@/features/access/role-assignments';
import { EditUserForm, ResetPasswordForm } from '@/features/access/user-forms';
import { UserBadges } from '@/features/access/users-page';
import { usePermissions } from '@/features/auth/permissions';
import { useSession } from '@/features/auth/session';
import { LoadFailed } from '@/features/catalog/load-failed';

export function UserPage({ userId }: { userId: number }) {
  const { t, i18n } = useTranslation();
  const { data: me } = useSession();
  const { can, canSomewhere } = usePermissions();
  const message = useAccessErrorMessage();
  const user = useQuery(userQuery(userId));
  const update = useUpdateUser(userId);
  const resetMFA = useResetMFA(userId);
  const [editing, setEditing] = useState(false);

  if (user.isPending) {
    return <Loading />;
  }
  if (user.isError) {
    return <LoadFailed error={user.error} />;
  }
  const data = user.data;
  const self = me?.id === data.id;
  const canManage = canSomewhere('user.manage');
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });

  return (
    <div className="space-y-6">
      <PageHeader
        title={data.display_name}
        breadcrumbs={[
          <Link key="users" to="/users" className={linkClass}>
            {t('nav.users')}
          </Link>,
        ]}
        badges={<UserBadges user={data} />}
        actions={
          canManage && (
            <>
              {/* The profile of a linked user comes from the identity provider. */}
              {!editing && !data.admin?.identity && (
                <button
                  type="button"
                  disabled={update.isPending}
                  onClick={() => {
                    setEditing(true);
                  }}
                  className={secondaryButtonClass}
                >
                  {t('common.edit')}
                </button>
              )}
              {/* Administrators cannot disable themselves (409 self). */}
              {!self && (
                <button
                  type="button"
                  disabled={update.isPending}
                  onClick={() => {
                    update.mutate({ disabled: !data.disabled });
                  }}
                  className={secondaryButtonClass}
                >
                  {data.disabled ? t('access.users.enable') : t('access.users.disable')}
                </button>
              )}
            </>
          )
        }
      />
      {update.isError && <ErrorAlert>{message(update.error)}</ErrorAlert>}
      {data.disabled && <Notice>{t('access.users.disabledNotice')}</Notice>}

      {editing ? (
        <section className={sectionClass}>
          <EditUserForm
            user={data}
            onDone={() => {
              setEditing(false);
            }}
            onCancel={() => {
              setEditing(false);
            }}
          />
        </section>
      ) : (
        <dl className="grid max-w-2xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
          <dt className="text-slate-500">{t('access.fields.username')}</dt>
          <dd className="font-mono">{data.username}</dd>
          {data.email && (
            <>
              <dt className="text-slate-500">{t('access.fields.email')}</dt>
              <dd>{data.email}</dd>
            </>
          )}
          {data.admin && (
            <>
              <dt className="text-slate-500">{t('access.fields.lastLogin')}</dt>
              <dd>
                {data.admin.last_login_at
                  ? date.format(new Date(data.admin.last_login_at))
                  : t('access.users.never')}
              </dd>
              <dt className="text-slate-500">{t('access.fields.mfa')}</dt>
              <dd>
                {data.admin.mfa_enrolled ? t('access.users.mfaOn') : t('access.users.mfaOff')}
              </dd>
              {data.admin.locked_until && (
                <>
                  <dt className="text-slate-500">{t('access.fields.lockedUntil')}</dt>
                  <dd>{date.format(new Date(data.admin.locked_until))}</dd>
                </>
              )}
              <dt className="text-slate-500">{t('access.fields.createdAt')}</dt>
              <dd>{date.format(new Date(data.admin.created_at))}</dd>
            </>
          )}
        </dl>
      )}

      {can('audit.view') && (
        <p className="text-sm">
          <Link to="/audit" search={{ actor: data.id }} className={linkClass}>
            {t('audit.actorLink')}
          </Link>
        </p>
      )}

      <section aria-labelledby="user-roles" className="space-y-4">
        <h2 id="user-roles" className="text-lg font-medium">
          {t('access.assignments.title')}
        </h2>
        <AssignmentList
          filter={{ userId }}
          showScope
          emptyText={t('access.assignments.emptyUser')}
        />
        <GrantRoleForm userId={userId} />
      </section>

      {canManage && data.admin && <IdentitySection user={data} self={self} />}

      {/* Your own password is changed on the account page, with the current one. */}
      {canManage && !self && data.admin?.identity && (
        <section aria-labelledby="reset-password" className="space-y-1">
          <h2 id="reset-password" className="text-lg font-medium">
            {t('access.password.title')}
          </h2>
          <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
            {t('access.password.sso')}
          </p>
        </section>
      )}
      {canManage && !self && !data.admin?.identity && (
        <section aria-labelledby="reset-password" className="space-y-4">
          <div className="space-y-1">
            <h2 id="reset-password" className="text-lg font-medium">
              {t('access.password.title')}
            </h2>
            <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
              {t('access.password.intro')}
            </p>
          </div>
          <ResetPasswordForm user={data} />
        </section>
      )}

      {canManage && !self && data.admin?.mfa_enrolled && (
        <section aria-labelledby="reset-mfa" className="space-y-4">
          <div className="space-y-1">
            <h2 id="reset-mfa" className="text-lg font-medium">
              {t('access.mfa.title')}
            </h2>
            <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
              {t('access.mfa.intro')}
            </p>
          </div>
          {resetMFA.isError && <ErrorAlert>{message(resetMFA.error)}</ErrorAlert>}
          <ConfirmButton
            label={t('access.mfa.reset')}
            question={t('access.mfa.confirm')}
            confirmLabel={t('access.mfa.confirmYes')}
            disabled={resetMFA.isPending}
            onConfirm={() => {
              resetMFA.mutate();
            }}
          />
        </section>
      )}
      {resetMFA.isSuccess && (
        <p
          role="status"
          className="rounded-md bg-green-50 p-3 text-sm text-green-800 dark:bg-green-950 dark:text-green-200"
        >
          {t('access.mfa.success')}
        </p>
      )}
    </div>
  );
}
