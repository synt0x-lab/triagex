import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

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
import { type User, type UserFilter, usersQuery } from '@/features/access/api';
import { AuthSettingsSection } from '@/features/access/auth-settings';
import { GroupMappingsSection } from '@/features/access/group-mappings';
import { authConfigQuery } from '@/features/auth/sso';
import { CreateUserForm } from '@/features/access/user-forms';
import { usePermissions } from '@/features/auth/permissions';
import { useDebouncedValue } from '@/lib/use-debounced-value';

/** The status badges of a user: disabled, or temporarily locked after failed logins. */
export function UserBadges({ user }: { user: User }) {
  const { t } = useTranslation();
  return (
    <>
      {user.disabled && (
        <Badge>
          {user.admin?.disabled_reason === 'sso_inactive'
            ? t('access.users.disabledInactive')
            : t('access.users.disabled')}
        </Badge>
      )}
      {user.admin?.locked_until && <Badge>{t('access.users.locked')}</Badge>}
      {user.admin?.password_must_change && <Badge>{t('access.users.mustChangePassword')}</Badge>}
      {user.admin?.identity && <Badge>{t('access.identity.badge')}</Badge>}
    </>
  );
}

function UserFilterControls({
  value,
  onChange,
  sso,
}: {
  value: UserFilter;
  onChange: (value: UserFilter) => void;
  /** Offer the filter of people disabled for SSO inactivity. */
  sso: boolean;
}) {
  const { t } = useTranslation();
  const id = useId();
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
        placeholder={t('access.users.searchPlaceholder')}
        onChange={(event) => {
          onChange({ ...value, q: event.target.value });
        }}
        className={`${inputClass} max-w-xs`}
      />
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
      {sso && (
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={value.ssoInactive === true}
            onChange={(event) => {
              onChange({ ...value, ssoInactive: event.target.checked });
            }}
          />
          {t('access.users.onlySSOInactive')}
        </label>
      )}
    </div>
  );
}

function UserList({ sso, ssoInactive }: { sso: boolean; ssoInactive: boolean }) {
  const { t, i18n } = useTranslation();
  const [filter, setFilter] = useState<UserFilter>({ q: '', includeDisabled: false, ssoInactive });
  const users = useInfiniteQuery(usersQuery(useDebouncedValue(filter)));
  const rows = users.data?.pages.flatMap((p) => p.items) ?? [];
  // Account details are only returned to user administrators.
  const showAdmin = rows.some((u) => u.admin !== undefined);
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });

  return (
    <div className="space-y-4">
      <UserFilterControls value={filter} onChange={setFilter} sso={sso && showAdmin} />
      {users.isPending ? (
        <Loading />
      ) : users.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : rows.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t('access.users.empty')}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('access.fields.displayName')}</th>
              <th className={thClass}>{t('access.fields.username')}</th>
              <th className={thClass}>{t('access.fields.email')}</th>
              {showAdmin && <th className={thClass}>{t('access.fields.mfa')}</th>}
              {showAdmin && <th className={thClass}>{t('access.fields.lastLogin')}</th>}
              {showAdmin && sso && <th className={thClass}>{t('access.fields.lastSSOLogin')}</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map((u) => (
              <tr key={u.id}>
                <td className={tdClass}>
                  <Link to="/users/$userId" params={{ userId: String(u.id) }} className={linkClass}>
                    {u.display_name}
                  </Link>{' '}
                  <UserBadges user={u} />
                </td>
                <td className={`${tdClass} font-mono`}>{u.username}</td>
                <td className={tdClass}>{u.email}</td>
                {showAdmin && (
                  <td className={tdClass}>
                    {u.admin?.mfa_enrolled ? t('access.users.mfaOn') : t('access.users.mfaOff')}
                  </td>
                )}
                {showAdmin && (
                  <td className={tdClass}>
                    {u.admin?.last_login_at
                      ? date.format(new Date(u.admin.last_login_at))
                      : t('access.users.never')}
                  </td>
                )}
                {showAdmin && sso && (
                  <td className={tdClass}>
                    {u.admin?.identity?.last_login_at
                      ? date.format(new Date(u.admin.identity.last_login_at))
                      : u.admin?.identity
                        ? t('access.users.never')
                        : '—'}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={users.hasNextPage}
        isFetching={users.isFetchingNextPage}
        onLoadMore={() => void users.fetchNextPage()}
      />
    </div>
  );
}

export function UsersPage({ ssoInactive = false }: { ssoInactive?: boolean }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { can, canSomewhere } = usePermissions();
  const [creating, setCreating] = useState(false);
  const canManage = canSomewhere('user.manage');
  const ssoEnabled = useQuery(authConfigQuery).data?.sso.enabled === true;

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('access.users.title')}
        actions={
          canManage &&
          !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('access.users.new')}
            </button>
          )
        }
      >
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('access.users.intro')}</p>
      </PageHeader>

      {creating && (
        <section aria-labelledby="new-user" className={sectionClass}>
          <h2 id="new-user" className="text-lg font-medium">
            {t('access.users.new')}
          </h2>
          <CreateUserForm
            onDone={(user) =>
              void navigate({ to: '/users/$userId', params: { userId: String(user.id) } })
            }
            onCancel={() => {
              setCreating(false);
            }}
          />
        </section>
      )}

      <UserList key={String(ssoInactive)} sso={ssoEnabled} ssoInactive={ssoInactive} />

      {/* An instance-wide setting: only a global grant changes it. */}
      {can('user.manage') && <AuthSettingsSection />}
      {can('user.manage') && ssoEnabled && <GroupMappingsSection />}
    </div>
  );
}
