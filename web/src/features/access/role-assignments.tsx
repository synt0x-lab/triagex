import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { SelectField } from '@/components/fields';
import { Badge, ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import { linkClass, primaryButtonClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type AssignmentFilter,
  assignmentsQuery,
  type Role,
  type RoleAssignment,
  type RoleInfo,
  rolesQuery,
  type ScopeType,
  type ServiceAccount,
  useGrantRole,
  useRevokeRole,
} from '@/features/access/api';
import { useAccessErrorMessage } from '@/features/access/errors';
import { UserPicker } from '@/features/access/user-picker';
import { type Target, usePermissions } from '@/features/auth/permissions';
import { productOptionsQuery, teamOptionsQuery } from '@/features/catalog/api';

const scopeTypes: readonly ScopeType[] = ['global', 'team', 'product'];

/** The authorization target of an assignment's scope. */
function targetOf(a: RoleAssignment): Target {
  if (a.team) {
    return { teamId: a.team.id };
  }
  if (a.product) {
    return { teamId: a.product.team_id, productId: a.product.id };
  }
  return {};
}

function ScopeLabel({ assignment }: { assignment: RoleAssignment }) {
  const { t } = useTranslation();
  if (assignment.team) {
    return (
      <>
        {t('access.scope.team')}:{' '}
        <Link
          to="/teams/$teamId"
          params={{ teamId: String(assignment.team.id) }}
          className={linkClass}
        >
          {assignment.team.name}
        </Link>
      </>
    );
  }
  if (assignment.product) {
    return (
      <>
        {t('access.scope.product')}:{' '}
        <Link
          to="/products/$productId"
          params={{ productId: String(assignment.product.id) }}
          className={linkClass}
        >
          {assignment.product.name}
        </Link>
      </>
    );
  }
  return <>{t('access.scope.global')}</>;
}

/**
 * The holder of an assignment, linked to their page where the caller can open it:
 * the user list needs user.view, service accounts need service_account.manage.
 */
function AssigneeName({ user }: { user: RoleAssignment['user'] }) {
  const { canSomewhere } = usePermissions();
  if (user.service_account) {
    return canSomewhere('service_account.manage') ? (
      <Link
        to="/service-accounts/$serviceAccountId"
        params={{ serviceAccountId: String(user.id) }}
        className={linkClass}
      >
        {user.display_name}
      </Link>
    ) : (
      <>{user.display_name}</>
    );
  }
  return canSomewhere('user.view') ? (
    <Link to="/users/$userId" params={{ userId: String(user.id) }} className={linkClass}>
      {user.display_name}
    </Link>
  ) : (
    <>{user.display_name}</>
  );
}

interface AssignmentListProps {
  filter: AssignmentFilter;
  /** Show the user column (lists of a team or product). */
  showUser?: boolean | undefined;
  /** Show the scope column (lists of a user, or of a team including its products). */
  showScope?: boolean | undefined;
  emptyText: string;
}

/** Role assignments with a revoke button where the caller may revoke them. */
export function AssignmentList({ filter, showUser, showScope, emptyText }: AssignmentListProps) {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const message = useAccessErrorMessage();
  const assignments = useInfiniteQuery(assignmentsQuery(filter));
  const roles = useQuery(rolesQuery);
  const revoke = useRevokeRole();

  if (assignments.isPending) {
    return <Loading />;
  }
  if (assignments.isError) {
    return <ErrorAlert>{t('common.loadError')}</ErrorAlert>;
  }

  const rows = assignments.data.pages.flatMap((p) => p.items);
  const revocable = (a: RoleAssignment) => {
    const info = roles.data?.find((r) => r.role === a.role);
    // Roles of group mappings follow the identity provider.
    return a.source !== 'oidc' && info !== undefined && can(info.assigned_with, targetOf(a));
  };
  const anyRevocable = rows.some(revocable);

  return (
    <div className="space-y-4">
      {revoke.isError && <ErrorAlert>{message(revoke.error)}</ErrorAlert>}
      {rows.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{emptyText}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              {showUser && <th className={thClass}>{t('access.fields.user')}</th>}
              <th className={thClass}>{t('access.fields.role')}</th>
              {showScope && <th className={thClass}>{t('access.fields.scope')}</th>}
              {anyRevocable && <th className={thClass}>{t('catalog.fields.actions')}</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id}>
                {showUser && (
                  <td className={tdClass}>
                    <AssigneeName user={a.user} />{' '}
                    <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                      {a.user.username}
                    </span>{' '}
                    {a.user.service_account && <Badge>{t('access.serviceAccounts.badge')}</Badge>}{' '}
                    {a.user.disabled && <Badge>{t('access.users.disabled')}</Badge>}
                  </td>
                )}
                <td className={tdClass}>
                  {t(`access.roles.${a.role}`)}{' '}
                  {a.source === 'oidc' && (
                    <span title={t('access.assignments.ssoHint')}>
                      <Badge>{t('access.assignments.sso')}</Badge>
                    </span>
                  )}
                </td>
                {showScope && (
                  <td className={tdClass}>
                    <ScopeLabel assignment={a} />
                  </td>
                )}
                {anyRevocable && (
                  <td className={tdClass}>
                    {revocable(a) && (
                      <ConfirmButton
                        label={t('access.assignments.revoke')}
                        question={t('access.assignments.confirmRevoke')}
                        confirmLabel={t('access.assignments.confirmRevokeYes')}
                        disabled={revoke.isPending}
                        onConfirm={() => {
                          revoke.mutate(a.id);
                        }}
                      />
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <LoadMore
        hasNextPage={assignments.hasNextPage}
        isFetching={assignments.isFetchingNextPage}
        onLoadMore={() => void assignments.fetchNextPage()}
      />
    </div>
  );
}

/** A fixed scope of the grant form: the team or product page it is shown on. */
export type FixedScope =
  { type: 'team'; teamId: number } | { type: 'product'; teamId: number; productId: number };

/** A scope chosen in the grant form, with its authorization target. */
interface ChosenScope {
  type: ScopeType;
  /** Team or product ID; 0 for the global scope or when nothing is chosen yet. */
  id: number;
  target: Target;
}

/** Roles the caller may assign in a scope. */
function assignableRoles(
  roles: readonly RoleInfo[],
  scope: ChosenScope,
  can: (permission: RoleInfo['assigned_with'], target?: Target) => boolean,
) {
  return roles.filter((r) => r.scopes.includes(scope.type) && can(r.assigned_with, scope.target));
}

interface GrantRoleFormProps {
  /** Grant on this team or product; without it the user picks the scope. */
  scope?: FixedScope | undefined;
  /** Grant to this user; without it the user is picked. */
  userId?: number | undefined;
  /**
   * Grant to this service account (instead of userId): only machine roles are
   * offered, and for a team's service account only that team and its products.
   */
  serviceAccount?: ServiceAccount | undefined;
}

/**
 * Grants a role. Only roles the caller may assign in the chosen scope are
 * offered, and only teams and products where that is possible; the form is not
 * shown when the caller cannot assign anything. People get only human roles and
 * service accounts only machine roles.
 */
export function GrantRoleForm({ scope, userId, serviceAccount }: GrantRoleFormProps) {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const message = useAccessErrorMessage();
  const roles = useQuery(rolesQuery);
  const grant = useGrantRole();
  const pickScope = scope === undefined;
  const teams = useQuery({ ...teamOptionsQuery, enabled: pickScope });
  const products = useQuery({ ...productOptionsQuery, enabled: pickScope });

  const [scopeType, setScopeType] = useState<ScopeType>('global');
  const [teamId, setTeamId] = useState(0);
  const [productId, setProductId] = useState(0);
  const [role, setRole] = useState<Role | ''>('');
  const [pickedUser, setPickedUser] = useState(0);

  const machine = serviceAccount !== undefined;
  const roleList = (roles.data ?? []).filter((r) => r.machine === machine);
  const offers = (s: ChosenScope) => assignableRoles(roleList, s, can).length > 0;
  // A team's service account can only act within its team.
  const ownerTeam = serviceAccount?.team?.id;
  const withinOwnerTeam = (teamId: number) => ownerTeam === undefined || teamId === ownerTeam;

  // Candidate scopes, each limited to those where at least one role can be assigned.
  const teamScopes = (teams.data ?? [])
    .filter((tm) => withinOwnerTeam(tm.id))
    .map((tm): ChosenScope & { label: string } => ({
      type: 'team',
      id: tm.id,
      target: { teamId: tm.id },
      label: tm.name,
    }))
    .filter(offers);
  const productScopes = (products.data ?? [])
    .filter((p) => withinOwnerTeam(p.team.id))
    .map((p): ChosenScope & { label: string } => ({
      type: 'product',
      id: p.id,
      target: { teamId: p.team.id, productId: p.id },
      label: `${p.name} (${p.team.name})`,
    }))
    .filter(offers);
  const globalScope: ChosenScope = { type: 'global', id: 0, target: {} };
  const typeOptions = scopeTypes.filter((type) => {
    switch (type) {
      case 'global':
        return ownerTeam === undefined && offers(globalScope);
      case 'team':
        return teamScopes.length > 0;
      case 'product':
        return productScopes.length > 0;
    }
  });

  let chosen: ChosenScope | undefined;
  if (scope) {
    chosen =
      scope.type === 'team'
        ? { type: 'team', id: scope.teamId, target: { teamId: scope.teamId } }
        : {
            type: 'product',
            id: scope.productId,
            target: { teamId: scope.teamId, productId: scope.productId },
          };
  } else {
    const type = typeOptions.includes(scopeType) ? scopeType : typeOptions[0];
    if (type === 'global') {
      chosen = globalScope;
    } else if (type === 'team') {
      chosen = teamScopes.find((s) => s.id === teamId) ?? teamScopes[0];
    } else if (type === 'product') {
      chosen = productScopes.find((s) => s.id === productId) ?? productScopes[0];
    }
  }

  const assignable = chosen ? assignableRoles(roleList, chosen, can) : [];
  if (roles.isPending || assignable.length === 0 || !chosen) {
    return null;
  }
  const selectedRole = assignable.find((r) => r.role === role)?.role ?? assignable[0]?.role;
  const user = serviceAccount?.id ?? userId ?? pickedUser;
  const target = chosen;

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedRole || user === 0) {
      return;
    }
    grant.mutate(
      {
        user_id: user,
        role: selectedRole,
        scope_type: target.type,
        ...(target.type === 'global' ? {} : { scope_id: target.id }),
      },
      {
        onSuccess: () => {
          setPickedUser(0);
        },
      },
    );
  }

  return (
    <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
      <h3 className="font-medium">{t('access.assignments.grant')}</h3>
      {grant.isError && <ErrorAlert>{message(grant.error)}</ErrorAlert>}
      {userId === undefined && !machine && (
        <UserPicker value={pickedUser} onChange={setPickedUser} />
      )}
      {pickScope && (
        <SelectField
          label={t('access.fields.scope')}
          value={chosen.type}
          options={typeOptions}
          optionLabel={(v) => t(`access.scope.${v}`)}
          onChange={setScopeType}
        />
      )}
      {pickScope && chosen.type === 'team' && (
        <SelectField
          label={t('access.scope.team')}
          value={chosen.id}
          options={teamScopes.map((s) => s.id)}
          optionLabel={(id) => teamScopes.find((s) => s.id === id)?.label ?? ''}
          onChange={setTeamId}
        />
      )}
      {pickScope && chosen.type === 'product' && (
        <SelectField
          label={t('access.scope.product')}
          value={chosen.id}
          options={productScopes.map((s) => s.id)}
          optionLabel={(id) => productScopes.find((s) => s.id === id)?.label ?? ''}
          onChange={setProductId}
        />
      )}
      {selectedRole && (
        <SelectField
          label={t('access.fields.role')}
          value={selectedRole}
          options={assignable.map((r) => r.role)}
          optionLabel={(r) => t(`access.roles.${r}`)}
          hint={t(`access.roleHints.${selectedRole}`)}
          onChange={setRole}
        />
      )}
      <button
        type="submit"
        disabled={grant.isPending || !selectedRole || user === 0}
        className={primaryButtonClass}
      >
        {grant.isPending ? t('access.assignments.granting') : t('access.assignments.grant')}
      </button>
    </form>
  );
}

/**
 * The members of a team or product: who holds which role there (on a team page
 * including its products), with the grant form where the caller may assign
 * roles. Shown only to users with role.view on the object.
 */
export function MembersSection({ scope, archived }: { scope: FixedScope; archived: boolean }) {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const target: Target =
    scope.type === 'team'
      ? { teamId: scope.teamId }
      : { teamId: scope.teamId, productId: scope.productId };
  if (!can('role.view', target)) {
    return null;
  }
  const filter: AssignmentFilter =
    scope.type === 'team' ? { teamId: scope.teamId } : { productId: scope.productId };

  return (
    <section aria-labelledby="members" className="space-y-4">
      <div className="space-y-1">
        <h2 id="members" className="text-lg font-medium">
          {t('access.members.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {scope.type === 'team' ? t('access.members.teamIntro') : t('access.members.productIntro')}
        </p>
      </div>
      <AssignmentList
        filter={filter}
        showUser
        showScope={scope.type === 'team'}
        emptyText={t('access.members.empty')}
      />
      {/* Roles cannot be granted on archived objects (409 scope_archived). */}
      {!archived && <GrantRoleForm scope={scope} />}
    </section>
  );
}
