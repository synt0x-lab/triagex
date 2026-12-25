import type { components } from '@/api/schema';
import { type CurrentUser, useSession } from '@/features/auth/session';

export type Grant = components['schemas']['Grant'];
export type Permission = Grant['permission'];

/** The object an action applies to; omitted IDs widen it (no IDs: the instance). */
export interface Target {
  teamId?: number | undefined;
  productId?: number | undefined;
}

/**
 * Reports whether the user may perform an action, mirroring the server's scope
 * rules (internal/authz): a global grant covers everything, a team grant the team
 * and its products, a product grant the product. The UI uses it only to offer
 * permitted actions; the server checks every request regardless.
 */
export function can(
  user: CurrentUser | null | undefined,
  permission: Permission,
  target: Target = {},
): boolean {
  return (
    user?.permissions.some((g) => {
      if (g.permission !== permission) {
        return false;
      }
      switch (g.scope_type) {
        case 'global':
          return true;
        case 'team':
          return target.teamId !== undefined && g.scope_id === target.teamId;
        case 'product':
          return target.productId !== undefined && g.scope_id === target.productId;
      }
    }) ?? false
  );
}

/** Reports whether the user has the permission in at least one scope. */
export function canSomewhere(user: CurrentUser | null | undefined, permission: Permission) {
  return user?.permissions.some((g) => g.permission === permission) ?? false;
}

/**
 * Reports whether the user has the permission on at least one whole team (a
 * global or team grant), e.g. to offer creating a product in some team.
 */
export function canOnSomeTeam(user: CurrentUser | null | undefined, permission: Permission) {
  return (
    user?.permissions.some((g) => g.permission === permission && g.scope_type !== 'product') ??
    false
  );
}

/** {@link can}, {@link canSomewhere} and {@link canOnSomeTeam} for the logged-in user. */
export function usePermissions() {
  const { data: user } = useSession();
  return {
    can: (permission: Permission, target?: Target) => can(user, permission, target),
    canSomewhere: (permission: Permission) => canSomewhere(user, permission),
    canOnSomeTeam: (permission: Permission) => canOnSomeTeam(user, permission),
  };
}
