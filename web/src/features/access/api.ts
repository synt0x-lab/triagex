import {
  infiniteQueryOptions,
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query';

import { api, expectOk, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { sessionQueryKey } from '@/features/auth/session';
import { catalogKey } from '@/features/catalog/api';

type Schemas = components['schemas'];

export type User = Schemas['User'];
export type RoleInfo = Schemas['RoleInfo'];
export type RoleAssignment = Schemas['RoleAssignment'];
export type Role = RoleAssignment['role'];
export type ScopeType = RoleAssignment['scope_type'];

export type ServiceAccount = Schemas['ServiceAccount'];
export type APIToken = Schemas['APIToken'];
export type CreatedAPIToken = Schemas['CreatedAPIToken'];

export type UserInput = Schemas['CreateUserInputBody'];
export type UserPatch = Schemas['UpdateUserInputBody'];
export type GrantInput = Schemas['CreateRoleAssignmentInputBody'];
export type ServiceAccountInput = Schemas['CreateServiceAccountInputBody'];
export type ServiceAccountPatch = Schemas['UpdateServiceAccountInputBody'];
export type TokenInput = Schemas['CreateAPITokenInputBody'];

/** Every access key starts with "access". */
export const accessKey = ['access'] as const;

export interface UserFilter {
  q: string;
  includeDisabled: boolean;
  /** Only the people disabled for single sign-on inactivity. */
  ssoInactive?: boolean;
}

export const usersQuery = (filter: UserFilter) =>
  infiniteQueryOptions({
    queryKey: [...accessKey, 'users', filter],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/users', {
          params: {
            query: {
              ...(filter.q.trim() ? { q: filter.q.trim() } : {}),
              ...(filter.includeDisabled ? { include_disabled: true } : {}),
              ...(filter.ssoInactive ? { disabled: 'sso_inactive' as const } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/** Up to 20 active users matching a search, for picking a user. */
export const userSearchQuery = (q: string) =>
  queryOptions({
    queryKey: [...accessKey, 'user-search', q],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/users', { params: { query: { ...(q ? { q } : {}), limit: 20 } }, signal }),
      ).items,
  });

export const userQuery = (id: number) =>
  queryOptions({
    queryKey: [...accessKey, 'user', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/users/{id}', { params: { path: { id } }, signal })),
  });

export interface ServiceAccountFilter {
  q: string;
  /** Only service accounts of this team; 0 for all the caller manages. */
  teamId: number;
  includeDisabled: boolean;
}

export const serviceAccountsQuery = (filter: ServiceAccountFilter) =>
  infiniteQueryOptions({
    queryKey: [...accessKey, 'service-accounts', filter],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/service-accounts', {
          params: {
            query: {
              ...(filter.q.trim() ? { q: filter.q.trim() } : {}),
              ...(filter.teamId ? { team_id: filter.teamId } : {}),
              ...(filter.includeDisabled ? { include_disabled: true } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

export const serviceAccountQuery = (id: number) =>
  queryOptions({
    queryKey: [...accessKey, 'service-account', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/service-accounts/{id}', { params: { path: { id } }, signal })),
  });

/** The API tokens of a service account; a service account has only a few. */
export const tokensQuery = (serviceAccountId: number) =>
  queryOptions({
    queryKey: [...accessKey, 'tokens', serviceAccountId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/service-accounts/{id}/tokens', {
          params: { path: { id: serviceAccountId } },
          signal,
        }),
      ).items,
  });

/** The roles and their rules never change while the server runs. */
export const rolesQuery = queryOptions({
  queryKey: [...accessKey, 'roles'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/roles', { signal })).items,
  staleTime: Infinity,
});

/** Assignments of a user, or on a team (including its products) or a product. */
export interface AssignmentFilter {
  userId?: number | undefined;
  teamId?: number | undefined;
  productId?: number | undefined;
}

export const assignmentsQuery = (filter: AssignmentFilter) =>
  infiniteQueryOptions({
    queryKey: [...accessKey, 'assignments', filter],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/role-assignments', {
          params: {
            query: {
              ...(filter.userId ? { user_id: filter.userId } : {}),
              ...(filter.teamId ? { team_id: filter.teamId } : {}),
              ...(filter.productId ? { product_id: filter.productId } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/**
 * An access change. Afterwards access data, the session (the caller's own
 * permissions may have changed) and the catalog (what the caller can see) are
 * refreshed.
 */
function useAccessMutation<TVariables, TData>(
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...accessKey, name],
    mutationFn,
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: accessKey }),
        queryClient.invalidateQueries({ queryKey: sessionQueryKey }),
        queryClient.invalidateQueries({ queryKey: catalogKey }),
      ]);
    },
  });
}

export const useCreateUser = () =>
  useAccessMutation('create-user', async (body: UserInput) =>
    unwrap(await api.POST('/users', { body })),
  );

export const useUpdateUser = (id: number) =>
  useAccessMutation('update-user', async (body: UserPatch) =>
    unwrap(await api.PATCH('/users/{id}', { params: { path: { id } }, body })),
  );

export const useResetPassword = (id: number) =>
  useAccessMutation('reset-password', async (password: string) => {
    expectOk(
      await api.POST('/users/{id}/password', { params: { path: { id } }, body: { password } }),
    );
  });

/** Deletes the second factor of another user and ends their sessions. */
export const useResetMFA = (id: number) =>
  useAccessMutation('reset-mfa', async () => {
    expectOk(await api.DELETE('/users/{id}/mfa', { params: { path: { id } } }));
  });

export type AuthSettings = components['schemas']['AuthSettingsView'];
export type MFAPolicy = AuthSettings['mfa'];
export type LocalLogin = AuthSettings['local_login'];
export type GroupMapping = Schemas['GroupMapping'];
export type GroupMappingInput = Schemas['CreateGroupMappingInputBody'];

export const authSettingsQuery = queryOptions({
  queryKey: [...accessKey, 'auth-settings'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/settings/auth', { signal })),
});

export const useUpdateAuthSettings = () =>
  useAccessMutation(
    'update-auth-settings',
    async (body: { mfa: MFAPolicy; local_login?: LocalLogin }) =>
      unwrap(await api.PUT('/settings/auth', { body })),
  );

/** Groups of the identity provider mapped to roles. */
export const groupMappingsQuery = queryOptions({
  queryKey: [...accessKey, 'group-mappings'],
  queryFn: async ({ signal }) =>
    unwrap(await api.GET('/settings/group-mappings', { signal })).items,
});

export const useCreateGroupMapping = () =>
  useAccessMutation('create-group-mapping', async (body: GroupMappingInput) =>
    unwrap(await api.POST('/settings/group-mappings', { body })),
  );

export const useDeleteGroupMapping = () =>
  useAccessMutation('delete-group-mapping', async (id: number) => {
    expectOk(await api.DELETE('/settings/group-mappings/{id}', { params: { path: { id } } }));
  });

/** Links a user to their identity at the identity provider. */
export const useLinkIdentity = (id: number) =>
  useAccessMutation('link-identity', async (subject: string) =>
    unwrap(await api.PUT('/users/{id}/identity', { params: { path: { id } }, body: { subject } })),
  );

export const useUnlinkIdentity = (id: number) =>
  useAccessMutation('unlink-identity', async () =>
    unwrap(await api.DELETE('/users/{id}/identity', { params: { path: { id } } })),
  );

export const useGrantRole = () =>
  useAccessMutation('grant-role', async (body: GrantInput) =>
    unwrap(await api.POST('/role-assignments', { body })),
  );

export const useRevokeRole = () =>
  useAccessMutation('revoke-role', async (id: number) => {
    expectOk(await api.DELETE('/role-assignments/{id}', { params: { path: { id } } }));
  });

export const useCreateServiceAccount = () =>
  useAccessMutation('create-service-account', async (body: ServiceAccountInput) =>
    unwrap(await api.POST('/service-accounts', { body })),
  );

export const useUpdateServiceAccount = (id: number) =>
  useAccessMutation('update-service-account', async (body: ServiceAccountPatch) =>
    unwrap(await api.PATCH('/service-accounts/{id}', { params: { path: { id } }, body })),
  );

export function useDeleteServiceAccount(id: number) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...accessKey, 'delete-service-account'],
    mutationFn: async () => {
      expectOk(await api.DELETE('/service-accounts/{id}', { params: { path: { id } } }));
    },
    onSuccess: async () => {
      // Drop the deleted account's queries instead of refetching them into 404s.
      queryClient.removeQueries({ queryKey: [...accessKey, 'service-account', id] });
      queryClient.removeQueries({ queryKey: [...accessKey, 'tokens', id] });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: accessKey }),
        queryClient.invalidateQueries({ queryKey: catalogKey }),
      ]);
    },
  });
}

export const useCreateToken = (serviceAccountId: number) =>
  useAccessMutation('create-token', async (body: TokenInput) =>
    unwrap(
      await api.POST('/service-accounts/{id}/tokens', {
        params: { path: { id: serviceAccountId } },
        body,
      }),
    ),
  );

export const useRevokeToken = (serviceAccountId: number) =>
  useAccessMutation('revoke-token', async (tokenId: number) => {
    expectOk(
      await api.DELETE('/service-accounts/{id}/tokens/{token_id}', {
        params: { path: { id: serviceAccountId, token_id: tokenId } },
      }),
    );
  });
