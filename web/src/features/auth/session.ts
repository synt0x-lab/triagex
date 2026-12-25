import { queryOptions, type QueryClient, useQuery } from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';
import type { components } from '@/api/schema';

type SessionInfo = components['schemas']['SessionInfo'];

/**
 * The logged-in user with what the session reports about it: a restriction
 * (a password set by an administrator must be changed, or a required
 * second factor set up, before anything else) and the second factor's state.
 */
export type CurrentUser = components['schemas']['CurrentUser'] &
  Partial<Pick<SessionInfo, 'restriction' | 'mfa'>>;

export type Restriction = NonNullable<SessionInfo['restriction']>;

/** The page a restricted session must use, and nothing else. */
export const restrictionPaths: Record<Restriction, '/setup/password' | '/setup/mfa'> = {
  password_change: '/setup/password',
  mfa_enrollment: '/setup/mfa',
};

/** The cached user of a session response. */
export function sessionUser(info: SessionInfo): CurrentUser {
  return {
    ...info.user,
    ...(info.restriction ? { restriction: info.restriction } : {}),
    ...(info.mfa ? { mfa: info.mfa } : {}),
  };
}

export const sessionQueryKey = ['auth', 'session'] as const;

/**
 * The logged-in user with their permissions, or null without a valid session.
 * The session cookie is HttpOnly, so asking the server is the only way to know.
 * Changes to role assignments made in this browser refresh it (see
 * features/access/api.ts); changes made elsewhere show on the next page load,
 * and the server enforces them immediately in any case.
 */
export const sessionQuery = queryOptions({
  queryKey: sessionQueryKey,
  queryFn: async ({ signal }): Promise<CurrentUser | null> => {
    const result = await api.GET('/auth/session', { signal });
    if (result.response.status === 401) {
      return null;
    }
    return sessionUser(unwrap(result));
  },
  // Kept up to date explicitly: on login, logout and on any 401 response.
  staleTime: Infinity,
});

export function useSession() {
  return useQuery(sessionQuery);
}

/**
 * Forgets the session and every cached server response. Called on logout and when
 * the server reports that the session has ended, so no data of the previous
 * session stays in memory.
 */
export function forgetSession(queryClient: QueryClient) {
  queryClient.clear();
  queryClient.setQueryData(sessionQueryKey, null);
}
