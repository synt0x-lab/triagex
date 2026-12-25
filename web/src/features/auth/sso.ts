import { queryOptions } from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';
import type { components } from '@/api/schema';

export type AuthConfig = components['schemas']['AuthConfigInfo'];

/** How people log in: single sign-on and the local login setting. */
export const authConfigQuery = queryOptions({
  queryKey: ['auth', 'config'] as const,
  queryFn: async ({ signal }): Promise<AuthConfig> =>
    unwrap(await api.GET('/auth/config', { signal })),
  staleTime: 5 * 60_000,
});

/**
 * The address that starts a single sign-on login. The browser navigates there (it
 * is a redirect to the identity provider, not an API call); the server only
 * accepts local paths as the place to return to.
 */
export function ssoStartHref(returnTo: string): string {
  const params = new URLSearchParams();
  if (returnTo !== '/') {
    params.set('return_to', returnTo);
  }
  const query = params.toString();
  return `/api/v1/auth/oidc/start${query ? `?${query}` : ''}`;
}

/** The reasons of a failed SSO login that the callback reports (sso_error). */
export const ssoErrorReasons = [
  'failed',
  'unavailable',
  'expired',
  'denied',
  'account_exists',
  'not_provisioned',
  'disabled',
] as const;

export type SSOErrorReason = (typeof ssoErrorReasons)[number];

export function parseSSOError(value: unknown): SSOErrorReason | undefined {
  return ssoErrorReasons.find((r) => r === value);
}

/**
 * Returns the identity provider's logout address if it is an http(s) URL; the
 * browser goes there after the TriageX session ended (RP-initiated logout).
 */
export function idpLogoutURL(value: string | undefined): string | undefined {
  if (!value) {
    return undefined;
  }
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.toString() : undefined;
  } catch {
    return undefined;
  }
}
