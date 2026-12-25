import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';

import { ApiError, api, unwrap } from '@/api/client';
import type { components } from '@/api/schema';

type Schemas = components['schemas'];

export type LicensePolicy = Schemas['LicensePolicy'];
export type LicensePolicyDocument = Schemas['LicensePolicyDocument'];
export type LicensePolicyEntry = Schemas['LicensePolicyEntry'];
export type LicenseCategory = LicensePolicyEntry['category'];
export type SPDXLicense = Schemas['SPDXLicense'];

/** Categories from the least to the most strict. */
export const licenseCategories = [
  'allowed',
  'review',
  'denied',
] as const satisfies LicenseCategory[];

/** The most licenses a policy lists (license.MaxEntries). */
export const maxLicenseEntries = 2000;

const licensePolicyKey = ['license-policy'] as const;

/** The instance license policy (finding.view anywhere, or risk_policy.manage). */
export const licensePolicyQuery = queryOptions({
  queryKey: [...licensePolicyKey, 'policy'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/license-policy', { signal })),
});

/** The SPDX license list for the editor; it changes only with TriageX releases. */
export const spdxLicensesQuery = queryOptions({
  queryKey: [...licensePolicyKey, 'spdx'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/license-policy/spdx-licenses', { signal })),
  staleTime: Infinity,
});

export interface LicensePolicyChangeBody {
  document: LicensePolicyDocument;
  revision: number;
}

/**
 * A change of the license policy. Findings follow in the background
 * (evaluation_pending), so they are not refreshed here. A conflict reloads the policy.
 */
export function useSetLicensePolicy() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...licensePolicyKey, 'set'],
    mutationFn: async (body: LicensePolicyChangeBody) =>
      unwrap(await api.PUT('/license-policy', { body })),
    onSuccess: (data) => {
      queryClient.setQueryData(licensePolicyQuery.queryKey, data);
    },
    onError: async (error) => {
      if (error instanceof ApiError && error.status === 409) {
        await queryClient.invalidateQueries({ queryKey: licensePolicyQuery.queryKey });
      }
    },
  });
}
