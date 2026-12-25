import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';

import { ApiError, api, unwrap } from '@/api/client';
import type { components } from '@/api/schema';

type Schemas = components['schemas'];

export type RiskPolicy = Schemas['RiskPolicy'];
export type RiskPolicyDocument = Schemas['RiskPolicyDocument'];
export type RiskTagModifier = Schemas['RiskTagModifier'];

/** The most tags a policy weighs (risk.MaxTags). */
export const maxRiskTags = 200;

const riskPolicyKey = ['risk-policy'] as const;

/** The instance risk policy (finding.view anywhere, or risk_policy.manage). */
export const riskPolicyQuery = queryOptions({
  queryKey: [...riskPolicyKey, 'policy'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/risk-policy', { signal })),
});

export interface RiskPolicyChangeBody {
  document: RiskPolicyDocument;
  revision: number;
}

/**
 * A change of the risk policy. Stored scores follow in the background
 * (pending_products); findings are refreshed when the next list loads. A conflict
 * reloads the policy.
 */
export function useSetRiskPolicy() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...riskPolicyKey, 'set'],
    mutationFn: async (body: RiskPolicyChangeBody) =>
      unwrap(await api.PUT('/risk-policy', { body })),
    onSuccess: (data) => {
      queryClient.setQueryData(riskPolicyQuery.queryKey, data);
    },
    onError: async (error) => {
      if (error instanceof ApiError && error.status === 409) {
        await queryClient.invalidateQueries({ queryKey: riskPolicyQuery.queryKey });
      }
    },
  });
}
