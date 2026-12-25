import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';

import { api, expectOk, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { findingsKey } from '@/features/findings/api';

type Schemas = components['schemas'];

export type AssignmentRules = Schemas['AssignmentRules'];
export type AssignmentRule = Schemas['AssignmentRule'];
export type AssignmentRun = Schemas['AssignmentRun'];
export type AssetCodeowners = Schemas['AssetCodeowners'];
export type AssignmentTestResult = Schemas['AssignmentTestOutputBody'];
export type RuleInput = Omit<Schemas['AssignmentRuleBody'], '$schema'>;

/** Assignment rules of products. */
export const assignmentKey = ['assignment'] as const;

export const assignmentRulesQuery = (productId: number) =>
  queryOptions({
    queryKey: [...assignmentKey, 'product', productId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/products/{id}/assignment-rules', {
          params: { path: { id: productId } },
          signal,
        }),
      ),
    // A run is applied by a job within seconds or minutes.
    refetchInterval: (query) => {
      const state = query.state.data?.last_run?.state;
      return state === 'queued' || state === 'running' ? 3_000 : false;
    },
  });

/** People that rules of the product may assign, whose name contains q. */
export const ruleAssigneesQuery = (productId: number, q: string) =>
  queryOptions({
    queryKey: [...assignmentKey, 'product', productId, 'assignees', q],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/products/{id}/assignment-rules/assignable-users', {
          params: { path: { id: productId }, query: q ? { q } : {} },
          signal,
        }),
      ).items,
    staleTime: 30_000,
  });

export function useSaveRules(productId: number) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...assignmentKey, 'save', productId],
    mutationFn: async (rules: RuleInput[]) =>
      unwrap(
        await api.PUT('/products/{id}/assignment-rules', {
          params: { path: { id: productId } },
          body: { rules },
        }),
      ),
    onSuccess: (data) => {
      queryClient.setQueryData(assignmentRulesQuery(productId).queryKey, data);
    },
  });
}

export interface TestInput {
  asset_id?: number;
  path?: string;
  package_name?: string;
  package_url?: string;
}

export const useTestRules = (productId: number) =>
  useMutation({
    mutationKey: [...assignmentKey, 'test', productId],
    mutationFn: async (body: TestInput) =>
      unwrap(
        await api.POST('/products/{id}/assignment-rules/test', {
          params: { path: { id: productId } },
          body,
        }),
      ),
  });

/** Queues the application of the rules; assigned findings show up in the lists. */
export function useApplyRules(productId: number) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...assignmentKey, 'apply', productId],
    mutationFn: async () =>
      unwrap(
        await api.POST('/products/{id}/assignment-rules/apply', {
          params: { path: { id: productId } },
        }),
      ),
    onSuccess: async (data) => {
      queryClient.setQueryData(assignmentRulesQuery(productId).queryKey, data);
      await queryClient.invalidateQueries({ queryKey: findingsKey });
    },
  });
}

export function useDeleteCodeowners(productId: number) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...assignmentKey, 'delete-codeowners', productId],
    mutationFn: async (assetId: number) => {
      expectOk(
        await api.DELETE('/products/{id}/codeowners/{assetId}', {
          params: { path: { id: productId, assetId } },
        }),
      );
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: [...assignmentKey, 'product', productId] });
    },
  });
}
