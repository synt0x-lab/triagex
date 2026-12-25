import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';

import { api, expectOk, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { findingQuery, findingsKey } from '@/features/findings/api';

type Schemas = components['schemas'];

export type ManualFinding = Schemas['ManualFinding'];
export type RatedContent = Schemas['RatedContent'];
export type Retest = Schemas['Retest'];
export type CreateManualInput = Schemas['CreateManualFindingInputBody'];
export type UpdateManualInput = Schemas['UpdateManualFindingInputBody'];
export type RetestInput = Schemas['RetestInputBody'];
export type ManualKind = CreateManualInput['kind'];
export type ManualSeverity = NonNullable<CreateManualInput['severity']>;
export type RetestResult = RetestInput['result'];

/** The writable content of a manual finding or draft. */
export type ManualContent = Pick<
  CreateManualInput,
  | 'kind'
  | 'title'
  | 'description'
  | 'remediation'
  | 'references'
  | 'cwes'
  | 'cvss_vector'
  | 'severity'
>;

export const manualKinds = [
  'vulnerability',
  'weakness',
  'misconfiguration',
  'secret',
] as const satisfies ManualKind[];
export const manualSeverities = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
] as const satisfies ManualSeverity[];
export const retestResults = ['fixed', 'present'] as const satisfies RetestResult[];

/** Limits of the server, enforced by the form too. */
export const manualLimits = {
  title: 512,
  markdown: 65_536,
  references: 20,
  cwes: 20,
  note: 4000,
  versions: 20,
} as const;

/** The content of a manual finding, its author and its retests. */
export const manualFindingQuery = (findingId: number) =>
  queryOptions({
    queryKey: [...findingsKey, 'manual', findingId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings/{id}/manual', { params: { path: { id: findingId } }, signal }),
      ),
  });

/** The score and severity of a CVSS vector, computed by the server. */
export const cvssScoreQuery = (vector: string) =>
  queryOptions({
    queryKey: ['cvss', vector],
    queryFn: async ({ signal }) =>
      unwrap(await api.POST('/cvss/score', { body: { vector }, signal })),
    staleTime: Infinity,
    retry: false,
  });

/** Enters a manual finding; resolves to its ID. */
export const useCreateManualFinding = () => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...findingsKey, 'manual', 'create'],
    mutationFn: async (input: CreateManualInput) =>
      unwrap(await api.POST('/findings', { body: input })).id,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: [...findingsKey, 'list'] });
    },
  });
};

function useManualMutation<TVariables, TData>(
  findingId: number,
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...findingsKey, 'manual', name],
    mutationFn,
    onSettled: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: manualFindingQuery(findingId).queryKey }),
        queryClient.invalidateQueries({ queryKey: findingQuery(findingId).queryKey }),
        queryClient.invalidateQueries({ queryKey: [...findingsKey, 'events', findingId] }),
        queryClient.invalidateQueries({ queryKey: [...findingsKey, 'attachments', findingId] }),
      ]);
    },
  });
}

/** Changes the content of a manual finding (optimistic concurrency by revision). */
export const useUpdateManualFinding = (findingId: number) =>
  useManualMutation(findingId, 'update', async (input: UpdateManualInput) => {
    expectOk(
      await api.PATCH('/findings/{id}/manual', {
        params: { path: { id: findingId } },
        body: input,
      }),
    );
  });

/** Records a retest: fixed mitigates the finding in the version, present reopens it. */
export const useRetestFinding = (findingId: number) =>
  useManualMutation(findingId, 'retest', async (input: RetestInput) =>
    unwrap(
      await api.POST('/findings/{id}/retests', {
        params: { path: { id: findingId } },
        body: input,
      }),
    ),
  );
