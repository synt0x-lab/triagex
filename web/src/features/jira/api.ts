import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';

import { api, expectOk, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { findingsKey } from '@/features/findings/api';

type Schemas = components['schemas'];

export type JiraConnection = Schemas['JiraConnection'];
export type JiraConnectionInput = Omit<Schemas['JiraConnectionBody'], '$schema'>;
export type JiraKind = JiraConnection['kind'];
export type JiraMapping = Schemas['JiraMapping'];
export type ProductJira = Schemas['ProductJiraOutputBody'];
export type JiraProject = Schemas['JiraProject'];
export type JiraIssueType = Schemas['JiraIssueType'];
export type JiraIssue = Schemas['JiraIssue'];
export type JiraIssueResult = Schemas['JiraIssueResult'];
export type JiraOutcome = JiraIssueResult['outcome'];

/** Jira objects; issues are cached with their findings. */
export const jiraKey = ['jira'] as const;

export const jiraConnectionsQuery = queryOptions({
  queryKey: [...jiraKey, 'connections'],
  queryFn: async ({ signal }) =>
    unwrap(await api.GET('/settings/jira-connections', { signal })).items,
});

export const productJiraQuery = (productId: number) =>
  queryOptions({
    queryKey: [...jiraKey, 'product', productId],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/products/{id}/jira', { params: { path: { id: productId } }, signal })),
  });

/** The projects of a connection; Jira is asked while the user waits. */
export const jiraProjectsQuery = (productId: number, connectionId: number) =>
  queryOptions({
    queryKey: [...jiraKey, 'product', productId, 'projects', connectionId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/products/{id}/jira/projects', {
          params: { path: { id: productId }, query: { connection_id: connectionId } },
          signal,
        }),
      ).items,
    enabled: connectionId > 0,
    retry: false,
    staleTime: 60_000,
  });

export const jiraIssueTypesQuery = (productId: number, connectionId: number, project: string) =>
  queryOptions({
    queryKey: [...jiraKey, 'product', productId, 'issue-types', connectionId, project],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/products/{id}/jira/projects/{project}/issue-types', {
          params: { path: { id: productId, project }, query: { connection_id: connectionId } },
          signal,
        }),
      ).items,
    enabled: connectionId > 0 && project !== '',
    retry: false,
    staleTime: 60_000,
  });

export const findingJiraIssuesKey = (findingId: number) =>
  [...findingsKey, 'jira-issues', findingId] as const;

export const findingJiraIssuesQuery = (findingId: number) =>
  queryOptions({
    queryKey: findingJiraIssuesKey(findingId),
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings/{id}/jira-issues', {
          params: { path: { id: findingId } },
          signal,
        }),
      ).items,
    // Pending issues are created by a job within seconds.
    refetchInterval: (query) =>
      query.state.data?.some((i) => i.state === 'pending') ? 5_000 : false,
  });

function useJiraMutation<TVariables, TData>(
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...jiraKey, name],
    mutationFn,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: jiraKey });
    },
  });
}

export const useCreateJiraConnection = () =>
  useJiraMutation('create-connection', async (body: JiraConnectionInput) =>
    unwrap(await api.POST('/settings/jira-connections', { body })),
  );

export const useUpdateJiraConnection = (id: number) =>
  useJiraMutation('update-connection', async (body: JiraConnectionInput) =>
    unwrap(await api.PUT('/settings/jira-connections/{id}', { params: { path: { id } }, body })),
  );

export const useDeleteJiraConnection = () =>
  useJiraMutation('delete-connection', async (id: number) => {
    expectOk(await api.DELETE('/settings/jira-connections/{id}', { params: { path: { id } } }));
  });

export const useTestJiraConnection = () =>
  useJiraMutation('test-connection', async (id: number) =>
    unwrap(await api.POST('/settings/jira-connections/{id}/test', { params: { path: { id } } })),
  );

export interface MappingInput {
  connection_id: number;
  project_key: string;
  issue_type_id: string;
  done_status?: string;
}

export const usePutProductJira = (productId: number) =>
  useJiraMutation('put-mapping', async (body: MappingInput) =>
    unwrap(await api.PUT('/products/{id}/jira', { params: { path: { id: productId } }, body })),
  );

export const useDeleteProductJira = (productId: number) =>
  useJiraMutation('delete-mapping', async () => {
    expectOk(await api.DELETE('/products/{id}/jira', { params: { path: { id: productId } } }));
  });

export interface TicketRequest {
  finding_ids: number[];
  grouped?: boolean;
  summary?: string;
}

/** Requests issues; the findings' issue lists and the findings list are refreshed. */
export function useCreateJiraIssues() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...jiraKey, 'create-issues'],
    mutationFn: async (body: TicketRequest) =>
      unwrap(await api.POST('/jira-issues', { body })).results,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: findingsKey });
    },
  });
}

/**
 * Links an existing Jira issue to a finding by its key, also the issue
 * that a failed request may have created.
 */
export function useLinkJiraIssue(findingId: number) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...jiraKey, 'link', findingId],
    mutationFn: async (key: string) =>
      unwrap(
        await api.POST('/findings/{id}/jira-issues', {
          params: { path: { id: findingId } },
          body: { key },
        }),
      ).items,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: findingsKey });
    },
  });
}

export function useUnlinkJiraIssue(findingId: number) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...jiraKey, 'unlink', findingId],
    mutationFn: async (issueId: number) => {
      expectOk(
        await api.DELETE('/findings/{id}/jira-issues/{issueId}', {
          params: { path: { id: findingId, issueId } },
        }),
      );
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: findingsKey });
    },
  });
}
