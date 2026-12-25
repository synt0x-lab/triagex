import {
  infiniteQueryOptions,
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query';

import { api, expectOk, unwrap } from '@/api/client';
import type { components, operations } from '@/api/schema';
import { findingsKey } from '@/features/findings/api';

type Schemas = components['schemas'];

export type Assessment = Schemas['Assessment'];
export type AssessmentSummary = Schemas['AssessmentSummary'];
export type AssessmentInput = Schemas['AssessmentBody'];
export type AssessmentFinding = Schemas['AssessmentFinding'];
export type AssessmentTesterInput = Schemas['AssessmentTesterInput'];
export type AssessmentType = Assessment['type'];
export type AssessmentStatus = Assessment['status'];
export type Draft = Schemas['Draft'];
export type DraftSummary = Schemas['DraftSummary'];
export type DraftInput = Schemas['DraftBody'];
export type Publication = Schemas['PublishDraftsOutputBody'];
export type OwnerAttachment = Schemas['Attachment'];

export const assessmentTypes = [
  'pentest',
  'red_team',
  'code_review',
  'audit',
  'bug_bounty',
  'other',
] as const satisfies AssessmentType[];
export const assessmentStatuses = [
  'planned',
  'in_progress',
  'reporting',
  'completed',
] as const satisfies AssessmentStatus[];

/** Limits of the server. */
export const assessmentLimits = {
  name: 200,
  products: 20,
  assets: 200,
  testers: 50,
  testerName: 128,
  publish: 200,
  files: 50,
} as const;

/**
 * Under "findings", so that an expired session is handled globally (main.tsx) and
 * a publication refreshes the finding lists.
 */
export const assessmentsKey = [...findingsKey, 'assessments'] as const;

export interface AssessmentFilter {
  status?: AssessmentStatus | undefined;
  productId?: number | undefined;
}

/** Assessments the caller sees, latest first, page by page. */
export const assessmentsQuery = (filter: AssessmentFilter) =>
  infiniteQueryOptions({
    queryKey: [...assessmentsKey, 'list', filter],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/assessments', {
          params: {
            query: {
              ...(filter.status ? { status: filter.status } : {}),
              ...(filter.productId ? { product_id: filter.productId } : {}),
              ...(pageParam ? { before_id: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: 0,
    getNextPageParam: (page) => page.next_before_id ?? undefined,
  });

export const assessmentQuery = (id: number) =>
  queryOptions({
    queryKey: [...assessmentsKey, 'assessment', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/assessments/{id}', { params: { path: { id } }, signal })),
  });

export const assessmentFindingsQuery = (id: number) =>
  queryOptions({
    queryKey: [...assessmentsKey, 'findings', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/assessments/{id}/findings', { params: { path: { id } }, signal }))
        .items,
  });

export const draftsQuery = (assessmentId: number) =>
  queryOptions({
    queryKey: [...assessmentsKey, 'drafts', assessmentId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/assessments/{id}/drafts', {
          params: { path: { id: assessmentId } },
          signal,
        }),
      ).items,
  });

export const draftQuery = (id: number) =>
  queryOptions({
    queryKey: [...assessmentsKey, 'draft', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/drafts/{id}', { params: { path: { id } }, signal })),
  });

/** The files of a draft or an assessment. */
export const ownerFilesQuery = (owner: FileOwner) =>
  queryOptions({
    queryKey: [...assessmentsKey, 'files', owner.type, owner.id],
    queryFn: async ({ signal }) =>
      owner.type === 'draft'
        ? unwrap(
            await api.GET('/drafts/{id}/attachments', {
              params: { path: { id: owner.id } },
              signal,
            }),
          ).items
        : unwrap(
            await api.GET('/assessments/{id}/attachments', {
              params: { path: { id: owner.id } },
              signal,
            }),
          ).items,
  });

/** A draft or an assessment, which have files of their own. */
export interface FileOwner {
  type: 'draft' | 'assessment';
  id: number;
}

function useAssessmentMutation<TVariables, TData>(
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...assessmentsKey, name],
    mutationFn,
    onSettled: async () => {
      await queryClient.invalidateQueries({ queryKey: assessmentsKey });
    },
  });
}

export const useCreateAssessment = () =>
  useAssessmentMutation(
    'create',
    async (input: AssessmentInput) => unwrap(await api.POST('/assessments', { body: input })).id,
  );

export const useUpdateAssessment = (id: number) =>
  useAssessmentMutation('update', async (input: AssessmentInput & { revision: number }) => {
    expectOk(await api.PUT('/assessments/{id}', { params: { path: { id } }, body: input }));
  });

export const useDeleteAssessment = (id: number) =>
  useAssessmentMutation('delete', async () => {
    expectOk(await api.DELETE('/assessments/{id}', { params: { path: { id } } }));
  });

export const useCreateDraft = (assessmentId: number) =>
  useAssessmentMutation(
    'draft-create',
    async (input: DraftInput) =>
      unwrap(
        await api.POST('/assessments/{id}/drafts', {
          params: { path: { id: assessmentId } },
          body: input,
        }),
      ).id,
  );

export const useUpdateDraft = (id: number) =>
  useAssessmentMutation('draft-update', async (input: DraftInput & { revision: number }) => {
    expectOk(await api.PUT('/drafts/{id}', { params: { path: { id } }, body: input }));
  });

export const useDeleteDraft = () =>
  useAssessmentMutation('draft-delete', async (id: number) => {
    expectOk(await api.DELETE('/drafts/{id}', { params: { path: { id } } }));
  });

/** Publishes drafts as findings; the finding lists are refreshed too. */
export const usePublishDrafts = (assessmentId: number) => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...assessmentsKey, 'publish'],
    mutationFn: async (draftIds: number[]) =>
      unwrap(
        await api.POST('/assessments/{id}/publish', {
          params: { path: { id: assessmentId } },
          body: { draft_ids: draftIds },
        }),
      ),
    onSettled: async () => {
      await queryClient.invalidateQueries({ queryKey: findingsKey });
    },
  });
};

type UploadForm = NonNullable<
  operations['upload-draft-attachment']['requestBody']
>['content']['multipart/form-data'];

/** Uploads a file of a draft or an assessment; it is bound at once. */
export const useUploadOwnerFile = (owner: FileOwner) =>
  useAssessmentMutation('file-upload', async (file: File) => {
    const form = new FormData();
    form.append('file', file, file.name);
    // openapi-fetch sends a FormData body as is; the type only describes the fields.
    const body = form as unknown as UploadForm;
    return owner.type === 'draft'
      ? unwrap(
          await api.POST('/drafts/{id}/attachments', { params: { path: { id: owner.id } }, body }),
        )
      : unwrap(
          await api.POST('/assessments/{id}/attachments', {
            params: { path: { id: owner.id } },
            body,
          }),
        );
  });

export const useDeleteOwnerFile = () =>
  useAssessmentMutation('file-delete', async (id: number) => {
    expectOk(await api.DELETE('/attachments/{id}', { params: { path: { id } } }));
  });
