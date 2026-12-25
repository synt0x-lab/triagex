import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';

import { api, expectOk, unwrap } from '@/api/client';
import type { components, operations } from '@/api/schema';
import { findingQuery, findingsKey } from '@/features/findings/api';

export type Attachment = components['schemas']['Attachment'];
export type AttachmentParent = components['schemas']['AttachmentParent'];

/** Limits of the server, shown in the upload area. */
export const attachmentLimits = { perParent: 10 } as const;

/** The file types the server accepts; the browser's picker offers them first. */
export const acceptedFiles = [
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.pdf',
  '.txt',
  '.log',
  '.md',
  '.json',
  '.xml',
  '.csv',
  '.har',
  '.yaml',
  '.yml',
  '.http',
  '.zip',
  '.gz',
  '.tgz',
  '.7z',
].join(',');

/** Under "findings", so that an expired session is handled globally (main.tsx). */
const attachmentsKey = (findingId: number) => [...findingsKey, 'attachments', findingId] as const;

/** The files of a finding: bound ones (removed ones as placeholders) and the caller's pending ones. */
export const findingAttachmentsQuery = (findingId: number) =>
  queryOptions({
    queryKey: attachmentsKey(findingId),
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings/{id}/attachments', {
          params: { path: { id: findingId } },
          signal,
        }),
      ).items,
  });

/** Where the browser downloads a file (Content-Disposition: attachment). */
export const downloadUrl = (id: number) => `/api/v1/attachments/${String(id)}/download`;

/** Where an image is shown inline. */
export const previewUrl = (id: number) => `/api/v1/attachments/${String(id)}/preview`;

/** The key of a parent, for grouping files by the comment, decision or proposal. */
export const parentKey = (type: AttachmentParent['type'], id: number) => `${type}:${String(id)}`;

/** Groups the files of a finding by their parent. */
export function byParent(attachments: readonly Attachment[]): Map<string, Attachment[]> {
  const out = new Map<string, Attachment[]>();
  for (const a of attachments) {
    if (!a.parent) {
      continue;
    }
    const key = parentKey(a.parent.type, a.parent.id);
    out.set(key, [...(out.get(key) ?? []), a]);
  }
  return out;
}

function useAttachmentMutation<TVariables, TData>(
  findingId: number,
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...findingsKey, 'attachment', name],
    mutationFn,
    onSettled: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: attachmentsKey(findingId) }),
        queryClient.invalidateQueries({ queryKey: [...findingsKey, 'events', findingId] }),
        queryClient.invalidateQueries({ queryKey: findingQuery(findingId).queryKey }),
      ]);
    },
  });
}

type UploadForm = NonNullable<
  operations['upload-finding-attachment']['requestBody']
>['content']['multipart/form-data'];

/** Uploads a file as a pending attachment of the caller. */
export const useUploadAttachment = (findingId: number) =>
  useAttachmentMutation(findingId, 'upload', async (file: File) => {
    const form = new FormData();
    form.append('file', file, file.name);
    return unwrap(
      await api.POST('/findings/{id}/attachments', {
        params: { path: { id: findingId } },
        // openapi-fetch sends a FormData body as is and lets the browser set the
        // multipart boundary; the generated type only describes the fields.
        body: form as unknown as UploadForm,
      }),
    );
  });

/** Removes one of the caller's files (pending, or of their comment). */
export const useDeleteAttachment = (findingId: number) =>
  useAttachmentMutation(findingId, 'delete', async (id: number) => {
    expectOk(await api.DELETE('/attachments/{id}', { params: { path: { id } } }));
  });

/** Removes any file for a reason (finding.triage in the global scope). */
export const usePurgeAttachment = (findingId: number) =>
  useAttachmentMutation(
    findingId,
    'purge',
    async ({ id, reason }: { id: number; reason: string }) => {
      expectOk(
        await api.POST('/attachments/{id}/purge', { params: { path: { id } }, body: { reason } }),
      );
    },
  );
