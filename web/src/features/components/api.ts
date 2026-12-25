import { infiniteQueryOptions, queryOptions } from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';
import type { components } from '@/api/schema';

type Schemas = components['schemas'];

export type ComponentSummary = Schemas['ComponentSummary'];
export type Component = Schemas['Component'];
export type ComponentContainer = Schemas['ComponentContainer'];
export type VersionComponent = Schemas['VersionComponent'];
export type Dependency = VersionComponent['dependency'];

export const dependencies = ['direct', 'transitive', 'unknown'] as const satisfies Dependency[];

/** The shortest search the server accepts (an index range, not a scan). */
export const minSearchLength = 2;

const componentsKey = ['components'] as const;
const nextCursor = (page: { next_cursor?: string }) => page.next_cursor ?? undefined;

export const componentSearchQuery = (q: string, includeArchived: boolean) =>
  infiniteQueryOptions({
    queryKey: [...componentsKey, 'search', q, includeArchived],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/components', {
          params: {
            query: {
              q,
              ...(includeArchived ? { include_archived: true } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: nextCursor,
    enabled: q.length >= minSearchLength,
  });

export const componentQuery = (id: number, includeArchived: boolean) =>
  queryOptions({
    queryKey: [...componentsKey, 'component', id, includeArchived],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/components/{id}', {
          params: { path: { id }, query: includeArchived ? { include_archived: true } : {} },
          signal,
        }),
      ),
  });

export const componentContainersQuery = (id: number, version: string, includeArchived: boolean) =>
  infiniteQueryOptions({
    queryKey: [...componentsKey, 'containers', id, version, includeArchived],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/components/{id}/versions', {
          params: {
            path: { id },
            query: {
              ...(version ? { version } : {}),
              ...(includeArchived ? { include_archived: true } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: nextCursor,
  });

export const versionComponentsQuery = (versionId: number) =>
  infiniteQueryOptions({
    queryKey: [...componentsKey, 'version', versionId],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/versions/{id}/components', {
          params: { path: { id: versionId }, query: pageParam ? { cursor: pageParam } : {} },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: nextCursor,
  });

/** The CSV of a version's components (finding.export); the server audits it. */
export async function exportVersionComponents(
  versionId: number,
): Promise<{ blob: Blob; name: string }> {
  const result = await api.GET('/versions/{id}/components/export', {
    params: { path: { id: versionId } },
    parseAs: 'blob',
  });
  const blob = unwrap<Blob>(result);
  const header = result.response.headers.get('Content-Disposition') ?? '';
  const match = /filename="?([^";]+)"?/.exec(header);
  return { blob, name: match?.[1] ?? `triagex-components-${versionId}.csv` };
}
