import { queryOptions, useMutation, useQueryClient } from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { findingsKey } from '@/features/findings/api';

type Schemas = components['schemas'];

export type IntelStatus = Schemas['IntelStatus'];
export type IntelKindStatus = Schemas['IntelKindStatus'];
export type IntelLoad = Schemas['IntelLoad'];
export type IntelLoadResult = Schemas['IntelLoadResult'];
export type IntelKind = 'kev' | 'epss';

export const intelKinds = ['kev', 'epss'] as const satisfies IntelKind[];

/** The largest file the server accepts (intel.MaxFileSize). */
export const maxIntelFileSize = 64 << 20;

const intelKey = ['intel'] as const;

/**
 * The state of the vulnerability intelligence: readable with finding.view
 * anywhere. While a load is being applied, it is polled so that the page shows when
 * the findings are up to date.
 */
export const intelStatusQuery = queryOptions({
  queryKey: [...intelKey, 'status'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/intel', { signal })),
  refetchInterval: (query) =>
    query.state.data?.kev.applying || query.state.data?.epss.applying ? 5000 : false,
});

export interface LoadIntelInput {
  kind: IntelKind;
  file: Blob;
  force: boolean;
}

/** Loads a KEV or EPSS file as it is published; the server applies it in the background. */
export function useLoadIntel() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...intelKey, 'load'],
    mutationFn: async ({ kind, file, force }: LoadIntelInput) => {
      const options = {
        params: { query: force ? { force: true } : {} },
        // The file as it is: openapi-fetch would serialize it as JSON otherwise.
        body: file as unknown as string,
        bodySerializer: (body: unknown) => body as Blob,
        headers: { 'Content-Type': 'application/octet-stream' },
      };
      return unwrap(
        kind === 'kev'
          ? await api.POST('/intel/kev', options)
          : await api.POST('/intel/epss', options),
      );
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: intelKey });
      // Badges change once the job applied the load; the status poll shows when.
      await queryClient.invalidateQueries({ queryKey: findingsKey });
    },
  });
}

/** Switches the daily download (settings.manage in the global scope). */
export function useSetIntelDownload() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...intelKey, 'download'],
    mutationFn: async (enabled: boolean) =>
      unwrap(await api.PUT('/intel/download', { body: { enabled } })),
    onSuccess: (data) => {
      queryClient.setQueryData(intelStatusQuery.queryKey, data);
    },
  });
}

/** An EPSS score or percentile (0 to 1, as text) as a percentage. */
export function epssPercent(value: string, locale: string): string {
  const n = Number(value);
  return new Intl.NumberFormat(locale, {
    style: 'percent',
    maximumFractionDigits: n < 0.1 ? 2 : 1,
  }).format(n);
}
