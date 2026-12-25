import { queryOptions, useQuery } from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';

export const serverVersionQuery = queryOptions({
  queryKey: ['system', 'version'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/system/version', { signal })),
  // The version only changes when the server is redeployed.
  staleTime: Infinity,
});

export function useServerVersion() {
  return useQuery(serverVersionQuery);
}
