import { useInfiniteQuery } from '@tanstack/react-query';

import { type AssetVersion, versionsQuery } from '@/features/catalog/api';

const noVersions: readonly AssetVersion[] = [];

/** The active versions of an asset (the first page, which the API sizes generously). */
export function useAssetVersions(assetId: number) {
  const versions = useInfiniteQuery(versionsQuery({ q: '', includeArchived: false }, assetId));
  return {
    ...versions,
    versions: versions.data?.pages.flatMap((p) => p.items) ?? noVersions,
  };
}
