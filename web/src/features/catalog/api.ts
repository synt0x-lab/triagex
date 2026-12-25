import {
  infiniteQueryOptions,
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query';

import { api, expectOk, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import type { ListFilterValue } from '@/components/list-controls';

type Schemas = components['schemas'];

export type Team = Schemas['Team'];
export type Product = Schemas['Product'];
export type Asset = Schemas['Asset'];
export type AssetVersion = Schemas['AssetVersion'];
export type Tag = Schemas['Tag'];
export type VersionArchiving = Schemas['VersionArchivingSettings'];
export type ArchivingMode = VersionArchiving['mode'];
export type ProductArchiving = Schemas['ProductArchivingBody'];
export type VersionArchivingPreview = Schemas['VersionArchivingPreview'];

export type Criticality = Product['criticality'];
export type AssetCriticality = Asset['criticality'];
export type AssetType = Asset['type'];
export type Environment = Asset['environment'];
export type Exposure = Asset['exposure'];
export type VersionKind = AssetVersion['kind'];
export type VersionState = AssetVersion['state'];

export type TeamInput = Schemas['CreateTeamInputBody'];
export type TeamPatch = Schemas['UpdateTeamInputBody'];
export type ProductInput = Schemas['CreateProductInputBody'];
export type ProductPatch = Schemas['UpdateProductInputBody'];
export type AssetInput = Schemas['CreateAssetInputBody'];
export type AssetPatch = Schemas['UpdateAssetInputBody'];
export type VersionInput = Schemas['NewVersion'];
export type VersionPatch = Schemas['UpdateVersionInputBody'];

// Enum values in display order, typed against the API schema.
export const criticalities = ['critical', 'high', 'medium', 'low'] as const satisfies Criticality[];
export const assetCriticalities = [
  'inherit',
  ...criticalities,
] as const satisfies AssetCriticality[];
export const assetTypes = [
  'repository',
  'container_image',
  'web_application',
  'host',
  'cloud_account',
  'kubernetes_cluster',
  'package',
  'other',
] as const satisfies AssetType[];
export const environments = [
  'production',
  'staging',
  'development',
  'test',
  'none',
] as const satisfies Environment[];
export const exposures = [
  'internet_facing',
  'internal',
  'isolated',
  'unknown',
] as const satisfies Exposure[];
/** Asset types that can have several versions (mirrors catalog.AssetType.Versioned). */
export const versionedAssetTypes: readonly AssetType[] = [
  'repository',
  'container_image',
  'package',
  'other',
];
export const versionKinds = ['branch', 'release'] as const satisfies VersionKind[];
export const versionStates = [
  'active',
  'maintained',
  'end_of_life',
  'archived',
] as const satisfies VersionState[];

/** Filters shared by all catalog lists; tag only for products and assets. */
export type ListFilter = ListFilterValue & { tag?: string | undefined };

/** Query parameters of a list request; empty values are left out. */
function listQuery(filter: ListFilter, cursor: string) {
  return {
    ...(filter.q.trim() ? { q: filter.q.trim() } : {}),
    ...(filter.includeArchived ? { include_archived: true } : {}),
    ...(cursor ? { cursor } : {}),
  };
}

/** The tag filter of product and asset lists. */
function tagQuery(filter: ListFilter) {
  return filter.tag ? { tag: [filter.tag] } : {};
}

const nextCursor = (page: { next_cursor?: string }) => page.next_cursor ?? undefined;

/**
 * Query keys. Every catalog key starts with "catalog", so a change can simply
 * invalidate all of them: lists embed references (team and product names) that
 * any change may affect, and the lists are small.
 */
export const catalogKey = ['catalog'] as const;

export const teamsQuery = (filter: ListFilter) =>
  infiniteQueryOptions({
    queryKey: [...catalogKey, 'teams', filter],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(await api.GET('/teams', { params: { query: listQuery(filter, pageParam) }, signal })),
    initialPageParam: '',
    getNextPageParam: nextCursor,
  });

/** All active teams, e.g. for a team picker (instances have tens of teams, not thousands). */
export const teamOptionsQuery = queryOptions({
  queryKey: [...catalogKey, 'team-options'],
  queryFn: async ({ signal }) =>
    unwrap(await api.GET('/teams', { params: { query: { limit: 200 } }, signal })).items,
});

/** All active products, e.g. for a product picker. */
export const productOptionsQuery = queryOptions({
  queryKey: [...catalogKey, 'product-options'],
  queryFn: async ({ signal }) =>
    unwrap(await api.GET('/products', { params: { query: { limit: 200 } }, signal })).items,
});

export const teamQuery = (id: number) =>
  queryOptions({
    queryKey: [...catalogKey, 'team', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/teams/{id}', { params: { path: { id } }, signal })),
  });

export const productsQuery = (filter: ListFilter, teamId?: number) =>
  infiniteQueryOptions({
    queryKey: [...catalogKey, 'products', filter, teamId ?? null],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/products', {
          params: {
            query: {
              ...listQuery(filter, pageParam),
              ...tagQuery(filter),
              ...(teamId ? { team_id: teamId } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: nextCursor,
  });

export const productQuery = (id: number) =>
  queryOptions({
    queryKey: [...catalogKey, 'product', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/products/{id}', { params: { path: { id } }, signal })),
  });

export const assetsQuery = (filter: ListFilter, productId: number) =>
  infiniteQueryOptions({
    queryKey: [...catalogKey, 'assets', filter, productId],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/assets', {
          params: {
            query: { ...listQuery(filter, pageParam), ...tagQuery(filter), product_id: productId },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: nextCursor,
  });

export const assetQuery = (id: number) =>
  queryOptions({
    queryKey: [...catalogKey, 'asset', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/assets/{id}', { params: { path: { id } }, signal })),
  });

export const versionsQuery = (filter: ListFilter, assetId: number) =>
  infiniteQueryOptions({
    queryKey: [...catalogKey, 'versions', filter, assetId],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/assets/{id}/versions', {
          params: { path: { id: assetId }, query: listQuery(filter, pageParam) },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: nextCursor,
  });

/**
 * A catalog change. The mutation key starts with "catalog", so an expired session
 * is handled globally (see main.tsx); all catalog queries are refreshed afterwards.
 */
function useCatalogMutation<TVariables, TData>(
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...catalogKey, name],
    mutationFn,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: catalogKey });
    },
  });
}

export const useCreateTeam = () =>
  useCatalogMutation('create-team', async (body: TeamInput) =>
    unwrap(await api.POST('/teams', { body })),
  );

export const useUpdateTeam = (id: number) =>
  useCatalogMutation('update-team', async (body: TeamPatch) =>
    unwrap(await api.PATCH('/teams/{id}', { params: { path: { id } }, body })),
  );

export const useDeleteTeam = (id: number) =>
  useCatalogMutation('delete-team', async () => {
    expectOk(await api.DELETE('/teams/{id}', { params: { path: { id } } }));
  });

export const useCreateProduct = () =>
  useCatalogMutation('create-product', async (body: ProductInput) =>
    unwrap(await api.POST('/products', { body })),
  );

/** The instance setting of automatic version archiving; every user reads it. */
export const versionArchivingQuery = queryOptions({
  queryKey: [...catalogKey, 'version-archiving'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/settings/version-archiving', { signal })),
});

/** What the archiving job would archive now, and its last run (settings.manage). */
export const versionArchivingPreviewQuery = queryOptions({
  queryKey: [...catalogKey, 'version-archiving', 'preview'],
  queryFn: async ({ signal }) =>
    unwrap(await api.GET('/settings/version-archiving/preview', { signal })),
});

export const useSetVersionArchiving = () =>
  useCatalogMutation('update-version-archiving', async (body: VersionArchiving) =>
    unwrap(await api.PUT('/settings/version-archiving', { body })),
  );

export const useSetProductArchiving = (id: number) =>
  useCatalogMutation('set-product-archiving', async (body: ProductArchiving) =>
    unwrap(await api.PUT('/products/{id}/version-archiving', { params: { path: { id } }, body })),
  );

export const useUpdateProduct = (id: number) =>
  useCatalogMutation('update-product', async (body: ProductPatch) =>
    unwrap(await api.PATCH('/products/{id}', { params: { path: { id } }, body })),
  );

export const useDeleteProduct = (id: number) =>
  useCatalogMutation('delete-product', async () => {
    expectOk(await api.DELETE('/products/{id}', { params: { path: { id } } }));
  });

export const useCreateAsset = () =>
  useCatalogMutation('create-asset', async (body: AssetInput) =>
    unwrap(await api.POST('/assets', { body })),
  );

export const useUpdateAsset = (id: number) =>
  useCatalogMutation('update-asset', async (body: AssetPatch) =>
    unwrap(await api.PATCH('/assets/{id}', { params: { path: { id } }, body })),
  );

export const useDeleteAsset = (id: number) =>
  useCatalogMutation('delete-asset', async () => {
    expectOk(await api.DELETE('/assets/{id}', { params: { path: { id } } }));
  });

export const useCreateVersion = (assetId: number) =>
  useCatalogMutation('create-version', async (body: VersionInput) =>
    unwrap(await api.POST('/assets/{id}/versions', { params: { path: { id: assetId } }, body })),
  );

export const useUpdateVersion = () =>
  useCatalogMutation('update-version', async ({ id, ...body }: VersionPatch & { id: number }) =>
    unwrap(await api.PATCH('/versions/{id}', { params: { path: { id } }, body })),
  );

export const useDeleteVersion = () =>
  useCatalogMutation('delete-version', async (id: number) => {
    expectOk(await api.DELETE('/versions/{id}', { params: { path: { id } } }));
  });

/**
 * The instance's tag catalog, ordered by name: at most 500 tags, read
 * whole. Its key starts with "catalog", so catalog changes refresh the usage.
 */
export const tagsQuery = queryOptions({
  queryKey: [...catalogKey, 'tags'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/tags', { signal })).items,
});

export const useCreateTag = () =>
  useCatalogMutation('create-tag', async (body: { name: string; description?: string }) =>
    unwrap(await api.POST('/tags', { body })),
  );

export const useUpdateTag = () =>
  useCatalogMutation(
    'update-tag',
    async ({ id, description }: { id: number; description: string }) =>
      unwrap(await api.PATCH('/tags/{id}', { params: { path: { id } }, body: { description } })),
  );

export const useDeleteTag = () =>
  useCatalogMutation('delete-tag', async (id: number) => {
    expectOk(await api.DELETE('/tags/{id}', { params: { path: { id } } }));
  });
