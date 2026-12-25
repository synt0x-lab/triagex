import { queryOptions } from '@tanstack/react-query';

import { ApiError, api, problemDetailValue, unwrap } from '@/api/client';
import type { components } from '@/api/schema';
import { findingsKey, listQuery } from '@/features/findings/api';

type Schemas = components['schemas'];

export type Dashboard = Schemas['Dashboard'];
export type DashboardCounts = Schemas['DashboardCounts'];
export type DashboardRanked = Schemas['DashboardRanked'];
export type DashboardTriage = Schemas['DashboardTriage'];

/**
 * The scope of a dashboard: the caller's whole view, a team or a product. The
 * global and team scopes may be narrowed to the products with a tag.
 */
export type DashboardScope =
  | { kind: 'global'; tag?: string | undefined }
  | { kind: 'team'; teamId: number; tag?: string | undefined }
  | { kind: 'product'; productId: number };

/** The product tag a scope is narrowed to. */
export const scopeTag = (scope: DashboardScope) =>
  scope.kind === 'product' ? undefined : scope.tag;

/** The tag query parameter of a scope. */
const tagParam = (scope: DashboardScope) => {
  const tag = scopeTag(scope);
  return tag ? { tag: [tag] } : {};
};

// Dashboards count findings: they live under the findings key, so that triage
// changes (which invalidate findings) refresh the live product dashboard too.
const dashboardsKey = [...findingsKey, 'dashboards'] as const;

/** The dashboard of a scope. */
export const dashboardQuery = (scope: DashboardScope) =>
  queryOptions({
    queryKey: [...dashboardsKey, scope],
    queryFn: async ({ signal }) => {
      switch (scope.kind) {
        case 'global':
          return unwrap(
            await api.GET('/dashboards/global', { params: { query: tagParam(scope) }, signal }),
          );
        case 'team':
          return unwrap(
            await api.GET('/dashboards/teams/{id}', {
              params: { path: { id: scope.teamId }, query: tagParam(scope) },
              signal,
            }),
          );
        case 'product':
          return unwrap(
            await api.GET('/dashboards/products/{id}', {
              params: { path: { id: scope.productId } },
              signal,
            }),
          );
      }
    },
  });

/** How many overdue findings the dashboard lists. */
export const oldestOverdueLimit = 5;

/** The overdue findings of a scope that were due first (live, from the findings list). */
export const oldestOverdueQuery = (scope: DashboardScope) => {
  const tag = scopeTag(scope);
  const filter = {
    teamIds: scope.kind === 'team' ? [scope.teamId] : undefined,
    productIds: scope.kind === 'product' ? [scope.productId] : undefined,
    productTags: tag ? [tag] : undefined,
    sla: ['overdue'] as const,
    sort: 'due' as const,
  };
  return queryOptions({
    queryKey: [...dashboardsKey, 'overdue', scope],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings', {
          params: { query: { ...listQuery(filter), limit: oldestOverdueLimit } },
          signal,
        }),
      ).items,
  });
};

export type Trends = Schemas['Trends'];
export type TrendPoint = Schemas['TrendPoint'];
export type TrendTTR = Schemas['TrendTTR'];
export type TrendBucket = Schemas['TrendBucket'];
export type TrendCompliance = Schemas['TrendCompliance'];

/** The ranges the trends offer: days up to yesterday (UTC, decided by the server). */
export const trendRanges = [
  { key: '30d', days: 30, interval: 'day' },
  { key: '90d', days: 90, interval: 'day' },
  { key: '1y', days: 365, interval: 'month' },
  { key: '2y', days: 731, interval: 'month' },
] as const;
export type TrendRange = (typeof trendRanges)[number];

/** The trends of a scope over a range. */
export const trendsQuery = (scope: DashboardScope, range: TrendRange) =>
  queryOptions({
    queryKey: [...dashboardsKey, 'trends', scope, range.key],
    // Days are written once a day: no need to refetch often.
    staleTime: 10 * 60 * 1000,
    queryFn: async ({ signal }) => {
      const query = { days: range.days, interval: range.interval, ...tagParam(scope) };
      switch (scope.kind) {
        case 'global':
          return unwrap(await api.GET('/dashboards/global/trends', { params: { query }, signal }));
        case 'team':
          return unwrap(
            await api.GET('/dashboards/teams/{id}/trends', {
              params: { path: { id: scope.teamId }, query },
              signal,
            }),
          );
        case 'product':
          return unwrap(
            await api.GET('/dashboards/products/{id}/trends', {
              params: { path: { id: scope.productId }, query },
              signal,
            }),
          );
      }
    },
  });

/**
 * Why the server did not compute a dashboard or trend now: the read ran
 * longer than the query timeout, or the caller (or the server) already runs as many
 * live product dashboards as allowed. Neither is a server failure, and neither is
 * retried automatically.
 */
export function unavailableReason(error: unknown): 'query_timeout' | 'busy' | undefined {
  if (!(error instanceof ApiError) || error.status !== 503) {
    return undefined;
  }
  const reason = problemDetailValue(error, 'reason');
  return reason === 'query_timeout' || reason === 'busy' ? reason : undefined;
}
