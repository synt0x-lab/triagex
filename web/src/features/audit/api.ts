import { infiniteQueryOptions } from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';
import type { components, operations } from '@/api/schema';

export type AuditEvent = components['schemas']['AuditEvent'];
type ListQuery = NonNullable<operations['list-audit-events']['parameters']['query']>;
export type AuditCategory = NonNullable<ListQuery['category']>;
export type AuditOutcome = AuditEvent['outcome'];

/** The categories of GET /audit-events, in the server's order (internal/audit). */
export const auditCategories: readonly AuditCategory[] = [
  'auth',
  'user',
  'role',
  'service_account',
  'token',
  'team',
  'product',
  'asset',
  'version',
  'scan',
  'triage_policy',
  'sla_policy',
  'finding_events',
  'saved_filter',
  'tag',
  'finding',
  'settings',
  'jira',
  'attachment',
];

export const auditOutcomes: readonly AuditOutcome[] = ['success', 'failure', 'denied'];

export interface AuditFilter {
  category?: AuditCategory | undefined;
  outcome?: AuditOutcome | undefined;
  actorId?: number | undefined;
  targetType?: string | undefined;
  targetId?: string | undefined;
  /** Events at or after this instant (ISO 8601). */
  from?: string | undefined;
  /** Events before this instant (ISO 8601). */
  to?: string | undefined;
}

/**
 * The start of a local calendar day ("2026-11-12", as from a date input) as an
 * instant, optionally shifted by whole days; undefined for an empty or invalid day.
 */
export function dayStart(value: string, addDays = 0): string | undefined {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) {
    return undefined;
  }
  const [y, m, d] = match.slice(1).map(Number) as [number, number, number];
  const date = new Date(y, m - 1, d);
  // Reject days that do not exist, which Date silently rolls over (2026-02-30).
  if (date.getFullYear() !== y || date.getMonth() !== m - 1 || date.getDate() !== d) {
    return undefined;
  }
  date.setDate(d + addDays);
  return date.toISOString();
}

/** Audit events, newest first. */
export const auditEventsQuery = (filter: AuditFilter) =>
  infiniteQueryOptions({
    queryKey: ['audit', 'events', filter],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/audit-events', {
          params: {
            query: {
              ...(filter.category ? { category: filter.category } : {}),
              ...(filter.outcome ? { outcome: filter.outcome } : {}),
              ...(filter.actorId ? { actor_id: filter.actorId } : {}),
              ...(filter.targetType ? { target_type: filter.targetType } : {}),
              ...(filter.targetType && filter.targetId ? { target_id: filter.targetId } : {}),
              ...(filter.from ? { from: filter.from } : {}),
              ...(filter.to ? { to: filter.to } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });
