import {
  infiniteQueryOptions,
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';
import type { components, operations } from '@/api/schema';

type Schemas = components['schemas'];

export type Notification = Schemas['Notification'];
export type NotificationKind = Notification['kind'];
export type NotificationPreferences = Schemas['NotificationPreferences'];
export type NotificationPreference = Schemas['NotificationPreference'];
export type PreferenceChange = Schemas['PreferenceChange'];
export type Delivery = NotificationPreference['delivery'];
export type EmailLocale = NotificationPreferences['default_locale'];
export type EmailDelivery = Schemas['EmailDelivery'];
export type DeliveryStatus = EmailDelivery['status'];
type PreferencesBody =
  operations['set-notification-preferences']['requestBody']['content']['application/json'];

/** How often the unread count is refreshed while the page is visible. */
export const unreadPollInterval = 60_000;

export const notificationsKey = ['notifications'] as const;

/** The number of unread notifications, polled while the page is visible. */
export const unreadCountQuery = queryOptions({
  queryKey: [...notificationsKey, 'unread-count'],
  queryFn: async ({ signal }) =>
    unwrap(await api.GET('/notifications/unread-count', { signal })).count,
  refetchInterval: unreadPollInterval,
  // TanStack Query pauses intervals in hidden tabs by default; stated for clarity.
  refetchIntervalInBackground: false,
});

/** The caller's notifications, newest first. */
export const notificationsQuery = (unread: boolean) =>
  infiniteQueryOptions({
    queryKey: [...notificationsKey, 'list', { unread }],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/notifications', {
          params: { query: { unread, limit: 50, ...(pageParam ? { cursor: pageParam } : {}) } },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/** Marks the given notifications, or all of them, as read. */
export function useMarkRead() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...notificationsKey, 'read'],
    mutationFn: async (target: { ids: number[] } | { all: true }) =>
      unwrap(await api.POST('/notifications/read', { body: target })).updated,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: notificationsKey });
    },
  });
}

export const preferencesKey = [...notificationsKey, 'preferences'] as const;

export const preferencesQuery = queryOptions({
  queryKey: preferencesKey,
  queryFn: async ({ signal }) => unwrap(await api.GET('/notifications/preferences', { signal })),
});

/** Changes notification settings; the answer replaces the cached settings. */
export function useSetPreferences() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...preferencesKey, 'set'],
    mutationFn: async (body: PreferencesBody) =>
      unwrap(await api.PUT('/notifications/preferences', { body })),
    onSuccess: (data) => {
      queryClient.setQueryData(preferencesKey, data);
    },
  });
}

/** E-mail deliveries, for administrators. */
export const deliveriesQuery = (status: DeliveryStatus | undefined) =>
  infiniteQueryOptions({
    queryKey: ['email-deliveries', { status }],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/email/deliveries', {
          params: {
            query: {
              limit: 50,
              ...(status ? { status } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/** People who can be mentioned in a comment on the finding, matching q. */
export const mentionableUsersQuery = (findingId: number, q: string) =>
  queryOptions({
    queryKey: ['findings', 'mentionable', findingId, q],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings/{id}/mentionable-users', {
          params: { path: { id: findingId }, query: q ? { q } : {} },
          signal,
        }),
      ).items,
    staleTime: 30_000,
  });
