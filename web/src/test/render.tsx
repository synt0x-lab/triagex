import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router';
import { render } from '@testing-library/react';
import type { ReactElement } from 'react';

function testQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
}

/**
 * Renders ui with a fresh, retry-free QueryClient, which is returned for
 * assertions. prepare can seed the cache first, e.g. with the session.
 */
export function renderWithQuery(ui: ReactElement, prepare?: (queryClient: QueryClient) => void) {
  const queryClient = testQueryClient();
  prepare?.(queryClient);
  return {
    queryClient,
    ...render(<QueryClientProvider client={queryClient}>{ui}</QueryClientProvider>),
  };
}

/**
 * {@link renderWithQuery} inside a router, for components with links. The router
 * renders asynchronously: query the result with findBy….
 */
export function renderWithRouter(ui: ReactElement, prepare?: (queryClient: QueryClient) => void) {
  const queryClient = testQueryClient();
  prepare?.(queryClient);
  const router = createRouter({
    routeTree: createRootRoute({ component: () => ui }),
    history: createMemoryHistory({ initialEntries: ['/'] }),
  });
  return {
    queryClient,
    router,
    ...render(
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    ),
  };
}
