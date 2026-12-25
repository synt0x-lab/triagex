import './styles.css';
import '@/i18n';

import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider } from '@tanstack/react-router';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import { ApiError, problemDetailValue } from '@/api/client';
import { shouldRetry } from '@/api/retry';
import { forgetSession, sessionQueryKey } from '@/features/auth/session';
import { createAppRouter } from '@/router';

/**
 * A 401 from any API call means the session has ended (expired, logged out
 * elsewhere, password changed). Forget it and let the router send the user to the
 * login page. Requests of the authentication screens themselves (keys starting
 * with "auth") handle their own errors.
 */
function onApiError(error: Error, key: readonly unknown[] | undefined) {
  if (error instanceof ApiError && error.status === 401 && key?.[0] !== 'auth') {
    forgetSession(queryClient);
    void router.invalidate();
    return;
  }
  // The session became restricted while in use (an administrator reset the
  // password, or the instance now requires a second factor): read it again, and
  // the router leads to the page of the restriction.
  const reason = problemDetailValue(error, 'reason');
  if (
    error instanceof ApiError &&
    error.status === 403 &&
    (reason === 'password_change_required' || reason === 'mfa_enrollment_required')
  ) {
    void queryClient
      .invalidateQueries({ queryKey: sessionQueryKey })
      .then(() => router.invalidate());
  }
}

const queryClient = new QueryClient({
  queryCache: new QueryCache({
    onError: (error, query) => {
      onApiError(error, query.queryKey);
    },
  }),
  mutationCache: new MutationCache({
    onError: (error, _variables, _context, mutation) => {
      onApiError(error, mutation.options.mutationKey);
    },
  }),
  defaultOptions: {
    queries: {
      // Avoid refetch storms on large triage lists; screens opt in where needed.
      refetchOnWindowFocus: false,
      retry: shouldRetry,
    },
  },
});

const router = createAppRouter(queryClient);

const container = document.getElementById('root');
if (!container) {
  throw new Error('Root element #root not found');
}

createRoot(container).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
);
