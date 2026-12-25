import { ApiError, problemDetailValue } from '@/api/client';

// Reasons of 503s that a repeated request does not fix: a query the server stopped for
// running too long, a live dashboard refused because one is already running.
// The user decides when to try again.
const noRetryReasons = new Set(['query_timeout', 'busy']);

/**
 * Whether a failed query is retried (once). Retrying a 4xx does not help, and a 401
 * must take effect immediately.
 */
export function shouldRetry(failureCount: number, error: unknown): boolean {
  if (failureCount >= 1) {
    return false;
  }
  if (!(error instanceof ApiError)) {
    return true;
  }
  return error.status >= 500 && !noRetryReasons.has(String(problemDetailValue(error, 'reason')));
}
