import createClient from 'openapi-fetch';

import type { components, paths } from './schema';

/** RFC 9457 problem details, as returned by the API for every error. */
export type Problem = components['schemas']['ErrorModel'];

/**
 * Typed client for the TriageX REST API. Types are generated from api/openapi.yaml.
 *
 * - The base URL is absolute because the Fetch API outside browsers (tests) does
 *   not resolve relative URLs.
 * - fetch is looked up per request instead of being captured at module load, so
 *   tests can stub globalThis.fetch.
 */
export const api = createClient<paths>({
  baseUrl: `${globalThis.location.origin}/api/v1`,
  fetch: (request) => globalThis.fetch(request),
});

/** Thrown for non-2xx API responses so that TanStack Query treats them as errors. */
export class ApiError extends Error {
  readonly status: number;
  readonly problem: Problem | undefined;

  constructor(status: number, problem?: Problem) {
    super(problem?.detail ?? problem?.title ?? `API request failed with status ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.problem = problem;
  }
}

/**
 * Unwraps an openapi-fetch result: returns the response data or throws an
 * {@link ApiError}.
 */
export function unwrap<T>(result: { data?: T; error?: Problem; response: Response }): T {
  if (result.data === undefined) {
    throw new ApiError(result.response.status, result.error);
  }
  return result.data;
}

/**
 * Checks an openapi-fetch result for operations without a response body
 * (204 No Content) and throws an {@link ApiError} for non-2xx responses.
 */
export function expectOk(result: { error?: Problem; response: Response }): void {
  if (!result.response.ok) {
    throw new ApiError(result.response.status, result.error);
  }
}

/** Returns a value attached to the first error detail of a problem, e.g. a reason code. */
export function problemDetailValue(error: unknown, key: string): unknown {
  if (!(error instanceof ApiError)) {
    return undefined;
  }
  const value = error.problem?.errors?.[0]?.value;
  if (typeof value !== 'object' || value === null) {
    return undefined;
  }
  return (value as Record<string, unknown>)[key];
}
