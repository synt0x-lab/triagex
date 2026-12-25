import { describe, expect, it } from 'vitest';

import { ApiError } from './client';
import { shouldRetry } from './retry';

function withReason(status: number, reason: string) {
  return new ApiError(status, {
    type: 'about:blank',
    title: 'x',
    status,
    errors: [{ message: reason, value: { reason } }],
  });
}

describe('shouldRetry', () => {
  it('retries server and network failures once', () => {
    expect(shouldRetry(0, new ApiError(500))).toBe(true);
    expect(shouldRetry(0, new TypeError('network'))).toBe(true);
    expect(shouldRetry(1, new ApiError(500))).toBe(false);
  });

  it('never retries client errors', () => {
    expect(shouldRetry(0, new ApiError(401))).toBe(false);
    expect(shouldRetry(0, new ApiError(404))).toBe(false);
  });

  it('leaves bounded reads to the user', () => {
    expect(shouldRetry(0, withReason(503, 'query_timeout'))).toBe(false);
    expect(shouldRetry(0, withReason(503, 'busy'))).toBe(false);
    expect(shouldRetry(0, withReason(503, 'search_busy'))).toBe(true);
  });
});
