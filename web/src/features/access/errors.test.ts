import { renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { ApiError } from '@/api/client';

import { useAccessErrorMessage } from './errors';

function message(error: unknown) {
  const { result } = renderHook(() => useAccessErrorMessage());
  return result.current(error);
}

const problem = (status: number, detail: { location?: string; value?: unknown }) =>
  new ApiError(status, { type: 'about:blank', title: 'x', status, errors: [detail] });

describe('useAccessErrorMessage', () => {
  it.each([
    [problem(409, { value: { reason: 'last_admin' } }), 'last active instance administrator'],
    [problem(409, { location: 'body.email', value: { reason: 'email_taken' } }), 'already in use'],
    [problem(409, { value: { reason: 'self' } }), 'your own account'],
    [problem(409, { value: { reason: 'unknown_reason' } }), 'could not be saved'],
    [
      problem(409, { location: 'body.name', value: { reason: 'token_name_taken' } }),
      'already has a token with this name',
    ],
    [
      problem(422, { location: 'body.expires_at', value: { field: 'expires_at' } }),
      'The value of “Expires” is not valid.',
    ],
    [
      problem(422, { location: 'body.password', value: { reason: 'too_short', min_length: 12 } }),
      'at least 12 characters',
    ],
    [
      problem(422, { location: 'body.password', value: { reason: 'contains_username' } }),
      'must not contain the username',
    ],
    [
      problem(422, { location: 'body.password', value: { reason: 'breached' } }),
      'too common or known from data breaches',
    ],
    [
      problem(422, { location: 'body.scope_id', value: { reason: 'invalid', field: 'scope_id' } }),
      'The value of “Scope” is not valid.',
    ],
    // Schema violations only carry the location.
    [problem(422, { location: 'body.username' }), 'The value of “Username” is not valid.'],
    [problem(422, { location: 'body.unknown' }), 'could not be saved'],
    [new ApiError(403), 'You are not allowed to do this.'],
    [new ApiError(404), 'no longer exists'],
    [new Error('network'), 'could not be saved'],
  ])('explains %#', (error, expected) => {
    expect(message(error)).toContain(expected);
  });
});
