import { renderHook } from '@testing-library/react';
import i18n from 'i18next';
import { describe, expect, it } from 'vitest';

import { ApiError } from '@/api/client';

import { useCatalogErrorMessage } from './errors';

function message(error: unknown) {
  const { result } = renderHook(() => useCatalogErrorMessage());
  return result.current(error);
}

const problem = (status: number, detail: { location?: string; value?: unknown }) =>
  new ApiError(status, { type: 'about:blank', title: 'x', status, errors: [detail] });

describe('useCatalogErrorMessage', () => {
  it.each([
    [problem(409, { value: { reason: 'not_empty' } }), 'This object is not empty.'],
    [problem(409, { value: { reason: 'unknown_reason' } }), 'could not be saved'],
    [
      problem(422, { location: 'body.slug', value: { reason: 'invalid', field: 'slug' } }),
      'The value of “Slug” is not valid.',
    ],
    // Schema violations only carry the location.
    [problem(422, { location: 'body.identifier' }), 'The value of “Identifier” is not valid.'],
    [problem(422, { location: 'body.unknown' }), 'could not be saved'],
    [new ApiError(403), 'You are not allowed to do this.'],
    // Lowering a criticality is the security team's.
    [
      problem(403, { value: { reason: 'criticality_lowered' } }),
      'the security team makes this change',
    ],
    [new ApiError(404), 'This object no longer exists.'],
    [new Error('network'), 'could not be saved'],
  ])('explains %#', (error, expected) => {
    expect(message(error)).toContain(expected);
  });

  it('translates', async () => {
    await i18n.changeLanguage('de');
    expect(message(problem(409, { value: { reason: 'slug_taken' } }))).toBe(
      'Dieses Kürzel wird bereits verwendet.',
    );
  });
});
