import { describe, expect, it } from 'vitest';

import { safeRedirect } from './safe-redirect';

describe('safeRedirect', () => {
  it.each([
    ['/findings', '/findings'],
    ['/findings?severity=high#top', '/findings?severity=high#top'],
    ['/', '/'],
  ])('accepts the same-origin path %s', (target, want) => {
    expect(safeRedirect(target)).toBe(want);
  });

  it.each([
    [undefined],
    [42],
    [''],
    ['findings'],
    ['https://evil.example/'],
    ['//evil.example/path'],
    ['/\\evil.example/path'],
    ['javascript:alert(1)'],
    ['/login'],
    ['/login?redirect=/x'],
  ])('rejects %s', (target) => {
    expect(safeRedirect(target)).toBe('/');
  });
});
