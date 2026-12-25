import { describe, expect, it } from 'vitest';

import { niceMax, runs } from './scale';

describe('niceMax', () => {
  it('rounds up to 1, 2, 2.5 or 5 times a power of ten', () => {
    expect([0, 1, 3, 7, 21, 250, 251, 999].map(niceMax)).toEqual([1, 1, 5, 10, 25, 250, 500, 1000]);
  });
});

describe('runs', () => {
  it('splits at gaps and where reconstructed points begin', () => {
    const values = [1, 2, null, 4, 5, 6, null, 8];
    const reconstructed = [false, false, false, false, true, false, false, false];
    expect(runs(values.length, (i) => values[i] != null, reconstructed)).toEqual([
      { from: 0, to: 1, faded: false },
      // A segment touching a reconstructed point is faded.
      { from: 3, to: 5, faded: true },
      // An isolated point is a run of its own.
      { from: 7, to: 7, faded: false },
    ]);
    const rec2 = [false, false, false, false, false, true, false, false];
    expect(runs(values.length, (i) => values[i] != null, rec2).slice(1, 3)).toEqual([
      { from: 3, to: 4, faded: false },
      { from: 4, to: 5, faded: true },
    ]);
  });
});
