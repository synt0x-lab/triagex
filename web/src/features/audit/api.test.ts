import { describe, expect, it } from 'vitest';

import { dayStart } from './api';

describe('dayStart', () => {
  it('is local midnight of the day', () => {
    expect(dayStart('2026-11-12')).toBe(new Date(2026, 10, 12).toISOString());
  });

  it('shifts by whole days across month ends', () => {
    expect(dayStart('2026-11-30', 1)).toBe(new Date(2026, 11, 1).toISOString());
  });

  it.each(['', '2026-11', '12.11.2026', '2026-02-30', '2026-13-01'])('rejects %j', (value) => {
    expect(dayStart(value)).toBeUndefined();
  });
});
