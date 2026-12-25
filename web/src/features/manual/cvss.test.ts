import { describe, expect, it } from 'vitest';

import { defaultValues, formatVector, parseVector } from '@/features/manual/cvss';

describe('CVSS vectors', () => {
  it('formats and parses CVSS 3.1 base vectors', () => {
    const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
    const parsed = parseVector(vector);
    expect(parsed?.version).toBe('3.1');
    expect(parsed && formatVector(parsed.version, parsed.values)).toBe(vector);
  });

  it('leaves out CVSS 4.0 metrics that are not defined', () => {
    const values = { ...defaultValues('4.0'), E: 'A', U: 'Red' };
    const vector = formatVector('4.0', values);
    expect(vector).toBe(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A/U:Red',
    );
    expect(parseVector(vector)?.values).toEqual(values);
  });

  it('refuses vectors the calculator cannot show', () => {
    for (const v of [
      '',
      'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H',
      'CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      'CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P',
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H',
    ]) {
      expect(parseVector(v), v).toBeUndefined();
    }
  });
});
