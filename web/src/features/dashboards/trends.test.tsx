import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { renderWithQuery } from '@/test/render';

import type { DashboardCounts, Trends } from './api';
import { TrendsView } from './trends';

function counts(c: Partial<Omit<DashboardCounts, 'total'>> = {}): DashboardCounts {
  const n = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0, ...c };
  return { ...n, total: Object.values(n).reduce((a, b) => a + b, 0) };
}

const none = { findings: 0 };
const ttrNone = { critical: none, high: none, medium: none, low: none, info: none, unknown: none };
const buckets = [
  { from_days: 0, to_days: 1 },
  { from_days: 1, to_days: 2 },
  { from_days: 2, to_days: 3 },
  { from_days: 3, to_days: 5 },
  { from_days: 5, to_days: 7 },
  { from_days: 7, to_days: 10 },
  { from_days: 10, to_days: 15 },
  { from_days: 15 },
];

function point(from: string, days: number, reconstructed = false) {
  return {
    from,
    to: from,
    days,
    reconstructed,
    active: counts({ critical: 2, high: 1 }),
    overdue: counts({ critical: 1 }),
    new: counts({ high: 1 }),
    mitigated: counts(),
    remediated: counts(),
    remediated_late: counts(),
    ttr: ttrNone,
  };
}

const data: Trends = {
  scope: 'global',
  tags: [],
  from: '2026-02-08',
  to: '2026-02-10',
  interval: 'day',
  points: [point('2026-02-08', 1, true), point('2026-02-09', 0), point('2026-02-10', 1)],
  ttr: {
    ...ttrNone,
    critical: { findings: 3, median: 6, p90: 7 },
    high: { findings: 1, median: 0, p90: 0 },
  },
  ttr_buckets: buckets,
  compliance: [
    {
      month: '2026-01-01',
      met: counts({ critical: 3 }),
      late: counts({ high: 1 }),
      open: counts(),
    },
    { month: '2026-02-01', met: counts(), late: counts(), open: counts() },
  ],
  compliance_as_of: '2026-02-11T00:05:00Z',
};

describe('TrendsView', () => {
  it('shows compliance in percent and remediation times as ranges', () => {
    renderWithQuery(<TrendsView data={data} idPrefix="t" />);

    const compliance = screen.getByRole('region', { name: 'SLA compliance by due month' });
    const rows = within(compliance).getAllByRole('row');
    // Header and January; February had nothing due.
    expect(rows).toHaveLength(2);
    expect(rows[1]).toHaveTextContent('75 %');
    expect(rows[1]).toHaveTextContent('3 / 1 / 0');

    // The summary table (the chart's table alternative comes after it).
    const ttr = within(screen.getByRole('region', { name: 'Time to remediate' })).getAllByRole(
      'table',
    )[0];
    if (!ttr) {
      throw new Error('no table');
    }
    const critical = within(ttr).getByRole('row', { name: /Critical/ });
    expect(critical).toHaveTextContent('10–15 days');
    expect(critical).toHaveTextContent('over 15 days');
    expect(within(ttr).getByRole('row', { name: /High/ })).toHaveTextContent('under 1 day');
  });

  it('marks reconstructed days and gaps in the table alternative', async () => {
    renderWithQuery(<TrendsView data={data} idPrefix="t" />);
    const chart = screen.getByRole('figure', { name: 'Active findings' });
    expect(within(chart).getByText(/Faded: reconstructed/)).toBeInTheDocument();

    await userEvent.setup().click(within(chart).getByText('Show as table'));
    const rows = within(chart).getAllByRole('row');
    expect(rows[1]).toHaveTextContent(/reconstructed/);
    expect(rows[1]).toHaveTextContent('2'); // critical
    expect(rows[2]).toHaveTextContent('no data');
  });

  it('explains how to get history when there is none', () => {
    renderWithQuery(
      <TrendsView data={{ ...data, points: [point('2026-02-08', 0)] }} idPrefix="t" />,
    );
    expect(screen.getByText(/No history yet/)).toBeInTheDocument();
  });
});
