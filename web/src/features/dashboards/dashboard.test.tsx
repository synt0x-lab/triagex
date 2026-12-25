import { screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { renderWithRouter } from '@/test/render';

import type { Dashboard as DashboardData, DashboardCounts } from './api';
import { DashboardView } from './dashboard';

function counts(c: Partial<Omit<DashboardCounts, 'total'>> = {}): DashboardCounts {
  const n = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0, ...c };
  return { ...n, total: Object.values(n).reduce((a, b) => a + b, 0) };
}

const team = { id: 3, slug: 'alpha', name: 'Alpha' };

const data: DashboardData = {
  scope: 'global',
  tags: [],
  live: false,
  as_of: '2026-12-01T10:00:00Z',
  week_from: '2026-11-25T00:00:00Z',
  month_from: '2026-11-02T00:00:00Z',
  products: 2,
  active: counts({ critical: 2, high: 3, unknown: 1 }),
  overdue: counts({ critical: 1 }),
  due_soon: counts(),
  triage: {
    new: counts({ critical: 1, high: 2 }),
    confirmed: counts({ critical: 1 }),
    false_positive: counts(),
    risk_accepted: counts(),
    not_applicable: counts(),
    duplicate: counts(),
  },
  new_week: counts({ high: 2 }),
  new_month: counts({ high: 4 }),
  mitigated_week: counts(),
  mitigated_month: counts({ low: 1 }),
  kev: counts({ critical: 1 }),
  priorities: { p1: counts({ critical: 1 }), p2: counts({ high: 2 }), p3: counts(), p4: counts() },
  tools: [{ tool: 'trivy', active: counts({ critical: 2, high: 1 }) }],
  top_by_severity: [
    {
      product: { id: 7, slug: 'app', name: 'App', team },
      active: counts({ critical: 2 }),
      overdue: counts({ critical: 1 }),
    },
  ],
  top_by_overdue: [],
};

function href(name: string | RegExp) {
  const url = new URL(screen.getByRole('link', { name }).getAttribute('href') ?? '', 'http://x');
  return Object.fromEntries(url.searchParams);
}

describe('DashboardView', () => {
  it('links every number to the findings it counts', async () => {
    // The oldest overdue findings are loaded live; none here.
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ items: [] }));
    renderWithRouter(
      <DashboardView data={data} scope={{ kind: 'team', teamId: 3 }} idPrefix="t" />,
    );

    expect(await screen.findByRole('link', { name: 'Active: 6' })).toBeInTheDocument();
    expect(href('Active: 6')).toEqual({ team: '3', counted: 'true' });
    expect(href('Overdue: 1')).toEqual({ team: '3', sla: '["overdue"]' });
    expect(href('Needs severity assessment: 1')).toMatchObject({ severity: '["unknown"]' });
    expect(href('New in 7 days: 2')).toEqual({
      team: '3',
      triage: 'any',
      seenFrom: '2026-11-25',
    });
    expect(href('Confirmed: 1')).toEqual({ team: '3', status: 'open', triage: 'confirmed' });
    expect(href('trivy: 3')).toMatchObject({ counted: 'true', tool: 'trivy' });

    // Zero is not a link.
    expect(screen.queryByRole('link', { name: /^Due soon/ })).not.toBeInTheDocument();
  });

  it('shows how fresh the numbers are and names the severities as text', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ items: [] }));
    renderWithRouter(<DashboardView data={data} scope={{ kind: 'global' }} idPrefix="g" />);

    expect(await screen.findByText(/Numbers of 2 products as of/)).toBeInTheDocument();
    const severity = screen.getByRole('table', { name: 'Active findings by severity' });
    expect(within(severity).getByRole('rowheader', { name: 'Critical' })).toBeInTheDocument();
    expect(within(severity).getByRole('link', { name: 'Critical: 2' })).toBeInTheDocument();

    // The top list names the product with its team and links to it.
    const top = screen.getByRole('region', { name: 'Products with the most severe findings' });
    expect(within(top).getByRole('link', { name: 'App' })).toHaveAttribute('href', '/products/7');
    expect(within(top).getByText('Alpha')).toBeInTheDocument();
  });

  it('narrows links to the products with the tag', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ items: [] }));
    renderWithRouter(
      <DashboardView data={data} scope={{ kind: 'team', teamId: 3, tag: 'pci' }} idPrefix="t" />,
    );

    expect(await screen.findByRole('link', { name: 'Active: 6' })).toBeInTheDocument();
    // Dashboards count by product tags only, so links filter by them, not by asset tags.
    expect(href('Active: 6')).toEqual({ team: '3', productTag: 'pci', counted: 'true' });
    const overdue = new URL((fetchMock.mock.calls[0]?.[0] as Request).url);
    expect(overdue.searchParams.getAll('product_tag')).toEqual(['pci']);
    expect(overdue.searchParams.has('tag')).toBe(false);
  });

  it('says when no product has the tag', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ items: [] }));
    renderWithRouter(
      <DashboardView
        data={{ ...data, products: 0, tags: ['pci'] }}
        scope={{ kind: 'global', tag: 'pci' }}
        idPrefix="g"
      />,
    );
    expect(await screen.findByText('No product with the tag pci.')).toBeInTheDocument();
  });

  it('says when a product dashboard is live', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ items: [] }));
    renderWithRouter(
      <DashboardView
        data={{ ...data, live: true, products: 1, top_by_severity: [] }}
        scope={{ kind: 'product', productId: 7 }}
        idPrefix="p"
      />,
    );
    expect(await screen.findByText('Live numbers.')).toBeInTheDocument();
    expect(href('Active: 6')).toEqual({ product: '7', counted: 'true' });
  });
});
