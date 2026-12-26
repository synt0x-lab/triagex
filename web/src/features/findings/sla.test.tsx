import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery } from '@/test/render';

import type { FindingSLA, SLAPolicy, SLAPolicyDocument } from './api';
import { SLABadge } from './badges';
import { InstanceSLAPolicyPage, ProductSLAPolicySection, SLASummary } from './sla';

const document: SLAPolicyDocument = {
  schema_version: 1,
  days: {
    critical: { critical: 7, high: 15, medium: 30, low: 30 },
    high: { critical: 15, high: 30, medium: 60, low: 90 },
    medium: { critical: 30, high: 90, medium: 90, low: 180 },
    low: { critical: 90, high: 180, medium: 180, low: 365 },
    info: { critical: null, high: null, medium: null, low: null },
  },
  assessment_days: 7,
  grace_days: 7,
  warning_days: 7,
};

function policy(overrides: Partial<SLAPolicy> = {}): SLAPolicy {
  return {
    document,
    inherited: true,
    revision: 1,
    recompute_pending: false,
    updated_at: '2026-11-20T09:00:00Z',
    ...overrides,
  };
}

function user(permissions: CurrentUser['permissions']): CurrentUser {
  return { id: 1, username: 'alice', display_name: 'Alice', service_account: false, permissions };
}

const lead = user([{ permission: 'sla_policy.manage', scope_type: 'global' }]);
const member = user([{ permission: 'finding.view', scope_type: 'team', scope_id: 1 }]);

interface Call {
  method: string;
  path: string;
  body: unknown;
}

function mockApi(routes: Record<string, (call: Call) => Response>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    const text = request.method === 'GET' ? '' : await request.text();
    const call = {
      method: request.method,
      path: url.pathname,
      body: text ? (JSON.parse(text) as unknown) : undefined,
    };
    calls.push(call);
    const route = routes[`${request.method} ${url.pathname}`];
    return route
      ? route(call)
      : Response.json({ title: 'Not Found', status: 404 }, { status: 404 });
  });
  return calls;
}

const due = '2026-12-24T09:00:00Z';
const date = new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeZone: 'UTC' });
const dateText = (value: string | undefined) => value && date.format(new Date(value));

describe('SLABadge', () => {
  it.each<[FindingSLA, string]>([
    [{ status: 'overdue', due_at: due, days: 30 }, 'Overdue'],
    [{ status: 'due_soon', due_at: due, days: 30 }, 'Due soon'],
  ])('marks %o with its date', (sla, label) => {
    render(<SLABadge sla={sla} date={date} />);
    expect(screen.getByText(label)).toBeInTheDocument();
    expect(screen.getByText('Dec 24, 2026')).toHaveAttribute('datetime', due);
  });

  it('shows only the date on track and a dash without a deadline', () => {
    const { rerender } = render(
      <SLABadge sla={{ status: 'on_track', due_at: due, days: 90 }} date={date} />,
    );
    expect(screen.getByText('Dec 24, 2026')).toBeInTheDocument();
    expect(screen.queryByText('On track')).toBeNull();
    rerender(<SLABadge sla={{ status: 'none', due_at: due, days: 90 }} date={date} />);
    expect(screen.getByText('–')).toHaveAttribute('title', 'No deadline');
  });
});

describe('SLASummary', () => {
  it('explains the deadline', () => {
    const { rerender } = render(
      <SLASummary sla={{ status: 'overdue', due_at: due, days: 30 }} date={dateText} />,
    );
    expect(screen.getByText('Overdue')).toBeInTheDocument();
    expect(screen.getByText('(30 days from first seen)')).toBeInTheDocument();

    rerender(
      <SLASummary
        sla={{ status: 'on_track', due_at: due, grace_until: due, days: 30 }}
        date={dateText}
      />,
    );
    expect(screen.getByText('(grace period after a risk acceptance ended)')).toBeInTheDocument();

    rerender(<SLASummary sla={{ status: 'none', due_at: due, days: 30 }} date={dateText} />);
    expect(
      screen.getByText('No deadline: nothing needs work in a version that counts'),
    ).toBeInTheDocument();

    rerender(<SLASummary sla={{ status: 'none', days: 0 }} date={dateText} />);
    expect(screen.getByText(/the SLA policy sets none/)).toBeInTheDocument();
  });
});

describe('ProductSLAPolicySection', () => {
  it('shows the inherited policy read-only', async () => {
    mockApi({ 'GET /api/v1/products/2/sla-policy': () => Response.json(policy()) });
    renderWithQuery(<ProductSLAPolicySection productId={2} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, member);
    });

    expect(
      await screen.findByText('This product uses the instance SLA policy.'),
    ).toBeInTheDocument();
    const high = screen.getByRole('row', { name: /^High/ });
    expect(within(high).getByText('60 days')).toBeInTheDocument();
    const info = screen.getByRole('row', { name: /^Info/ });
    expect(within(info).getAllByText('No SLA')).toHaveLength(4);
    expect(screen.queryByRole('button', { name: 'Customize' })).toBeNull();
  });

  it('customizes the policy of a product and says due dates follow', async () => {
    let current = policy();
    const calls = mockApi({
      'GET /api/v1/products/2/sla-policy': () => Response.json(current),
      'PUT /api/v1/products/2/sla-policy': (call) => {
        current = policy({
          inherited: false,
          recompute_pending: true,
          document: (call.body as { document: SLAPolicyDocument }).document,
          updated_by: { id: 1, username: 'alice', display_name: 'Alice' },
        });
        return Response.json(current);
      },
    });
    renderWithQuery(<ProductSLAPolicySection productId={2} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, lead);
    });
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Customize' }));
    const cell = screen.getByLabelText('Days for severity High, criticality Critical');
    await ui.clear(cell);
    await ui.type(cell, '10');
    await ui.clear(screen.getByLabelText('Days for severity Low, criticality Low'));
    await ui.type(screen.getByLabelText('Days for severity Info, criticality Critical'), '120');
    const grace = screen.getByLabelText('Grace period (days)');
    await ui.clear(grace);
    await ui.type(grace, '0');
    await ui.click(screen.getByRole('button', { name: 'Save' }));

    expect(
      await screen.findByText('This product has an SLA policy of its own.'),
    ).toBeInTheDocument();
    expect(screen.getByText(/Due dates are being updated/)).toBeInTheDocument();
    const put = calls.find((c) => c.method === 'PUT')?.body as {
      document: SLAPolicyDocument;
      revision: number;
    };
    expect(put.revision).toBe(0);
    expect(put.document.days.high.critical).toBe(10);
    expect(put.document.days.low.low).toBeNull();
    expect(put.document.days.info.critical).toBe(120);
    expect(put.document.grace_days).toBe(0);
    expect(screen.getByRole('button', { name: 'Use the instance policy' })).toBeInTheDocument();
  });
});

describe('InstanceSLAPolicyPage', () => {
  it('reports a conflict and reloads the policy', async () => {
    let gets = 0;
    mockApi({
      'GET /api/v1/sla-policy': () => {
        gets++;
        return Response.json(policy({ inherited: false, revision: gets }));
      },
      'PUT /api/v1/sla-policy': () =>
        Response.json(
          {
            title: 'Conflict',
            status: 409,
            errors: [{ value: { reason: 'stale_revision', revision: 2 } }],
          },
          { status: 409 },
        ),
    });
    renderWithQuery(<InstanceSLAPolicyPage />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Someone else changed the policy meanwhile',
    );
    await vi.waitFor(() => {
      expect(gets).toBe(2);
    });
  });
});
