import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery } from '@/test/render';

import { type TriagePolicy, type TriagePolicyDocument, withMode } from './api';
import { InstancePolicyPage, ProductPolicySection } from './policy';

const document: TriagePolicyDocument = {
  schema_version: 2,
  rules: {
    false_positive: { mode: 'approval_required', champion_max_severity: 'high' },
    not_applicable: { mode: 'approval_required', champion_max_severity: 'high' },
    risk_accepted: { mode: 'approval_required', champion_max_severity: 'medium' },
    duplicate: {
      mode: 'self_service',
      self_service_max_severity: 'critical',
      champion_max_severity: 'critical',
    },
    severity: { mode: 'approval_required', champion_max_severity: 'high' },
  },
  max_risk_acceptance_days: { critical: 30, high: 90, medium: 180, low: 365, info: 365 },
  mitigation_hold: { enabled: true, min_percent: 50, min_count: 10 },
};

function policy(overrides: Partial<TriagePolicy> = {}): TriagePolicy {
  return {
    document,
    inherited: true,
    revision: 1,
    updated_at: '2026-11-20T09:00:00Z',
    ...overrides,
  };
}

function user(permissions: CurrentUser['permissions']): CurrentUser {
  return { id: 1, username: 'alice', display_name: 'Alice', service_account: false, permissions };
}

const lead = user([{ permission: 'triage_policy.manage', scope_type: 'global' }]);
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

describe('withMode', () => {
  it('keeps what the new mode allows and defaults the rest to none', () => {
    expect(
      withMode({ mode: 'approval_required', champion_max_severity: 'high' }, 'self_service'),
    ).toEqual({
      mode: 'self_service',
      self_service_max_severity: 'none',
      champion_max_severity: 'high',
    });
    expect(
      withMode(
        { mode: 'self_service', self_service_max_severity: 'low', champion_max_severity: 'high' },
        'security_only',
      ),
    ).toEqual({ mode: 'security_only' });
  });
});

describe('ProductPolicySection', () => {
  it('shows the inherited policy read-only', async () => {
    mockApi({ 'GET /api/v1/products/2/triage-policy': () => Response.json(policy()) });
    renderWithQuery(<ProductPolicySection productId={2} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, member);
    });

    expect(
      await screen.findByText('This product uses the default triage policy.'),
    ).toBeInTheDocument();
    const row = screen.getByRole('row', { name: /Risk accepted/ });
    expect(within(row).getByText('Approval required')).toBeInTheDocument();
    expect(within(row).getByText('Medium')).toBeInTheDocument();
    expect(screen.getByText('30 days')).toBeInTheDocument();
    expect(
      screen.getByText(
        'Held when a scan would mitigate at least 50 % and at least 10 of the open findings of its tool and version.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Customize' })).toBeNull();
  });

  it('customizes the policy of a product', async () => {
    let current = policy();
    const calls = mockApi({
      'GET /api/v1/products/2/triage-policy': () => Response.json(current),
      'PUT /api/v1/products/2/triage-policy': (call) => {
        current = policy({
          inherited: false,
          document: (call.body as { document: TriagePolicyDocument }).document,
          updated_by: { id: 1, username: 'alice', display_name: 'Alice' },
        });
        return Response.json(current);
      },
    });
    renderWithQuery(<ProductPolicySection productId={2} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, lead);
    });
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Customize' }));
    await ui.selectOptions(screen.getByLabelText('Mode: False positive'), 'self_service');
    await ui.selectOptions(screen.getByLabelText('Team applies up to: False positive'), 'low');
    await ui.selectOptions(screen.getByLabelText('Mode: Severity override'), 'security_only');
    const critical = screen.getByLabelText('Critical');
    await ui.clear(critical);
    await ui.type(critical, '14');
    const minCount = screen.getByLabelText('At least findings');
    await ui.clear(minCount);
    await ui.type(minCount, '25');
    await ui.click(screen.getByLabelText('Hold unusual mitigations'));
    await ui.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('This product has a policy of its own.')).toBeInTheDocument();
    const put = calls.find((c) => c.method === 'PUT')?.body as {
      document: TriagePolicyDocument;
      revision: number;
    };
    expect(put.revision).toBe(0);
    expect(put.document.rules.false_positive).toEqual({
      mode: 'self_service',
      self_service_max_severity: 'low',
      champion_max_severity: 'high',
    });
    expect(put.document.rules.severity).toEqual({ mode: 'security_only' });
    expect(put.document.max_risk_acceptance_days.critical).toBe(14);
    expect(put.document.mitigation_hold).toEqual({
      enabled: false,
      min_percent: 50,
      min_count: 25,
    });
    expect(
      await screen.findByText('Off: every full scan mitigates what it no longer reports.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Use the default' })).toBeInTheDocument();
  });
});

describe('InstancePolicyPage', () => {
  it('reports a conflict and reloads the policy', async () => {
    let gets = 0;
    mockApi({
      'GET /api/v1/triage-policy': () => {
        gets++;
        return Response.json(policy({ inherited: false, revision: gets }));
      },
      'PUT /api/v1/triage-policy': () =>
        Response.json(
          {
            title: 'Conflict',
            status: 409,
            errors: [{ value: { reason: 'stale_revision', revision: 2 } }],
          },
          { status: 409 },
        ),
    });
    renderWithQuery(<InstancePolicyPage />);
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
