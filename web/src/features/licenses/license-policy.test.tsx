import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery } from '@/test/render';

import type { LicensePolicy, LicensePolicyDocument } from './api';
import { LicensePolicyPage } from './license-policy';

const document: LicensePolicyDocument = {
  schema_version: 1,
  default: 'review',
  unrecognized: 'review',
  not_reported: 'allowed',
  include_os_packages: false,
  licenses: [
    { id: 'GPL-3.0-only', category: 'denied' },
    { id: 'MIT', category: 'allowed' },
  ],
};

function policy(overrides: Partial<LicensePolicy> = {}): LicensePolicy {
  return { document, revision: 0, evaluation_pending: false, ...overrides };
}

const spdx = {
  list_version: '3.29.0',
  licenses: [
    { id: 'Apache-2.0', name: 'Apache License 2.0' },
    { id: 'GPL-3.0-only', name: 'GNU General Public License v3.0 only' },
    { id: 'MIT', name: 'MIT License' },
  ],
};

function user(permissions: CurrentUser['permissions']): CurrentUser {
  return { id: 1, username: 'alice', display_name: 'Alice', service_account: false, permissions };
}

const lead = user([{ permission: 'risk_policy.manage', scope_type: 'global' }]);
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

describe('LicensePolicyPage', () => {
  it('shows the policy read-only to people who view findings', async () => {
    mockApi({
      'GET /api/v1/license-policy': () => Response.json(policy()),
      'GET /api/v1/license-policy/spdx-licenses': () => Response.json(spdx),
    });
    renderWithQuery(<LicensePolicyPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, member);
    });

    const row = await screen.findByRole('row', { name: /GPL-3.0-only/ });
    expect(within(row).getByText('GNU General Public License v3.0 only')).toBeInTheDocument();
    expect(within(row).getByRole('combobox')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Save policy' })).toBeNull();
    expect(screen.queryByLabelText('Add a license')).toBeNull();
  });

  it('adds, rates and removes licenses and says findings follow', async () => {
    let current = policy();
    const calls = mockApi({
      'GET /api/v1/license-policy': () => Response.json(current),
      'GET /api/v1/license-policy/spdx-licenses': () => Response.json(spdx),
      'PUT /api/v1/license-policy': (call) => {
        current = policy({
          revision: 1,
          evaluation_pending: true,
          document: (call.body as { document: LicensePolicyDocument }).document,
          updated_by: { id: 1, username: 'alice', display_name: 'Alice' },
          updated_at: '2026-12-08T09:00:00Z',
        });
        return Response.json(current);
      },
    });
    renderWithQuery(<LicensePolicyPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, lead);
    });
    const ui = userEvent.setup();

    const add = await screen.findByLabelText('Add a license');
    // Spelled as the SPDX list does, whatever the case typed.
    await ui.type(add, 'apache-2.0');
    await ui.click(screen.getByRole('button', { name: 'Add' }));
    await ui.type(add, 'not a license');
    await ui.click(screen.getByRole('button', { name: 'Add' }));
    expect(screen.getByRole('alert')).toHaveTextContent('is no current SPDX license ID');
    await ui.clear(add);
    await ui.type(add, 'MIT');
    await ui.click(screen.getByRole('button', { name: 'Add' }));
    expect(screen.getByRole('alert')).toHaveTextContent('MIT is listed already');
    await ui.clear(add);
    await ui.type(add, 'LicenseRef-acme');
    await ui.click(screen.getByRole('button', { name: 'Add' }));

    await ui.selectOptions(screen.getByLabelText('Category of MIT'), 'review');
    await ui.click(screen.getByRole('button', { name: 'Remove GPL-3.0-only' }));
    await ui.selectOptions(screen.getByLabelText('No license reported'), 'review');
    await ui.click(screen.getByLabelText(/Evaluate operating system packages/));
    await ui.click(screen.getByRole('button', { name: 'Save policy' }));

    expect(await screen.findByText(/The license policy was saved/)).toBeInTheDocument();
    expect(screen.getByText(/are being re-evaluated after a change/)).toBeInTheDocument();
    const put = calls.find((c) => c.method === 'PUT')?.body as {
      document: LicensePolicyDocument;
      revision: number;
    };
    expect(put.revision).toBe(0);
    expect(put.document.licenses).toEqual([
      { id: 'Apache-2.0', category: 'denied' },
      { id: 'LicenseRef-acme', category: 'denied' },
      { id: 'MIT', category: 'review' },
    ]);
    expect(put.document.not_reported).toBe('review');
    expect(put.document.include_os_packages).toBe(true);
  });

  it('reports a conflict and reloads the policy', async () => {
    let gets = 0;
    mockApi({
      'GET /api/v1/license-policy': () => {
        gets++;
        return Response.json(policy({ revision: gets }));
      },
      'GET /api/v1/license-policy/spdx-licenses': () => Response.json(spdx),
      'PUT /api/v1/license-policy': () =>
        Response.json(
          { title: 'Conflict', status: 409, errors: [{ value: { reason: 'stale_revision' } }] },
          { status: 409 },
        ),
    });
    renderWithQuery(<LicensePolicyPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, lead);
    });
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Save policy' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Someone else changed the policy meanwhile',
    );
    await vi.waitFor(() => {
      expect(gets).toBe(2);
    });
  });
});
