import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { sessionQueryKey, type CurrentUser } from '@/features/auth/session';
import { renderWithQuery } from '@/test/render';

import type { RoleInfo, ServiceAccount } from './api';
import { GrantRoleForm } from './role-assignments';

// A subset of GET /roles, as the server describes the roles (see roles.md).
const roles: RoleInfo[] = [
  {
    role: 'security_analyst',
    scopes: ['global', 'team', 'product'],
    permissions: ['catalog.view', 'catalog.manage', 'role.view'],
    assigned_with: 'role.assign.security',
    machine: false,
  },
  {
    role: 'team_owner',
    scopes: ['team'],
    permissions: [
      'catalog.view',
      'catalog.manage',
      'user.view',
      'role.view',
      'role.assign.team',
      'service_account.manage',
    ],
    assigned_with: 'role.assign.team',
    machine: false,
  },
  {
    role: 'team_viewer',
    scopes: ['team', 'product'],
    permissions: ['catalog.view', 'role.view'],
    assigned_with: 'role.assign.team',
    machine: false,
  },
  {
    role: 'service_account',
    scopes: ['global', 'team', 'product'],
    permissions: ['catalog.view'],
    assigned_with: 'service_account.manage',
    machine: true,
  },
];

const teamOwner: CurrentUser = {
  id: 1,
  username: 'olivia',
  display_name: 'Olivia',
  service_account: false,
  permissions: [
    { permission: 'role.assign.team', scope_type: 'team', scope_id: 7 },
    { permission: 'role.view', scope_type: 'team', scope_id: 7 },
    { permission: 'service_account.manage', scope_type: 'team', scope_id: 7 },
  ],
};

const admin: CurrentUser = {
  id: 2,
  username: 'ada',
  display_name: 'Ada',
  service_account: false,
  permissions: [{ permission: 'service_account.manage', scope_type: 'global' }],
};

const teams = [
  { id: 7, name: 'Payments', slug: 'payments', archived: false },
  { id: 8, name: 'Search', slug: 'search', archived: false },
];

const products = [
  { id: 70, name: 'Checkout', slug: 'checkout', team: teams[0] },
  { id: 80, name: 'Index', slug: 'index', team: teams[1] },
];

const serviceAccount = (team?: number): ServiceAccount => ({
  id: 9,
  username: 'payments-ci',
  display_name: 'Payments CI',
  disabled: false,
  created_at: '2026-11-01T00:00:00Z',
  ...(team ? { team: { id: team, name: 'Payments', slug: 'payments', team_id: team } } : {}),
});

/**
 * Answers GET /roles, /teams, /products and the session (refreshed after a
 * change), and records every change request.
 */
function mockApi(user: CurrentUser) {
  const requests: Request[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const request = input as Request;
    const path = new URL(request.url).pathname;
    if (request.method === 'GET') {
      switch (path) {
        case '/api/v1/roles':
          return Promise.resolve(Response.json({ items: roles }));
        case '/api/v1/teams':
          return Promise.resolve(Response.json({ items: teams }));
        case '/api/v1/products':
          return Promise.resolve(Response.json({ items: products }));
        default:
          return Promise.resolve(Response.json({ user }));
      }
    }
    requests.push(request);
    return Promise.resolve(Response.json({}, { status: 201 }));
  });
  return requests;
}

function renderForm(ui: React.ReactElement, user: CurrentUser) {
  return renderWithQuery(ui, (queryClient) => {
    queryClient.setQueryData(sessionQueryKey, user);
  });
}

const optionLabels = (element: HTMLElement) =>
  Array.from((element as HTMLSelectElement).options, (o) => o.textContent);

describe('GrantRoleForm', () => {
  it('offers only the human roles the caller may assign in the scope', async () => {
    mockApi(teamOwner);
    renderForm(<GrantRoleForm scope={{ type: 'team', teamId: 7 }} userId={3} />, teamOwner);

    const role = await screen.findByRole('combobox', { name: 'Role' });
    // security_analyst needs role.assign.security, which a team owner lacks, and
    // the machine role cannot go to people even though the owner may assign it.
    expect(optionLabels(role)).toEqual(['Team owner', 'Team viewer']);
  });

  it('grants the chosen role in the fixed scope', async () => {
    const requests = mockApi(teamOwner);
    renderForm(<GrantRoleForm scope={{ type: 'team', teamId: 7 }} userId={3} />, teamOwner);

    const user = userEvent.setup();
    await user.selectOptions(await screen.findByRole('combobox', { name: 'Role' }), 'team_viewer');
    await user.click(screen.getByRole('button', { name: 'Grant role' }));

    await vi.waitFor(() => {
      expect(requests).toHaveLength(1);
    });
    const [request] = requests as [Request];
    expect(request.method).toBe('POST');
    expect(new URL(request.url).pathname).toBe('/api/v1/role-assignments');
    expect(await request.json()).toEqual({
      user_id: 3,
      role: 'team_viewer',
      scope_type: 'team',
      scope_id: 7,
    });
  });

  it('is not shown where the caller cannot assign any role', async () => {
    mockApi(teamOwner);
    const { container, queryClient } = renderForm(
      <GrantRoleForm scope={{ type: 'team', teamId: 8 }} userId={3} />,
      teamOwner,
    );

    await vi.waitFor(() => {
      expect(queryClient.getQueryState(['access', 'roles'])?.status).toBe('success');
    });
    expect(container).toBeEmptyDOMElement();
  });

  it('keeps a team service account within its team', async () => {
    mockApi(admin);
    renderForm(<GrantRoleForm serviceAccount={serviceAccount(7)} />, admin);

    const scope = await screen.findByRole('combobox', { name: 'Scope' });
    // No global scope, although the administrator could grant there.
    expect(optionLabels(scope)).toEqual(['Team', 'Product']);
    expect(optionLabels(screen.getByRole('combobox', { name: 'Team' }))).toEqual(['Payments']);
    expect(optionLabels(screen.getByRole('combobox', { name: 'Role' }))).toEqual([
      'Service account',
    ]);
    expect(screen.queryByRole('combobox', { name: 'User' })).not.toBeInTheDocument();

    const user = userEvent.setup();
    await user.selectOptions(scope, 'product');
    expect(optionLabels(screen.getByRole('combobox', { name: 'Product' }))).toEqual([
      'Checkout (Payments)',
    ]);
  });

  it('grants the machine role to an instance service account everywhere', async () => {
    const requests = mockApi(admin);
    renderForm(<GrantRoleForm serviceAccount={serviceAccount()} />, admin);

    const scope = await screen.findByRole('combobox', { name: 'Scope' });
    await vi.waitFor(() => {
      expect(optionLabels(scope)).toEqual(['Everywhere', 'Team', 'Product']);
    });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Grant role' }));

    await vi.waitFor(() => {
      expect(requests).toHaveLength(1);
    });
    const [request] = requests as [Request];
    expect(await request.json()).toEqual({
      user_id: 9,
      role: 'service_account',
      scope_type: 'global',
    });
  });
});
