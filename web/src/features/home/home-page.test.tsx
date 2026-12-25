import type { QueryClient } from '@tanstack/react-query';
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithRouter } from '@/test/render';

import { HomePage } from './home-page';

function asUser(permissions: CurrentUser['permissions']) {
  const user: CurrentUser = {
    id: 1,
    username: 'lee',
    display_name: 'Lee',
    service_account: false,
    permissions,
  };
  return (queryClient: QueryClient) => {
    queryClient.setQueryData(sessionQueryKey, user);
  };
}

describe('HomePage', () => {
  it('loads the global dashboard and its trends', async () => {
    // A fresh response per request: a body can be read once.
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() =>
        Promise.resolve(
          Response.json(
            { title: 'Service Unavailable', status: 503 },
            { status: 503, headers: { 'Content-Type': 'application/problem+json' } },
          ),
        ),
      );

    renderWithRouter(
      <HomePage />,
      asUser([{ permission: 'finding.view', scope_type: 'team', scope_id: 3 }]),
    );

    expect(await screen.findByText('The dashboard could not be loaded.')).toBeInTheDocument();
    expect(await screen.findByText('The trends could not be loaded.')).toBeInTheDocument();
    const paths = fetchMock.mock.calls.map(([r]) => new URL((r as Request).url).pathname);
    expect(paths).toContain('/api/v1/dashboards/global');
    expect(paths).toContain('/api/v1/dashboards/global/trends');
  });

  it('explains a missing role instead of loading', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    renderWithRouter(<HomePage />, asUser([]));

    expect(await screen.findByText(/You have no role that shows findings/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
