import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import type { APIToken, CreatedAPIToken } from './api';
import { TokenSection } from './tokens';

const now = new Date('2026-11-12T10:00:00Z');

const existing: APIToken[] = [
  {
    id: 1,
    name: 'github-actions',
    hint: 'tgx_ABCD',
    created_at: '2026-10-01T00:00:00Z',
    expires_at: '2027-10-01T00:00:00Z',
    last_used_at: '2026-11-11T09:00:00Z',
    last_used_ip: '198.51.100.7',
  },
  {
    id: 2,
    name: 'old-jenkins',
    hint: 'tgx_WXYZ',
    created_at: '2025-10-01T00:00:00Z',
    expires_at: '2026-10-01T00:00:00Z',
  },
];

const created: CreatedAPIToken = {
  id: 3,
  name: 'gitlab',
  hint: 'tgx_K3QZ',
  created_at: now.toISOString(),
  expires_at: '2027-02-10T10:00:00Z',
  token: 'tgx_K3QZSECRETSECRETSECRETSECRETABCDE',
};

function mockApi() {
  const requests: Request[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const request = input as Request;
    if (request.method === 'GET') {
      return Promise.resolve(Response.json({ items: existing }));
    }
    requests.push(request);
    return Promise.resolve(
      request.method === 'POST'
        ? Response.json(created, { status: 201 })
        : new Response(null, { status: 204 }),
    );
  });
  return requests;
}

describe('TokenSection', () => {
  beforeEach(() => {
    vi.useFakeTimers({ now, toFake: ['Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('lists the tokens and marks expired ones', async () => {
    mockApi();
    renderWithQuery(<TokenSection serviceAccountId={9} />);

    const rows = await screen.findAllByRole('row');
    // Header plus two tokens.
    expect(rows).toHaveLength(3);
    const [, active, expired] = rows as [HTMLElement, HTMLElement, HTMLElement];
    expect(within(active).queryByText('Expired')).not.toBeInTheDocument();
    expect(within(active).getByText('198.51.100.7')).toBeInTheDocument();
    expect(within(expired).getByText('Expired')).toBeInTheDocument();
    expect(within(expired).getByText('Never')).toBeInTheDocument();
  });

  it('creates a token with the chosen lifetime and shows its secret once', async () => {
    const requests = mockApi();
    renderWithQuery(<TokenSection serviceAccountId={9} />);

    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Token name'), ' gitlab ');
    await user.selectOptions(screen.getByLabelText('Expires'), '90');
    await user.click(screen.getByRole('button', { name: 'Create token' }));

    expect(await screen.findByLabelText('API token')).toHaveTextContent(created.token);
    const [request] = requests as [Request];
    expect(new URL(request.url).pathname).toBe('/api/v1/service-accounts/9/tokens');
    expect(await request.json()).toEqual({
      name: 'gitlab',
      expires_at: new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    });

    await user.click(screen.getByRole('button', { name: 'I have stored the token' }));
    expect(screen.queryByText(created.token)).not.toBeInTheDocument();
  });

  it('revokes a token after confirmation', async () => {
    const requests = mockApi();
    renderWithQuery(<TokenSection serviceAccountId={9} />);

    const user = userEvent.setup();
    const [first] = (await screen.findAllByRole('button', { name: 'Revoke' })) as [HTMLElement];
    await user.click(first);
    await user.click(screen.getByRole('button', { name: 'Yes, revoke' }));

    await vi.waitFor(() => {
      expect(requests).toHaveLength(1);
    });
    const [request] = requests as [Request];
    expect(request.method).toBe('DELETE');
    expect(new URL(request.url).pathname).toBe('/api/v1/service-accounts/9/tokens/1');
  });
});
