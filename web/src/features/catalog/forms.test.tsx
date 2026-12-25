import type { QueryClient } from '@tanstack/react-query';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery } from '@/test/render';

import { AssetForm, ProductForm, TeamForm } from './forms';
import { parseGiB } from './quota';

function conflict(reason: string, location?: string) {
  return Response.json(
    {
      title: 'Conflict',
      status: 409,
      errors: [{ message: reason, value: { reason }, ...(location ? { location } : {}) }],
    },
    { status: 409, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

const team = {
  id: 3,
  slug: 'payments',
  name: 'Payments',
  description: '',
  archived: false,
  created_at: '2026-11-11T09:00:00Z',
  updated_at: '2026-11-11T09:00:00Z',
};

/** The first change the form sent (the tag picker reads the tag catalog first). */
async function requestOf(fetchMock: { mock: { calls: unknown[][] } }) {
  const request = fetchMock.mock.calls
    .map((call) => call[0] as Request)
    .find((r) => r.method !== 'GET');
  if (!request) {
    throw new Error('the form sent no change');
  }
  return {
    method: request.method,
    path: new URL(request.url).pathname,
    body: (await request.json()) as unknown,
  };
}

describe('TeamForm', () => {
  it('creates a team', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(Response.json(team, { status: 201 }));
    const onDone = vi.fn();
    renderWithQuery(<TeamForm onDone={onDone} />);

    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Name'), 'Payments');
    await user.type(screen.getByLabelText('Slug'), 'payments');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    await vi.waitFor(() => {
      expect(onDone).toHaveBeenCalledOnce();
    });
    expect(onDone.mock.calls[0]?.[0]).toEqual(team);
    expect(await requestOf(fetchMock)).toEqual({
      method: 'POST',
      path: '/api/v1/teams',
      body: { slug: 'payments', name: 'Payments', description: '' },
    });
  });

  it('explains a conflict in the user language', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(conflict('slug_taken', 'body.slug'));
    renderWithQuery(<TeamForm onDone={vi.fn()} />);

    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Name'), 'Payments');
    await user.type(screen.getByLabelText('Slug'), 'payments');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('This slug is already in use.');
  });

  it('edits a team with PATCH', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(team));
    renderWithQuery(<TeamForm team={team} onDone={vi.fn()} />);

    const user = userEvent.setup();
    const name = screen.getByLabelText('Name');
    await user.clear(name);
    await user.type(name, 'Payments EU');
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await vi.waitFor(() => {
      expect(fetchMock).toHaveBeenCalled();
    });
    const request = await requestOf(fetchMock);
    expect(request.method).toBe('PATCH');
    expect(request.path).toBe('/api/v1/teams/3');
    expect(request.body).toMatchObject({ name: 'Payments EU' });
  });
});

describe('ProductForm', () => {
  it('lets imports create assets unless turned off', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(Response.json({}, { status: 201 }));
    renderWithQuery(<ProductForm teamId={3} onDone={vi.fn()} />);

    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Name'), 'Checkout');
    await user.type(screen.getByLabelText('Slug'), 'checkout');
    const autoCreate = screen.getByLabelText('Imports may create assets');
    expect(autoCreate).toBeChecked();
    await user.click(autoCreate);
    await user.click(screen.getByRole('button', { name: 'Create' }));

    // Other requests (the caller's permissions) may come first.
    const post = await vi.waitFor(() => {
      const call = fetchMock.mock.calls.find(([r]) => (r as Request).method === 'POST');
      expect(call).toBeDefined();
      return call?.[0] as Request;
    });
    expect(new URL(post.url).pathname).toBe('/api/v1/products');
    expect(await post.json()).toEqual({
      team_id: 3,
      slug: 'checkout',
      name: 'Checkout',
      description: '',
      criticality: 'medium',
      auto_create_assets: false,
    });
  });

  const product = {
    id: 5,
    team: { id: 3, slug: 'payments', name: 'Payments', archived: false },
    slug: 'checkout',
    name: 'Checkout',
    description: '',
    criticality: 'medium' as const,
    auto_create_assets: true,
    version_archiving: {},
    report_storage: { used: 0, reports: 0, attachments: 0, quota: 20 * 2 ** 30 },
    tags: ['pci'],
    archived: false,
    created_at: '2026-11-11T09:00:00Z',
    updated_at: '2026-11-11T09:00:00Z',
  };

  function asUser(scope: 'global' | 'team') {
    const user: CurrentUser = {
      id: 1,
      username: 'lee',
      display_name: 'Lee',
      service_account: false,
      permissions: [
        scope === 'global'
          ? { permission: 'catalog.manage', scope_type: 'global' }
          : { permission: 'catalog.manage', scope_type: 'team', scope_id: 3 },
      ],
    };
    return (queryClient: QueryClient) => {
      queryClient.setQueryData(sessionQueryKey, user);
    };
  }

  async function patchBody(fetchMock: { mock: { calls: unknown[][] } }) {
    const patch = await vi.waitFor(() => {
      const call = fetchMock.mock.calls.find(([r]) => (r as Request).method === 'PATCH');
      expect(call).toBeDefined();
      return call?.[0] as Request;
    });
    return (await patch.json()) as Record<string, unknown>;
  }

  it('lets global catalog managers set the report quota', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(product));
    renderWithQuery(<ProductForm product={product} onDone={vi.fn()} />, asUser('global'));

    const user = userEvent.setup();
    const quota = screen.getByLabelText(/Report quota in GiB/);
    await user.type(quota, '0,5');
    await user.click(screen.getByRole('button', { name: 'Save' }));

    expect(await patchBody(fetchMock)).toMatchObject({ report_quota: 2 ** 29 });
  });

  it('does not send an unchanged quota', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(product));
    renderWithQuery(<ProductForm product={product} onDone={vi.fn()} />, asUser('global'));

    await userEvent.setup().click(screen.getByRole('button', { name: 'Save' }));

    expect(await patchBody(fetchMock)).not.toHaveProperty('report_quota');
  });

  it('offers no quota to team-scoped managers', () => {
    renderWithQuery(<ProductForm product={product} onDone={vi.fn()} />, asUser('team'));
    expect(screen.queryByLabelText(/Report quota/)).not.toBeInTheDocument();
  });
});

describe('parseGiB', () => {
  it('parses GiB within the server bounds', () => {
    expect(parseGiB('')).toBe(0);
    expect(parseGiB(' 50 ')).toBe(50 * 2 ** 30);
    expect(parseGiB('0.25')).toBe(2 ** 28);
    expect(parseGiB('0,001')).toBe(Math.round(0.001 * 2 ** 30));
    for (const bad of ['0', '0.0001', '-1', '1e3', 'abc', '2000000', '1.2345']) {
      expect(parseGiB(bad)).toBeUndefined();
    }
  });
});

describe('AssetForm', () => {
  it('sends only the given optional fields', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(Response.json({}, { status: 201 }));
    renderWithQuery(<AssetForm productId={9} onDone={vi.fn()} />);

    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Identifier'), 'git@github.com:acme/pay.git');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    await vi.waitFor(() => {
      expect(fetchMock).toHaveBeenCalled();
    });
    expect((await requestOf(fetchMock)).body).toEqual({
      product_id: 9,
      type: 'repository',
      identifier: 'git@github.com:acme/pay.git',
      environment: 'none',
      exposure: 'unknown',
      criticality: 'inherit',
    });
  });

  it('asks for a default version only for versioned types', async () => {
    renderWithQuery(<AssetForm productId={9} onDone={vi.fn()} />);
    expect(screen.getByLabelText(/Default version/)).toBeInTheDocument();

    await userEvent.setup().selectOptions(screen.getByLabelText('Type'), 'Web application');

    expect(screen.queryByLabelText(/Default version/)).not.toBeInTheDocument();
  });
});
