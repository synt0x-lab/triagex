import type { QueryClient } from '@tanstack/react-query';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery } from '@/test/render';

import type { Asset, Tag } from './api';
import { AssetForm } from './forms';
import { TagChips } from './tags';
import { TagsPage } from './tags-page';

const at = '2026-12-05T09:00:00Z';

function tag(id: number, name: string, extra: Partial<Tag> = {}): Tag {
  const [key = name, value = ''] = name.split(':');
  return { id, name, key, value, description: '', created_at: at, updated_at: at, ...extra };
}

const catalog = [
  tag(1, 'data:pii', { description: 'Personal data' }),
  tag(2, 'edge'),
  tag(3, 'pci'),
];

/** Answers the tag catalog and records every other request. */
function mockApi(
  answer: (request: Request) => Response = () => Response.json({}),
  tags: readonly Tag[] = catalog,
) {
  const sent: Request[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const request = input as Request;
    if (request.method === 'GET' && new URL(request.url).pathname === '/api/v1/tags') {
      return Promise.resolve(Response.json({ items: tags }));
    }
    sent.push(request);
    return Promise.resolve(answer(request));
  });
  return sent;
}

function asUser(...permissions: CurrentUser['permissions'][number]['permission'][]) {
  const user: CurrentUser = {
    id: 1,
    username: 'lee',
    display_name: 'Lee',
    service_account: false,
    permissions: permissions.map((permission) => ({ permission, scope_type: 'global' })),
  };
  return (queryClient: QueryClient) => {
    queryClient.setQueryData(sessionQueryKey, user);
  };
}

describe('TagChips', () => {
  it('shows inherited tags once and marks them', () => {
    renderWithQuery(<TagChips tags={['edge']} inherited={['edge', 'pci']} />);
    const list = screen.getByRole('list', { name: 'Tags' });
    expect(
      within(list)
        .getAllByRole('listitem')
        .map((li) => li.textContent),
    ).toEqual(['edge', 'pci(from the product)']);
  });
});

describe('TagPicker in the asset form', () => {
  const asset: Asset = {
    id: 5,
    team: { id: 1, slug: 'payments', name: 'Payments', archived: false },
    product: { id: 2, slug: 'checkout', name: 'Checkout', criticality: 'high', archived: false },
    type: 'repository',
    versioned: true,
    name: 'checkout',
    identity_key: 'github.com/acme/checkout',
    environment: 'none',
    exposure: 'unknown',
    criticality: 'inherit',
    effective_criticality: 'high',
    default_version: { id: 10, name: 'main' },
    tags: ['edge'],
    product_tags: ['pci'],
    archived: false,
    created_at: at,
    updated_at: at,
  };

  it('offers the catalog without the tags the asset has, and sends the change', async () => {
    const sent = mockApi(() => Response.json(asset));
    renderWithQuery(<AssetForm asset={asset} onDone={vi.fn()} />);
    const user = userEvent.setup();

    const select = screen.getByLabelText(/^Tags/);
    await vi.waitFor(() => {
      expect(within(select).getAllByRole('option')).toHaveLength(2);
    });
    // Own (edge) and inherited (pci) tags are not offered again.
    expect(within(select).getByRole('option', { name: 'data:pii – Personal data' })).toBeVisible();

    await user.selectOptions(select, 'data:pii');
    await user.click(screen.getByRole('button', { name: 'Remove tag edge' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await vi.waitFor(() => {
      expect(sent).toHaveLength(1);
    });
    expect(sent[0]?.method).toBe('PATCH');
    expect(await sent[0]?.json()).toMatchObject({ tags: ['data:pii'] });
  });

  it('sends no tags when they did not change', async () => {
    const sent = mockApi(() => Response.json(asset));
    renderWithQuery(<AssetForm asset={asset} onDone={vi.fn()} />);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Save' }));
    await vi.waitFor(() => {
      expect(sent).toHaveLength(1);
    });
    expect(await sent[0]?.json()).not.toHaveProperty('tags');
  });
});

describe('TagsPage', () => {
  it('is read-only without tag.manage and hides the usage', async () => {
    mockApi();
    renderWithQuery(<TagsPage />, asUser('catalog.view'));
    expect(await screen.findByRole('cell', { name: 'data:pii' })).toBeInTheDocument();
    expect(screen.getByText(/The security leads keep this catalog/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New tag' })).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Used by' })).not.toBeInTheDocument();
  });

  it('lets a security lead create a tag', async () => {
    const sent = mockApi(() => Response.json(tag(4, 'data:phi'), { status: 201 }));
    renderWithQuery(<TagsPage />, asUser('tag.manage'));
    const user = userEvent.setup();

    await user.click(await screen.findByRole('button', { name: 'New tag' }));
    await user.type(screen.getByLabelText(/^Name/), 'data:phi');
    await user.click(screen.getByRole('button', { name: 'Create' }));

    await vi.waitFor(() => {
      expect(sent).toHaveLength(1);
    });
    expect(sent[0]?.method).toBe('POST');
    expect(await sent[0]?.json()).toEqual({ name: 'data:phi' });
  });

  it('says how many subjects lose a tag before deleting it', async () => {
    const sent = mockApi(
      () => new Response(null, { status: 204 }),
      [tag(3, 'pci', { usage: { products: 2, assets: 1 } })],
    );
    renderWithQuery(<TagsPage />, asUser('tag.manage'));
    const user = userEvent.setup();

    const row = (await screen.findByRole('cell', { name: 'pci' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('Products: 2 · Assets: 1')).toBeInTheDocument();
    await user.click(within(row).getByRole('button', { name: 'Delete' }));
    expect(
      within(row).getByText('Delete pci? It is removed from 2 products and 1 assets.'),
    ).toBeInTheDocument();
    await user.click(within(row).getByRole('button', { name: 'Yes, delete' }));

    await vi.waitFor(() => {
      expect(sent).toHaveLength(1);
    });
    expect(sent[0]?.method).toBe('DELETE');
    expect(new URL(sent[0]?.url ?? '').pathname).toBe('/api/v1/tags/3');
  });
});
