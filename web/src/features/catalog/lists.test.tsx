import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import type { Asset, AssetVersion } from './api';
import { VersionList } from './lists';

const at = '2026-11-11T09:00:00Z';

const asset: Asset = {
  id: 5,
  team: { id: 1, slug: 'payments', name: 'Payments', archived: false },
  product: { id: 2, slug: 'checkout', name: 'Checkout', criticality: 'high', archived: false },
  type: 'repository',
  versioned: true,
  name: 'github.com/acme/checkout',
  identity_key: 'github.com/acme/checkout',
  environment: 'none',
  exposure: 'unknown',
  criticality: 'inherit',
  effective_criticality: 'high',
  default_version: { id: 10, name: 'main' },
  tags: [],
  product_tags: [],
  archived: false,
  created_at: at,
  updated_at: at,
};

function version(id: number, name: string, isDefault = false): AssetVersion {
  return {
    id,
    asset_id: 5,
    name,
    kind: 'branch',
    state: 'active',
    archived_automatically: false,
    is_default: isDefault,
    created_at: at,
    updated_at: at,
  };
}

/** Answers the version list and records every other request. */
function mockApi() {
  const requests: Request[] = [];
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const request = input as Request;
    if (request.method === 'GET') {
      return Promise.resolve(
        Response.json({ items: [version(10, 'main', true), version(11, 'develop')] }),
      );
    }
    requests.push(request);
    return Promise.resolve(Response.json(asset));
  });
  return { fetchMock, requests };
}

/** Waits for exactly one recorded change request and returns it. */
async function onlyRequest(requests: Request[]): Promise<Request> {
  await vi.waitFor(() => {
    expect(requests).toHaveLength(1);
  });
  const [request] = requests;
  if (request === undefined) {
    throw new Error('no request recorded');
  }
  return request;
}

describe('VersionList', () => {
  it('protects the default version', async () => {
    mockApi();
    renderWithQuery(<VersionList asset={asset} readOnly={false} />);

    const mainRow = (await screen.findByText('main')).closest('tr');
    expect(mainRow).not.toBeNull();
    const row = within(mainRow as HTMLElement);
    expect(row.getByText('Default')).toBeInTheDocument();
    expect(row.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    // A default version can only be active or maintained.
    expect(row.getAllByRole('option').map((o) => o.textContent)).toEqual(['Active', 'Maintained']);
  });

  it('makes another version the default', async () => {
    const { requests } = mockApi();
    renderWithQuery(<VersionList asset={asset} readOnly={false} />);

    await userEvent.setup().click(await screen.findByRole('button', { name: 'Make default' }));

    const request = await onlyRequest(requests);
    expect(request.method).toBe('PATCH');
    expect(new URL(request.url).pathname).toBe('/api/v1/assets/5');
    expect(await request.json()).toEqual({ default_version_id: 11 });
  });

  it('deletes a version after confirmation', async () => {
    const { requests } = mockApi();
    renderWithQuery(<VersionList asset={asset} readOnly={false} />);

    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    expect(requests).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'Yes, delete' }));

    const request = await onlyRequest(requests);
    expect(request.method).toBe('DELETE');
    expect(new URL(request.url).pathname).toBe('/api/v1/versions/11');
  });

  it('offers no changes when read-only', async () => {
    mockApi();
    renderWithQuery(<VersionList asset={asset} readOnly />);

    expect(await screen.findByText('develop')).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
  });

  it('shows the last scan and marks automatically archived versions', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({
        items: [
          { ...version(10, 'main', true), last_scan_at: '2026-12-01T10:00:00Z' },
          { ...version(11, 'feature/old'), state: 'archived', archived_automatically: true },
        ],
      }),
    );
    renderWithQuery(<VersionList asset={asset} readOnly />);

    const old = (await screen.findByText('feature/old')).closest('tr');
    expect(old).not.toBeNull();
    expect(within(old as HTMLElement).getByText('archived automatically')).toBeInTheDocument();
    expect(within(old as HTMLElement).getByText('never scanned')).toBeInTheDocument();
    const main = screen.getByText('main').closest('tr');
    expect(within(main as HTMLElement).getByText(/2026/)).toBeInTheDocument();
    expect(within(main as HTMLElement).queryByText('archived automatically')).toBeNull();
  });
});
