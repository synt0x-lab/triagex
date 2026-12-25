import type { QueryClient } from '@tanstack/react-query';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery, renderWithRouter } from '@/test/render';

import type { Product, VersionArchivingPreview } from './api';
import { ProductArchivingSection, VersionArchivingSection } from './archiving';

function asUser(...grants: CurrentUser['permissions']) {
  const user: CurrentUser = {
    id: 1,
    username: 'ada',
    display_name: 'Ada',
    service_account: false,
    permissions: grants,
  };
  return (queryClient: QueryClient) => {
    queryClient.setQueryData(sessionQueryKey, user);
  };
}

const admin = asUser({ permission: 'settings.manage', scope_type: 'global' });

const preview: VersionArchivingPreview = {
  setting: { mode: 'dry_run', branch_days: 30, release_days: 0 },
  last_run: {
    at: '2026-12-05T10:00:00Z',
    mode: 'dry_run',
    stale: 2,
    archived: 0,
    remaining: 0,
  },
  total: 2,
  versions: [
    {
      id: 11,
      name: 'feature/old',
      kind: 'branch',
      last_scan_at: '2026-10-01T08:00:00Z',
      created_at: '2026-09-01T08:00:00Z',
      asset: { id: 5, name: 'acme/app' },
      product: { id: 3, name: 'Checkout' },
      threshold_days: 30,
    },
    {
      id: 12,
      name: 'feature/never',
      kind: 'branch',
      created_at: '2026-09-01T08:00:00Z',
      asset: { id: 5, name: 'acme/app' },
      product: { id: 3, name: 'Checkout' },
      threshold_days: 30,
    },
  ],
};

const product: Product = {
  id: 3,
  team: { id: 2, slug: 'payments', name: 'Payments', archived: false },
  slug: 'checkout',
  name: 'Checkout',
  description: '',
  criticality: 'medium',
  auto_create_assets: true,
  version_archiving: {},
  tags: [],
  archived: false,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
};

/** Answers GETs by path and records the other requests. */
function server(routes: Record<string, unknown>) {
  const sent: Request[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const request = input as Request;
    const path = new URL(request.url).pathname.replace('/api/v1', '');
    if (request.method !== 'GET') {
      sent.push(request);
    }
    const body = routes[`${request.method} ${path}`];
    return Promise.resolve(
      body === undefined ? new Response(null, { status: 404 }) : Response.json(body),
    );
  });
  return sent;
}

describe('VersionArchivingSection', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows the dry run and what it would archive', async () => {
    server({ 'GET /settings/version-archiving/preview': preview });
    renderWithRouter(<VersionArchivingSection />, admin);

    expect(
      await screen.findByText(/Last run \(dry run\): 2 stale versions, none archived/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/2 versions are stale and would be archived once the job is enabled/),
    ).toBeInTheDocument();
    const rows = within(screen.getByRole('table')).getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(rows[2]).toHaveTextContent('feature/never');
    expect(rows[2]).toHaveTextContent('never scanned');
    expect(screen.getByRole('radio', { name: /Dry run/ })).toBeChecked();
  });

  it('warns before enabling and saves the setting', async () => {
    const sent = server({
      'GET /settings/version-archiving/preview': preview,
      'PUT /settings/version-archiving': { mode: 'enabled', branch_days: 14, release_days: 0 },
    });
    renderWithRouter(<VersionArchivingSection />, admin);
    const user = userEvent.setup();

    await user.click(await screen.findByRole('radio', { name: /Enabled/ }));
    expect(screen.getByText(/they will be archived within the hour/)).toBeInTheDocument();
    const branch = screen.getByLabelText('Branch versions: days without a scan');
    await user.clear(branch);
    await user.type(branch, '14');
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(sent).toHaveLength(1);
    });
    expect(await sent[0]?.json()).toEqual({ mode: 'enabled', branch_days: 14, release_days: 0 });
  });

  it('refuses days out of range', async () => {
    server({ 'GET /settings/version-archiving/preview': preview });
    renderWithRouter(<VersionArchivingSection />, admin);
    const user = userEvent.setup();

    const release = await screen.findByLabelText('Release versions: days without a scan');
    await user.clear(release);
    await user.type(release, '4000');
    expect(release).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });
});

describe('ProductArchivingSection', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const instance = { 'GET /settings/version-archiving': preview.setting };

  it('shows the instance setting and its dry run', async () => {
    server(instance);
    renderWithQuery(<ProductArchivingSection product={product} canManage={false} />, admin);

    expect(await screen.findByText('30 days (instance setting)')).toBeInTheDocument();
    expect(screen.getByText('never (instance setting)')).toBeInTheDocument();
    expect(screen.getByText(/runs archiving as a dry run/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Change' })).toBeNull();
  });

  it('sets the product’s own threshold and keeps the other from the instance', async () => {
    const sent = server({
      ...instance,
      'PUT /products/3/version-archiving': { ...product, version_archiving: { branch_days: 7 } },
    });
    renderWithQuery(<ProductArchivingSection product={product} canManage />, admin);
    const user = userEvent.setup();

    await user.click(await screen.findByRole('button', { name: 'Change' }));
    const branch = within(
      screen.getByRole('group', { name: 'Branch versions: days without a scan' }),
    );
    await user.click(branch.getByRole('checkbox', { name: 'Use the instance setting' }));
    const days = branch.getByLabelText('Days without a scan');
    await user.clear(days);
    await user.type(days, '7');
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(sent).toHaveLength(1);
    });
    expect(await sent[0]?.json()).toEqual({ branch_days: 7 });
  });

  it('is read-only for archived products', async () => {
    server(instance);
    renderWithQuery(
      <ProductArchivingSection product={{ ...product, archived: true }} canManage />,
      admin,
    );
    expect(await screen.findByText('30 days (instance setting)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Change' })).toBeNull();
  });
});
