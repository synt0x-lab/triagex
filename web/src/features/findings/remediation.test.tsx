import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { renderWithRouter } from '@/test/render';

import type { Remediation } from './api';
import { AssetRemediation, RemediationView } from './remediation';

const remediation: Remediation = {
  groups: [
    {
      package: 'pkg:npm/lodash',
      installed_version: '4.17.15',
      fixed_versions: ['4.17.19', '4.17.21'],
      findings: 3,
      assets: 2,
      by_severity: { critical: 1, high: 2, medium: 0, low: 0, info: 0, unknown: 0 },
    },
  ],
  truncated: true,
  totals: { available: 3, none: 1, unknown: 4 },
};

function mockApi(responses: Record<string, unknown>) {
  const urls: URL[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = new URL((input as Request).url);
    urls.push(url);
    const body = responses[url.pathname];
    return Promise.resolve(
      body === undefined
        ? Response.json({ title: 'Not Found', status: 404 }, { status: 404 })
        : typeof body === 'number'
          ? Response.json(
              {
                title: 'Service Unavailable',
                status: body,
                errors: [{ message: 'query_timeout', value: { reason: 'query_timeout' } }],
              },
              { status: body },
            )
          : Response.json(body),
    );
  });
  return urls;
}

describe('RemediationView', () => {
  it('groups the upgrades of a product and links each to its findings', async () => {
    mockApi({ '/api/v1/products/2/remediation': remediation });
    renderWithRouter(<RemediationView scope={{ kind: 'product', productId: 2 }} />);

    const row = (await screen.findByText('pkg:npm/lodash')).closest('tr');
    expect(row).not.toBeNull();
    const cells = within(row as HTMLElement);
    expect(cells.getByText('4.17.15')).toBeInTheDocument();
    expect(cells.getByText('4.17.19, 4.17.21')).toBeInTheDocument();
    expect(row?.lastElementChild).toHaveTextContent(/^2$/); // assets
    const link = cells.getByRole('link', { name: '3 findings' });
    const href = new URL(link.getAttribute('href') ?? '', 'http://localhost');
    expect(href.pathname).toBe('/findings');
    expect(href.searchParams.get('product')).toBe('2');
    expect(href.searchParams.get('package')).toBe('pkg:npm/lodash');
    expect(href.searchParams.get('fix')).toBe('["available"]');
    expect(
      screen.getByText(
        'Active vulnerabilities: 3 with a fix, 1 without a fix, 4 unknown (not yet rescanned, or the tool does not say).',
      ),
    ).toBeInTheDocument();
    expect(screen.getByText('Only the first 1 groups are shown.')).toBeInTheDocument();
  });

  it('reads the default version first and lets another version be chosen', async () => {
    const urls = mockApi({
      '/api/v1/versions/10/remediation': { ...remediation, truncated: false },
      '/api/v1/versions/11/remediation': {
        groups: [],
        truncated: false,
        totals: { available: 0, none: 0, unknown: 0 },
      },
    });
    renderWithRouter(
      <AssetRemediation
        productId={2}
        assetId={5}
        defaultVersionId={10}
        versions={[
          { id: 10, name: 'main' },
          { id: 11, name: 'release/1.x' },
        ]}
      />,
    );
    const link = await screen.findByRole('link', { name: '3 findings' });
    const href = new URL(link.getAttribute('href') ?? '', 'http://localhost');
    expect(href.searchParams.get('version')).toBe('10');
    expect(href.searchParams.get('asset')).toBe('5');
    expect(screen.queryByText('Assets')).toBeNull();

    const select = screen.getByRole('combobox', { name: 'Version' });
    expect(within(select).getByRole('option', { name: 'main (default)' })).toBeInTheDocument();
    await userEvent.setup().selectOptions(select, '11');
    expect(
      await screen.findByText('No scanner reports a fix for the active vulnerabilities.'),
    ).toBeInTheDocument();
    expect(urls.map((u) => u.pathname)).toContain('/api/v1/versions/11/remediation');
  });

  it('explains a query timeout', async () => {
    mockApi({ '/api/v1/products/2/remediation': 503 });
    renderWithRouter(<RemediationView scope={{ kind: 'product', productId: 2 }} />);
    expect(
      await screen.findByText('The remediation view took too long to compute. Try again later.'),
    ).toBeInTheDocument();
  });
});
