import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { guessFormat } from '@/features/scans/format';
import { renderWithRouter } from '@/test/render';

import type { ComponentContainer, ComponentSummary, VersionComponent } from './api';
import { ComponentPage } from './component-page';
import { ComponentsPage } from './components-page';
import { type ComponentsSearch, validateComponentSearch, validateComponentsSearch } from './search';
import { VersionComponents } from './version-components';

afterEach(() => {
  vi.restoreAllMocks();
});

/** Answers GET requests by path; records every request. */
function mockApi(routes: Record<string, (url: URL) => Response>) {
  const sent: URL[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = new URL((input as Request).url);
    sent.push(url);
    const route = routes[url.pathname];
    return Promise.resolve(route ? route(url) : new Response(null, { status: 404 }));
  });
  return sent;
}

const log4j: ComponentSummary = {
  id: 7,
  package_key: 'pkg:maven/org.apache.logging.log4j/log4j-core',
  ecosystem: 'maven',
  name: 'org.apache.logging.log4j/log4j-core',
  component_versions: 2,
  products: 1,
  versions: 3,
};

describe('search validation', () => {
  it('keeps known parameters and drops the rest', () => {
    expect(validateComponentsSearch({ q: 'log4j', archived: true, x: 1 })).toEqual({
      q: 'log4j',
      archived: true,
    });
    expect(validateComponentsSearch({ q: '', archived: 'yes' })).toEqual({
      q: undefined,
      archived: undefined,
    });
    expect(validateComponentSearch({ version: 'x'.repeat(300) }).version).toHaveLength(255);
  });
});

describe('guessFormat', () => {
  it('recognizes SBOM file names', () => {
    expect(guessFormat('app.cdx.json')).toBe('cyclonedx');
    expect(guessFormat('bom.json')).toBe('cyclonedx');
    expect(guessFormat('app.spdx.json.gz')).toBe('spdx');
  });
});

describe('ComponentsPage', () => {
  /** The page with its search held in state, as the route holds it in the URL. */
  function Stateful({ initial }: { initial: ComponentsSearch }) {
    const [search, setSearch] = useState(initial);
    return <ComponentsPage search={search} onSearchChange={setSearch} />;
  }

  it('searches only from two characters and lists the matches', async () => {
    const sent = mockApi({
      '/api/v1/components': () => Response.json({ items: [log4j] }),
    });
    renderWithRouter(<Stateful initial={{ q: 'l' }} />);
    expect(await screen.findByText('Enter at least 2 characters.')).toBeInTheDocument();
    expect(sent).toHaveLength(0);

    await userEvent.type(screen.getByRole('searchbox', { name: 'Search components' }), 'og4j');
    const link = await screen.findByRole('link', { name: log4j.name });
    expect(link).toHaveAttribute('href', '/components/7');
    const row = link.closest('tr');
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText('maven')).toBeInTheDocument();
    await waitFor(() => {
      expect(sent.at(-1)?.searchParams.get('q')).toBe('log4j');
    });
  });
});

describe('ComponentPage', () => {
  const container: ComponentContainer = {
    component_version: '2.14.1',
    package_url: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    dependency: 'transitive',
    licenses: 'Apache-2.0',
    format: 'cyclonedx',
    tool: 'syft',
    version: { id: 30, name: 'main' },
    version_state: 'active',
    asset: { id: 20, type: 'repository', name: 'shop' },
    product: { id: 10, slug: 'shop', name: 'Shop' },
    last_scan_id: 99,
  };

  it('says that containing is not being affected and links to the findings of the package', async () => {
    const sent = mockApi({
      '/api/v1/components/7': () =>
        Response.json({ ...log4j, versions: [{ version: '2.14.1', versions: 1 }] }),
      '/api/v1/components/7/versions': () => Response.json({ items: [container] }),
    });
    renderWithRouter(<ComponentPage componentId={7} search={{}} onSearchChange={vi.fn()} />);
    expect(await screen.findByText(/that does not mean they are affected/)).toBeInTheDocument();
    const findings = await screen.findByRole('link', { name: 'Findings of this package' });
    const href = new URL(findings.getAttribute('href') ?? '', 'http://x');
    expect(href.pathname).toBe('/findings');
    expect(href.searchParams.get('version')).toBe('30');
    expect(href.searchParams.get('package')).toContain(log4j.package_key);
    expect(screen.getByText('Transitive')).toBeInTheDocument();
    expect(screen.getByText('CycloneDX SBOM · syft')).toBeInTheDocument();
    expect(screen.getByRole('option', { name: '2.14.1 (1 version)' })).toBeInTheDocument();
    expect(sent.find((u) => u.pathname.endsWith('/versions'))?.searchParams.has('version')).toBe(
      false,
    );
  });
});

describe('VersionComponents', () => {
  const component: VersionComponent = {
    component_id: 7,
    package_key: log4j.package_key,
    ecosystem: 'maven',
    name: log4j.name,
    component_version: '2.14.1',
    package_url: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    dependency: 'direct',
    licenses: 'Apache-2.0',
    format: 'spdx',
    tool: 'trivy',
    first_scan_id: 1,
    last_scan_id: 2,
  };

  it('lists the components and offers the export only to exporters', async () => {
    mockApi({ '/api/v1/versions/30/components': () => Response.json({ items: [component] }) });
    const { unmount } = renderWithRouter(
      <VersionComponents versions={[{ id: 30, name: 'main' }]} defaultVersionId={30} canExport />,
    );
    expect(await screen.findByRole('link', { name: log4j.name })).toHaveAttribute(
      'href',
      '/components/7',
    );
    expect(screen.getByText('Apache-2.0')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeInTheDocument();
    unmount();

    renderWithRouter(
      <VersionComponents
        versions={[{ id: 30, name: 'main' }]}
        defaultVersionId={30}
        canExport={false}
      />,
    );
    await screen.findByRole('link', { name: log4j.name });
    expect(screen.queryByRole('button', { name: 'Export CSV' })).not.toBeInTheDocument();
  });

  it('explains how to get components', async () => {
    mockApi({ '/api/v1/versions/30/components': () => Response.json({ items: [] }) });
    renderWithRouter(
      <VersionComponents versions={[{ id: 30, name: 'main' }]} defaultVersionId={30} canExport />,
    );
    expect(await screen.findByText(/No SBOM lists components/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Export CSV' })).not.toBeInTheDocument();
  });
});
