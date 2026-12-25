import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { renderWithRouter } from '@/test/render';
import { triageOptions } from '@/test/triage-options';

import { type Finding, type FindingDetail, listQuery } from './api';
import { FindingList } from './finding-list';
import { FindingPage } from './finding-page';
import {
  type FindingsSearch,
  isFiltered,
  queryToSearch,
  searchToFilter,
  searchToQuery,
  validateFindingsSearch,
} from './search';

const at = '2026-11-20T09:00:00Z';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 7,
    product: { id: 2, slug: 'checkout', name: 'Checkout' },
    asset: { id: 5, type: 'container_image', name: 'registry.example.com/checkout' },
    kind: 'vulnerability',
    title: 'xz-utils: malicious code in distributed tarballs',
    rule_id: 'CVE-2024-3094',
    vulnerability_id: 'CVE-2024-3094',
    package: 'pkg:deb/debian/xz-utils',
    severity: 'critical',
    severity_source: 'parser',
    status: 'open',
    occurrence_count: 3,
    open_count: 2,
    active_count: 2,
    triage_state: 'new',
    triage_mixed: false,
    triage_revision: 0,
    proposal_pending: false,
    first_seen_at: at,
    last_seen_at: at,
    sla: { status: 'none', days: 0 },
    fix_state: 'available',
    kev: false,
    ...overrides,
  };
}

function detail(overrides: Partial<FindingDetail> = {}): FindingDetail {
  return {
    ...finding(),
    resolved_severity: 'critical',
    source_type: 'scanner',
    resolved_severity_source: 'parser',
    decisions: [],
    allowed_actions: [],
    triage_options: triageOptions('forbidden'),
    sources: [
      {
        id: 1,
        format: 'trivy',
        tool: 'Trivy',
        kind: 'vulnerability',
        rule_id: 'CVE-2024-3094',
        title: 'xz-utils: malicious code',
        tool_severity: 'CRITICAL',
        severity: 'critical',
        severity_source: 'parser',
        cvss: { version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', score: 10 },
        description: 'Malicious code was discovered in the upstream tarballs.',
        references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-3094', 'javascript:alert(1)'],
        location: {
          package_name: 'xz-utils',
          installed_version: '5.6.0-0.2',
          fixed_versions: ['5.6.1+really5.4.5-1'],
        },
        first_seen_at: at,
        last_seen_at: at,
        last_scan_id: 12,
      },
    ],
    occurrences: [
      {
        id: 3,
        version: { id: 10, name: 'main', state: 'active' },
        status: 'open',
        triage_state: 'new',
        first_seen_at: at,
        last_seen_at: at,
        reopen_count: 1,
        first_scan_id: 11,
        last_scan_id: 12,
        fix_state: 'available',
        sources: [
          {
            source_id: 1,
            present: true,
            installed_version: '5.6.0-0.3',
            fixed_versions: ['5.6.1+really5.4.5-1', '5.6.1+really5.4.5-2'],
            fix_state: 'available',
            last_seen_at: at,
          },
        ],
      },
    ],
    scans: [
      {
        id: 12,
        format: 'trivy',
        tool: 'Trivy',
        status: 'succeeded',
        uploaded_at: at,
        uploader: 'payments-ci',
        token_name: 'pipeline',
        partial: false,
        version: { id: 10, name: 'main', state: 'active' },
      },
    ],
    ...overrides,
  };
}

/** Answers GET requests by path and records their URLs. */
function mockApi(responses: Record<string, unknown>) {
  const urls: URL[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = new URL((input as Request).url);
    urls.push(url);
    const body = responses[url.pathname];
    return Promise.resolve(
      body === undefined
        ? Response.json({ title: 'Not Found', status: 404 }, { status: 404 })
        : Response.json(body),
    );
  });
  return urls;
}

describe('findings search', () => {
  it('keeps valid values and drops invalid ones and defaults', () => {
    expect(
      validateFindingsSearch({
        product: '12',
        team: -1,
        status: 'open',
        severity: ['high', 'bogus', 'critical', 'high'],
        kind: 'secret',
        format: ['sarif'],
        q: '  CVE-2024-3094 ',
        tool: '',
        sort: '-risk',
        version: 'x',
        sla: ['bogus', 'due_soon', 'overdue'],
      }),
    ).toEqual({
      team: undefined,
      product: 12,
      asset: undefined,
      version: undefined,
      status: 'open',
      triage: undefined,
      assignee: undefined,
      // Display order, without repeats.
      severity: ['critical', 'high'],
      kind: ['secret'],
      format: ['sarif'],
      tool: undefined,
      sla: ['overdue', 'due_soon'],
      q: 'CVE-2024-3094',
      sort: undefined,
    });
    expect(validateFindingsSearch({ status: 'mitigated', sort: 'last_seen' })).toMatchObject({
      status: 'mitigated',
      sort: 'last_seen',
    });
    expect(validateFindingsSearch({ sort: 'due' }).sort).toBe('due');
    expect(listQuery(searchToFilter({ sla: ['overdue'] }))).toMatchObject({
      sla_status: ['overdue'],
    });
  });

  it('lists findings that need work by default and everything with "any"', () => {
    expect(searchToFilter({})).toMatchObject({ status: undefined, triage: ['active'] });
    expect(searchToFilter({ triage: 'any' }).triage).toBeUndefined();
    expect(
      searchToFilter({ status: 'mitigated', product: 3, triage: 'risk_accepted' }),
    ).toMatchObject({
      status: 'mitigated',
      productIds: [3],
      triage: ['risk_accepted'],
    });
    expect(searchToFilter({ assignee: 'me' }).assignee).toBe('me');
    expect(listQuery(searchToFilter({ assignee: 'none' }))).toEqual({
      triage: ['active'],
      assignee: 'none',
    });
  });

  it('keeps dashboard filters only when they are valid', () => {
    expect(
      validateFindingsSearch({
        counted: true,
        seenFrom: '2026-11-25',
        mitigatedFrom: '2026-02-30',
      }),
    ).toMatchObject({ counted: true, seenFrom: '2026-11-25', mitigatedFrom: undefined });
    expect(
      validateFindingsSearch({ counted: 'yes', seenFrom: '2026-11-25T00:00:00Z' }),
    ).toMatchObject({ counted: undefined, seenFrom: undefined });
    expect(searchToFilter({ counted: true, mitigatedFrom: '2026-11-02' })).toMatchObject({
      counted: true,
      mitigatedFrom: '2026-11-02T00:00:00Z',
    });
  });

  it('keeps known triage and assignee filters, and drops defaults', () => {
    expect(
      validateFindingsSearch({ triage: 'false_positive', assignee: 'me', status: 'any' }),
    ).toMatchObject({ triage: 'false_positive', assignee: 'me', status: undefined });
    expect(validateFindingsSearch({ triage: 'active', assignee: 'bob' })).toMatchObject({
      triage: undefined,
      assignee: undefined,
    });
  });

  it('builds API parameters without empty values and the default sort', () => {
    expect(
      listQuery({
        productIds: [1, 2],
        severities: ['critical'],
        kinds: [],
        q: '  ',
        sort: '-risk',
        status: 'open',
      }),
    ).toEqual({ product_id: [1, 2], severity: ['critical'], status: 'open' });
    // The sort before the risk score is no longer the default.
    expect(listQuery({ sort: '-severity' })).toEqual({ sort: '-severity' });
    expect(listQuery({ sort: 'first_seen', tools: ['Trivy'] })).toEqual({
      sort: 'first_seen',
      tool: ['Trivy'],
    });
  });

  it('keeps fix and package filters', () => {
    expect(
      validateFindingsSearch({ fix: ['available', 'bogus'], package: ' pkg:npm/lodash ' }),
    ).toMatchObject({ fix: ['available'], package: 'pkg:npm/lodash' });
    expect(validateFindingsSearch({ fix: 'maybe', package: '' })).toMatchObject({
      fix: undefined,
      package: undefined,
    });
    expect(listQuery(searchToFilter({ fix: ['none'], package: 'name:openssl' }))).toMatchObject({
      fix: ['none'],
      package: 'name:openssl',
    });
    expect(searchToQuery({ fix: ['available'], package: 'pkg:npm/lodash' })).toBe(
      'fix=available&package=pkg%3Anpm%2Flodash&triage=active',
    );
    expect(queryToSearch('fix=available&package=pkg%3Anpm%2Flodash&triage=active')).toMatchObject({
      fix: ['available'],
      package: 'pkg:npm/lodash',
    });
  });

  it('keeps a rule filter and the grouping', () => {
    const search = validateFindingsSearch({ rule: ' 10038-1 ', group: 'rule' });
    expect(search.rule).toBe('10038-1');
    expect(search.group).toBe('rule');
    expect(validateFindingsSearch({ group: 'package', rule: 'x'.repeat(256) })).toMatchObject({
      group: undefined,
      rule: undefined,
    });
    expect(searchToQuery({ rule: '10038-1', group: 'rule' })).toBe('rule=10038-1&triage=active');
    expect(queryToSearch('rule=10038-1').rule).toBe('10038-1');
    expect(isFiltered({ group: 'rule' })).toBe(false);
  });

  it('keeps the Jira filter', () => {
    const search = validateFindingsSearch({ jira: ['none', 'unknown', 'in_progress'] });
    expect(search.jira).toEqual(['none', 'in_progress']);
    expect(validateFindingsSearch({ jira: 'done' }).jira).toEqual(['done']);
    const query = searchToQuery({ jira: ['in_progress'] });
    expect(query).toBe('jira=in_progress&triage=active');
    expect(queryToSearch(query).jira).toEqual(['in_progress']);
  });

  it('keeps the asset context filters', () => {
    const search = validateFindingsSearch({
      tag: ' Data:PII ',
      environment: ['production', 'prod'],
      exposure: 'internet_facing',
      productTag: 'pci',
    });
    expect(search).toMatchObject({
      tag: 'data:pii',
      environment: ['production'],
      exposure: ['internet_facing'],
      productTag: 'pci',
    });
    expect(validateFindingsSearch({ tag: 'a:b:c', productTag: 'x'.repeat(65) })).toMatchObject({
      tag: undefined,
      productTag: undefined,
    });
    const query = searchToQuery(search);
    expect(query).toBe(
      'environment=production&exposure=internet_facing&product_tag=pci&tag=data%3Apii&triage=active',
    );
    expect(queryToSearch(query)).toEqual(validateFindingsSearch({ ...search, triage: 'active' }));
  });

  it('knows when a search filters', () => {
    expect(isFiltered({})).toBe(false);
    expect(isFiltered({ sort: 'id' })).toBe(false);
    expect(isFiltered({ q: 'xz' })).toBe(true);
  });
});

/** The list with its search in state, like the findings page keeps it in the URL. */
function StatefulList({ initial = {} }: { initial?: FindingsSearch }) {
  const [search, setSearch] = useState<FindingsSearch>(initial);
  return <FindingList scope={{ global: true }} search={search} onSearchChange={setSearch} />;
}

describe('FindingList', () => {
  it('lists findings with their product, asset and versions', async () => {
    const urls = mockApi({
      '/api/v1/findings': { items: [finding()] },
      '/api/v1/teams': { items: [] },
      '/api/v1/products': { items: [] },
    });
    renderWithRouter(<StatefulList />);

    const link = await screen.findByRole('link', { name: finding().title });
    expect(link).toHaveAttribute('href', '/findings/7');
    expect(screen.getByRole('link', { name: 'Checkout' })).toHaveAttribute('href', '/products/2');
    expect(screen.getByText('Open in 2 of 3 versions')).toBeInTheDocument();
    expect(screen.getByText('CVE-2024-3094 · pkg:deb/debian/xz-utils')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('Fix available')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('New')).toBeInTheDocument();
    const list = urls.find((u) => u.pathname === '/api/v1/findings');
    expect(list?.searchParams.get('status')).toBeNull();
    expect(list?.searchParams.getAll('triage')).toEqual(['active']);
  });

  it('filters by severity and resets the filters', async () => {
    const urls = mockApi({
      '/api/v1/findings': { items: [] },
      '/api/v1/teams': { items: [] },
      '/api/v1/products': { items: [] },
    });
    renderWithRouter(<StatefulList />);
    const ui = userEvent.setup();

    const severities = await screen.findByRole('group', { name: 'Severity' });
    await ui.click(within(severities).getByRole('button', { name: 'High' }));
    await ui.click(within(severities).getByRole('button', { name: 'Critical' }));
    expect(within(severities).getByRole('button', { name: 'High' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await vi.waitFor(() => {
      const last = urls.filter((u) => u.pathname === '/api/v1/findings').at(-1);
      expect(last?.searchParams.getAll('severity')).toEqual(['critical', 'high']);
    });
    expect(await screen.findByText('No findings match the filter.')).toBeInTheDocument();

    await ui.click(screen.getByRole('button', { name: 'Reset filters' }));
    expect(within(severities).getByRole('button', { name: 'High' })).toHaveAttribute(
      'aria-pressed',
      'false',
    );
  });

  it('groups findings by rule and lists the findings of a group', async () => {
    const urls = mockApi({
      '/api/v1/findings': { items: [] },
      '/api/v1/findings/groups': {
        groups: [
          {
            tool: 'ZAP',
            kind: 'weakness',
            rule_id: '10038-1',
            title: 'Content Security Policy (CSP) Header Not Set',
            findings: 41,
            assets: 2,
            severity: 'medium',
          },
        ],
        truncated: true,
      },
      '/api/v1/teams': { items: [] },
      '/api/v1/products': { items: [] },
    });
    renderWithRouter(<StatefulList initial={{ severity: ['medium'], product: 7 }} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Group by rule' }));
    const group = await screen.findByRole('button', {
      name: 'Content Security Policy (CSP) Header Not Set',
    });
    expect(screen.getByText('41')).toBeInTheDocument();
    expect(screen.getByText(/Only the first 500 groups are shown/)).toBeInTheDocument();
    // The groups use the list's filters.
    const groups = urls.find((u) => u.pathname === '/api/v1/findings/groups');
    expect(groups?.searchParams.get('by')).toBe('rule');
    expect(groups?.searchParams.getAll('severity')).toEqual(['medium']);
    expect(groups?.searchParams.get('product_id')).toBe('7');

    await ui.click(group);
    await vi.waitFor(() => {
      const last = urls.filter((u) => u.pathname === '/api/v1/findings').at(-1);
      expect(last?.searchParams.getAll('rule')).toEqual(['10038-1']);
      expect(last?.searchParams.getAll('tool')).toEqual(['ZAP']);
    });
    expect(screen.getByRole('button', { name: 'Group by rule' })).toHaveAttribute(
      'aria-pressed',
      'false',
    );
    expect(screen.getByText('Rule: 10038-1')).toBeInTheDocument();
  });

  it('groups by rule only within one product', async () => {
    const urls = mockApi({
      '/api/v1/findings': { items: [] },
      '/api/v1/teams': { items: [] },
      '/api/v1/products': { items: [] },
    });
    renderWithRouter(<StatefulList initial={{ severity: ['medium'] }} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Group by rule' }));
    expect(
      await screen.findByText(/Grouping by rule works within one product/),
    ).toBeInTheDocument();
    expect(urls.some((u) => u.pathname === '/api/v1/findings/groups')).toBe(false);
  });

  it('explains an unusable search', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = new URL((input as Request).url);
      if (url.pathname === '/api/v1/auth/session') {
        return Promise.resolve(new Response(null, { status: 401 }));
      }
      return Promise.resolve(
        url.pathname === '/api/v1/findings'
          ? Response.json({ title: 'Unprocessable Entity', status: 422 }, { status: 422 })
          : Response.json({ items: [] }),
      );
    });
    renderWithRouter(<StatefulList initial={{ q: 'of' }} />);

    expect(await screen.findByRole('alert')).toHaveTextContent('The filter cannot be used.');
  });
});

describe('FindingPage', () => {
  it('shows the details of each tool and links only web references', async () => {
    mockApi({ '/api/v1/findings/7': detail() });
    renderWithRouter(<FindingPage findingId={7} />);

    expect(await screen.findByRole('heading', { name: finding().title })).toBeInTheDocument();
    expect(
      screen.getByText('Malicious code was discovered in the upstream tarballs.'),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('link', { name: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094' }),
    ).toHaveAttribute('rel', 'noopener noreferrer nofollow');
    // Report content is untrusted: a javascript: URL is shown as text, never as a link.
    expect(screen.getByText('javascript:alert(1)').closest('a')).toBeNull();
    expect(screen.getByText('5.6.1+really5.4.5-1')).toBeInTheDocument();
  });

  it('shows where a web or host finding is', async () => {
    const base = detail();
    const source = base.sources[0];
    if (!source) {
      throw new Error('the fixture has a source');
    }
    mockApi({
      '/api/v1/findings/7': detail({
        sources: [
          {
            ...source,
            format: 'zap-json',
            location: {
              method: 'POST',
              url: '/login?next&sid',
              parameter: 'user',
              snippet: '<form action="/login">',
            },
          },
          {
            ...source,
            id: 2,
            format: 'nessus',
            location: { port: 443, protocol: 'tcp', snippet: 'Installed version : 3.0.2' },
          },
        ],
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);

    expect(await screen.findByText('POST /login?next&sid')).toBeInTheDocument();
    expect(screen.getByText('user')).toBeInTheDocument();
    expect(screen.getByText('443/tcp')).toBeInTheDocument();
    expect(screen.getAllByText('Evidence')).toHaveLength(2);
  });

  it('shows the versions and scans in tabs', async () => {
    mockApi({ '/api/v1/findings/7': detail() });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('tab', { name: '1 version' }));
    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText('main')).toBeInTheDocument();
    expect(within(panel).getByText('Reopened once')).toBeInTheDocument();
    // What the tool reported in this version, not the source's last report anywhere.
    expect(within(panel).getByText('Fix available')).toBeInTheDocument();
    expect(
      within(panel).getByText('Trivy: 5.6.0-0.3 → 5.6.1+really5.4.5-1, 5.6.1+really5.4.5-2'),
    ).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: 'Scan 11' })).toHaveAttribute(
      'href',
      '/scans/11',
    );

    // Arrow keys move between tabs.
    await ui.keyboard('{ArrowRight}');
    expect(screen.getByRole('tab', { name: '1 scan' })).toHaveAttribute('aria-selected', 'true');
  });

  it('names the scan, uploader and confirming person of a mitigation', async () => {
    const d = detail();
    mockApi({
      '/api/v1/findings/7': detail({
        occurrences: d.occurrences.map((o) => ({
          ...o,
          status: 'mitigated' as const,
          mitigated_at: at,
          mitigated_scan_id: 12,
          mitigation_confirmed_by: { id: 4, username: 'lead', display_name: 'Lea Lead' },
        })),
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('tab', { name: '1 version' }));
    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText(/payments-ci \(via token “pipeline”\)/)).toBeInTheDocument();
    expect(within(panel).getByText('Lea Lead')).toBeInTheDocument();
    expect(within(panel).getAllByRole('link', { name: 'Scan 12' }).length).toBeGreaterThan(0);
  });
});
