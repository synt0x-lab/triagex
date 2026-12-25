import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { queryToSearch, searchToQuery, validateFindingsSearch } from '@/features/findings/search';
import { renderWithQuery } from '@/test/render';

import type { FindingDetail } from '@/features/findings/api';

import { type IntelKindStatus, type IntelStatus, epssPercent } from './api';
import { FindingIntelPanel } from './finding-intel';
import { IntelPage } from './intel-page';

function user(permissions: CurrentUser['permissions']): CurrentUser {
  return { id: 1, username: 'alice', display_name: 'Alice', service_account: false, permissions };
}

const admin = user([{ permission: 'settings.manage', scope_type: 'global' }]);
const member = user([{ permission: 'finding.view', scope_type: 'team', scope_id: 1 }]);

function kind(overrides: Partial<IntelKindStatus> = {}): IntelKindStatus {
  return { applying: false, stale: false, stale_after_days: 14, loads: [], ...overrides };
}

const kev = kind({
  current: {
    id: 3,
    state: 'current',
    source: 'upload',
    file_date: '2026-12-08T12:00:00Z',
    file_version: '2026.12.08',
    sha256: 'a'.repeat(64),
    entries: 1815,
    loaded_by: 'admin',
    created_at: '2026-12-08T13:00:00Z',
    activated_at: '2026-12-08T13:00:05Z',
  },
});

function status(overrides: Partial<IntelStatus> = {}): IntelStatus {
  return { kev, epss: kind({ stale_after_days: 7 }), download_enabled: false, ...overrides };
}

interface Call {
  method: string;
  path: string;
  query: string;
  contentType: string | null;
  body: string;
}

function mockApi(routes: Record<string, (call: Call) => Response>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    const call = {
      method: request.method,
      path: url.pathname,
      query: url.search,
      contentType: request.headers.get('Content-Type'),
      body: request.method === 'GET' ? '' : await request.text(),
    };
    calls.push(call);
    const route = routes[`${request.method} ${url.pathname}`];
    return route
      ? route(call)
      : Response.json({ title: 'Not Found', status: 404 }, { status: 404 });
  });
  return calls;
}

describe('IntelPage', () => {
  it('shows people who view findings how fresh the data is, without the controls', async () => {
    mockApi({
      'GET /api/v1/intel': () =>
        Response.json(status({ epss: kind({ stale: true, stale_after_days: 7 }) })),
    });
    renderWithQuery(<IntelPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, member);
    });

    expect(await screen.findByText(/1815 entries of/)).toBeInTheDocument();
    expect(screen.getByText(/older than 7 days/)).toBeInTheDocument();
    expect(screen.getByText('Not loaded yet: findings show no badges of this kind.')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Load' })).toBeNull();
    expect(screen.queryByRole('checkbox', { name: 'Download the files daily' })).toBeNull();
    expect(
      screen.getByText('The files are not downloaded; an administrator loads them.'),
    ).toBeVisible();
  });

  it('uploads a file as it is and offers to force an implausible one', async () => {
    let refused = true;
    const calls = mockApi({
      'GET /api/v1/intel': () => Response.json(status()),
      'POST /api/v1/intel/kev': () =>
        refused
          ? Response.json({ title: 'The file has far fewer entries', status: 409 }, { status: 409 })
          : Response.json({ load: { ...kev.current, id: 4, state: 'staged' }, unchanged: false }),
    });
    renderWithQuery(<IntelPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, admin);
    });
    const file = new File(['{"count": 1}'], 'known_exploited_vulnerabilities.json', {
      type: 'application/json',
    });
    await userEvent.upload(await screen.findByLabelText('Load a KEV catalog (JSON)'), file);
    // The first Load button is the KEV catalog's.
    const load = screen.getAllByRole('button', { name: 'Load' })[0];
    if (!load) {
      throw new Error('no Load button');
    }
    await userEvent.click(load);

    expect(await screen.findByText(/far fewer entries than the current data/)).toBeVisible();
    const post = calls.find((c) => c.method === 'POST');
    expect(post).toMatchObject({
      contentType: 'application/octet-stream',
      body: '{"count": 1}',
      query: '',
    });

    refused = false;
    await userEvent.click(screen.getByRole('checkbox', { name: 'Load it anyway' }));
    await userEvent.click(load);
    expect(await screen.findByText(/1815 entries loaded/)).toBeVisible();
    expect(calls.filter((c) => c.method === 'POST').at(-1)?.query).toBe('?force=true');
  });

  it('switches the daily download', async () => {
    const calls = mockApi({
      'GET /api/v1/intel': () => Response.json(status()),
      'PUT /api/v1/intel/download': () => Response.json(status({ download_enabled: true })),
    });
    renderWithQuery(<IntelPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, admin);
    });
    const toggle = await screen.findByRole('checkbox', { name: 'Download the files daily' });
    expect(toggle).not.toBeChecked();
    await userEvent.click(toggle);
    expect(await screen.findByRole('checkbox', { name: 'Download the files daily' })).toBeChecked();
    expect(calls.find((c) => c.method === 'PUT')?.body).toBe('{"enabled":true}');
  });
});

describe('intelligence filters', () => {
  it('keeps kev and epss in the URL and in saved filters', () => {
    const search = validateFindingsSearch({ kev: 'true', epss: '0.5', sort: '-epss' });
    expect(search).toMatchObject({ kev: true, epss: '0.5', sort: '-epss' });
    expect(validateFindingsSearch({ kev: 'maybe', epss: '0.12' })).toMatchObject({
      kev: undefined,
      epss: undefined,
    });
    const query = searchToQuery(search);
    expect(query).toContain('kev=true');
    expect(query).toContain('epss_min=0.5');
    expect(queryToSearch(query)).toMatchObject({ kev: true, epss: '0.5', sort: '-epss' });
    expect(searchToQuery(validateFindingsSearch({ kev: false }))).toContain('kev=false');
  });

  it('formats scores as percentages', () => {
    expect(epssPercent('0.94358', 'en')).toBe('94.4%');
    expect(epssPercent('0.04753', 'en')).toBe('4.75%');
    expect(epssPercent('0.5', 'de')).toMatch(/^50\s?%$/);
  });
});

describe('FindingIntelPanel', () => {
  it('shows the KEV entry and the EPSS score of the finding', () => {
    mockApi({ 'GET /api/v1/intel': () => Response.json(status()) });
    const finding = {
      kev: true,
      epss: { score: '0.94358', percentile: '0.99962' },
      kev_entry: {
        date_added: '2021-12-10',
        due_date: '2021-12-24',
        ransomware: true,
        vendor: 'Apache',
        product: 'Log4j2',
        name: 'Apache Log4j2 Remote Code Execution Vulnerability',
        required_action: 'Apply updates per vendor instructions.',
      },
    } as unknown as FindingDetail;
    renderWithQuery(<FindingIntelPanel finding={finding} />);

    expect(screen.getByText('Apache Log4j2 Remote Code Execution Vulnerability')).toBeVisible();
    expect(screen.getByText('Known to be used in ransomware campaigns')).toBeVisible();
    expect(
      screen.getByText(/94.4% probability of exploitation in 30 days \(percentile 100(\.0)?%\)/),
    ).toBeVisible();
    expect(screen.getByText(/the SLA here is unchanged/)).toBeVisible();
  });

  it('renders nothing for a finding without intelligence', () => {
    const { container } = renderWithQuery(
      <FindingIntelPanel finding={{ kev: false } as unknown as FindingDetail} />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
