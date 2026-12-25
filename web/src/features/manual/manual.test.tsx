import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import type { FindingDetail } from '@/features/findings/api';
import { FindingPage } from '@/features/findings/finding-page';
import type { ManualFinding } from '@/features/manual/api';
import { renderWithRouter } from '@/test/render';
import { triageOptions } from '@/test/triage-options';

const at = '2026-12-09T09:00:00Z';
const tester = { id: 3, username: 'tess', display_name: 'Tess' };
const me: CurrentUser = { ...tester, service_account: false, permissions: [] };
const main = { id: 11, name: 'main', state: 'active' as const };

function detail(): FindingDetail {
  return {
    id: 7,
    product: { id: 2, slug: 'checkout', name: 'Checkout' },
    source_type: 'manual',
    asset: { id: 5, type: 'repository', name: 'github.com/acme/checkout' },
    kind: 'vulnerability',
    title: 'IDOR in orders',
    severity: 'critical',
    severity_source: 'cvss',
    resolved_severity: 'critical',
    resolved_severity_source: 'cvss',
    status: 'open',
    occurrence_count: 1,
    open_count: 1,
    active_count: 1,
    triage_state: 'new',
    triage_mixed: false,
    triage_revision: 0,
    proposal_pending: false,
    first_seen_at: at,
    last_seen_at: at,
    sla: { status: 'none', days: 0 },
    fix_state: 'unknown',
    kev: false,
    sources: [],
    occurrences: [
      {
        id: 31,
        version: main,
        status: 'open',
        triage_state: 'new',
        fix_state: 'unknown',
        first_scan_id: 1,
        first_seen_at: at,
        last_scan_id: 1,
        last_seen_at: at,
        sources: [],
      },
    ] as unknown as FindingDetail['occurrences'],
    scans: [],
    decisions: [],
    allowed_actions: ['triage', 'comment'],
    triage_options: triageOptions('apply'),
  };
}

function manual(overrides: Partial<ManualFinding> = {}): ManualFinding {
  return {
    finding_id: 7,
    product_id: 2,
    content: {
      kind: 'vulnerability',
      title: 'IDOR in orders',
      description: 'Any **customer** reads <b>other</b> orders.',
      remediation: 'Check the owner.',
      references: ['https://owasp.org/idor'],
      cwes: [639],
      cvss: { version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', score: 9.8 },
      severity: 'critical',
      severity_source: 'cvss',
    },
    discovered_on: '2026-12-01',
    created_by: tester,
    revision: 2,
    created_at: at,
    updated_at: at,
    retests: [],
    can_edit: true,
    ...overrides,
  };
}

interface Call {
  method: string;
  path: string;
  body: string;
}

type Route = object | (() => Response);

/** Answers requests by "METHOD /path" from routes, which tests may extend, and records them. */
function mockApi(routes: Record<string, Route>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    calls.push({
      method: request.method,
      path: url.pathname,
      body: request.method === 'GET' ? '' : await request.text(),
    });
    const route = routes[`${request.method} ${url.pathname}`];
    if (route === undefined) {
      return Response.json({ title: 'Not Found', status: 404 }, { status: 404 });
    }
    return typeof route === 'function' ? (route as () => Response)() : Response.json(route);
  });
  return calls;
}

async function open(m: ManualFinding, more: Record<string, Route> = {}) {
  const calls = mockApi({
    'GET /api/v1/findings/7': detail(),
    'GET /api/v1/findings/7/manual': m,
    'GET /api/v1/findings/7/attachments': { items: [] },
    'GET /api/v1/findings/7/events': { items: [] },
    'GET /api/v1/assets/5/versions': { items: [main] },
    ...more,
  });
  renderWithRouter(<FindingPage findingId={7} />, (queryClient) => {
    queryClient.setQueryData(sessionQueryKey, me);
  });
  const panel = await screen.findByRole('region', { name: 'Entered by hand' });
  return { calls, panel, ui: userEvent.setup() };
}

/** Waits for the first request with method and returns it. */
async function sent(calls: Call[], method: string) {
  return vi.waitFor(() => {
    const c = calls.find((x) => x.method === method);
    if (!c) {
      throw new Error(`no ${method} request`);
    }
    return c;
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Manual findings', () => {
  it('renders the Markdown content without its HTML', async () => {
    const { panel } = await open(manual());
    expect(within(panel).getByText('customer', { selector: 'strong' })).toBeInTheDocument();
    expect(panel.querySelector('b')).toBeNull();
    expect(within(panel).getByText(/<b>other<\/b>/)).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: 'https://owasp.org/idor' })).toHaveAttribute(
      'rel',
      'noopener noreferrer nofollow',
    );
    expect(within(panel).getByText('CWE-639')).toBeInTheDocument();
  });

  it('offers editing only to those who may edit', async () => {
    const { panel } = await open(manual({ can_edit: false }));
    expect(within(panel).queryByRole('button', { name: 'Edit' })).toBeNull();
    expect(within(panel).getByRole('button', { name: 'Record retest' })).toBeInTheDocument();
  });

  it('saves a change with the revision it is based on', async () => {
    const { calls, panel, ui } = await open(manual(), {
      'PATCH /api/v1/findings/7/manual': () => new Response(null, { status: 204 }),
    });
    await ui.click(within(panel).getByRole('button', { name: 'Edit' }));
    const title = within(panel).getByLabelText('Title');
    await ui.clear(title);
    await ui.type(title, 'IDOR in order history');
    await ui.click(within(panel).getByRole('radio', { name: 'Severity chosen by hand' }));
    await ui.click(within(panel).getByRole('button', { name: 'Save' }));

    const body = JSON.parse((await sent(calls, 'PATCH')).body) as Record<string, unknown>;
    expect(body).toMatchObject({
      title: 'IDOR in order history',
      revision: 2,
      severity: 'critical',
      kind: 'vulnerability',
      cwes: [639],
      references: ['https://owasp.org/idor'],
      discovered_on: '2026-12-01',
    });
    expect(body).not.toHaveProperty('cvss_vector');
  });

  it('records a retest in a version', async () => {
    const { calls, panel, ui } = await open(manual(), {
      'POST /api/v1/findings/7/retests': () =>
        Response.json({ id: 1, scan_id: 9, changed: true }, { status: 201 }),
    });
    await ui.click(within(panel).getByRole('button', { name: 'Record retest' }));
    await ui.type(within(panel).getByLabelText(/Note/), 'Owner check in place.');
    await ui.click(within(panel).getByRole('button', { name: 'Record retest' }));

    const post = await sent(calls, 'POST');
    expect(post.path).toBe('/api/v1/findings/7/retests');
    expect(JSON.parse(post.body)).toEqual({
      version_id: 11,
      result: 'fixed',
      note: 'Owner check in place.',
    });
  });
});
