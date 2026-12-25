import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { Assessment, DraftSummary } from '@/features/assessments/api';
import { AssessmentPage } from '@/features/assessments/assessment-page';
import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithRouter } from '@/test/render';

const at = '2026-12-09T09:00:00Z';
const lead = { id: 1, username: 'lead', display_name: 'Lea' };
const me: CurrentUser = { ...lead, service_account: false, permissions: [] };

function assessment(access: Assessment['access']): Assessment {
  return {
    id: 4,
    name: 'Q4 pentest',
    type: 'pentest',
    status: 'in_progress',
    starts_on: '2026-12-01',
    ends_on: '2026-12-12',
    scope: 'The **checkout** API.',
    rules: '<script>alert(1)</script>',
    revision: 0,
    products: [{ id: 2, team_id: 1, slug: 'checkout', name: 'Checkout' }],
    assets: [],
    testers: [
      { user: { id: 3, username: 'tess', display_name: 'Tess' } },
      { name: 'Acme Pentest' },
    ],
    published: 0,
    created_by: lead,
    created_at: at,
    updated_at: at,
    access,
  };
}

function draft(overrides: Partial<DraftSummary> = {}): DraftSummary {
  return {
    id: 21,
    product_id: 2,
    asset_id: 5,
    asset_name: 'checkout-api',
    kind: 'vulnerability',
    title: 'IDOR in orders',
    severity: 'high',
    revision: 0,
    created_by: { id: 3, username: 'tess', display_name: 'Tess' },
    updated_at: at,
    files: 1,
    ...overrides,
  };
}

interface Call {
  method: string;
  path: string;
  body: string;
}

function mockApi(routes: Record<string, object | (() => Response)>) {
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

function open(a: Assessment, drafts: DraftSummary[] = []) {
  const calls = mockApi({
    'GET /api/v1/assessments/4': a,
    'GET /api/v1/assessments/4/drafts': { items: drafts },
    'GET /api/v1/assessments/4/findings': { items: [] },
    'GET /api/v1/assessments/4/attachments': { items: [] },
    'POST /api/v1/assessments/4/publish': () =>
      Response.json({ published: [{ draft_id: 21, finding_id: 70 }], scan_ids: [9], files: 1 }),
  });
  renderWithRouter(<AssessmentPage assessmentId={4} />, (queryClient) => {
    queryClient.setQueryData(sessionQueryKey, me);
  });
  return { calls, ui: userEvent.setup() };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Assessments', () => {
  it('shows the overview with Markdown and without HTML', async () => {
    open(assessment({ manage: false, tester: false, manage_in: [], write_in: [] }));
    expect(await screen.findByText('checkout', { selector: 'strong' })).toBeInTheDocument();
    expect(screen.getByText('<script>alert(1)</script>')).toBeInTheDocument();
    expect(document.querySelector('script')).toBeNull();
    expect(screen.getByText(/Acme Pentest/)).toBeInTheDocument();
  });

  it('hides drafts from readers who do not write them', async () => {
    open(assessment({ manage: false, tester: false, manage_in: [], write_in: [] }));
    await screen.findByRole('tab', { name: '0 findings' });
    expect(screen.queryByRole('tab', { name: 'Drafts' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
  });

  it('lets testers write drafts but not publish them', async () => {
    open(assessment({ manage: false, tester: true, manage_in: [], write_in: [2] }), [draft()]);
    const tab = await screen.findByRole('tab', { name: 'Drafts' });
    await userEvent.setup().click(tab);
    const panel = screen.getByRole('tabpanel');
    expect(await within(panel).findByRole('link', { name: 'IDOR in orders' })).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: 'New draft' })).toBeInTheDocument();
    expect(within(panel).queryByRole('checkbox')).toBeNull();
    expect(within(panel).queryByRole('button', { name: /Publish/ })).toBeNull();
  });

  it('publishes the selected drafts', async () => {
    const { calls, ui } = open(
      assessment({ manage: true, tester: false, manage_in: [2], write_in: [2] }),
      [draft(), draft({ id: 22, title: 'Old', finding_id: 60, published_at: at })],
    );
    await ui.click(await screen.findByRole('tab', { name: 'Drafts' }));
    const panel = screen.getByRole('tabpanel');
    // Published drafts cannot be selected again.
    expect(await within(panel).findAllByRole('checkbox')).toHaveLength(1);
    await ui.click(within(panel).getByRole('checkbox', { name: 'Select IDOR in orders' }));
    await ui.click(within(panel).getByRole('button', { name: 'Publish 1 draft' }));

    expect(await within(panel).findByText('1 draft published.')).toBeInTheDocument();
    const post = calls.find((c) => c.method === 'POST');
    expect(post?.path).toBe('/api/v1/assessments/4/publish');
    expect(JSON.parse(post?.body ?? '{}')).toEqual({ draft_ids: [21] });
  });
});
