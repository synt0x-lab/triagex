import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithRouter } from '@/test/render';
import { triageOptions } from '@/test/triage-options';

import type { FindingDetail, FindingEvent, Proposal } from './api';
import { FindingPage } from './finding-page';
import { ProposalsPage } from './proposals-page';

const at = '2026-11-20T09:00:00Z';

function detail(overrides: Partial<FindingDetail> = {}): FindingDetail {
  return {
    id: 7,
    product: { id: 2, slug: 'checkout', name: 'Checkout' },
    source_type: 'scanner',
    asset: { id: 5, type: 'repository', name: 'github.com/acme/checkout' },
    kind: 'weakness',
    title: 'SQL injection',
    rule_id: 'go/sql-injection',
    severity: 'high',
    severity_source: 'parser',
    resolved_severity: 'high',
    resolved_severity_source: 'parser',
    status: 'open',
    occurrence_count: 2,
    open_count: 2,
    active_count: 2,
    triage_state: 'new',
    triage_mixed: false,
    triage_revision: 4,
    proposal_pending: false,
    first_seen_at: at,
    last_seen_at: at,
    sla: { status: 'none', days: 0 },
    fix_state: 'unknown',
    kev: false,
    sources: [],
    occurrences: [10, 11].map((v) => ({
      id: v,
      version: { id: v, name: v === 10 ? 'main' : 'release/1.x', state: 'active' as const },
      status: 'open' as const,
      triage_state: 'new' as const,
      first_seen_at: at,
      last_seen_at: at,
      reopen_count: 0,
      first_scan_id: 1,
      last_scan_id: 1,
      fix_state: 'unknown' as const,
      sources: [],
    })),
    scans: [],
    decisions: [],
    allowed_actions: ['triage', 'assign', 'comment'],
    triage_options: triageOptions('apply'),
    ...overrides,
  };
}

const bob = { id: 2, username: 'bob', display_name: 'Bob' };

function proposal(overrides: Partial<Proposal> = {}): Proposal {
  return {
    id: 3,
    kind: 'decision',
    status: 'pending',
    state: 'false_positive',
    version_scope: 'all',
    justification: 'Only in test code',
    finding: {
      id: 7,
      title: 'SQL injection',
      severity: 'high',
      product: { id: 2, slug: 'checkout', name: 'Checkout' },
    },
    proposed_by: bob,
    created_at: at,
    can_approve: false,
    can_reject: false,
    can_withdraw: false,
    ...overrides,
  };
}

const alice: CurrentUser = {
  id: 1,
  username: 'alice',
  display_name: 'Alice',
  service_account: false,
  permissions: [],
};

interface Call {
  method: string;
  path: string;
  body: unknown;
}

type Handler = (call: Call) => Response;

/** Answers requests by "METHOD /path" and records them. */
function mockApi(routes: Record<string, Handler | object>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    const text = request.method === 'GET' ? '' : await request.text();
    const call = {
      method: request.method,
      path: url.pathname + url.search,
      body: text ? (JSON.parse(text) as unknown) : undefined,
    };
    calls.push(call);
    const route = routes[`${request.method} ${url.pathname}`];
    if (route === undefined) {
      return Response.json({ title: 'Not Found', status: 404 }, { status: 404 });
    }
    return typeof route === 'function' ? (route as Handler)(call) : Response.json(route);
  });
  return calls;
}

describe('TriagePanel', () => {
  it('offers no changes without permission', async () => {
    mockApi({ 'GET /api/v1/findings/7': detail({ allowed_actions: [] }) });
    renderWithRouter(<FindingPage findingId={7} />);

    expect(await screen.findByRole('heading', { name: 'Triage' })).toBeInTheDocument();
    expect(screen.getByText('Needs work in 2 of 2 versions')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Change triage state' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Assign' })).toBeNull();
  });

  it('applies a decision to some versions', async () => {
    const decided = detail({
      triage_state: 'new',
      triage_mixed: true,
      active_count: 1,
      triage_revision: 5,
      decisions: [
        {
          id: 3,
          state: 'false_positive',
          justification: 'Test fixture, see https://example.com/fixtures',
          version_scope: 'versions',
          version_ids: [11],
          decided_by: { id: 1, username: 'alice', display_name: 'Alice' },
          created_at: at,
        },
      ],
    });
    const calls = mockApi({
      'GET /api/v1/findings/7': detail(),
      'POST /api/v1/findings/7/decisions': decided,
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Change triage state' }));
    const dialog = screen.getByRole('dialog', { name: 'Change triage state' });
    await ui.selectOptions(within(dialog).getByLabelText('Triage state'), 'false_positive');
    expect(within(dialog).getByText(/The tool is wrong/)).toBeInTheDocument();
    await ui.click(within(dialog).getByLabelText('Only some versions'));
    const save = within(dialog).getByRole('button', { name: 'Save decision' });
    // At least one version must be chosen.
    expect(save).toBeDisabled();
    await ui.click(within(dialog).getByRole('checkbox', { name: /release\/1\.x/ }));
    await ui.type(within(dialog).getByLabelText('Justification'), 'Test fixture');
    await ui.click(save);

    await vi.waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      state: 'false_positive',
      justification: 'Test fixture',
      version_scope: 'versions',
      version_ids: [11],
      revision: 4,
    });
    expect(screen.getByText('differs by version')).toBeInTheDocument();
    expect(screen.getByText('in release/1.x')).toBeInTheDocument();
    // Links in justifications are recognized (http(s) only).
    expect(screen.getByRole('link', { name: 'https://example.com/fixtures' })).toHaveAttribute(
      'rel',
      'noopener noreferrer nofollow',
    );
  });

  it('warns that an all-versions decision replaces version decisions', async () => {
    mockApi({
      'GET /api/v1/findings/7': detail({
        decisions: [
          {
            id: 3,
            state: 'false_positive',
            justification: 'Test fixture',
            version_scope: 'versions',
            version_ids: [11],
            decided_by: { id: 1, username: 'alice', display_name: 'Alice' },
            created_at: at,
          },
        ],
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Change triage state' }));
    const dialog = screen.getByRole('dialog');
    const warning =
      'This decision applies to all versions and replaces the decisions made for single versions.';
    expect(within(dialog).getByText(warning)).toBeInTheDocument();
    await ui.click(within(dialog).getByLabelText('Only some versions'));
    expect(within(dialog).queryByText(warning)).toBeNull();
  });

  it('reloads the finding when someone else changed it', async () => {
    let gets = 0;
    mockApi({
      'GET /api/v1/findings/7': () => {
        gets++;
        return Response.json(detail({ triage_revision: gets === 1 ? 4 : 6 }));
      },
      'POST /api/v1/findings/7/decisions': () =>
        Response.json(
          {
            title: 'Conflict',
            status: 409,
            errors: [
              { message: 'stale_revision', value: { reason: 'stale_revision', revision: 6 } },
            ],
          },
          { status: 409 },
        ),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Change triage state' }));
    const dialog = screen.getByRole('dialog');
    await ui.click(within(dialog).getByRole('button', { name: 'Save decision' }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'Someone else changed the finding meanwhile',
    );
    await vi.waitFor(() => {
      expect(gets).toBe(2);
    });
  });

  it('assigns the finding to someone who can see it', async () => {
    const calls = mockApi({
      'GET /api/v1/findings/7': detail(),
      'GET /api/v1/findings/7/assignable-users': {
        items: [
          { id: 2, username: 'bob', display_name: 'Bob' },
          { id: 3, username: 'carol', display_name: 'Carol' },
        ],
      },
      'PUT /api/v1/findings/7/assignee': detail({
        assignee: { id: 3, username: 'carol', display_name: 'Carol' },
        triage_revision: 5,
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Assign' }));
    const dialog = screen.getByRole('dialog', { name: 'Assign' });
    await ui.selectOptions(await within(dialog).findByRole('combobox'), '3');
    await ui.click(within(dialog).getByRole('button', { name: 'Assign' }));

    await vi.waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ user_id: 3, revision: 4 });
    expect(screen.getByRole('button', { name: 'Reassign' })).toBeInTheDocument();
  });

  it('overrides the severity with a justification', async () => {
    const calls = mockApi({
      'GET /api/v1/findings/7': detail(),
      'PUT /api/v1/findings/7/severity-override': detail({
        severity: 'low',
        severity_source: 'override',
        severity_override: {
          severity: 'low',
          justification: 'Only reachable by admins',
          by: { id: 1, username: 'alice', display_name: 'Alice' },
          at,
        },
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Override severity' }));
    const dialog = screen.getByRole('dialog');
    await ui.selectOptions(within(dialog).getByLabelText('Severity'), 'low');
    await ui.type(within(dialog).getByLabelText('Justification'), 'Only reachable by admins');
    await ui.click(within(dialog).getByRole('button', { name: 'Save override' }));

    expect(await screen.findByText('Severity reported by the tools: High')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({
      severity: 'low',
      justification: 'Only reachable by admins',
      revision: 4,
    });
  });
});

describe('DuplicatePicker', () => {
  const original = (id: number, title: string, asset = 'github.com/acme/checkout') =>
    detail({ id, title, asset: { id: 5, type: 'repository', name: asset } });

  /** Opens the decision form of finding 7 for a duplicate; q=… answers the list. */
  async function open(routes: Record<string, Handler | object> = {}) {
    const calls = mockApi({
      'GET /api/v1/findings/7': detail({ triage_options: triageOptions('propose') }),
      'GET /api/v1/findings': ({ path }: Call) => {
        const q = new URL(path, 'http://x').searchParams.get('q');
        const all = [
          detail(),
          original(41, 'SQL injection', 'github.com/acme/shop'),
          original(42, 'SQL injection'),
        ];
        return Response.json({ items: q === 'nothing' || q === '9' || q === '99' ? [] : all });
      },
      'POST /api/v1/findings/7/proposals': detail(),
      ...routes,
    });
    const user = userEvent.setup();
    renderWithRouter(<FindingPage findingId={7} />);
    await user.click(await screen.findByRole('button', { name: 'Change triage state' }));
    await user.selectOptions(screen.getByLabelText('Triage state'), 'duplicate');
    return { calls, user };
  }
  const list = () => screen.findByRole('combobox', { name: 'Original finding' });
  const submitButton = () => screen.getByRole('button', { name: 'Propose decision' });

  it('offers active findings of the product and tells similar ones apart', async () => {
    const { calls, user } = await open();
    const select = await list();
    expect(
      within(select)
        .getAllByRole('option')
        .map((o) => o.textContent),
    ).toEqual([
      'Choose the original finding',
      '#41 · High · github.com/acme/shop · SQL injection',
      '#42 · High · github.com/acme/checkout · SQL injection',
    ]);
    const search = calls.find((c) => c.path.startsWith('/api/v1/findings?'));
    expect(search?.path).toContain('counted=true');
    expect(search?.path).toContain('product_id=2');
    // Nothing is picked for the user.
    expect(submitButton()).toBeDisabled();

    await user.selectOptions(select, '42');
    await user.click(submitButton());
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({
      state: 'duplicate',
      duplicate_of: 42,
    });
  });

  it.each(['9', '#9', 'https://triagex.example.com/findings/9'])(
    'picks the finding of %s',
    async (text) => {
      const { calls, user } = await open({
        'GET /api/v1/findings/9': original(9, 'Older injection'),
      });
      await user.type(screen.getByRole('searchbox', { name: 'Original finding' }), text);
      expect(await screen.findByRole('option', { name: /Older injection/ })).toBeInTheDocument();
      expect(await list()).toHaveValue('9');
      await user.click(submitButton());
      expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({ duplicate_of: 9 });
    },
  );

  it('does not offer the finding itself or one of another product', async () => {
    const { user } = await open({
      'GET /api/v1/findings/99': detail({
        id: 99,
        title: 'Elsewhere',
        product: { id: 3, slug: 'shop', name: 'Shop' },
      }),
    });
    await user.type(screen.getByRole('searchbox', { name: 'Original finding' }), '99');
    expect(await screen.findByText('No matching active finding in this product.')).toHaveAttribute(
      'role',
      'status',
    );
    expect(screen.queryByRole('option', { name: /Elsewhere/ })).not.toBeInTheDocument();
    expect(submitButton()).toBeDisabled();
  });

  it('keeps what is picked visible when another search finds nothing', async () => {
    const { user } = await open();
    await user.selectOptions(await list(), '41');
    await user.type(screen.getByRole('searchbox', { name: 'Original finding' }), 'nothing');
    await screen.findByText('No matching active finding in this product.');
    expect(await list()).toHaveValue('41');
  });

  it('explains why the server refuses an original', async () => {
    const { user } = await open({
      'POST /api/v1/findings/7/proposals': () =>
        Response.json(
          {
            status: 422,
            errors: [{ message: 'the original must be open', location: 'body.duplicate_of' }],
          },
          { status: 422 },
        ),
    });
    await user.selectOptions(await list(), '41');
    await user.click(submitButton());
    expect(await within(screen.getByRole('dialog')).findByRole('alert')).toHaveTextContent(
      'The original must be another finding of this product: open, and new or confirmed',
    );
  });
});

describe('Approval policy', () => {
  it('proposes what the policy does not let the caller apply', async () => {
    const options = triageOptions('apply', {
      decisions: { false_positive: 'propose', risk_accepted: 'forbidden' },
    });
    const calls = mockApi({
      'GET /api/v1/findings/7': detail({ triage_options: options }),
      'POST /api/v1/findings/7/proposals': () =>
        Response.json(
          detail({
            triage_options: options,
            proposal_pending: true,
            pending_proposal: proposal({ proposed_by: alice, can_withdraw: true }),
          }),
          { status: 201 },
        ),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Change triage state' }));
    const dialog = screen.getByRole('dialog');
    const select = within(dialog).getByLabelText('Triage state');
    // Forbidden changes are not offered.
    expect(within(select).queryByRole('option', { name: /Risk accepted/ })).toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Save decision' })).toBeInTheDocument();
    await ui.selectOptions(select, 'false_positive');
    expect(
      within(select).getByRole('option', { name: 'False positive (needs approval)' }),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/requires a second person/)).toBeInTheDocument();
    await ui.type(within(dialog).getByLabelText('Justification'), 'Only in test code');
    await ui.click(within(dialog).getByRole('button', { name: 'Propose decision' }));

    await vi.waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(calls.find((c) => c.method === 'POST')).toMatchObject({
      path: '/api/v1/findings/7/proposals',
      body: {
        kind: 'decision',
        state: 'false_positive',
        justification: 'Only in test code',
        revision: 4,
      },
    });
    const pending = screen.getByRole('region', { name: 'Waiting for approval' });
    expect(within(pending).getByText('Only in test code')).toBeInTheDocument();
    expect(within(pending).getByRole('button', { name: 'Withdraw' })).toBeInTheDocument();
    expect(within(pending).queryByRole('button', { name: 'Approve' })).toBeNull();
  });

  it('limits risk acceptances to the policy', async () => {
    mockApi({
      'GET /api/v1/findings/7': detail({
        triage_options: triageOptions('apply', { max_risk_acceptance_days: 30 }),
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Change triage state' }));
    const dialog = screen.getByRole('dialog');
    await ui.selectOptions(within(dialog).getByLabelText('Triage state'), 'risk_accepted');
    const expires = within(dialog).getByLabelText('Accepted until');
    const last = new Date();
    last.setDate(last.getDate() + 29);
    expect(expires.getAttribute('max')).toBe(
      `${String(last.getFullYear())}-${String(last.getMonth() + 1).padStart(2, '0')}-${String(last.getDate()).padStart(2, '0')}`,
    );
    expect(expires).toHaveAccessibleDescription(
      'The approval policy allows at most 30 days for High findings.',
    );
  });

  it('approves a pending proposal', async () => {
    const calls = mockApi({
      'GET /api/v1/findings/7': detail({
        proposal_pending: true,
        pending_proposal: proposal({ can_approve: true, can_reject: true }),
      }),
      'POST /api/v1/proposals/3/approve': detail({
        triage_state: 'false_positive',
        decisions: [
          {
            id: 9,
            state: 'false_positive',
            justification: 'Only in test code',
            version_scope: 'all',
            decided_by: bob,
            approved_by: alice,
            proposal_id: 3,
            created_at: at,
          },
        ],
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    const pending = await screen.findByRole('region', { name: 'Waiting for approval' });
    expect(within(pending).getByText('Bob')).toBeInTheDocument();
    // A direct change would make the proposal obsolete.
    await ui.click(screen.getByRole('button', { name: 'Change triage state' }));
    expect(within(screen.getByRole('dialog')).getByText(/makes it obsolete/)).toBeInTheDocument();
    await ui.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));

    await ui.click(within(pending).getByRole('button', { name: 'Approve' }));
    expect(await screen.findByText(/approved by/)).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Waiting for approval' })).toBeNull();
    expect(calls.some((c) => c.method === 'POST' && c.path === '/api/v1/proposals/3/approve')).toBe(
      true,
    );
  });

  it('rejects a proposal with a reason', async () => {
    const calls = mockApi({
      'GET /api/v1/findings/7': detail({
        proposal_pending: true,
        pending_proposal: proposal({ can_approve: true, can_reject: true }),
      }),
      'POST /api/v1/proposals/3/reject': detail(),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    const pending = await screen.findByRole('region', { name: 'Waiting for approval' });
    await ui.click(within(pending).getByRole('button', { name: 'Reject' }));
    const dialog = screen.getByRole('dialog', { name: 'Reject' });
    const submit = within(dialog).getByRole('button', { name: 'Reject' });
    expect(submit).toBeDisabled();
    await ui.type(within(dialog).getByLabelText('Reason'), 'It is reachable');
    await ui.click(submit);

    await vi.waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    expect(calls.find((c) => c.path === '/api/v1/proposals/3/reject')?.body).toEqual({
      reason: 'It is reachable',
    });
  });

  it('explains that another proposal is pending', async () => {
    mockApi({
      'GET /api/v1/findings/7': detail({
        triage_options: triageOptions('propose', { decisions: { confirmed: 'apply' } }),
        proposal_pending: true,
        pending_proposal: proposal(),
      }),
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Change triage state' }));
    const dialog = screen.getByRole('dialog');
    await ui.selectOptions(within(dialog).getByLabelText('Triage state'), 'not_applicable');
    expect(within(dialog).getByText(/another proposal is already waiting/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Propose decision' })).toBeDisabled();
  });
});

describe('ProposalsPage', () => {
  it('lists proposals to review and the own ones', async () => {
    const calls = mockApi({
      'GET /api/v1/proposals': (call) =>
        Response.json({
          items: call.path.includes('view=mine')
            ? [
                proposal({
                  id: 4,
                  proposed_by: alice,
                  status: 'rejected',
                  resolved_by: bob,
                  resolved_at: at,
                  reason: 'It is reachable',
                }),
              ]
            : [
                proposal({ can_approve: true, can_reject: true }),
                proposal({
                  id: 5,
                  kind: 'severity',
                  severity: 'low',
                  finding: { ...proposal().finding, id: 8, title: 'XSS', severity: 'critical' },
                }),
              ],
        }),
    });
    renderWithRouter(<ProposalsPage />);
    const ui = userEvent.setup();

    const review = await screen.findByRole('tabpanel');
    expect(await within(review).findByRole('link', { name: 'SQL injection' })).toHaveAttribute(
      'href',
      '/findings/7',
    );
    expect(within(review).getByText('Set the severity to')).toBeInTheDocument();
    expect(within(review).getAllByRole('button', { name: 'Approve' })).toHaveLength(1);
    expect(
      within(review).getByText('Approving this proposal is above the limits of your role.'),
    ).toBeInTheDocument();

    await ui.click(screen.getByRole('tab', { name: 'My proposals' }));
    const mine = screen.getByRole('tabpanel');
    expect(await within(mine).findByText('It is reachable')).toBeInTheDocument();
    expect(within(mine).getByText(/Rejected by/)).toBeInTheDocument();
    expect(calls.map((c) => c.path)).toContain('/api/v1/proposals?view=mine');
  });
});

describe('Activity', () => {
  const comment: FindingEvent = {
    id: 21,
    type: 'comment_added',
    actor: { id: 1, username: 'alice', display_name: 'Alice' },
    details: { comment_id: 5 },
    comment: {
      id: 5,
      author: { id: 1, username: 'alice', display_name: 'Alice' },
      body: 'Looks like a false positive.',
      created_at: at,
    },
    created_at: at,
  };
  const mitigated: FindingEvent = {
    id: 20,
    type: 'occurrence_mitigated',
    version: { id: 10, name: 'main' },
    details: { scan_id: 12 },
    created_at: at,
  };
  // A change of the license policy re-evaluated the finding.
  const relicensed: FindingEvent = {
    id: 21,
    type: 'occurrence_reopened',
    version: { id: 10, name: 'main' },
    details: { scan_id: 12, reason: 'license_policy' },
    created_at: at,
  };
  const assigned: FindingEvent = {
    id: 19,
    type: 'assignee_changed',
    actor: { id: 1, username: 'alice', display_name: 'Alice' },
    details: { from: null, to: 2 },
    to_user: { id: 2, username: 'bob', display_name: 'Bob' },
    created_at: at,
  };

  it('shows the history and lets authors edit their comments', async () => {
    const calls = mockApi({
      'GET /api/v1/findings/7': detail(),
      'GET /api/v1/findings/7/events': { items: [relicensed, comment, mitigated, assigned] },
      'POST /api/v1/findings/7/comments': () =>
        Response.json({ ...comment.comment, id: 6, body: 'Agreed.' }, { status: 201 }),
    });
    renderWithRouter(<FindingPage findingId={7} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, alice);
    });
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('tab', { name: 'Activity' }));
    const panel = screen.getByRole('tabpanel');
    expect(await within(panel).findByText('Looks like a false positive.')).toBeInTheDocument();
    expect(within(panel).getByText(/No longer found in main/)).toBeInTheDocument();
    expect(
      within(panel).getByText(/Reported again in main: the license policy changed/),
    ).toBeInTheDocument();
    expect(within(panel).getAllByRole('link', { name: 'Scan 12' })[0]).toHaveAttribute(
      'href',
      '/scans/12',
    );
    expect(within(panel).getByText(/assigned the finding to Bob/)).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'Edit' })).toBeInTheDocument();

    await ui.type(within(panel).getByLabelText('Add a comment'), '  Agreed.  ');
    await ui.click(within(panel).getByRole('button', { name: 'Comment' }));
    await vi.waitFor(() => {
      expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ body: 'Agreed.' });
    });
    await vi.waitFor(() => {
      expect(within(panel).getByLabelText('Add a comment')).toHaveValue('');
    });
  });

  it('shows proposals and approvals in the history', async () => {
    mockApi({
      'GET /api/v1/findings/7': detail(),
      'GET /api/v1/findings/7/events': {
        items: [
          {
            id: 32,
            type: 'decision_applied',
            actor: alice,
            details: { state: 'false_positive', proposal_id: 3, proposed_by: 2 },
            created_at: at,
          },
          {
            id: 31,
            type: 'proposal_rejected',
            actor: alice,
            details: { proposal_id: 2, reason: 'It is reachable' },
            created_at: at,
          },
          {
            id: 30,
            type: 'proposal_created',
            actor: bob,
            details: { kind: 'severity', severity: null, proposal_id: 2 },
            created_at: at,
          },
        ],
      },
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('tab', { name: 'Activity' }));
    const panel = screen.getByRole('tabpanel');
    expect(
      await within(panel).findByText(/set the triage state to False positive/),
    ).toHaveTextContent(/by approving a proposal/);
    expect(within(panel).getByText('It is reachable')).toBeInTheDocument();
    expect(within(panel).getByText(/proposed removing the severity override/)).toBeInTheDocument();
  });

  it('does not offer editing comments of others', async () => {
    mockApi({
      'GET /api/v1/findings/7': detail({ allowed_actions: [] }),
      'GET /api/v1/findings/7/events': { items: [comment] },
    });
    renderWithRouter(<FindingPage findingId={7} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, { ...alice, id: 9, username: 'eve' });
    });
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('tab', { name: 'Activity' }));
    const panel = screen.getByRole('tabpanel');
    expect(await within(panel).findByText('Looks like a false positive.')).toBeInTheDocument();
    expect(within(panel).queryByRole('button', { name: 'Edit' })).toBeNull();
    expect(within(panel).queryByLabelText('Add a comment')).toBeNull();
  });
});

describe('finding page shortcuts', () => {
  it('opens the triage dialogs from the keyboard', async () => {
    mockApi({ 'GET /api/v1/findings/7': detail(), 'GET /api/v1/findings/7/events': { items: [] } });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();
    await screen.findByRole('heading', { name: 'Triage' });

    await ui.keyboard('r');
    const decide = screen.getByRole('dialog', { name: 'Change triage state' });
    expect(within(decide).getByLabelText('Triage state')).toHaveValue('risk_accepted');
    await ui.click(within(decide).getByRole('button', { name: 'Cancel' }));

    await ui.keyboard('m');
    const comment = screen.getByRole('dialog', { name: 'Comment' });
    expect(within(comment).getByLabelText('Add a comment')).toBeInTheDocument();
  });

  it('ignores shortcuts for actions the user may not take', async () => {
    mockApi({
      'GET /api/v1/findings/7': detail({ allowed_actions: [] }),
      'GET /api/v1/findings/7/events': { items: [] },
    });
    renderWithRouter(<FindingPage findingId={7} />);
    const ui = userEvent.setup();
    await screen.findByRole('heading', { name: 'Triage' });

    await ui.keyboard('cam');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
