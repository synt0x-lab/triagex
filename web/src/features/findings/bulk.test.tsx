import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithRouter } from '@/test/render';

import type { BulkOutput, Finding, SavedFilter } from './api';
import { FindingList } from './finding-list';
import { type FindingsSearch, queryToSearch, searchToQuery } from './search';

const at = '2026-11-20T09:00:00Z';

function finding(id: number, title: string): Finding {
  return {
    id,
    product: { id: 2, slug: 'checkout', name: 'Checkout' },
    asset: { id: 5, type: 'repository', name: 'github.com/acme/checkout' },
    kind: 'weakness',
    title,
    severity: 'high',
    severity_source: 'parser',
    status: 'open',
    occurrence_count: 1,
    open_count: 1,
    active_count: 1,
    triage_state: 'new',
    triage_mixed: false,
    triage_revision: id * 10,
    proposal_pending: false,
    first_seen_at: at,
    last_seen_at: at,
    sla: { status: 'none', days: 0 },
    fix_state: 'unknown',
    kev: false,
  };
}

const findings = [finding(1, 'SQL injection'), finding(2, 'Path traversal'), finding(3, 'XSS')];

const analyst: CurrentUser = {
  id: 1,
  username: 'alice',
  display_name: 'Alice',
  service_account: false,
  permissions: (
    ['finding.view', 'finding.triage', 'finding.assign', 'finding.comment'] as const
  ).map((permission) => ({ permission, scope_type: 'global' as const })),
};

interface Call {
  method: string;
  path: string;
  body: unknown;
}

/** Answers requests by "METHOD /path" and records the requests that are not GETs. */
function mockApi(routes: Record<string, unknown>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    if (request.method !== 'GET') {
      const text = await request.text();
      calls.push({
        method: request.method,
        path: url.pathname,
        body: text ? (JSON.parse(text) as unknown) : undefined,
      });
    }
    const body = routes[`${request.method} ${url.pathname}`];
    return body === undefined
      ? Response.json({ title: 'Not Found', status: 404 }, { status: 404 })
      : Response.json(body, {
          status: request.method === 'POST' && url.pathname === '/api/v1/saved-filters' ? 201 : 200,
        });
  });
  return calls;
}

function List({ initial = {} }: { initial?: FindingsSearch }) {
  const [search, setSearch] = useState<FindingsSearch>(initial);
  return <FindingList scope={{ global: true }} search={search} onSearchChange={setSearch} />;
}

const page = { items: findings };

describe('saved filter queries', () => {
  it('round-trips a search through the API query', () => {
    const search: FindingsSearch = {
      product: 4,
      severity: ['critical', 'high'],
      assignee: 'me',
      q: 'log4j',
      sla: ['overdue'],
      sort: '-last_seen',
    };
    const query = searchToQuery(search);
    expect(query).toBe(
      'assignee=me&product_id=4&q=log4j&severity=critical&severity=high&sla_status=overdue&sort=-last_seen&triage=active',
    );
    expect(queryToSearch(query)).toEqual(expect.objectContaining(search));
    expect(queryToSearch(query).triage).toBeUndefined();
  });

  it('round-trips the dashboard filters as starts of UTC days', () => {
    const search: FindingsSearch = {
      triage: 'any',
      counted: true,
      seenFrom: '2026-11-25',
      mitigatedFrom: '2026-11-02',
    };
    const query = searchToQuery(search);
    expect(query).toBe(
      'counted=true&first_seen_from=2026-11-25T00%3A00%3A00Z&mitigated_from=2026-11-02T00%3A00%3A00Z',
    );
    expect(queryToSearch(query)).toEqual(expect.objectContaining(search));
    // A time the page cannot show (not a day start) is dropped.
    expect(queryToSearch('first_seen_from=2026-11-25T08:00:00Z').seenFrom).toBeUndefined();
  });

  it('treats a query without a triage filter as any state', () => {
    expect(searchToQuery({ triage: 'any' })).toBe('');
    expect(queryToSearch('')).toEqual(expect.objectContaining({ triage: 'any' }));
    expect(queryToSearch('assignee=42&team_id=1&team_id=2')).toEqual(
      expect.objectContaining({ team: 1, assignee: undefined }),
    );
  });
});

describe('bulk actions', () => {
  it('decides for the selected findings and keeps those not changed selected', async () => {
    const output: BulkOutput = {
      results: [
        { id: 1, outcome: 'applied', revision: 11 },
        { id: 3, outcome: 'conflict', reason: 'stale_revision', revision: 31 },
      ],
      counts: {
        applied: 1,
        proposed: 0,
        unchanged: 0,
        forbidden: 0,
        conflict: 1,
        invalid: 0,
        not_found: 0,
      },
    };
    const calls = mockApi({
      'GET /api/v1/findings': page,
      'GET /api/v1/saved-filters': { items: [] },
      'POST /api/v1/findings/bulk/decisions': output,
    });
    renderWithRouter(<List />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, analyst);
    });
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('checkbox', { name: 'Select “SQL injection”' }));
    await ui.click(screen.getByRole('checkbox', { name: 'Select “XSS”' }));
    const bar = screen.getByRole('region', { name: 'Actions on the selected findings' });
    expect(within(bar).getByText('2 findings selected')).toBeInTheDocument();

    await ui.click(within(bar).getByRole('button', { name: 'Change triage state' }));
    const dialog = screen.getByRole('dialog', { name: 'Change triage state' });
    await ui.selectOptions(within(dialog).getByLabelText('Triage state'), 'false_positive');
    await ui.type(within(dialog).getByLabelText('Justification'), 'Test code only');
    await ui.click(within(dialog).getByRole('button', { name: 'Decide for 2 findings' }));

    expect(await within(dialog).findByText('1 changed · 1 changed meanwhile')).toBeInTheDocument();
    expect(within(dialog).getByRole('link', { name: 'XSS' })).toHaveAttribute(
      'href',
      '/findings/3',
    );
    expect(calls).toEqual([
      {
        method: 'POST',
        path: '/api/v1/findings/bulk/decisions',
        body: {
          state: 'false_positive',
          justification: 'Test code only',
          mode: 'auto',
          items: [
            { id: 1, revision: 10 },
            { id: 3, revision: 30 },
          ],
        },
      },
    ]);

    await ui.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(screen.getByText('1 finding selected')).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Select “XSS”' })).toBeChecked();
  });

  it('offers no selection without triage rights', async () => {
    mockApi({ 'GET /api/v1/findings': page, 'GET /api/v1/saved-filters': { items: [] } });
    renderWithRouter(<List />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, { ...analyst, permissions: [] });
    });
    expect(await screen.findByRole('link', { name: 'SQL injection' })).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
  });
});

describe('keyboard shortcuts', () => {
  it('moves through the list, selects and opens bulk dialogs', async () => {
    mockApi({ 'GET /api/v1/findings': page, 'GET /api/v1/saved-filters': { items: [] } });
    renderWithRouter(<List />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, analyst);
    });
    const ui = userEvent.setup();
    await screen.findByRole('link', { name: 'SQL injection' });

    await ui.keyboard('jj');
    expect(screen.getByRole('link', { name: 'Path traversal' })).toHaveFocus();
    await ui.keyboard('x');
    expect(screen.getByRole('checkbox', { name: 'Select “Path traversal”' })).toBeChecked();
    // Keys pressed while a checkbox has the focus still work.
    await ui.click(screen.getByRole('checkbox', { name: 'Select “XSS”' }));
    await ui.keyboard('k');
    expect(screen.getByRole('link', { name: 'SQL injection' })).toHaveFocus();

    await ui.keyboard('f');
    const dialog = screen.getByRole('dialog', { name: 'Change triage state' });
    expect(within(dialog).getByLabelText('Triage state')).toHaveValue('false_positive');
    // Typing in the dialog is not a shortcut.
    await ui.type(within(dialog).getByLabelText('Justification'), 'jkx');
    expect(within(dialog).getByLabelText('Justification')).toHaveValue('jkx');
    await ui.click(within(dialog).getByRole('button', { name: 'Cancel' }));

    await ui.keyboard('{Shift>}A{/Shift}');
    expect(screen.getByText('3 findings selected')).toBeInTheDocument();
    await ui.keyboard('{Escape}');
    expect(
      screen.queryByRole('region', { name: 'Actions on the selected findings' }),
    ).not.toBeInTheDocument();

    await ui.keyboard('/');
    expect(screen.getByRole('searchbox', { name: 'Search' })).toHaveFocus();
  });
});

describe('saved filters', () => {
  const saved: SavedFilter = {
    id: 4,
    name: 'Critical',
    query: 'severity=critical&triage=active',
    created_at: at,
    updated_at: at,
    scope: 'personal',
    editable: true,
  };

  it('applies a saved filter and saves the current one', async () => {
    const calls = mockApi({
      'GET /api/v1/findings': page,
      'GET /api/v1/saved-filters': { items: [saved] },
      'POST /api/v1/saved-filters': {
        ...saved,
        id: 5,
        name: 'Mine',
        query: 'assignee=me&triage=active',
      },
    });
    renderWithRouter(<List />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, analyst);
    });
    const ui = userEvent.setup();

    const menu = await screen.findByRole('combobox', { name: 'Saved filters' });
    await screen.findByRole('option', { name: 'Critical' });
    await ui.selectOptions(menu, 'Critical');
    expect(screen.getByRole('button', { name: 'Critical' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    // The applied filter is already saved.
    expect(screen.getByRole('button', { name: 'Save filter' })).toBeDisabled();

    await ui.click(screen.getByRole('button', { name: 'Reset filters' }));
    await ui.selectOptions(screen.getByLabelText('Assignee'), 'me');
    await ui.click(screen.getByRole('button', { name: 'Save filter' }));
    const dialog = screen.getByRole('dialog', { name: 'Save the current filter' });
    await ui.type(within(dialog).getByLabelText('Name'), 'Mine');
    await ui.click(within(dialog).getByRole('button', { name: 'Save' }));
    await vi.waitFor(() => {
      expect(calls).toEqual([
        {
          method: 'POST',
          path: '/api/v1/saved-filters',
          body: { name: 'Mine', query: 'assignee=me&triage=active', scope: 'personal' },
        },
      ]);
    });
    // Without saved_filter.publish there is no scope to choose.
    expect(screen.queryByLabelText('Visible to')).not.toBeInTheDocument();
  });

  const lead: CurrentUser = {
    ...analyst,
    permissions: [
      ...analyst.permissions,
      { permission: 'saved_filter.publish', scope_type: 'global' },
    ],
  };
  const teamFilter: SavedFilter = {
    ...saved,
    id: 6,
    name: 'Shop triage',
    scope: 'team',
    team_id: 3,
    team_name: 'Shop',
    editable: false,
    created_by: { id: 2, username: 'bob', display_name: 'Bob' },
    updated_by: { id: 7, username: 'carol', display_name: 'Carol' },
  };
  const instanceFilter: SavedFilter = {
    ...saved,
    id: 7,
    name: 'KEV',
    scope: 'instance',
    editable: false,
    created_by: { id: 2, username: 'bob', display_name: 'Bob' },
  };

  it('groups shared filters and copies one into the own filters', async () => {
    const calls = mockApi({
      'GET /api/v1/findings': page,
      'GET /api/v1/saved-filters': { items: [saved, teamFilter, instanceFilter] },
      'POST /api/v1/saved-filters': { ...teamFilter, id: 8, scope: 'personal', editable: true },
    });
    renderWithRouter(<List initial={{ team: 3 }} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, analyst);
    });
    const ui = userEvent.setup();

    await screen.findByRole('option', { name: 'Shop triage' });
    const menu = screen.getByRole('combobox', { name: 'Saved filters' });
    const groups = within(menu)
      .getAllByRole('group')
      .map((g) => g.getAttribute('label'));
    expect(groups).toEqual(['My filters', 'Team Shop', 'Everyone']);
    // A global role asks for the filters of the team in the current filter.
    const urls = vi.mocked(globalThis.fetch).mock.calls.map(([r]) => (r as Request).url);
    expect(urls.some((u) => u.endsWith('/api/v1/saved-filters?team_id=3'))).toBe(true);

    await ui.click(screen.getByRole('button', { name: 'Manage' }));
    const team = screen.getByRole('region', { name: 'Team Shop' });
    expect(within(team).getByText(/last changed by Carol/)).toBeInTheDocument();
    // Read-only: no rename or delete, only the copy.
    expect(within(team).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    await ui.click(within(team).getByRole('button', { name: 'Copy to my filters' }));
    await vi.waitFor(() => {
      expect(calls).toEqual([
        {
          method: 'POST',
          path: '/api/v1/saved-filters',
          body: { name: 'Shop triage', query: teamFilter.query, scope: 'personal' },
        },
      ]);
    });
  });

  it('publishes a filter to a team or the instance', async () => {
    const calls = mockApi({
      'GET /api/v1/findings': page,
      'GET /api/v1/saved-filters': { items: [] },
      'GET /api/v1/teams': {
        items: [
          { id: 3, slug: 'shop', name: 'Shop', archived: false },
          { id: 4, slug: 'pay', name: 'Payments', archived: false },
        ],
      },
      'POST /api/v1/saved-filters': { ...instanceFilter, editable: true },
    });
    renderWithRouter(<List />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, lead);
    });
    const ui = userEvent.setup();

    await ui.click(await screen.findByRole('button', { name: 'Save filter' }));
    const dialog = screen.getByRole('dialog', { name: 'Save the current filter' });
    await ui.type(within(dialog).getByLabelText('Name'), 'KEV');
    const scope = within(dialog).getByLabelText('Visible to');
    await within(dialog).findByRole('option', { name: 'Team Payments' });
    expect(
      within(scope)
        .getAllByRole('option')
        .map((o) => o.textContent),
    ).toEqual(['My filters', 'Team Shop', 'Team Payments', 'Everyone']);
    await ui.selectOptions(scope, 'Team Payments');
    await ui.click(within(dialog).getByRole('button', { name: 'Save' }));
    await vi.waitFor(() => {
      expect(calls.at(-1)?.body).toEqual({
        name: 'KEV',
        query: 'triage=active',
        scope: 'team',
        team_id: 4,
      });
    });
  });
});
