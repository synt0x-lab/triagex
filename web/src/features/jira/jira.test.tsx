import { renderHook, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { ApiError } from '@/api/client';
import type { FindingDetail } from '@/features/findings/api';
import { renderWithQuery } from '@/test/render';

import { JiraConnectionsPage } from './connections-page';
import { useJiraErrorMessage } from './errors';
import { FindingJiraPanel } from './finding-jira';

const connection = {
  id: 3,
  name: 'Acme Jira',
  base_url: 'https://acme.atlassian.net',
  kind: 'cloud',
  account_email: 'bot@acme.example',
  include_descriptions: false,
  enabled: true,
  account_name: 'TriageX Bot',
  last_error: '',
  created_at: '2026-12-06T10:00:00Z',
  updated_at: '2026-12-06T10:00:00Z',
};

const problem = (status: number, value: Record<string, unknown>) =>
  Response.json({ status, title: 'x', errors: [{ value }] }, { status });

describe('JiraConnectionsPage', () => {
  it('keeps the stored token on a change and explains token_required', async () => {
    const sent: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const request = input as Request;
      const url = new URL(request.url);
      if (url.pathname === '/api/v1/settings/jira-connections/3' && request.method === 'PUT') {
        const body = (await request.json()) as Record<string, unknown>;
        sent.push(body);
        return body.base_url === connection.base_url
          ? Response.json({ ...connection, ...body })
          : problem(409, { reason: 'token_required' });
      }
      if (url.pathname === '/api/v1/settings/jira-connections') {
        return Response.json({ items: [connection] });
      }
      return Response.json({});
    });
    renderWithQuery(<JiraConnectionsPage />);

    expect(await screen.findByText('Acme Jira')).toBeInTheDocument();
    expect(screen.getByText('Account: TriageX Bot')).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Change Acme Jira' }));
    const urlField = screen.getByRole('textbox', { name: /Site URL/ });
    await user.clear(urlField);
    await user.type(urlField, 'https://evil.example');
    await user.click(screen.getByRole('button', { name: 'Save' }));

    expect(
      await screen.findByText('Changing the URL, type or account needs the token again.'),
    ).toBeInTheDocument();
    // The token field was left empty: no token is sent, the stored one is kept.
    expect(sent).toHaveLength(1);
    expect(sent[0]).not.toHaveProperty('token');
    expect(sent[0]).toMatchObject({ base_url: 'https://evil.example', kind: 'cloud' });
  });
});

describe('useJiraErrorMessage', () => {
  it('explains a failed request to Jira by its classification only', () => {
    const { result } = renderHook(() => useJiraErrorMessage());
    const err = new ApiError(502, {
      type: 'about:blank',
      status: 502,
      errors: [{ value: { reason: 'jira_unavailable', remote: 'refused_by_policy' } }],
    });
    expect(result.current(err)).toBe(
      'Jira could not be reached or refused the request: the address is not allowed (internal network).',
    );
    expect(result.current(new ApiError(409, { type: 'about:blank', status: 409 }))).toBe(
      'The Jira request failed.',
    );
  });
});

function finding(actions: string[]) {
  return {
    id: 42,
    title: 'SQL injection',
    product: { id: 5, slug: 'shop', name: 'Shop' },
    allowed_actions: actions,
  } as unknown as FindingDetail;
}

describe('FindingJiraPanel', () => {
  it('shows the issue with its Jira status', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = new URL((input as Request).url);
      if (url.pathname === '/api/v1/findings/42/jira-issues') {
        return Promise.resolve(
          Response.json({
            items: [
              {
                id: 9,
                connection_id: 3,
                connection_name: 'Acme Jira',
                state: 'created',
                grouped: false,
                finding_count: 1,
                summary: '',
                key: 'SEC-17',
                url: 'https://acme.atlassian.net/browse/SEC-17',
                status: 'In Review',
                status_category: 'in_progress',
                assignee: 'Dana',
                resolution: '',
                missing: false,
                reported_state: 'open',
                last_error: '',
                sync_error: 'Jira answered with a server error',
                created_at: '2026-12-06T10:00:00Z',
                created_by: 'Alex',
              },
            ],
          }),
        );
      }
      return Promise.resolve(Response.json({}));
    });
    renderWithQuery(<FindingJiraPanel finding={finding([])} />);

    const link = await screen.findByRole('link', { name: 'SEC-17' });
    expect(link).toHaveAttribute('href', 'https://acme.atlassian.net/browse/SEC-17');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    expect(screen.getByText('In Review · In progress')).toBeInTheDocument();
    expect(
      screen.getByText('Reading the issue from Jira failed: Jira answered with a server error'),
    ).toBeInTheDocument();
    // Without finding.ticket there is nothing to change.
    expect(screen.queryByRole('button', { name: 'Unlink' })).not.toBeInTheDocument();
  });

  it('requests an issue in the product project and explains an existing one', async () => {
    const posted: unknown[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const request = input as Request;
      const url = new URL(request.url);
      if (url.pathname === '/api/v1/jira-issues') {
        posted.push(await request.json());
        return Response.json({
          results: [{ finding_id: 42, outcome: 'exists', issue_key: 'SEC-3' }],
        });
      }
      if (url.pathname === '/api/v1/products/5/jira') {
        return Response.json({
          mapping: {
            connection_id: 3,
            connection_name: 'Acme Jira',
            connection_kind: 'cloud',
            connection_enabled: true,
            project_key: 'SEC',
            project_name: 'Security',
            issue_type_id: '1',
            issue_type_name: 'Bug',
            done_status: 'Done',
            updated_at: '2026-12-06T10:00:00Z',
          },
          connections: [],
        });
      }
      if (url.pathname === '/api/v1/findings/42/jira-issues') {
        return Response.json({ items: [] });
      }
      return Response.json({});
    });
    renderWithQuery(<FindingJiraPanel finding={finding(['ticket'])} />);

    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Create Jira issue in SEC' }));
    expect(await screen.findByText('The finding has the issue SEC-3 already.')).toBeInTheDocument();
    expect(posted).toEqual([{ finding_ids: [42] }]);
  });

  it('links the issue that a failed request created, and explains a wrong key', async () => {
    const linked: unknown[] = [];
    const failed = {
      id: 9,
      connection_id: 3,
      connection_name: 'Acme Jira',
      state: 'failed',
      grouped: false,
      finding_count: 1,
      summary: '',
      key: '',
      url: '',
      status: '',
      status_category: '',
      assignee: '',
      resolution: '',
      missing: false,
      reported_state: 'open',
      last_error: 'Jira answered with a server error; the issue may have been created',
      created_at: '2026-12-06T10:00:00Z',
      created_by: 'Alex',
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const request = input as Request;
      const url = new URL(request.url);
      if (url.pathname === '/api/v1/products/5/jira') {
        return Response.json({
          mapping: {
            connection_id: 3,
            connection_name: 'Acme Jira',
            connection_kind: 'cloud',
            connection_enabled: true,
            project_key: 'SEC',
            project_name: 'Security',
            issue_type_id: '1',
            issue_type_name: 'Bug',
            done_status: '',
            updated_at: '2026-12-06T10:00:00Z',
          },
          connections: [],
        });
      }
      if (url.pathname === '/api/v1/findings/42/jira-issues' && request.method === 'POST') {
        const body = (await request.json()) as { key: string };
        linked.push(body);
        if (body.key === 'OPS-1') {
          return Response.json(
            {
              status: 422,
              title: 'x',
              errors: [{ location: 'body.key', message: 'is not in the Jira project SEC' }],
            },
            { status: 422 },
          );
        }
        return Response.json({ items: [{ ...failed, state: 'created', key: 'SEC-8' }] });
      }
      if (url.pathname === '/api/v1/findings/42/jira-issues') {
        return Response.json({ items: [failed] });
      }
      return Response.json({});
    });
    renderWithQuery(<FindingJiraPanel finding={finding(['ticket'])} />);

    const user = userEvent.setup();
    // A failed request cannot be requested again before it is unlinked, but linked.
    expect(await screen.findByText(/link it by its key/)).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Create Jira issue in SEC' }),
    ).not.toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Link existing issue' }));
    const input = screen.getByLabelText('Issue key');
    await user.type(input, 'OPS-1');
    await user.click(screen.getByRole('button', { name: 'Link' }));
    expect(await screen.findByText('Check the field: Issue key.')).toBeInTheDocument();
    await user.clear(input);
    await user.type(input, ' SEC-8 ');
    await user.click(screen.getByRole('button', { name: 'Link' }));
    await vi.waitFor(() => {
      expect(screen.queryByLabelText('Issue key')).not.toBeInTheDocument();
    });
    expect(linked).toEqual([{ key: 'OPS-1' }, { key: 'SEC-8' }]);
  });

  it('is hidden without issues and without a mapped project', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = new URL((input as Request).url);
      if (url.pathname === '/api/v1/products/5/jira') {
        return Promise.resolve(Response.json({ connections: [] }));
      }
      return Promise.resolve(Response.json({ items: [] }));
    });
    const { container } = renderWithQuery(<FindingJiraPanel finding={finding(['ticket'])} />);
    await vi.waitFor(() => {
      expect(vi.mocked(globalThis.fetch)).toHaveBeenCalledTimes(2);
    });
    expect(container).toBeEmptyDOMElement();
  });
});
