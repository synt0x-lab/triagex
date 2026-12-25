import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import type { FindingDetail, FindingEvent } from '@/features/findings/api';
import { FindingPage } from '@/features/findings/finding-page';
import { renderWithRouter } from '@/test/render';
import { triageOptions } from '@/test/triage-options';

import type { Attachment } from './api';

const at = '2026-12-09T09:00:00Z';
const alice = { id: 1, username: 'alice', display_name: 'Alice' };

function user(permissions: CurrentUser['permissions'] = []): CurrentUser {
  return { ...alice, service_account: false, permissions };
}

function detail(): FindingDetail {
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
    occurrence_count: 1,
    open_count: 1,
    active_count: 1,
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
    occurrences: [],
    scans: [],
    decisions: [],
    allowed_actions: ['triage', 'comment'],
    triage_options: triageOptions('apply'),
  };
}

function attachment(overrides: Partial<Attachment> = {}): Attachment {
  return {
    id: 40,
    finding_id: 7,
    file_name: 'request.http',
    kind: 'text',
    media_type: 'text/plain; charset=utf-8',
    size: 2048,
    sha256: 'a'.repeat(64),
    uploaded_by: alice,
    created_at: at,
    ...overrides,
  };
}

const comment: FindingEvent = {
  id: 21,
  type: 'comment_added',
  actor: alice,
  details: { comment_id: 5 },
  comment: { id: 5, author: alice, body: 'Reproduced.', created_at: at },
  created_at: at,
};

interface Call {
  method: string;
  path: string;
  body: string;
}

/** Answers requests by "METHOD /path" and records them with their raw body. */
function mockApi(routes: Record<string, ((call: Call) => Response) | object>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    const call = {
      method: request.method,
      path: url.pathname,
      body: request.method === 'GET' ? '' : await request.text(),
    };
    calls.push(call);
    const route = routes[`${request.method} ${url.pathname}`];
    if (route === undefined) {
      return Response.json({ title: 'Not Found', status: 404 }, { status: 404 });
    }
    return typeof route === 'function'
      ? (route as (call: Call) => Response)(call)
      : Response.json(route);
  });
  return calls;
}

async function openActivity(me: CurrentUser) {
  renderWithRouter(<FindingPage findingId={7} />, (queryClient) => {
    queryClient.setQueryData(sessionQueryKey, me);
  });
  const ui = userEvent.setup();
  await ui.click(await screen.findByRole('tab', { name: 'Activity' }));
  return { ui, panel: screen.getByRole('tabpanel') };
}

describe('Attachments', () => {
  it('uploads a file and binds it to a new comment', async () => {
    const calls = mockApi({
      'GET /api/v1/findings/7': detail(),
      'GET /api/v1/findings/7/events': { items: [] },
      'GET /api/v1/findings/7/attachments': { items: [] },
      'POST /api/v1/findings/7/attachments': () =>
        Response.json(attachment({ id: 41, file_name: 'poc.txt', size: 12 }), { status: 201 }),
      'POST /api/v1/findings/7/comments': () => Response.json(comment.comment, { status: 201 }),
    });
    const { ui, panel } = await openActivity(user());

    await ui.upload(
      within(panel).getByLabelText('Attach files'),
      new File(['proof of bug'], 'poc.txt', { type: 'text/plain' }),
    );
    const selected = await within(panel).findByRole('list', { name: 'Files to attach' });
    expect(
      within(selected).getByText('poc.txt', { selector: 'span.break-all' }),
    ).toBeInTheDocument();
    const upload = calls.find(
      (c) => c.path === '/api/v1/findings/7/attachments' && c.method === 'POST',
    );
    // jsdom's File loses its name in Node's FormData; browsers send it.
    expect(upload?.body).toContain('name="file"');

    await ui.type(within(panel).getByLabelText('Add a comment'), 'See the file');
    await ui.click(within(panel).getByRole('button', { name: 'Comment' }));
    await vi.waitFor(() => {
      const post = calls.find((c) => c.path === '/api/v1/findings/7/comments');
      expect(post && JSON.parse(post.body)).toEqual({ body: 'See the file', attachment_ids: [41] });
    });
    await vi.waitFor(() => {
      expect(within(panel).queryByRole('list', { name: 'Files to attach' })).toBeNull();
    });
  });

  it('explains a refused file', async () => {
    mockApi({
      'GET /api/v1/findings/7': detail(),
      'GET /api/v1/findings/7/events': { items: [] },
      'GET /api/v1/findings/7/attachments': { items: [] },
      'POST /api/v1/findings/7/attachments': () =>
        Response.json(
          {
            title: 'Unprocessable Entity',
            status: 422,
            errors: [{ location: 'body.file', message: 'files of this type are not accepted' }],
          },
          { status: 422 },
        ),
    });
    const { ui, panel } = await openActivity(user());

    await ui.upload(
      within(panel).getByLabelText('Attach files'),
      new File(['MZ'], 'tool.txt', { type: 'text/plain' }),
    );
    expect(
      await within(panel).findByText(
        'tool.txt: The file was refused: files of this type are not accepted',
      ),
    ).toBeInTheDocument();
  });

  it('shows the files of a comment, removed ones as placeholders', async () => {
    const parent = { type: 'comment' as const, id: 5 };
    mockApi({
      'GET /api/v1/findings/7': detail(),
      'GET /api/v1/findings/7/events': { items: [comment] },
      'GET /api/v1/findings/7/attachments': {
        items: [
          attachment({ parent }),
          attachment({
            id: 42,
            file_name: 'screenshot.png',
            kind: 'image',
            media_type: 'image/png',
            previewable: true,
            width: 800,
            height: 600,
            parent,
          }),
          attachment({
            id: 43,
            file_name: 'token.txt',
            parent,
            removal: 'purged',
            removal_reason: 'Shows a token',
            removed_by: alice,
          }),
        ],
      },
    });
    const { panel } = await openActivity(
      user([{ permission: 'finding.triage', scope_type: 'global' }]),
    );

    const files = await within(panel).findByRole('list', { name: 'Attachments' });
    expect(within(files).getByRole('link', { name: 'request.http' })).toHaveAttribute(
      'href',
      '/api/v1/attachments/40/download',
    );
    expect(within(files).getByRole('img', { name: 'screenshot.png' })).toHaveAttribute(
      'src',
      '/api/v1/attachments/42/preview',
    );
    expect(within(files).getByText('token.txt was purged')).toBeInTheDocument();
    expect(within(files).getByText('Shows a token')).toBeInTheDocument();
    // The author may delete files of their comment; the security team purges.
    expect(within(files).getAllByRole('button', { name: /^Purge/ })).toHaveLength(2);
    expect(within(files).getAllByRole('button', { name: 'Delete' })).toHaveLength(2);
  });
});
