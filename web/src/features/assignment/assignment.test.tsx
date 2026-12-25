import { renderHook, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { ApiError } from '@/api/client';
import { renderWithQuery } from '@/test/render';

import { useAssignmentErrorMessage } from './errors';
import { ProductAssignmentSection } from './product-rules';

const bob = { id: 7, username: 'bob', display_name: 'Bob Builder' };
const carol = { id: 8, username: 'carol', display_name: 'Carol' };

const rules = {
  rules: [
    {
      id: 1,
      position: 1,
      pattern: '/services/payments/',
      assignee: bob,
      assignable: true,
    },
    {
      id: 2,
      position: 2,
      pattern: '*.tf',
      asset: { id: 4, type: 'repository', name: 'github.com/acme/app' },
      assignee: carol,
      assignable: false,
    },
  ],
  codeowners: [
    {
      asset: { id: 4, type: 'repository', name: 'github.com/acme/app' },
      scan_id: 12,
      uploaded_at: '2026-12-06T10:00:00Z',
      lines: 5,
      invalid_lines: 1,
    },
  ],
  last_run: {
    state: 'done',
    requested_at: '2026-12-06T10:00:00Z',
    finished_at: '2026-12-06T10:01:00Z',
    examined: 40,
    assigned: 12,
    skipped_owners: { team: 1 },
    unresolved_owners: ['@acme/writers'],
  },
};

const problem = (status: number, errors: Record<string, unknown>[]) =>
  Response.json({ status, title: 'x', errors }, { status });

function mockApi(handler?: (request: Request, url: URL) => Promise<Response> | undefined) {
  const requests: { method: string; path: string; body: unknown }[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    const body: unknown = request.method === 'GET' ? undefined : await request.clone().text();
    requests.push({
      method: request.method,
      path: url.pathname,
      body: typeof body === 'string' && body ? JSON.parse(body) : undefined,
    });
    const handled = handler?.(request, url);
    if (handled) {
      return handled;
    }
    switch (url.pathname) {
      case '/api/v1/products/5/assignment-rules':
        return Response.json(rules);
      case '/api/v1/products/5/assignment-rules/assignable-users':
        return Response.json({ items: [bob, carol] });
      case '/api/v1/assets':
        return Response.json({ items: [] });
      default:
        return Response.json({});
    }
  });
  return requests;
}

describe('ProductAssignmentSection', () => {
  it('shows the rules, the CODEOWNERS files and the last run', async () => {
    mockApi();
    renderWithQuery(<ProductAssignmentSection productId={5} canManage={false} readOnly={false} />);

    expect(await screen.findByText('/services/payments/')).toBeInTheDocument();
    expect(screen.getByText('Bob Builder (bob)')).toBeInTheDocument();
    expect(
      screen.getByText('cannot be assigned: disabled or no access to the product'),
    ).toBeInTheDocument();
    expect(screen.getByText('1 invalid line skipped')).toBeInTheDocument();
    expect(screen.getByText(/40 unassigned findings examined, 12 assigned/)).toBeInTheDocument();
    expect(screen.getByText(/@acme\/writers/)).toBeInTheDocument();
    // Viewers cannot edit, apply or test.
    expect(screen.queryByRole('button', { name: 'Edit rules' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Test' })).not.toBeInTheDocument();
  });

  it('saves the reordered rules as a whole', async () => {
    const requests = mockApi((request, url) =>
      url.pathname === '/api/v1/products/5/assignment-rules' && request.method === 'PUT'
        ? Promise.resolve(Response.json(rules))
        : undefined,
    );
    renderWithQuery(<ProductAssignmentSection productId={5} canManage readOnly={false} />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Edit rules' }));
    await user.click(screen.getByRole('button', { name: 'Move rule 2 up' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await screen.findByRole('button', { name: 'Edit rules' });
    const put = requests.find((r) => r.method === 'PUT');
    expect(put?.body).toEqual({
      rules: [
        { pattern: '*.tf', assignee_id: 8, asset_id: 4 },
        { pattern: '/services/payments/', assignee_id: 7 },
      ],
    });
  });

  it('explains an invalid pattern with its position', async () => {
    mockApi((request, url) =>
      url.pathname === '/api/v1/products/5/assignment-rules' && request.method === 'PUT'
        ? Promise.resolve(
            problem(422, [
              {
                location: 'body.rules[1].pattern',
                message: 'negation (!) is not supported',
                value: { reason: 'invalid', field: 'rules[1].pattern' },
              },
            ]),
          )
        : undefined,
    );
    renderWithQuery(<ProductAssignmentSection productId={5} canManage readOnly={false} />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Edit rules' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(
      await screen.findByText('Rule 2: the pattern is invalid (negation (!) is not supported).'),
    ).toBeInTheDocument();
  });

  it('tests a path and shows the skipped owners', async () => {
    const requests = mockApi((_request, url) =>
      url.pathname === '/api/v1/products/5/assignment-rules/test'
        ? Promise.resolve(
            Response.json({
              source: 'codeowners',
              position: 3,
              pattern: '/docs/',
              assignee: bob,
              skipped: [
                { source: 'codeowners', position: 3, owner: '@acme/writers', reason: 'team' },
              ],
            }),
          )
        : undefined,
    );
    renderWithQuery(<ProductAssignmentSection productId={5} canManage readOnly={false} />);
    const user = userEvent.setup();
    await user.type(await screen.findByRole('textbox', { name: /^Path/ }), 'docs/guide.md');
    await user.type(screen.getByRole('textbox', { name: /Package/ }), 'pkg:npm/lodash');
    await user.click(screen.getByRole('button', { name: 'Test' }));

    expect(
      await screen.findByText('CODEOWNERS line 3 (/docs/) assigns Bob Builder (bob).'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('@acme/writers (line 3) is a team; TriageX does not know its members.'),
    ).toBeInTheDocument();
    expect(requests.find((r) => r.path.endsWith('/test'))?.body).toEqual({
      asset_id: 4,
      path: 'docs/guide.md',
      package_url: 'pkg:npm/lodash',
    });
  });

  it('applies the rules and explains a running application', async () => {
    mockApi((_request, url) =>
      url.pathname === '/api/v1/products/5/assignment-rules/apply'
        ? Promise.resolve(problem(409, [{ value: { reason: 'apply_running' } }]))
        : undefined,
    );
    renderWithQuery(<ProductAssignmentSection productId={5} canManage readOnly={false} />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Apply to unassigned findings' }));
    expect(
      await screen.findByText('The rules of the product are being applied already.'),
    ).toBeInTheDocument();
  });
});

describe('useAssignmentErrorMessage', () => {
  it('names the rule of an assignee that cannot be assigned', () => {
    const { result } = renderHook(() => useAssignmentErrorMessage());
    const err = new ApiError(422, {
      type: 'about:blank',
      status: 422,
      errors: [{ value: { reason: 'invalid', field: 'rules[0].assignee_id' } }],
    });
    expect(result.current(err)).toBe(
      "Rule 1: the person cannot be assigned: disabled or no access to the product's findings.",
    );
  });
});
