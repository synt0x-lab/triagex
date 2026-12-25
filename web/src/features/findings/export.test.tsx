import type { QueryClient } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery } from '@/test/render';

import { ExportButtons } from './export';

function asUser(...grants: CurrentUser['permissions']) {
  const user: CurrentUser = {
    id: 1,
    username: 'cora',
    display_name: 'Cora',
    service_account: false,
    permissions: grants,
  };
  return (queryClient: QueryClient) => {
    queryClient.setQueryData(sessionQueryKey, user);
  };
}

const champion = asUser(
  { permission: 'finding.view', scope_type: 'team', scope_id: 3 },
  { permission: 'finding.export', scope_type: 'team', scope_id: 3 },
);

function problem(status: number, reason: string, extra: Record<string, unknown> = {}) {
  return Response.json(
    { status, title: 'Error', errors: [{ message: reason, value: { reason, ...extra } }] },
    { status, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

describe('ExportButtons', () => {
  const created: Blob[] = [];
  const clicked: string[] = [];

  beforeEach(() => {
    created.length = 0;
    clicked.length = 0;
    // jsdom has no object URLs.
    Object.assign(URL, {
      createObjectURL: (blob: Blob) => {
        created.push(blob);
        return 'blob:export';
      },
      revokeObjectURL: () => undefined,
    });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicked.push(this.download);
    });
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('is hidden without finding.export', () => {
    renderWithQuery(
      <ExportButtons filter={{}} />,
      asUser({ permission: 'finding.view', scope_type: 'global' }),
    );
    expect(screen.queryByRole('button', { name: 'Export CSV' })).toBeNull();
  });

  it('exports the filtered list and downloads the file under the server’s name', async () => {
    const sent: Request[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      sent.push(input as Request);
      return Promise.resolve(
        new Response('id,title\r\n', {
          headers: {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': 'attachment; filename=triagex-findings-20261205T120000Z.csv',
          },
        }),
      );
    });
    renderWithQuery(
      <ExportButtons filter={{ severities: ['critical', 'high'], productIds: [7], sort: 'id' }} />,
      champion,
    );
    await userEvent.click(screen.getByRole('button', { name: 'Export CSV' }));

    await waitFor(() => {
      expect(clicked).toEqual(['triagex-findings-20261205T120000Z.csv']);
    });
    const url = new URL(sent[0]?.url ?? '');
    expect(url.pathname).toBe('/api/v1/findings/export');
    expect(url.searchParams.get('output')).toBe('csv');
    expect(url.searchParams.getAll('severity')).toEqual(['critical', 'high']);
    expect(url.searchParams.get('product_id')).toBe('7');
    expect(url.searchParams.get('sort')).toBe('id');
    expect(await created[0]?.text()).toBe('id,title\r\n');
  });

  it.each([
    [
      problem(422, 'export_too_large', { max_rows: 100000 }),
      'The export has more than 100000 findings. Narrow the filters and try again.',
    ],
    [
      problem(429, 'export_busy'),
      'An export of yours is still running, or the server runs as many as it allows. Try again in a moment.',
    ],
    [
      problem(503, 'query_timeout'),
      'Counting the findings took too long. Narrow the filters and try again.',
    ],
  ])('explains a refused export', async (response, message) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(response);
    renderWithQuery(<ExportButtons filter={{}} />, champion);
    await userEvent.click(screen.getByRole('button', { name: 'Export JSON' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(message);
    expect(clicked).toEqual([]);
  });
});
