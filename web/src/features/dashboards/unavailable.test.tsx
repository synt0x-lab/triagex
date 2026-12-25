import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { renderWithQuery, renderWithRouter } from '@/test/render';

import { Dashboard } from './dashboard';
import { Trends } from './trends';

function problem(reason: string, retryAfter?: string) {
  return Response.json(
    {
      title: 'Service Unavailable',
      status: 503,
      errors: [{ message: reason, value: { reason } }],
    },
    {
      status: 503,
      headers: {
        'Content-Type': 'application/problem+json',
        ...(retryAfter ? { 'Retry-After': retryAfter } : {}),
      },
    },
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

// Bounded reads: a refused or stopped dashboard says why, and loads again
// only when the user asks.
describe('dashboards the server did not compute', () => {
  it('explains a busy live dashboard and loads it again on request', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() => Promise.resolve(problem('busy', '2')));
    renderWithRouter(<Dashboard scope={{ kind: 'product', productId: 7 }} idPrefix="p" />);

    expect(
      await screen.findByText(/A live product dashboard of yours is still loading/),
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    await vi.waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });
  });

  it('explains a dashboard stopped for running too long', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(problem('query_timeout')),
    );
    renderWithRouter(<Dashboard scope={{ kind: 'global' }} idPrefix="g" />);

    expect(await screen.findByText(/Computing this dashboard took too long/)).toBeInTheDocument();
  });

  it('explains trends stopped for running too long', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(problem('query_timeout')),
    );
    renderWithQuery(<Trends scope={{ kind: 'global' }} idPrefix="g" />);

    expect(await screen.findByText(/Computing the trends took too long/)).toBeInTheDocument();
  });

  it('keeps the general message for other failures', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(problem('something_else')),
    );
    renderWithRouter(<Dashboard scope={{ kind: 'global' }} idPrefix="g" />);

    expect(await screen.findByText('The dashboard could not be loaded.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument();
  });
});
