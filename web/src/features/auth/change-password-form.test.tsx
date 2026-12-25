import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import { ChangePasswordForm } from './change-password-form';

function problem(reason: string, extra: Record<string, unknown> = {}) {
  return Response.json(
    {
      title: 'Unprocessable Entity',
      status: 422,
      errors: [{ location: 'body.new_password', message: 'x', value: { reason, ...extra } }],
    },
    { status: 422, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

async function fill(current: string, next: string, confirm = next) {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText('Current password'), current);
  await user.type(screen.getByLabelText('New password'), next);
  await user.type(screen.getByLabelText('Repeat new password'), confirm);
  await user.click(screen.getByRole('button', { name: 'Change password' }));
}

describe('ChangePasswordForm', () => {
  it('changes the password', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(null, { status: 204 }));
    renderWithQuery(<ChangePasswordForm />);

    await fill('old password', 'a long new passphrase');

    expect(await screen.findByRole('status')).toHaveTextContent('Your password has been changed');
    const request = fetchMock.mock.calls[0]?.[0] as Request;
    expect(await request.json()).toEqual({
      current_password: 'old password',
      new_password: 'a long new passphrase',
    });
  });

  it('checks the confirmation locally', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    renderWithQuery(<ChangePasswordForm />);

    await fill('old password', 'a long new passphrase', 'something else');

    expect(await screen.findByRole('alert')).toHaveTextContent('The new passwords do not match.');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    [problem('wrong_password'), 'The current password is wrong.'],
    [problem('too_short', { min_length: 12 }), 'at least 12 characters'],
    [problem('contains_username'), 'must not contain your username'],
    [problem('breached'), 'too common or known from data breaches'],
    [
      Response.json(
        { title: 'Too Many Requests', status: 429 },
        {
          status: 429,
          headers: { 'Content-Type': 'application/problem+json', 'Retry-After': '60' },
        },
      ),
      'Too many failed attempts',
    ],
    [new Response(null, { status: 500 }), 'could not be changed'],
  ])('explains a rejection (%#)', async (response, message) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(response);
    renderWithQuery(<ChangePasswordForm />);

    await fill('old password', 'short password');

    expect(await screen.findByRole('alert')).toHaveTextContent(message);
  });
});
