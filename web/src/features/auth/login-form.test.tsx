import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import { LoginForm } from './login-form';
import { sessionQueryKey } from './session';

const alice = { id: 7, username: 'alice', display_name: 'Alice', permissions: [] };

async function fillAndSubmit(password: string) {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText('Username'), 'alice');
  await user.type(screen.getByLabelText('Password'), password);
  await user.click(screen.getByRole('button', { name: 'Log in' }));
}

describe('LoginForm', () => {
  it('logs in, stores the session and reports success', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(Response.json({ status: 'authenticated', session: { user: alice } }));
    const onSuccess = vi.fn();
    const { queryClient } = renderWithQuery(<LoginForm onSuccess={onSuccess} />);

    await fillAndSubmit('secret');

    await vi.waitFor(() => {
      expect(onSuccess).toHaveBeenCalledOnce();
    });
    expect(queryClient.getQueryData(sessionQueryKey)).toEqual(alice);

    const request = fetchMock.mock.calls[0]?.[0] as Request;
    expect(request.method).toBe('POST');
    expect(new URL(request.url).pathname).toBe('/api/v1/auth/login');
    expect(await request.json()).toEqual({ username: 'alice', password: 'secret' });
  });

  it('shows a generic message and clears the password on failure', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json(
        { title: 'Unauthorized', status: 401 },
        { status: 401, headers: { 'Content-Type': 'application/problem+json' } },
      ),
    );
    const onSuccess = vi.fn();
    renderWithQuery(<LoginForm onSuccess={onSuccess} />);

    await fillAndSubmit('wrong');

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password');
    expect(screen.getByLabelText('Password')).toHaveValue('');
    expect(onSuccess).not.toHaveBeenCalled();
  });

  it('explains that the client is throttled', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json(
        { title: 'Too Many Requests', status: 429 },
        {
          status: 429,
          headers: { 'Content-Type': 'application/problem+json', 'Retry-After': '540' },
        },
      ),
    );
    renderWithQuery(<LoginForm onSuccess={vi.fn()} />);

    await fillAndSubmit('secret');

    expect(await screen.findByRole('alert')).toHaveTextContent('Too many failed login attempts');
  });

  it('distinguishes server errors from rejected credentials', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(null, { status: 503 }));
    renderWithQuery(<LoginForm onSuccess={vi.fn()} />);

    await fillAndSubmit('secret');

    expect(await screen.findByRole('alert')).toHaveTextContent('Login is not possible right now');
  });

  it('asks for a code when the user has a second factor', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json({ status: 'mfa_required' }))
      .mockResolvedValueOnce(
        Response.json(
          { title: 'Unauthorized', status: 401 },
          { status: 401, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      )
      .mockResolvedValueOnce(
        Response.json({
          status: 'authenticated',
          session: { user: alice, restriction: 'password_change' },
        }),
      );
    const onSuccess = vi.fn();
    const { queryClient } = renderWithQuery(<LoginForm onSuccess={onSuccess} />);
    const user = userEvent.setup();

    await fillAndSubmit('secret');
    // No session yet: the password step is replaced by the code step.
    const code = await screen.findByLabelText('Code of the authenticator app');
    expect(onSuccess).not.toHaveBeenCalled();
    expect(queryClient.getQueryData(sessionQueryKey)).toBeUndefined();
    expect(code).toHaveAttribute('autocomplete', 'one-time-code');

    await user.type(code, '000000');
    await user.click(screen.getByRole('button', { name: 'Verify' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The code is wrong');

    // A recovery code instead.
    await user.click(screen.getByRole('button', { name: 'Use a recovery code instead' }));
    await user.type(screen.getByLabelText('Recovery code'), 'ABCD-EFGH-IJKL-MNOP');
    await user.click(screen.getByRole('button', { name: 'Verify' }));

    await vi.waitFor(() => {
      expect(onSuccess).toHaveBeenCalledOnce();
    });
    expect(queryClient.getQueryData(sessionQueryKey)).toEqual({
      ...alice,
      restriction: 'password_change',
    });
    const codeRequest = fetchMock.mock.calls[1]?.[0] as Request;
    expect(new URL(codeRequest.url).pathname).toBe('/api/v1/auth/login/mfa');
    expect(await codeRequest.json()).toEqual({ code: '000000' });
    const recoveryRequest = fetchMock.mock.calls[2]?.[0] as Request;
    expect(await recoveryRequest.json()).toEqual({ recovery_code: 'ABCD-EFGH-IJKL-MNOP' });
  });

  it('goes back to the password step', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ status: 'mfa_required' }));
    renderWithQuery(<LoginForm onSuccess={vi.fn()} />);
    await fillAndSubmit('secret');
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Start over' }));
    expect(screen.getByLabelText('Password')).toHaveValue('');
  });
});
