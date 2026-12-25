import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import type { User } from './api';
import { AuthSettingsSection } from './auth-settings';
import { UserBadges } from './users-page';

// Leavers of single sign-on.

describe('AuthSettingsSection', () => {
  it('changes the days of single sign-on inactivity', async () => {
    const put: unknown[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const request = input as Request;
      if (request.method === 'PUT') {
        const body: unknown = await request.json();
        put.push(body);
        return Response.json({ ...(body as object), sso_enabled: true });
      }
      return Response.json({
        mfa: 'required_for_privileged',
        local_login: 'everyone',
        sso_inactive_days: 90,
        sso_enabled: true,
      });
    });
    renderWithQuery(<AuthSettingsSection />);

    const field = await screen.findByRole('spinbutton', {
      name: 'Disable after days without a single sign-on login',
    });
    expect(field).toHaveValue(90);
    const user = userEvent.setup();
    const save = screen.getByRole('button', { name: 'Save' });
    await user.clear(field);
    expect(save).toBeDisabled();
    await user.type(field, '30');
    await user.click(save);

    await vi.waitFor(() => {
      expect(put).toEqual([
        { mfa: 'required_for_privileged', local_login: 'everyone', sso_inactive_days: 30 },
      ]);
    });
  });

  it('hides the setting without single sign-on', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(
        Response.json({
          mfa: 'optional',
          local_login: 'everyone',
          sso_inactive_days: 90,
          sso_enabled: false,
        }),
      ),
    );
    renderWithQuery(<AuthSettingsSection />);

    expect(await screen.findByRole('button', { name: 'Save' })).toBeInTheDocument();
    expect(screen.queryByRole('spinbutton')).not.toBeInTheDocument();
  });
});

describe('UserBadges', () => {
  const user = (reason?: 'manual' | 'sso_inactive'): User => ({
    id: 1,
    username: 'bob',
    display_name: 'Bob',
    disabled: true,
    admin: {
      has_password: false,
      password_must_change: false,
      mfa_enrolled: false,
      created_at: '2026-01-01T00:00:00Z',
      ...(reason ? { disabled_reason: reason } : {}),
    },
  });

  it('tells a person disabled for inactivity from one disabled by hand', () => {
    const { unmount } = renderWithQuery(<UserBadges user={user('sso_inactive')} />);
    expect(screen.getByText('Disabled: inactive')).toBeInTheDocument();
    unmount();
    renderWithQuery(<UserBadges user={user('manual')} />);
    expect(screen.getByText('Disabled')).toBeInTheDocument();
  });
});
