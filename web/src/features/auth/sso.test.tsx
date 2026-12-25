import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import { LoginView } from './login-page';
import { idpLogoutURL, parseSSOError, ssoStartHref } from './sso';

function mockConfig(config: object) {
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = new URL((input as Request).url);
    if (url.pathname === '/api/v1/auth/config') {
      return Promise.resolve(Response.json(config));
    }
    return Promise.resolve(new Response(null, { status: 404 }));
  });
}

describe('single sign-on helpers', () => {
  it('starts the login with the local return path', () => {
    expect(ssoStartHref('/')).toBe('/api/v1/auth/oidc/start');
    expect(ssoStartHref('/findings?severity=critical')).toBe(
      '/api/v1/auth/oidc/start?return_to=%2Ffindings%3Fseverity%3Dcritical',
    );
  });

  it('accepts only the known failure reasons', () => {
    expect(parseSSOError('account_exists')).toBe('account_exists');
    expect(parseSSOError('<script>')).toBeUndefined();
    expect(parseSSOError(undefined)).toBeUndefined();
  });

  it('follows only http(s) logout addresses', () => {
    expect(idpLogoutURL('https://idp.example/logout?id_token_hint=x')).toBe(
      'https://idp.example/logout?id_token_hint=x',
    );
    expect(idpLogoutURL('javascript:alert(1)')).toBeUndefined();
    expect(idpLogoutURL('not a url')).toBeUndefined();
    expect(idpLogoutURL(undefined)).toBeUndefined();
  });
});

describe('LoginView', () => {
  it('shows only the password form without single sign-on', async () => {
    mockConfig({ sso: { enabled: false }, local_login: 'everyone' });
    renderWithQuery(<LoginView target="/" onSuccess={vi.fn()} />);

    expect(await screen.findByLabelText('Username')).toBeInTheDocument();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });

  it('offers single sign-on next to the password form', async () => {
    mockConfig({ sso: { enabled: true, label: 'Acme login' }, local_login: 'everyone' });
    renderWithQuery(<LoginView target="/findings" onSuccess={vi.fn()} />);

    const button = await screen.findByRole('link', { name: 'Acme login' });
    expect(button).toHaveAttribute('href', '/api/v1/auth/oidc/start?return_to=%2Ffindings');
    expect(screen.getByLabelText('Username')).toBeInTheDocument();
  });

  it('keeps the password form behind a link for administrators only', async () => {
    mockConfig({ sso: { enabled: true }, local_login: 'instance_admins_only' });
    renderWithQuery(<LoginView target="/" onSuccess={vi.fn()} />);

    expect(await screen.findByRole('link', { name: 'Single sign-on' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: /Administrator login/ }));
    expect(screen.getByLabelText('Username')).toBeInTheDocument();
  });

  it('explains a failed single sign-on login', async () => {
    mockConfig({ sso: { enabled: true }, local_login: 'everyone' });
    renderWithQuery(<LoginView target="/" ssoError="not_provisioned" onSuccess={vi.fn()} />);

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'You do not have a TriageX account yet',
    );
  });
});
