import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { renderWithRouter } from '@/test/render';

import type { Notification, NotificationPreferences } from './api';
import { EmailDeliveriesPage } from './email-deliveries-page';
import { MentionTextarea } from './mention-textarea';
import { mentionAt } from './mentions';
import { NotificationBell } from './notification-bell';
import { NotificationSettings } from './notification-settings';
import { NotificationsPage } from './notifications-page';

/** Answers fetch with the response of the first matching path; records requests. */
function serve(routes: Record<string, (req: Request) => unknown>) {
  const requests: { method: string; path: string; body: unknown }[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const req = input as Request;
    const url = new URL(req.url);
    const text = req.method === 'GET' ? '' : await req.text();
    requests.push({
      method: req.method,
      path: url.pathname,
      body: text ? JSON.parse(text) : undefined,
    });
    const key = `${req.method} ${url.pathname}`;
    const handler = routes[key];
    if (!handler) return Response.json({ status: 404 }, { status: 404 });
    return Response.json(handler(req));
  });
  return requests;
}

const mention: Notification = {
  id: 7,
  kind: 'mention',
  product_id: 2,
  finding_id: 42,
  count: 1,
  params: { title: 'SQL injection in login', product: 'Shop', actor: 'Alice', comment_id: 3 },
  created_at: '2026-12-01T10:00:00Z',
  read: false,
};

const assigned: Notification = {
  id: 6,
  kind: 'assigned',
  product_id: 2,
  finding_id: 40,
  count: 3,
  params: { product: 'Shop', actor: 'Bob' },
  created_at: '2026-11-30T10:00:00Z',
  read: true,
};

describe('mentionAt', () => {
  it.each([
    ['hi @al', 6, { start: 3, query: 'al' }],
    ['@', 1, { start: 0, query: '' }],
    ['(@bob.s', 7, { start: 1, query: 'bob.s' }],
    ['mail me@corp', 12, null],
    ['@alice done', 11, null],
    ['@Alice', 6, null],
  ])('%s at %d', (text, caret, want) => {
    expect(mentionAt(text, caret)).toEqual(want);
  });
});

describe('NotificationBell', () => {
  it('shows the unread count', async () => {
    serve({ 'GET /api/v1/notifications/unread-count': () => ({ count: 3 }) });
    renderWithRouter(<NotificationBell />);
    expect(
      await screen.findByRole('link', { name: 'Notifications: 3 unread' }),
    ).toBeInTheDocument();
    expect(screen.getByText('3')).toBeInTheDocument();
  });

  it('shows no badge without unread notifications', async () => {
    serve({ 'GET /api/v1/notifications/unread-count': () => ({ count: 0 }) });
    renderWithRouter(<NotificationBell />);
    expect(await screen.findByRole('link', { name: 'Notifications' })).toBeInTheDocument();
  });
});

describe('NotificationsPage', () => {
  it.each([
    [
      { object: 'asset', asset: 'acme/shop', asset_id: 5, product: 'Shop' },
      2,
      'Alice archived the asset acme/shop (Shop): 12 finding(s), 3 of them overdue, no longer count in SLAs',
      '/assets/5',
    ],
    [
      { object: 'product', product: 'Shop' },
      2,
      'Alice archived the product Shop: 12 finding(s), 3 of them overdue, no longer count in SLAs',
      '/products/2',
    ],
    [
      { object: 'team', team: 'Payments', team_id: 4 },
      undefined,
      'Alice archived the team Payments: 12 finding(s), 3 of them overdue, no longer count in SLAs',
      '/teams/4',
    ],
  ] as const)('announces an archived %o', async (params, product_id, name, href) => {
    const archived: Notification = {
      id: 8,
      kind: 'archived',
      ...(product_id ? { product_id } : {}),
      count: 1,
      params: { actor: 'Alice', open: 12, overdue: 3, ...params },
      created_at: '2026-12-01T10:00:00Z',
      read: true,
    };
    serve({ 'GET /api/v1/notifications': () => ({ items: [archived] }) });
    renderWithRouter(<NotificationsPage />);
    expect(await screen.findByRole('link', { name })).toHaveAttribute('href', href);
  });

  it('lists notifications and marks them as read', async () => {
    const requests = serve({
      'GET /api/v1/notifications': () => ({ items: [mention, assigned] }),
      'POST /api/v1/notifications/read': () => ({ updated: 1 }),
    });
    const user = userEvent.setup();
    renderWithRouter(<NotificationsPage />);

    const link = await screen.findByRole('link', {
      name: 'Alice mentioned you in a comment on SQL injection in login (Shop)',
    });
    expect(link).toHaveAttribute('href', '/findings/42');
    // Several assigned findings link to the caller's findings.
    expect(
      screen.getByRole('link', { name: 'Bob assigned 3 findings of Shop to you' }),
    ).toHaveAttribute('href', '/findings?assignee=me');

    await user.click(screen.getByRole('button', { name: 'Mark as read' }));
    await waitFor(() => {
      expect(requests).toContainEqual({
        method: 'POST',
        path: '/api/v1/notifications/read',
        body: { ids: [7] },
      });
    });
    await user.click(screen.getByRole('button', { name: 'Mark all as read' }));
    await waitFor(() => {
      expect(requests).toContainEqual({
        method: 'POST',
        path: '/api/v1/notifications/read',
        body: { all: true },
      });
    });
  });
});

describe('version_archived', () => {
  it('names the open findings that left the SLAs and links to the product', async () => {
    const archived = (count: number, params: Notification['params']): Notification => ({
      id: 10 + count,
      kind: 'version_archived',
      product_id: 2,
      count,
      params: { product: 'Shop', open: 41, ...params },
      created_at: '2026-12-06T07:00:00Z',
      read: false,
    });
    serve({
      'GET /api/v1/notifications': () => ({
        items: [archived(1, { version: 'feature/login', asset: 'shop-api' }), archived(3, {})],
      }),
    });
    renderWithRouter(<NotificationsPage />);

    expect(
      await screen.findByRole('link', {
        name: 'Version feature/login of shop-api (Shop) was archived automatically: 41 open findings no longer count in SLAs',
      }),
    ).toHaveAttribute('href', '/products/2');
    expect(
      screen.getByRole('link', {
        name: '3 versions of Shop were archived automatically: 41 open findings no longer count in SLAs',
      }),
    ).toHaveAttribute('href', '/products/2');
  });
});

describe('accounts_disabled_inactive', () => {
  it('counts the disabled accounts and links to the filtered user list', async () => {
    serve({
      'GET /api/v1/notifications': () => ({
        items: [
          {
            id: 7,
            kind: 'accounts_disabled_inactive',
            count: 3,
            params: { days: 90 },
            created_at: '2026-12-08T03:00:00Z',
            read: false,
          },
        ],
      }),
    });
    renderWithRouter(<NotificationsPage />);

    expect(
      await screen.findByRole('link', {
        name: '3 accounts were disabled because nobody logged in to them through single sign-on for 90 days',
      }),
    ).toHaveAttribute('href', '/users?disabled=sso_inactive');
  });
});

describe('intel_problem', () => {
  it('names the stale kind and its age and links to the intelligence page', async () => {
    serve({
      'GET /api/v1/notifications': () => ({
        items: [
          {
            id: 8,
            kind: 'intel_problem',
            count: 1,
            params: { intel: 'epss', problem: 'stale', days: 9 },
            created_at: '2026-12-08T03:00:00Z',
            read: false,
          },
        ],
      }),
    });
    renderWithRouter(<NotificationsPage />);

    expect(
      await screen.findByRole('link', {
        name: 'The EPSS scores are 9 days old; load current ones or check the download',
      }),
    ).toHaveAttribute('href', '/vulnerability-intelligence');
  });
});

describe('EmailDeliveriesPage', () => {
  it('shows why a skipped e-mail was not sent', async () => {
    serve({
      'GET /api/v1/email/deliveries': () => ({
        email_enabled: true,
        items: [
          {
            id: 1,
            user_id: 5,
            username: 'bob',
            address: 'bob@example.com',
            subject: '[TriageX] Findings were assigned to you',
            status: 'skipped',
            skip_reason: 'no_access',
            attempts: 0,
            created_at: '2026-12-06T07:00:00Z',
          },
        ],
      }),
    });
    renderWithRouter(<EmailDeliveriesPage />);

    expect(await screen.findByText('The person lost access')).toBeInTheDocument();
    expect(screen.getAllByText('Not sent').length).toBeGreaterThan(0);
  });
});

describe('NotificationSettings', () => {
  const prefs: NotificationPreferences = {
    default_locale: 'en',
    email_enabled: true,
    has_email: true,
    kinds: [
      { kind: 'mention', delivery: 'immediate', email: true, default: true, configurable: true },
      {
        kind: 'proposal_waiting',
        delivery: 'auto',
        email: true,
        default: true,
        configurable: true,
      },
      {
        kind: 'account_security',
        delivery: 'immediate',
        email: true,
        default: true,
        configurable: false,
      },
    ],
  };

  it('changes a kind and the e-mail language', async () => {
    const requests = serve({
      'GET /api/v1/notifications/preferences': () => prefs,
      'PUT /api/v1/notifications/preferences': () => prefs,
    });
    const user = userEvent.setup();
    renderWithRouter(<NotificationSettings />);

    await user.selectOptions(await screen.findByLabelText('Delivery of Mentions'), 'digest');
    await waitFor(() => {
      expect(requests.at(-1)).toEqual({
        method: 'PUT',
        path: '/api/v1/notifications/preferences',
        body: { kinds: [{ kind: 'mention', delivery: 'digest', email: true }] },
      });
    });
    await user.click(screen.getByLabelText('E-mail for Mentions'));
    await waitFor(() => {
      expect(requests.at(-1)?.body).toEqual({
        kinds: [{ kind: 'mention', delivery: 'immediate', email: false }],
      });
    });
    await user.selectOptions(screen.getByLabelText('Language of e-mails'), 'de');
    await waitFor(() => {
      expect(requests.at(-1)?.body).toEqual({ locale: 'de' });
    });

    // Account security cannot be changed.
    expect(screen.getByText('Always, immediately')).toBeInTheDocument();
    expect(screen.getByLabelText('E-mail for Account security')).toBeDisabled();
  });

  it('explains when the instance sends no e-mail', async () => {
    serve({ 'GET /api/v1/notifications/preferences': () => ({ ...prefs, email_enabled: false }) });
    renderWithRouter(<NotificationSettings />);
    expect(await screen.findByText(/does not send e-mails/)).toBeInTheDocument();
    expect(screen.getByLabelText('E-mail for Mentions')).toBeDisabled();
  });
});

describe('MentionTextarea', () => {
  function Editor() {
    const [value, setValue] = useState('');
    return (
      <>
        <MentionTextarea
          id="c"
          findingId={42}
          value={value}
          onChange={setValue}
          maxLength={100}
          className=""
        />
        <output>{value}</output>
      </>
    );
  }

  it('suggests people who can see the finding and inserts the chosen one', async () => {
    const requests = serve({
      'GET /api/v1/findings/42/mentionable-users': () => ({
        items: [
          { id: 1, username: 'alice', display_name: 'Alice' },
          { id: 2, username: 'albert', display_name: 'Albert' },
        ],
      }),
    });
    const user = userEvent.setup();
    renderWithRouter(<Editor />);

    await user.type(await screen.findByRole('combobox'), 'ask @al');
    expect(await screen.findByRole('option', { name: '@alice Alice' })).toBeInTheDocument();
    await user.keyboard('{ArrowDown}{Enter}');
    expect(screen.getByRole('combobox')).toHaveValue('ask @albert ');
    expect(requests.some((r) => r.path === '/api/v1/findings/42/mentionable-users')).toBe(true);
  });
});
