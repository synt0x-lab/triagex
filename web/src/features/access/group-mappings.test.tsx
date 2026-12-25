import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { renderWithQuery } from '@/test/render';

import { GroupMappingsSection } from './group-mappings';

const team = { id: 7, slug: 'payments', name: 'Payments' };

describe('GroupMappingsSection', () => {
  it('lists the mappings and maps a group to a team role', async () => {
    const posted: unknown[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const request = input as Request;
      const url = new URL(request.url);
      if (url.pathname === '/api/v1/settings/group-mappings' && request.method === 'POST') {
        posted.push(await request.json());
        return Response.json({ id: 2 }, { status: 201 });
      }
      if (url.pathname === '/api/v1/settings/group-mappings') {
        return Response.json({
          items: [
            {
              id: 1,
              group: 'sec-leads',
              role: 'security_lead',
              scope_type: 'global',
              created_at: '2026-12-06T10:00:00Z',
            },
          ],
        });
      }
      if (url.pathname === '/api/v1/teams') {
        return Response.json({ items: [team] });
      }
      return Response.json({ items: [] });
    });
    renderWithQuery(<GroupMappingsSection />);

    expect(await screen.findByText('sec-leads')).toBeInTheDocument();
    // Groups cannot make instance administrators.
    expect(
      screen.queryByRole('option', { name: 'Instance administrator' }),
    ).not.toBeInTheDocument();

    const user = userEvent.setup();
    await user.type(screen.getByRole('textbox', { name: /Group/ }), 'pay-dev');
    await screen.findByRole('option', { name: 'Payments' });
    await user.click(screen.getByRole('button', { name: 'Map a group' }));

    await vi.waitFor(() => {
      expect(posted).toEqual([
        { group: 'pay-dev', role: 'team_member', scope_type: 'team', scope_id: 7 },
      ]);
    });
  });
});
