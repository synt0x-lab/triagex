import { describe, expect, it } from 'vitest';

import { can, canOnSomeTeam, canSomewhere } from './permissions';
import type { CurrentUser } from './session';

const user = (permissions: CurrentUser['permissions']): CurrentUser => ({
  id: 1,
  username: 'alice',
  display_name: 'Alice',
  service_account: false,
  permissions,
});

describe('can', () => {
  const owner = user([
    { permission: 'catalog.view', scope_type: 'team', scope_id: 1 },
    { permission: 'catalog.manage', scope_type: 'team', scope_id: 1 },
    { permission: 'catalog.view', scope_type: 'product', scope_id: 20 },
    { permission: 'user.view', scope_type: 'global' },
  ]);

  it('applies team grants to the team and its products', () => {
    expect(can(owner, 'catalog.manage', { teamId: 1 })).toBe(true);
    expect(can(owner, 'catalog.manage', { teamId: 1, productId: 10 })).toBe(true);
    expect(can(owner, 'catalog.manage', { teamId: 2, productId: 20 })).toBe(false);
  });

  it('applies product grants only to the product', () => {
    expect(can(owner, 'catalog.view', { teamId: 2, productId: 20 })).toBe(true);
    expect(can(owner, 'catalog.view', { teamId: 2, productId: 21 })).toBe(false);
    expect(can(owner, 'catalog.view', { teamId: 2 })).toBe(false);
  });

  it('applies global grants everywhere and scoped grants not globally', () => {
    expect(can(owner, 'user.view')).toBe(true);
    expect(can(owner, 'user.view', { teamId: 9 })).toBe(true);
    expect(can(owner, 'catalog.manage')).toBe(false);
  });

  it('denies without a session or permission', () => {
    expect(can(null, 'catalog.view')).toBe(false);
    expect(can(undefined, 'catalog.view', { teamId: 1 })).toBe(false);
    expect(can(owner, 'team.create')).toBe(false);
  });

  it('finds a permission in any scope', () => {
    expect(canSomewhere(owner, 'catalog.manage')).toBe(true);
    expect(canSomewhere(owner, 'user.manage')).toBe(false);
    expect(canSomewhere(null, 'catalog.view')).toBe(false);
  });

  it('finds a permission on a whole team, ignoring product grants', () => {
    expect(canOnSomeTeam(owner, 'catalog.manage')).toBe(true);
    expect(canOnSomeTeam(owner, 'user.view')).toBe(true);
    const analyst = user([{ permission: 'catalog.manage', scope_type: 'product', scope_id: 20 }]);
    expect(canOnSomeTeam(analyst, 'catalog.manage')).toBe(false);
    expect(canOnSomeTeam(null, 'catalog.manage')).toBe(false);
  });
});
