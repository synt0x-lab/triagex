import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import i18n from 'i18next';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { languageStorageKey } from '@/i18n';
import { renderWithQuery } from '@/test/render';

import { LanguageSwitcher } from './language-switcher';

describe('LanguageSwitcher', () => {
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('switches the language, updates <html lang> and remembers the choice', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    const user = userEvent.setup();
    renderWithQuery(<LanguageSwitcher />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, null);
    });

    const select = screen.getByRole('combobox', { name: 'Language' });
    await user.selectOptions(select, 'de');

    expect(i18n.resolvedLanguage).toBe('de');
    expect(document.documentElement.lang).toBe('de');
    expect(localStorage.getItem(languageStorageKey)).toBe('de');
    expect(screen.getByRole('combobox', { name: 'Sprache' })).toHaveValue('de');
    // Logged out: nothing to store on the server.
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('stores the language as the e-mail language when logged in', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() => Promise.resolve(Response.json({})));
    const user = userEvent.setup();
    const me: CurrentUser = {
      id: 1,
      username: 'lee',
      display_name: 'Lee',
      service_account: false,
      permissions: [],
    };
    renderWithQuery(<LanguageSwitcher />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, me);
    });

    await user.selectOptions(screen.getByRole('combobox', { name: 'Language' }), 'de');
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalled();
    });
    const req = fetchMock.mock.calls[0]?.[0] as Request;
    expect(req.method).toBe('PUT');
    expect(new URL(req.url).pathname).toBe('/api/v1/notifications/preferences');
    expect(await req.json()).toEqual({ locale: 'de' });
  });
});
