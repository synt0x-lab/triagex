import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import i18n from '@/i18n';

import { ObjectActions } from './object-actions';

function show(archived: boolean) {
  const onArchive = vi.fn();
  render(
    <ObjectActions
      archived={archived}
      parentArchived={false}
      editing={false}
      busy={false}
      onEdit={vi.fn()}
      onArchive={onArchive}
      onDelete={vi.fn()}
    />,
  );
  return { onArchive, user: userEvent.setup() };
}

describe('ObjectActions', () => {
  it.each([
    [
      'en',
      'Archive',
      'Yes, archive',
      /no longer count in dashboards, trends and deadlines.*notified/,
    ],
    [
      'de',
      'Archivieren',
      'Ja, archivieren',
      /nicht mehr in Dashboards, Trends und Fristen.*benachrichtigt/,
    ],
  ])('says what archiving does before it happens (%s)', async (lang, archive, yes, text) => {
    await i18n.changeLanguage(lang);
    try {
      const { onArchive, user } = show(false);
      await user.click(screen.getByRole('button', { name: archive }));
      expect(screen.getByText(text)).toBeInTheDocument();
      expect(onArchive).not.toHaveBeenCalled();
      await user.click(screen.getByRole('button', { name: yes }));
      expect(onArchive).toHaveBeenCalledExactlyOnceWith(true);
    } finally {
      await i18n.changeLanguage('en');
    }
  });

  it('restores without asking', async () => {
    const { onArchive, user } = show(true);
    await user.click(screen.getByRole('button', { name: 'Restore' }));
    expect(onArchive).toHaveBeenCalledExactlyOnceWith(false);
  });
});
