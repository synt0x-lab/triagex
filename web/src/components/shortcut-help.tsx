import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Dialog } from '@/components/dialog';
import { secondaryButtonClass } from '@/components/styles';
import { useShortcuts } from '@/lib/use-shortcuts';

/** The shortcut groups and their keys, in display order. */
const groups = [
  {
    id: 'list',
    keys: [
      ['j', 'next'],
      ['k', 'previous'],
      ['x', 'select'],
      ['Enter', 'open'],
      ['/', 'search'],
      ['Shift+A', 'selectAll'],
      ['Esc', 'clear'],
    ],
  },
  {
    id: 'triage',
    keys: [
      ['c', 'confirm'],
      ['f', 'falsePositive'],
      ['r', 'riskAccept'],
      ['a', 'assign'],
      ['m', 'comment'],
    ],
  },
  { id: 'everywhere', keys: [['?', 'help']] },
] as const;

/** The keyboard shortcut overlay, opened with "?" anywhere (for logged-in users). */
export function ShortcutHelp() {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const close = () => {
    setOpen(false);
  };
  useShortcuts({
    '?': () => {
      setOpen(true);
    },
  });
  return (
    <Dialog open={open} title={t('shortcuts.title')} onClose={close}>
      <p className="text-sm text-slate-600 dark:text-slate-400">{t('shortcuts.intro')}</p>
      {groups.map((g) => (
        <section key={g.id} className="space-y-2">
          <h3 className="text-sm font-medium">{t(`shortcuts.groups.${g.id}`)}</h3>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            {g.keys.map(([key, action]) => (
              <div key={key} className="contents">
                <dt>
                  <kbd className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900">
                    {key}
                  </kbd>
                </dt>
                <dd>{t(`shortcuts.keys.${action}`)}</dd>
              </div>
            ))}
          </dl>
        </section>
      ))}
      <button type="button" onClick={close} className={secondaryButtonClass}>
        {t('common.close')}
      </button>
    </Dialog>
  );
}
