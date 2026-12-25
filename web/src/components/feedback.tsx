import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

/** An error message announced to screen readers. */
export function ErrorAlert({ children }: { children: ReactNode }) {
  return (
    <p
      role="alert"
      className="rounded-md bg-red-50 p-3 text-sm text-red-800 dark:bg-red-950 dark:text-red-200"
    >
      {children}
    </p>
  );
}

/** A neutral notice, e.g. that an object is read-only. */
export function Notice({ children }: { children: ReactNode }) {
  return (
    <p className="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
      {children}
    </p>
  );
}

export function Loading() {
  const { t } = useTranslation();
  return (
    <p role="status" className="text-sm text-slate-500 dark:text-slate-400">
      {t('common.loading')}
    </p>
  );
}

export function Badge({ children }: { children: ReactNode }) {
  return (
    <span className="inline-block rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
      {children}
    </span>
  );
}

export function ArchivedBadge() {
  const { t } = useTranslation();
  return <Badge>{t('common.archived')}</Badge>;
}
