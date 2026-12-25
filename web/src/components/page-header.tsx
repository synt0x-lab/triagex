import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

interface PageHeaderProps {
  title: string;
  /** Links to the parent pages, outermost first. */
  breadcrumbs?: ReactNode[] | undefined;
  /** Shown next to the title, e.g. an "archived" badge. */
  badges?: ReactNode;
  /** Buttons for actions on the page's object. */
  actions?: ReactNode;
  children?: ReactNode;
}

export function PageHeader({ title, breadcrumbs, badges, actions, children }: PageHeaderProps) {
  const { t } = useTranslation();
  return (
    <div className="space-y-2">
      {breadcrumbs && breadcrumbs.length > 0 && (
        <nav aria-label={t('common.breadcrumb')}>
          <ol className="flex flex-wrap items-center gap-1 text-sm text-slate-500 dark:text-slate-400">
            {breadcrumbs.map((crumb, i) => (
              // The breadcrumb trail is static for a page, so the index is a stable key.
              <li key={i} className="flex items-center gap-1">
                {crumb}
                <span aria-hidden="true">/</span>
              </li>
            ))}
          </ol>
        </nav>
      )}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {badges}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}
