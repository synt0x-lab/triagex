import { useQuery } from '@tanstack/react-query';
import { Link, Outlet } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { LanguageSwitcher } from '@/components/language-switcher';
import { ShortcutHelp } from '@/components/shortcut-help';
import { can, canSomewhere } from '@/features/auth/permissions';
import { useSession } from '@/features/auth/session';
import { UserMenu } from '@/features/auth/user-menu';
import { NotificationBell } from '@/features/notifications/notification-bell';
import { serverVersionQuery } from '@/features/system/use-server-version';

const mainId = 'main';

const navLinkClass =
  'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100';
const activeNavProps = {
  'aria-current': 'page',
  className: 'font-medium text-slate-900 dark:text-slate-100',
} as const;

export function AppShell() {
  const { t } = useTranslation();
  const { data: user } = useSession();
  // The version is only available to logged-in users (it helps fingerprinting).
  const version = useQuery({ ...serverVersionQuery, enabled: Boolean(user) });

  return (
    <div className="flex min-h-screen flex-col">
      <a
        href={`#${mainId}`}
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:rounded-md focus:bg-white focus:px-3 focus:py-2 focus:shadow dark:focus:bg-slate-900"
      >
        {t('app.skipToContent')}
      </a>

      <header className="border-b border-slate-200 dark:border-slate-800">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-baseline gap-8">
            <Link to="/" className="flex items-baseline gap-3">
              <span className="text-lg font-semibold text-brand-600 dark:text-brand-500">
                {t('app.name')}
              </span>
              <span className="hidden text-sm text-slate-500 lg:inline dark:text-slate-400">
                {t('app.tagline')}
              </span>
            </Link>
            {/* A restricted session can only finish its setup page. */}
            {user && !user.restriction && (
              <nav aria-label={t('nav.label')}>
                <ul className="flex gap-4 text-sm">
                  <li>
                    <Link to="/teams" className={navLinkClass} activeProps={activeNavProps}>
                      {t('nav.teams')}
                    </Link>
                  </li>
                  <li>
                    <Link to="/products" className={navLinkClass} activeProps={activeNavProps}>
                      {t('nav.products')}
                    </Link>
                  </li>
                  {canSomewhere(user, 'finding.view') && (
                    <li>
                      <Link to="/findings" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.findings')}
                      </Link>
                    </li>
                  )}
                  {canSomewhere(user, 'finding.view') && (
                    <li>
                      <Link to="/components" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.components')}
                      </Link>
                    </li>
                  )}
                  {(
                    ['finding.triage', 'finding.triage.approve', 'finding.triage.propose'] as const
                  ).some((p) => canSomewhere(user, p)) && (
                    <li>
                      <Link to="/proposals" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.proposals')}
                      </Link>
                    </li>
                  )}
                  {/* Assessments are seen with finding.view on one of their products. */}
                  {canSomewhere(user, 'finding.view') && (
                    <li>
                      <Link to="/assessments" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.assessments')}
                      </Link>
                    </li>
                  )}
                  {canSomewhere(user, 'scan.view') && (
                    <li>
                      <Link to="/scans" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.scans')}
                      </Link>
                    </li>
                  )}
                  {canSomewhere(user, 'user.view') && (
                    <li>
                      <Link to="/users" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.users')}
                      </Link>
                    </li>
                  )}
                  {canSomewhere(user, 'service_account.manage') && (
                    <li>
                      <Link
                        to="/service-accounts"
                        className={navLinkClass}
                        activeProps={activeNavProps}
                      >
                        {t('nav.serviceAccounts')}
                      </Link>
                    </li>
                  )}
                  {/* The instance policies and the audit log are instance-wide: only a global grant opens them. */}
                  {can(user, 'triage_policy.manage') && (
                    <li>
                      <Link
                        to="/triage-policy"
                        className={navLinkClass}
                        activeProps={activeNavProps}
                      >
                        {t('nav.triagePolicy')}
                      </Link>
                    </li>
                  )}
                  {can(user, 'sla_policy.manage') && (
                    <li>
                      <Link to="/sla-policy" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.slaPolicy')}
                      </Link>
                    </li>
                  )}
                  {/* Everybody who views findings reads the risk policy. */}
                  {(can(user, 'risk_policy.manage') || canSomewhere(user, 'finding.view')) && (
                    <li>
                      <Link to="/risk-policy" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.riskPolicy')}
                      </Link>
                    </li>
                  )}
                  {/* Everybody who views findings reads the license policy. */}
                  {(can(user, 'risk_policy.manage') || canSomewhere(user, 'finding.view')) && (
                    <li>
                      <Link
                        to="/license-policy"
                        className={navLinkClass}
                        activeProps={activeNavProps}
                      >
                        {t('nav.licensePolicy')}
                      </Link>
                    </li>
                  )}
                  {/* Everybody who views findings sees how fresh the intelligence is. */}
                  {(can(user, 'settings.manage') || canSomewhere(user, 'finding.view')) && (
                    <li>
                      <Link
                        to="/vulnerability-intelligence"
                        className={navLinkClass}
                        activeProps={activeNavProps}
                      >
                        {t('nav.intel')}
                      </Link>
                    </li>
                  )}
                  {can(user, 'tag.manage') && (
                    <li>
                      <Link to="/tags" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.tags')}
                      </Link>
                    </li>
                  )}
                  {can(user, 'audit.view') && (
                    <li>
                      <Link to="/audit" className={navLinkClass} activeProps={activeNavProps}>
                        {t('nav.audit')}
                      </Link>
                    </li>
                  )}
                  {can(user, 'integration.manage') && (
                    <li>
                      <Link
                        to="/jira-connections"
                        className={navLinkClass}
                        activeProps={activeNavProps}
                      >
                        {t('nav.jira')}
                      </Link>
                    </li>
                  )}
                  {can(user, 'user.manage') && (
                    <li>
                      <Link
                        to="/email-deliveries"
                        className={navLinkClass}
                        activeProps={activeNavProps}
                      >
                        {t('nav.emailDeliveries')}
                      </Link>
                    </li>
                  )}
                </ul>
              </nav>
            )}
          </div>
          <div className="flex items-center gap-4">
            {user && !user.restriction && <NotificationBell />}
            <UserMenu />
            <LanguageSwitcher />
          </div>
        </div>
      </header>

      <main id={mainId} tabIndex={-1} className="mx-auto w-full max-w-7xl flex-1 px-4 py-8">
        <Outlet />
      </main>
      {user && <ShortcutHelp />}

      <footer className="border-t border-slate-200 text-sm text-slate-500 dark:border-slate-800 dark:text-slate-400">
        <div className="mx-auto max-w-7xl px-4 py-3">
          {user && version.data
            ? t('footer.version', { version: version.data.version })
            : t('app.name')}
        </div>
      </footer>
    </div>
  );
}
