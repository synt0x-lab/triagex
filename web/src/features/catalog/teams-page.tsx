import { useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { PageHeader } from '@/components/page-header';
import { primaryButtonClass, sectionClass } from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { TeamForm } from '@/features/catalog/forms';
import { TeamList } from '@/features/catalog/lists';

export function TeamsPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { can } = usePermissions();
  const [creating, setCreating] = useState(false);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('catalog.teams.title')}
        actions={
          can('team.create') &&
          !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('catalog.teams.new')}
            </button>
          )
        }
      >
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('catalog.teams.intro')}</p>
      </PageHeader>

      {creating && (
        <section aria-labelledby="new-team" className={sectionClass}>
          <h2 id="new-team" className="text-lg font-medium">
            {t('catalog.teams.new')}
          </h2>
          <TeamForm
            onDone={(team) =>
              void navigate({ to: '/teams/$teamId', params: { teamId: String(team.id) } })
            }
            onCancel={() => {
              setCreating(false);
            }}
          />
        </section>
      )}

      <TeamList />
    </div>
  );
}
