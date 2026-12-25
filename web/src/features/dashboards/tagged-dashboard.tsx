import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { TagFilter } from '@/features/catalog/tags';
import { Dashboard } from '@/features/dashboards/dashboard';
import { Trends } from '@/features/dashboards/trends';

/**
 * The dashboard and trends of the caller's whole view or of a team, narrowed by a
 * product tag on request (dashboards filter by product tags only).
 */
export function TaggedDashboard({
  teamId,
  idPrefix,
}: {
  teamId?: number | undefined;
  idPrefix: string;
}) {
  const { t } = useTranslation();
  const [tag, setTag] = useState<string | undefined>();
  const scope =
    teamId === undefined
      ? { kind: 'global' as const, tag }
      : { kind: 'team' as const, teamId, tag };
  return (
    <div className="space-y-4">
      <div className="max-w-xs">
        <TagFilter
          value={tag}
          onChange={setTag}
          label={t('dashboard.tagFilter')}
          allLabel={t('dashboard.allProducts')}
          compact
        />
      </div>
      <Dashboard scope={scope} idPrefix={idPrefix} />
      <Trends scope={scope} idPrefix={idPrefix} />
    </div>
  );
}
