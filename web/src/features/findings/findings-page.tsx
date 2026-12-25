import { useTranslation } from 'react-i18next';

import { PageHeader } from '@/components/page-header';
import { FindingList } from '@/features/findings/finding-list';
import type { FindingsSearch } from '@/features/findings/search';

interface FindingsPageProps {
  search: FindingsSearch;
  onSearchChange: (search: FindingsSearch) => void;
}

/**
 * Findings of all products in the user's scope (finding.view). The filters live in
 * the URL, so a filtered list can be bookmarked and shared.
 */
export function FindingsPage({ search, onSearchChange }: FindingsPageProps) {
  const { t } = useTranslation();
  return (
    <div className="space-y-6">
      <PageHeader title={t('findings.title')}>
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('findings.intro')}</p>
      </PageHeader>
      <FindingList scope={{ global: true }} search={search} onSearchChange={onSearchChange} />
    </div>
  );
}
