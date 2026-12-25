import { useTranslation } from 'react-i18next';

import { epssPercent } from '@/features/intel/api';

/** The finding's CVE is in the CISA Known Exploited Vulnerabilities catalog. */
export function KEVBadge() {
  const { t } = useTranslation();
  return (
    <abbr
      title={t('intel.kevTitle')}
      className="inline-block rounded bg-red-700 px-2 py-0.5 text-xs font-semibold whitespace-nowrap text-white no-underline dark:bg-red-600"
    >
      {t('intel.kevBadge')}
    </abbr>
  );
}

/** The EPSS score of the finding's CVE; highlighted from 10%. */
export function EPSSBadge({ score, percentile }: { score: string; percentile: string }) {
  const { t, i18n } = useTranslation();
  const high = Number(score) >= 0.1;
  return (
    <span
      title={t('intel.epssTitle', {
        score: epssPercent(score, i18n.language),
        percentile: epssPercent(percentile, i18n.language),
      })}
      className={`inline-block rounded px-2 py-0.5 text-xs font-medium whitespace-nowrap ${
        high
          ? 'bg-orange-100 text-orange-900 dark:bg-orange-950 dark:text-orange-200'
          : 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
      }`}
    >
      {t('intel.epssBadge', { score: epssPercent(score, i18n.language) })}
    </span>
  );
}
