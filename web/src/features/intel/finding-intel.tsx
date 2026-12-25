import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { linkClass, sectionClass } from '@/components/styles';
import type { FindingDetail } from '@/features/findings/api';
import { Row } from '@/features/findings/format';
import { epssPercent, intelStatusQuery } from '@/features/intel/api';

/** A calendar day of the KEV catalog (YYYY-MM-DD) in the UI language. */
function useDay() {
  const { i18n } = useTranslation();
  const format = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeZone: 'UTC' });
  return (day: string) => format.format(new Date(`${day}T00:00:00Z`));
}

/**
 * What CISA and FIRST say about the finding's CVE: the KEV entry, the
 * EPSS score and how fresh the data is. Nothing without either.
 */
export function FindingIntelPanel({ finding }: { finding: FindingDetail }) {
  const { t, i18n } = useTranslation();
  const day = useDay();
  const status = useQuery({
    ...intelStatusQuery,
    enabled: finding.kev || finding.epss !== undefined,
  });
  const k = finding.kev_entry;
  const e = finding.epss;
  if (!k && !e) {
    return null;
  }
  const stale =
    (k !== undefined && status.data?.kev.stale === true) ||
    (e !== undefined && status.data?.epss.stale === true);
  return (
    <section aria-labelledby="finding-intel" className={sectionClass}>
      <h2 id="finding-intel" className="text-lg font-medium">
        {t('intel.finding.title')}
      </h2>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
        {k && (
          <>
            <Row label={t('intel.finding.kev')}>
              <span className="font-medium">{k.name}</span>{' '}
              <span className="text-slate-500 dark:text-slate-400">
                ({k.vendor} {k.product})
              </span>
            </Row>
            <Row label={t('intel.finding.dateAdded')}>{day(k.date_added)}</Row>
            {k.due_date && (
              <Row label={t('intel.finding.cisaDue')}>
                {day(k.due_date)}{' '}
                <span className="text-slate-500 dark:text-slate-400">
                  {t('intel.finding.cisaDueHint')}
                </span>
              </Row>
            )}
            <Row label={t('intel.finding.ransomware')}>
              {k.ransomware
                ? t('intel.finding.ransomwareKnown')
                : t('intel.finding.ransomwareUnknown')}
            </Row>
            <Row label={t('intel.finding.requiredAction')}>{k.required_action}</Row>
          </>
        )}
        {e && (
          <Row label={t('intel.finding.epss')}>
            {t('intel.finding.epssValue', {
              score: epssPercent(e.score, i18n.language),
              percentile: epssPercent(e.percentile, i18n.language),
            })}
          </Row>
        )}
      </dl>
      {stale && (
        <p className="text-sm text-amber-800 dark:text-amber-300">
          {t('intel.finding.stale')}{' '}
          <Link to="/vulnerability-intelligence" className={linkClass}>
            {t('intel.title')}
          </Link>
        </p>
      )}
    </section>
  );
}
