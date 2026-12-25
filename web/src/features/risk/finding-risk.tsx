import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { linkClass, sectionClass } from '@/components/styles';
import type { FindingDetail } from '@/features/findings/api';
import { Row } from '@/features/findings/format';
import { RiskBadge } from '@/features/risk/badges';

/** A number with up to two decimals in the UI language. */
function useDecimal() {
  const { i18n } = useTranslation();
  const format = new Intl.NumberFormat(i18n.language, { maximumFractionDigits: 2 });
  return (n: number) => format.format(n);
}

/**
 * Why the finding has its risk score: the points of the severity and of
 * KEV or EPSS, the multipliers of the asset's context and the tag modifiers, as the
 * risk policy in force weighs them.
 */
export function FindingRiskPanel({ finding }: { finding: FindingDetail }) {
  const { t } = useTranslation();
  const num = useDecimal();
  const b = finding.risk_breakdown;
  if (!b) {
    return null;
  }
  const threat =
    b.threat_source === 'kev'
      ? t('risk.breakdown.threatKEV', { points: num(b.threat) })
      : b.threat_source === 'epss'
        ? t('risk.breakdown.threatEPSS', { points: num(b.threat), band: b.epss_band ?? '' })
        : t('risk.breakdown.threatNone');
  return (
    <section aria-labelledby="finding-risk" className={sectionClass}>
      <h2 id="finding-risk" className="flex items-center gap-2 text-lg font-medium">
        {t('risk.breakdown.title', { score: b.score })}
        <RiskBadge risk={finding.risk} />
      </h2>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
        <Row label={t('risk.breakdown.base')}>
          {t('risk.breakdown.baseValue', {
            points: b.base,
            severity: t(`findings.severity.${b.severity}`),
          })}
        </Row>
        <Row label={t('risk.breakdown.threat')}>{threat}</Row>
        <Row label={t('risk.breakdown.criticality')}>
          {t('risk.breakdown.multiplier', {
            value: t(`catalog.criticality.${b.criticality}`, { defaultValue: b.criticality }),
            factor: num(b.criticality_multiplier),
          })}
        </Row>
        <Row label={t('risk.breakdown.exposure')}>
          {t('risk.breakdown.multiplier', {
            value: t(`catalog.exposure.${b.exposure}`, { defaultValue: b.exposure }),
            factor: num(b.exposure_multiplier),
          })}
        </Row>
        <Row label={t('risk.breakdown.environment')}>
          {t('risk.breakdown.multiplier', {
            value: t(`catalog.environment.${b.environment}`, { defaultValue: b.environment }),
            factor: num(b.environment_multiplier),
          })}
        </Row>
        <Row label={t('risk.breakdown.tags')}>
          {b.tags.length === 0
            ? t('risk.breakdown.noTags')
            : b.tags
                .map((tag) =>
                  t('risk.breakdown.tag', {
                    tag: tag.tag,
                    modifier: (tag.modifier > 0 ? '+' : '') + String(tag.modifier),
                  }),
                )
                .join(', ')}
          {b.tags.length > 0 &&
            ` (${t('risk.breakdown.tagTotal', { total: (b.tag_total > 0 ? '+' : '') + String(b.tag_total) })})`}
        </Row>
      </dl>
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {t('risk.breakdown.formula', { version: b.formula_version })}{' '}
        <Link to="/risk-policy" className={linkClass}>
          {t('risk.policy.title')}
        </Link>
      </p>
      {b.pending && (
        <p className="text-sm text-amber-800 dark:text-amber-300">
          {t('risk.breakdown.pending', { stored: finding.risk?.score ?? '–' })}
        </p>
      )}
    </section>
  );
}
