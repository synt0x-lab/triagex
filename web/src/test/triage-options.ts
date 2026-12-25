import type { TriageOptions, TriageOutcome } from '@/features/findings/api';

/**
 * Triage options with the same outcome for every change; overrides replace single
 * decisions or severities.
 */
export function triageOptions(
  outcome: TriageOutcome,
  overrides: {
    decisions?: Partial<TriageOptions['decisions']>;
    severity?: Partial<TriageOptions['severity']>;
    remove_override?: TriageOutcome;
    max_risk_acceptance_days?: number;
  } = {},
): TriageOptions {
  return {
    decisions: {
      confirmed: outcome,
      false_positive: outcome,
      risk_accepted: outcome,
      not_applicable: outcome,
      duplicate: outcome,
      ...overrides.decisions,
    },
    severity: {
      critical: outcome,
      high: outcome,
      medium: outcome,
      low: outcome,
      info: outcome,
      unknown: outcome,
      ...overrides.severity,
    },
    remove_override: overrides.remove_override ?? outcome,
    ...(overrides.max_risk_acceptance_days === undefined
      ? {}
      : { max_risk_acceptance_days: overrides.max_risk_acceptance_days }),
  };
}
