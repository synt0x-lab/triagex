import { usePermissions } from '@/features/auth/permissions';

/** The bulk actions the user may try somewhere; the server checks each finding. */
export function useBulkPermissions() {
  const { canSomewhere } = usePermissions();
  return {
    decide: canSomewhere('finding.triage') || canSomewhere('finding.triage.propose'),
    assign: canSomewhere('finding.assign'),
    comment: canSomewhere('finding.comment'),
    ticket: canSomewhere('finding.ticket'),
  };
}
