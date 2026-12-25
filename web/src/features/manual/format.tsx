import { useTranslation } from 'react-i18next';

import type { Attachment } from '@/features/attachments/api';

/** Formats a date without time (YYYY-MM-DD) in the user's language. */
export function useDayFormat() {
  const { i18n } = useTranslation();
  const f = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeZone: 'UTC' });
  return (day: string | undefined) =>
    day ? <time dateTime={day}>{f.format(new Date(`${day}T00:00:00Z`))}</time> : '–';
}

/** The files `attachment:<id>` references of a finding's Markdown may name. */
export function attachmentMap(files: readonly Attachment[] | undefined) {
  return new Map(
    (files ?? [])
      .filter((a) => !a.removal)
      .map((a) => [a.id, { previewable: a.previewable === true }]),
  );
}
