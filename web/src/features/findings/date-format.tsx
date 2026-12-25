import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

export type DateFormat = (value: string | undefined) => ReactNode;

/** Formats timestamps as <time> elements in the user's language ("–" for none). */
export function useDateFormat(): DateFormat {
  const { i18n } = useTranslation();
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
  return (value) => (value ? <time dateTime={value}>{date.format(new Date(value))}</time> : '–');
}
