import deCommon from '@/locales/de/common.json';
import enCommon from '@/locales/en/common.json';

export const defaultNS = 'common';
export const fallbackLanguage = 'en';

/**
 * Translations are bundled rather than fetched: the UI is small, works offline
 * behind restrictive proxies and needs no extra connect-src in the CSP.
 * English is the source language; every other locale must have the same keys
 * (enforced by resources.test.ts).
 */
export const resources = {
  en: { common: enCommon },
  de: { common: deCommon },
} as const;

export type Language = keyof typeof resources;

export const supportedLanguages = Object.keys(resources) as Language[];

/** Language names in their own language, as shown in the language switcher. */
export const languageNames: Record<Language, string> = {
  en: 'English',
  de: 'Deutsch',
};

export function isLanguage(value: string): value is Language {
  return Object.hasOwn(resources, value);
}
