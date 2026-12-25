import i18n from 'i18next';
import LanguageDetector from 'i18next-browser-languagedetector';
import { initReactI18next } from 'react-i18next';

import { defaultNS, fallbackLanguage, resources, supportedLanguages } from './resources';

export const languageStorageKey = 'triagex.language';

i18n.on('languageChanged', (language) => {
  document.documentElement.lang = language;
});

await i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    resources,
    defaultNS,
    ns: [defaultNS],
    fallbackLng: fallbackLanguage,
    supportedLngs: supportedLanguages,
    // Map regional variants such as de-AT to the base language.
    load: 'languageOnly',
    nonExplicitSupportedLngs: true,
    detection: {
      order: ['localStorage', 'navigator'],
      lookupLocalStorage: languageStorageKey,
      caches: ['localStorage'],
    },
    // React already escapes rendered strings.
    interpolation: { escapeValue: false },
  });

export default i18n;
