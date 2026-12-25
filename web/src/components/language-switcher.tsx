import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import { useSession } from '@/features/auth/session';
import { useSetPreferences } from '@/features/notifications/api';
import { isLanguage, languageNames, supportedLanguages } from '@/i18n/resources';

export function LanguageSwitcher() {
  const { t, i18n } = useTranslation();
  const id = useId();
  const current = i18n.resolvedLanguage ?? i18n.language;
  const { data: user } = useSession();
  const setPreferences = useSetPreferences();

  return (
    <div className="flex items-center gap-2 text-sm">
      <label htmlFor={id} className="sr-only">
        {t('language.label')}
      </label>
      <select
        id={id}
        value={current}
        onChange={(event) => {
          const next = event.target.value;
          if (isLanguage(next)) {
            void i18n.changeLanguage(next);
            // The chosen language is also the language of e-mails; the
            // account page can change it separately. A failure changes nothing here.
            if (user && !user.restriction) {
              setPreferences.mutate({ locale: next });
            }
          }
        }}
        className="rounded-md border border-slate-300 bg-white px-2 py-1 dark:border-slate-700 dark:bg-slate-900"
      >
        {supportedLanguages.map((language) => (
          <option key={language} value={language} lang={language}>
            {languageNames[language]}
          </option>
        ))}
      </select>
    </div>
  );
}
