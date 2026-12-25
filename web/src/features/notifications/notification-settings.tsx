import { useQuery } from '@tanstack/react-query';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import { ErrorAlert, Loading, Notice } from '@/components/feedback';
import { inputClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type Delivery,
  type EmailLocale,
  type NotificationPreference,
  preferencesQuery,
  useSetPreferences,
} from '@/features/notifications/api';
import { languageNames } from '@/i18n/resources';

const emailLocales: EmailLocale[] = ['en', 'de'];
const deliveries: Exclude<Delivery, 'auto'>[] = ['immediate', 'digest', 'off'];

/** The caller's notification settings: per kind, and the language of e-mails. */
export function NotificationSettings() {
  const { t } = useTranslation();
  const localeId = useId();
  const prefs = useQuery(preferencesQuery);
  const set = useSetPreferences();

  if (prefs.isPending) return <Loading />;
  if (prefs.isError) return <ErrorAlert>{t('common.loadError')}</ErrorAlert>;
  const p = prefs.data;
  const emailUsable = p.email_enabled && p.has_email;

  const change = (kind: NotificationPreference, next: { delivery?: Delivery; email?: boolean }) => {
    if (kind.kind === 'account_security') return;
    const delivery = next.delivery ?? kind.delivery;
    set.mutate({
      kinds: [
        {
          kind: kind.kind,
          ...(delivery === 'auto' ? {} : { delivery }),
          email: next.email ?? kind.email,
        },
      ],
    });
  };

  /** Back to the default of the kind. */
  const reset = (kind: NotificationPreference) => {
    if (kind.kind === 'account_security') return;
    set.mutate({ kinds: [{ kind: kind.kind }] });
  };

  return (
    <div className="space-y-4">
      {!p.email_enabled ? (
        <Notice>{t('notifications.settings.emailDisabled')}</Notice>
      ) : (
        !p.has_email && <Notice>{t('notifications.settings.noAddress')}</Notice>
      )}
      <div className="max-w-xs space-y-1">
        <label htmlFor={localeId} className="block text-sm font-medium">
          {t('notifications.settings.emailLanguage')}
        </label>
        <select
          id={localeId}
          value={p.locale ?? ''}
          disabled={set.isPending}
          onChange={(event) => {
            set.mutate({ locale: event.target.value as EmailLocale | '' });
          }}
          className={inputClass}
        >
          <option value="">
            {t('notifications.settings.defaultLanguage', {
              language: languageNames[p.default_locale],
            })}
          </option>
          {emailLocales.map((l) => (
            <option key={l} value={l} lang={l}>
              {languageNames[l]}
            </option>
          ))}
        </select>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('notifications.settings.languageHint')}
        </p>
      </div>
      <table className={tableClass}>
        <thead>
          <tr>
            <th className={thClass}>{t('notifications.settings.kind')}</th>
            <th className={thClass}>{t('notifications.settings.delivery')}</th>
            <th className={thClass}>{t('notifications.settings.email')}</th>
          </tr>
        </thead>
        <tbody>
          {p.kinds.map((k) => (
            <tr key={k.kind}>
              <td className={tdClass}>
                <div>{t(`notifications.kinds.${k.kind}`)}</div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  {t(`notifications.kindHints.${k.kind}`)}
                </div>
              </td>
              <td className={tdClass}>
                {k.configurable ? (
                  <select
                    aria-label={t('notifications.settings.deliveryOf', {
                      kind: t(`notifications.kinds.${k.kind}`),
                    })}
                    value={k.delivery}
                    disabled={set.isPending}
                    onChange={(event) => {
                      const value = event.target.value as Delivery;
                      if (value === 'auto') {
                        reset(k);
                      } else {
                        change(k, { delivery: value });
                      }
                    }}
                    className={inputClass}
                  >
                    {k.delivery === 'auto' && (
                      <option value="auto">{t('notifications.delivery.auto')}</option>
                    )}
                    {deliveries.map((d) => (
                      <option key={d} value={d}>
                        {t(`notifications.delivery.${d}`)}
                      </option>
                    ))}
                  </select>
                ) : (
                  <span>{t('notifications.delivery.always')}</span>
                )}
              </td>
              <td className={tdClass}>
                <input
                  type="checkbox"
                  aria-label={t('notifications.settings.emailOf', {
                    kind: t(`notifications.kinds.${k.kind}`),
                  })}
                  checked={k.email && emailUsable}
                  disabled={
                    !k.configurable || !emailUsable || k.delivery === 'off' || set.isPending
                  }
                  onChange={(event) => {
                    change(k, { email: event.target.checked });
                  }}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {set.isError && <ErrorAlert>{t('notifications.settings.saveError')}</ErrorAlert>}
    </div>
  );
}
