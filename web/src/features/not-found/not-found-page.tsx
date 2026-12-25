import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

export function NotFoundPage() {
  const { t } = useTranslation();

  return (
    <div className="space-y-3">
      <h1 className="text-2xl font-semibold tracking-tight">{t('notFound.title')}</h1>
      <p className="text-slate-600 dark:text-slate-400">{t('notFound.description')}</p>
      <Link to="/" className="text-brand-600 underline hover:text-brand-700 dark:text-brand-500">
        {t('notFound.backHome')}
      </Link>
    </div>
  );
}
