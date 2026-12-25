import { useTranslation } from 'react-i18next';

import { ApiError } from '@/api/client';
import { ErrorAlert } from '@/components/feedback';

/** Explains why an object page could not be loaded. */
export function LoadFailed({ error }: { error: unknown }) {
  const { t } = useTranslation();
  return (
    <ErrorAlert>
      {error instanceof ApiError && error.status === 404
        ? t('common.notFound')
        : t('common.loadError')}
    </ErrorAlert>
  );
}
