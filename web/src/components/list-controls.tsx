import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import { inputClass, secondaryButtonClass } from '@/components/styles';

export interface ListFilterValue {
  q: string;
  includeArchived: boolean;
}

interface ListControlsProps {
  value: ListFilterValue;
  onChange: (value: ListFilterValue) => void;
}

/** Search box and "show archived" switch above a list. */
export function ListControls({ value, onChange }: ListControlsProps) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="flex flex-wrap items-center gap-4">
      <label htmlFor={`${id}-q`} className="sr-only">
        {t('common.search')}
      </label>
      <input
        id={`${id}-q`}
        type="search"
        value={value.q}
        maxLength={128}
        placeholder={t('common.search')}
        onChange={(event) => {
          onChange({ ...value, q: event.target.value });
        }}
        className={`${inputClass} max-w-xs`}
      />
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={value.includeArchived}
          onChange={(event) => {
            onChange({ ...value, includeArchived: event.target.checked });
          }}
        />
        {t('common.includeArchived')}
      </label>
    </div>
  );
}

interface LoadMoreProps {
  hasNextPage: boolean;
  isFetching: boolean;
  onLoadMore: () => void;
}

export function LoadMore({ hasNextPage, isFetching, onLoadMore }: LoadMoreProps) {
  const { t } = useTranslation();
  if (!hasNextPage) {
    return null;
  }
  return (
    <button
      type="button"
      disabled={isFetching}
      onClick={onLoadMore}
      className={secondaryButtonClass}
    >
      {isFetching ? t('common.loading') : t('common.loadMore')}
    </button>
  );
}
