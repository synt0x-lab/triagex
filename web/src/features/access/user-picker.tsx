import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { inputClass } from '@/components/styles';
import { type User, userSearchQuery } from '@/features/access/api';
import { useDebouncedValue } from '@/lib/use-debounced-value';

const noUsers: readonly User[] = [];

interface UserPickerProps {
  /** The picked user's ID; 0 when none is picked. */
  value: number;
  /** Called with the picked user's ID (0: none) and the user. */
  onChange: (userId: number, user: User | undefined) => void;
}

/**
 * Picks an active user: a search box (username, name or e-mail) and a list of up
 * to 20 matches. Requires user.view; the search results are empty without it.
 */
export function UserPicker({ value, onChange }: UserPickerProps) {
  const { t } = useTranslation();
  const id = useId();
  const [q, setQ] = useState('');
  const search = useDebouncedValue(q.trim());
  const users = useQuery({ ...userSearchQuery(search), placeholderData: keepPreviousData });
  // The search leaves out disabled users (include_disabled is not set).
  const matches = users.data ?? noUsers;

  // Keep the selection consistent with what is shown: pick the first match, or
  // nothing when the picked user is no longer listed.
  useEffect(() => {
    if (users.isPlaceholderData) {
      return;
    }
    if (!matches.some((u) => u.id === value)) {
      onChange(matches[0]?.id ?? 0, matches[0]);
    }
  }, [matches, value, onChange, users.isPlaceholderData]);

  return (
    <div className="space-y-1">
      <label htmlFor={`${id}-q`} className="block text-sm font-medium">
        {t('access.fields.user')}
      </label>
      <input
        id={`${id}-q`}
        type="search"
        value={q}
        maxLength={128}
        placeholder={t('access.users.searchPlaceholder')}
        onChange={(event) => {
          setQ(event.target.value);
        }}
        className={inputClass}
      />
      {matches.length > 0 ? (
        <select
          aria-label={t('access.fields.user')}
          value={String(value)}
          onChange={(event) => {
            const picked = matches.find((u) => u.id === Number(event.target.value));
            onChange(picked?.id ?? 0, picked);
          }}
          className={inputClass}
        >
          {matches.map((u) => (
            <option key={u.id} value={String(u.id)}>
              {u.display_name} ({u.username})
            </option>
          ))}
        </select>
      ) : (
        !users.isPending && (
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('access.users.noMatch')}</p>
        )
      )}
    </div>
  );
}
