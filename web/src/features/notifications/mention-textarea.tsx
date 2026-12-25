import { useQuery } from '@tanstack/react-query';
import { type KeyboardEvent, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { useDebouncedValue } from '@/lib/use-debounced-value';
import { mentionableUsersQuery } from '@/features/notifications/api';
import { mentionAt } from '@/features/notifications/mentions';

interface MentionTextareaProps {
  id: string;
  findingId: number;
  value: string;
  onChange: (value: string) => void;
  maxLength: number;
  className: string;
}

/**
 * A comment text area that suggests people who can see the finding after "@";
 * the server notifies the people a new comment names.
 */
export function MentionTextarea({
  id,
  findingId,
  value,
  onChange,
  maxLength,
  className,
}: MentionTextareaProps) {
  const { t } = useTranslation();
  const listId = useId();
  const ref = useRef<HTMLTextAreaElement>(null);
  const [mention, setMention] = useState<{ start: number; query: string } | null>(null);
  const [active, setActive] = useState(0);
  const query = useDebouncedValue(mention?.query ?? '', 150);
  const people = useQuery({
    ...mentionableUsersQuery(findingId, query),
    enabled: mention !== null,
  });
  const options = mention ? (people.data ?? []) : [];
  const open = options.length > 0;

  const track = (text: string, caret: number) => {
    setMention(mentionAt(text, caret));
    setActive(0);
  };

  const pick = (username: string) => {
    const area = ref.current;
    if (!mention || !area) return;
    const caret = area.selectionStart;
    const next = `${value.slice(0, mention.start)}@${username} ${value.slice(caret)}`;
    if (next.length > maxLength) return;
    onChange(next);
    setMention(null);
    const position = mention.start + username.length + 2;
    requestAnimationFrame(() => {
      area.focus();
      area.setSelectionRange(position, position);
    });
  };

  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (!open) return;
    switch (event.key) {
      case 'ArrowDown':
        event.preventDefault();
        setActive((a) => (a + 1) % options.length);
        break;
      case 'ArrowUp':
        event.preventDefault();
        setActive((a) => (a - 1 + options.length) % options.length);
        break;
      case 'Enter':
      case 'Tab': {
        const option = options[active];
        if (option) {
          event.preventDefault();
          pick(option.username);
        }
        break;
      }
      case 'Escape':
        event.preventDefault();
        setMention(null);
        break;
    }
  };

  return (
    <div className="relative">
      <textarea
        ref={ref}
        id={id}
        value={value}
        rows={3}
        required
        maxLength={maxLength}
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={open}
        aria-controls={listId}
        aria-activedescendant={open ? `${listId}-${String(active)}` : undefined}
        aria-describedby={`${listId}-hint`}
        onChange={(event) => {
          onChange(event.target.value);
          track(event.target.value, event.target.selectionStart);
        }}
        onKeyDown={onKeyDown}
        onClick={(event) => {
          track(event.currentTarget.value, event.currentTarget.selectionStart);
        }}
        onBlur={() => {
          // Leave time for a click on a suggestion.
          setTimeout(() => {
            setMention(null);
          }, 150);
        }}
        className={className}
      />
      <p id={`${listId}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
        {t('notifications.mentionHint')}
      </p>
      <ul
        id={listId}
        role="listbox"
        aria-label={t('notifications.mentionSuggestions')}
        hidden={!open}
        className="absolute z-10 mt-1 max-h-60 w-72 overflow-auto rounded-md border border-slate-200 bg-white py-1 text-sm shadow-lg dark:border-slate-700 dark:bg-slate-900"
      >
        {options.map((person, i) => (
          <li
            key={person.id}
            id={`${listId}-${String(i)}`}
            role="option"
            aria-selected={i === active}
            onMouseDown={(event) => {
              event.preventDefault();
              pick(person.username);
            }}
            className={
              i === active
                ? 'cursor-pointer bg-brand-50 px-3 py-1 dark:bg-slate-800'
                : 'cursor-pointer px-3 py-1'
            }
          >
            <span className="font-mono">@{person.username}</span>{' '}
            <span className="text-slate-500 dark:text-slate-400">{person.display_name}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
