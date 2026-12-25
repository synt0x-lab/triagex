import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';
import { Dialog } from '@/components/dialog';
import { ErrorAlert } from '@/components/feedback';
import {
  dangerButtonClass,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { teamOptionsQuery } from '@/features/catalog/api';
import {
  type NewSavedFilter,
  type SavedFilter,
  savedFiltersQuery,
  useCreateSavedFilter,
  useDeleteSavedFilter,
  useUpdateSavedFilter,
} from '@/features/findings/api';
import { type FindingsSearch, queryToSearch, searchToQuery } from '@/features/findings/search';

/** Server limits of saved filters. */
const maxName = 100;

/** The value of a scope choice: "personal", "instance" or "team:<id>". */
type ScopeValue = string;

function scopeBody(value: ScopeValue): Pick<NewSavedFilter, 'scope' | 'team_id'> {
  if (value.startsWith('team:')) return { scope: 'team', team_id: Number(value.slice(5)) };
  return { scope: value === 'instance' ? 'instance' : 'personal' };
}

/**
 * The scopes the user may save a filter to: their own filters, the teams
 * with saved_filter.publish and, with a global grant, the instance. The server
 * checks every request regardless.
 */
function usePublishTargets() {
  const { t } = useTranslation();
  const { can, canOnSomeTeam } = usePermissions();
  const teams = useQuery({
    ...teamOptionsQuery,
    enabled: canOnSomeTeam('saved_filter.publish'),
  });
  const options: { value: ScopeValue; label: string }[] = [
    { value: 'personal', label: t('savedFilters.scope.personal') },
  ];
  for (const team of teams.data ?? []) {
    if (can('saved_filter.publish', { teamId: team.id })) {
      options.push({
        value: `team:${String(team.id)}`,
        label: t('savedFilters.scope.team', { team: team.name }),
      });
    }
  }
  if (can('saved_filter.publish')) {
    options.push({ value: 'instance', label: t('savedFilters.scope.instance') });
  }
  return options;
}

/** The group a filter is listed in: mine, the team's name, or everyone. */
function useScopeLabel() {
  const { t } = useTranslation();
  return (f: SavedFilter) => {
    switch (f.scope) {
      case 'personal':
        return t('savedFilters.scope.personal');
      case 'team':
        return t('savedFilters.scope.team', { team: f.team_name ?? '' });
      case 'instance':
        return t('savedFilters.scope.instance');
    }
  };
}

const labelClass = 'block text-xs font-medium text-slate-600 dark:text-slate-400';

function useSavedFilterError() {
  const { t } = useTranslation();
  return (error: unknown): string => {
    if (error instanceof ApiError) {
      const reason = problemDetailValue(error, 'reason');
      if (error.status === 409 && reason === 'name_taken')
        return t('savedFilters.errors.nameTaken');
      if (error.status === 409 && reason === 'too_many_filters') {
        return t('savedFilters.errors.tooMany');
      }
      if (error.status === 422) return t('savedFilters.errors.invalid');
      if (error.status === 403) return t('savedFilters.errors.forbidden');
      if (error.status === 404) return t('savedFilters.errors.notFound');
    }
    return t('savedFilters.errors.generic');
  };
}

function SaveForm({ search, onDone }: { search: FindingsSearch; onDone: () => void }) {
  const { t } = useTranslation();
  const id = useId();
  const scopeId = useId();
  const create = useCreateSavedFilter();
  const message = useSavedFilterError();
  const targets = usePublishTargets();
  const [name, setName] = useState('');
  const [scope, setScope] = useState<ScopeValue>('personal');
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        create.mutate(
          { name: name.trim(), query: searchToQuery(search), ...scopeBody(scope) },
          { onSuccess: onDone },
        );
      }}
      className="space-y-4"
    >
      <div className="space-y-1">
        <label htmlFor={id} className="block text-sm font-medium">
          {t('savedFilters.name')}
        </label>
        <input
          id={id}
          value={name}
          required
          maxLength={maxName}
          onChange={(event) => {
            setName(event.target.value);
          }}
          className={inputClass}
        />
      </div>
      {targets.length > 1 && (
        <div className="space-y-1">
          <label htmlFor={scopeId} className="block text-sm font-medium">
            {t('savedFilters.scope.label')}
          </label>
          <select
            id={scopeId}
            value={scope}
            onChange={(event) => {
              setScope(event.target.value);
            }}
            className={inputClass}
          >
            {targets.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
          {scope !== 'personal' && (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t('savedFilters.scope.sharedHint')}
            </p>
          )}
        </div>
      )}
      {create.isError && <ErrorAlert>{message(create.error)}</ErrorAlert>}
      <div className="flex flex-wrap gap-2">
        <button
          type="submit"
          disabled={create.isPending || name.trim() === ''}
          className={primaryButtonClass}
        >
          {t('common.save')}
        </button>
        <button type="button" onClick={onDone} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/** Who created and last changed a shared filter. */
function SharedBy({ filter }: { filter: SavedFilter }) {
  const { t } = useTranslation();
  const scopeLabel = useScopeLabel();
  const by = filter.updated_by ?? filter.created_by;
  return (
    <p className="text-xs text-slate-500 dark:text-slate-400">
      {scopeLabel(filter)}
      {by && (
        <>
          {' · '}
          {t(filter.updated_by ? 'savedFilters.changedBy' : 'savedFilters.createdBy', {
            name: by.display_name || by.username,
          })}
        </>
      )}
    </p>
  );
}

/** Copies a shared filter into the user's own filters, under the same name. */
function CopyButton({ filter }: { filter: SavedFilter }) {
  const { t } = useTranslation();
  const create = useCreateSavedFilter();
  const message = useSavedFilterError();
  return (
    <>
      <button
        type="button"
        disabled={create.isPending || create.isSuccess}
        onClick={() => {
          create.mutate({ name: filter.name, query: filter.query, scope: 'personal' });
        }}
        className={secondaryButtonClass}
      >
        {create.isSuccess ? t('savedFilters.copied') : t('savedFilters.copy')}
      </button>
      {create.isError && <ErrorAlert>{message(create.error)}</ErrorAlert>}
    </>
  );
}

function ManageRow({ filter, search }: { filter: SavedFilter; search: FindingsSearch }) {
  const { t } = useTranslation();
  const id = useId();
  const update = useUpdateSavedFilter();
  const remove = useDeleteSavedFilter();
  const message = useSavedFilterError();
  const [name, setName] = useState(filter.name);
  const [confirming, setConfirming] = useState(false);
  const current = searchToQuery(search);
  const error = update.error ?? remove.error;
  const pending = update.isPending || remove.isPending;
  const shared = filter.scope !== 'personal';
  const save = (query: string) => {
    update.mutate({ id: filter.id, name: name.trim(), query });
  };
  return (
    <li className="space-y-2 border-t border-slate-100 pt-3 first:border-t-0 first:pt-0 dark:border-slate-900">
      {filter.editable ? (
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-48 flex-1 space-y-1">
            <label htmlFor={id} className={labelClass}>
              {t('savedFilters.name')}
            </label>
            <input
              id={id}
              value={name}
              maxLength={maxName}
              onChange={(event) => {
                setName(event.target.value);
              }}
              className={`${inputClass} py-1.5`}
            />
          </div>
          <button
            type="button"
            disabled={pending || name.trim() === '' || name.trim() === filter.name}
            onClick={() => {
              save(filter.query);
            }}
            className={secondaryButtonClass}
          >
            {t('savedFilters.rename')}
          </button>
          <button
            type="button"
            disabled={pending || current === filter.query}
            onClick={() => {
              save(current);
            }}
            className={secondaryButtonClass}
          >
            {t('savedFilters.replace')}
          </button>
          {confirming ? (
            <button
              type="button"
              disabled={pending}
              onClick={() => {
                remove.mutate(filter.id);
              }}
              className={dangerButtonClass}
            >
              {t('common.confirmDeleteYes')}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                setConfirming(true);
              }}
              className={secondaryButtonClass}
            >
              {t('common.delete')}
            </button>
          )}
          {shared && <CopyButton filter={filter} />}
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <span className="min-w-48 flex-1 text-sm font-medium">{filter.name}</span>
          <CopyButton filter={filter} />
        </div>
      )}
      {shared && <SharedBy filter={filter} />}
      <p className="font-mono text-xs break-all text-slate-500 dark:text-slate-400">
        {filter.query || t('savedFilters.everything')}
      </p>
      {error && <ErrorAlert>{message(error)}</ErrorAlert>}
    </li>
  );
}

/** Groups the filters by scope (and team), keeping the server's order. */
function groupFilters(list: SavedFilter[], label: (f: SavedFilter) => string) {
  const groups: { key: string; label: string; items: SavedFilter[] }[] = [];
  for (const f of list) {
    const key = f.scope === 'team' ? `team:${String(f.team_id)}` : f.scope;
    const last = groups.at(-1);
    if (last?.key === key) last.items.push(f);
    else groups.push({ key, label: label(f), items: [f] });
  }
  return groups;
}

/**
 * The saved filters of the findings page: apply one, save the
 * current filter (personal or shared), rename, replace with the current filter,
 * delete, or copy a shared filter into the user's own. With a global role, the
 * filters of the team in the current filter are listed too.
 */
export function SavedFilterMenu({
  search,
  onApply,
}: {
  search: FindingsSearch;
  onApply: (search: FindingsSearch) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const { can } = usePermissions();
  const scopeLabel = useScopeLabel();
  // Team-scoped people get their teams' filters anyway; global roles ask for one.
  const teamId = can('finding.view') ? search.team : undefined;
  const filters = useQuery(savedFiltersQuery(teamId));
  const [dialog, setDialog] = useState<'save' | 'manage' | null>(null);
  const close = () => {
    setDialog(null);
  };
  const list = filters.data ?? [];
  const current = searchToQuery(search);
  const active = list.find((f) => f.query === current);

  return (
    <div className="flex items-end gap-2">
      <div className="space-y-1">
        <label htmlFor={id} className={labelClass}>
          {t('savedFilters.label')}
        </label>
        <select
          id={id}
          value={active ? String(active.id) : ''}
          disabled={list.length === 0}
          onChange={(event) => {
            const f = list.find((x) => String(x.id) === event.target.value);
            if (f) onApply(queryToSearch(f.query));
          }}
          className={`${inputClass} py-1.5`}
        >
          <option value="">
            {filters.isError
              ? t('common.loadError')
              : list.length === 0
                ? t('savedFilters.none')
                : t('savedFilters.choose')}
          </option>
          {groupFilters(list, scopeLabel).map((g) => (
            <optgroup key={g.key} label={g.label}>
              {g.items.map((f) => (
                <option key={f.id} value={String(f.id)}>
                  {f.name}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
      </div>
      <button
        type="button"
        disabled={!!active}
        onClick={() => {
          setDialog('save');
        }}
        className={`${secondaryButtonClass} py-1.5`}
      >
        {t('savedFilters.save')}
      </button>
      {list.length > 0 && (
        <button
          type="button"
          onClick={() => {
            setDialog('manage');
          }}
          className={`${secondaryButtonClass} py-1.5`}
        >
          {t('savedFilters.manage')}
        </button>
      )}
      <Dialog open={dialog === 'save'} title={t('savedFilters.saveTitle')} onClose={close}>
        <SaveForm search={search} onDone={close} />
      </Dialog>
      <Dialog open={dialog === 'manage'} title={t('savedFilters.manageTitle')} onClose={close}>
        <div className="max-h-[60vh] space-y-4 overflow-y-auto">
          {groupFilters(list, scopeLabel).map((g) => (
            <section key={g.key} aria-label={g.label} className="space-y-2">
              <h3 className="text-sm font-semibold">{g.label}</h3>
              <ul className="space-y-3">
                {g.items.map((f) => (
                  <ManageRow key={f.id} filter={f} search={search} />
                ))}
              </ul>
            </section>
          ))}
        </div>
        <button type="button" onClick={close} className={secondaryButtonClass}>
          {t('common.close')}
        </button>
      </Dialog>
    </div>
  );
}
