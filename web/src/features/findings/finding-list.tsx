import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useEffect, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ApiError, problemDetailValue } from '@/api/client';
import { ErrorAlert, Loading } from '@/components/feedback';
import { LoadMore } from '@/components/list-controls';
import {
  inputClass,
  linkClass,
  secondaryButtonClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import {
  environments,
  exposures,
  productOptionsQuery,
  teamOptionsQuery,
} from '@/features/catalog/api';
import { TagFilter } from '@/features/catalog/tags';
import {
  type Finding,
  findingFormats,
  findingKinds,
  findingSeverities,
  findingSorts,
  findingsQuery,
  epssThresholds,
  defaultSort,
  priorities,
  fixStates,
  jiraFilters,
  slaStatuses,
} from '@/features/findings/api';
import {
  FixBadge,
  SLABadge,
  SeverityBadge,
  StatusBadge,
  TriageBadge,
  UserName,
} from '@/features/findings/badges';
import { type BulkDialog, BulkActions } from '@/features/findings/bulk';
import { epssPercent } from '@/features/intel/api';
import { EPSSBadge, KEVBadge } from '@/features/intel/badges';
import { RiskBadge } from '@/features/risk/badges';
import { ExportButtons } from '@/features/findings/export';
import { useBulkPermissions } from '@/features/findings/bulk-permissions';
import { RuleGroups } from '@/features/findings/rule-groups';
import { SavedFilterMenu } from '@/features/findings/saved-filters';
import {
  type FindingsSearch,
  assigneeChoices,
  dayStart,
  defaultStatus,
  defaultTriage,
  isFiltered,
  searchToFilter,
  statusChoices,
  triageChoices,
} from '@/features/findings/search';
import { useDebouncedValue } from '@/lib/use-debounced-value';
import { useShortcuts } from '@/lib/use-shortcuts';

/** Which parts of the list are fixed by the page it is shown on. */
export interface FindingListScope {
  /** The findings page: team and product can be chosen. */
  global?: boolean | undefined;
  productId?: number | undefined;
  assetId?: number | undefined;
  /** Versions of the asset to choose from (on the asset page). */
  versions?: readonly { id: number; name: string }[] | undefined;
}

interface FindingListProps {
  scope: FindingListScope;
  search: FindingsSearch;
  onSearchChange: (search: FindingsSearch) => void;
}

const labelClass = 'block text-xs font-medium text-slate-600 dark:text-slate-400';

/** A select of one optional value; "" is "all". */
function Select<T extends string | number>({
  label,
  value,
  options,
  allLabel,
  onChange,
}: {
  label: string;
  value: T | undefined;
  options: readonly { value: T; label: string }[];
  allLabel?: string | undefined;
  onChange: (value: T | undefined) => void;
}) {
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className={labelClass}>
        {label}
      </label>
      <select
        id={id}
        value={value ?? ''}
        onChange={(event) => {
          onChange(options.find((o) => String(o.value) === event.target.value)?.value);
        }}
        className={`${inputClass} py-1.5`}
      >
        {allLabel !== undefined && <option value="">{allLabel}</option>}
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </div>
  );
}

/** A text input that reports its value once typing pauses. */
function DebouncedInput({
  id: givenId,
  label,
  value,
  placeholder,
  maxLength,
  onChange,
}: {
  id?: string | undefined;
  label: string;
  value: string | undefined;
  placeholder?: string | undefined;
  maxLength: number;
  onChange: (value: string | undefined) => void;
}) {
  const generatedId = useId();
  const id = givenId ?? generatedId;
  const [text, setText] = useState(value ?? '');
  const [prevValue, setPrevValue] = useState(value);
  // A change from outside (e.g. "reset filters") replaces the text; the value that
  // typing produced is the trimmed text and leaves it alone.
  if (value !== prevValue) {
    setPrevValue(value);
    if ((value ?? '') !== text.trim()) {
      setText(value ?? '');
    }
  }
  const debounced = useDebouncedValue(text, 300);
  useEffect(() => {
    const next = debounced.trim() || undefined;
    if (next !== value) {
      onChange(next);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only typing reports a change.
  }, [debounced]);
  return (
    <div className="space-y-1">
      <label htmlFor={id} className={labelClass}>
        {label}
      </label>
      <input
        id={id}
        type="search"
        value={text}
        maxLength={maxLength}
        placeholder={placeholder}
        onChange={(event) => {
          setText(event.target.value);
        }}
        className={`${inputClass} py-1.5`}
      />
    </div>
  );
}

function SeverityToggles({
  value,
  onChange,
}: {
  value: FindingsSearch['severity'];
  onChange: (value: FindingsSearch['severity']) => void;
}) {
  const { t } = useTranslation();
  const selected = value ?? [];
  return (
    <fieldset className="space-y-1">
      <legend className={labelClass}>{t('findings.fields.severity')}</legend>
      <div className="flex flex-wrap gap-1">
        {findingSeverities.map((s) => {
          const on = selected.includes(s);
          return (
            <button
              key={s}
              type="button"
              aria-pressed={on}
              onClick={() => {
                const next = on ? selected.filter((x) => x !== s) : [...selected, s];
                onChange(
                  next.length > 0 ? findingSeverities.filter((x) => next.includes(x)) : undefined,
                );
              }}
              className={`rounded-md border px-2 py-1 text-xs ${
                on
                  ? 'border-brand-600 bg-brand-600 text-white'
                  : 'border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800'
              }`}
            >
              {t(`findings.severity.${s}`)}
            </button>
          );
        })}
      </div>
    </fieldset>
  );
}

/**
 * The filters that dashboard links set and the filter bar has no field
 * for, as removable chips.
 */
function DashboardFilters({
  search,
  set,
}: {
  search: FindingsSearch;
  set: (patch: Partial<FindingsSearch>) => void;
}) {
  const { t, i18n } = useTranslation();
  const day = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeZone: 'UTC' });
  const chips: { key: string; label: string; clear: Partial<FindingsSearch> }[] = [];
  if (search.package) {
    chips.push({
      key: 'package',
      label: t('findings.filters.package', { package: search.package }),
      clear: { package: undefined },
    });
  }
  if (search.rule) {
    chips.push({
      key: 'rule',
      label: t('findings.filters.rule', { rule: search.rule }),
      clear: { rule: undefined },
    });
  }
  if (search.productTag) {
    chips.push({
      key: 'productTag',
      label: t('findings.filters.productTag', { tag: search.productTag }),
      clear: { productTag: undefined },
    });
  }
  if (search.counted) {
    chips.push({
      key: 'counted',
      label: t('findings.filters.counted'),
      clear: { counted: undefined },
    });
  }
  if (search.seenFrom) {
    chips.push({
      key: 'seenFrom',
      label: t('findings.filters.seenFrom', {
        date: day.format(new Date(dayStart(search.seenFrom))),
      }),
      clear: { seenFrom: undefined },
    });
  }
  if (search.mitigatedFrom) {
    chips.push({
      key: 'mitigatedFrom',
      label: t('findings.filters.mitigatedFrom', {
        date: day.format(new Date(dayStart(search.mitigatedFrom))),
      }),
      clear: { mitigatedFrom: undefined },
    });
  }
  return chips.map((c) => (
    <span
      key={c.key}
      className="mb-1 inline-flex items-center gap-1 rounded-full border border-slate-300 py-0.5 pr-1 pl-3 text-xs dark:border-slate-700"
    >
      {c.label}
      <button
        type="button"
        aria-label={t('findings.filters.remove', { filter: c.label })}
        onClick={() => {
          set(c.clear);
        }}
        className="rounded-full px-1.5 hover:bg-slate-100 focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:outline-none dark:hover:bg-slate-800"
      >
        ×
      </button>
    </span>
  ));
}

function FilterBar({
  scope,
  search,
  onSearchChange,
  searchId,
}: FindingListProps & { searchId: string }) {
  const { t, i18n } = useTranslation();
  const teams = useQuery({ ...teamOptionsQuery, enabled: !!scope.global });
  const products = useQuery({ ...productOptionsQuery, enabled: !!scope.global });
  const set = (patch: Partial<FindingsSearch>) => {
    onSearchChange({ ...search, ...patch });
  };
  const statusOptions = statusChoices.map((s) => ({
    value: s,
    label: s === 'any' ? t('findings.anyStatus') : t(`findings.status.${s}`),
  }));
  const triageOptions = triageChoices.map((s) => ({
    value: s,
    label:
      s === 'any'
        ? t('findings.anyTriage')
        : s === 'active'
          ? t('findings.activeTriage')
          : t(`findings.triage.${s}`),
  }));
  const visibleProducts = (products.data ?? []).filter(
    (p) => !search.team || p.team.id === search.team,
  );

  return (
    <div className="flex flex-wrap items-end gap-3">
      <div className="w-64">
        <DebouncedInput
          id={searchId}
          label={t('findings.fields.search')}
          placeholder={t('findings.searchPlaceholder')}
          value={search.q}
          maxLength={256}
          onChange={(q) => {
            set({ q });
          }}
        />
      </div>
      {scope.global && (
        <>
          <Select
            label={t('findings.fields.team')}
            value={search.team}
            allLabel={t('findings.allTeams')}
            options={(teams.data ?? []).map((team) => ({ value: team.id, label: team.name }))}
            onChange={(team) => {
              set({ team, product: undefined });
            }}
          />
          <Select
            label={t('findings.fields.product')}
            value={search.product}
            allLabel={t('findings.allProducts')}
            options={visibleProducts.map((p) => ({ value: p.id, label: p.name }))}
            onChange={(product) => {
              set({ product });
            }}
          />
        </>
      )}
      {scope.versions && (
        <Select
          label={t('findings.fields.version')}
          value={search.version}
          allLabel={t('findings.allVersions')}
          options={scope.versions.map((v) => ({ value: v.id, label: v.name }))}
          onChange={(version) => {
            set({ version });
          }}
        />
      )}
      <Select
        label={t('findings.fields.triage')}
        value={search.triage ?? defaultTriage}
        options={triageOptions}
        onChange={(triage) => {
          set({ triage: triage === defaultTriage ? undefined : triage });
        }}
      />
      <Select
        label={t('findings.fields.status')}
        value={search.status ?? defaultStatus}
        options={statusOptions}
        onChange={(status) => {
          set({ status: status === defaultStatus ? undefined : status });
        }}
      />
      <Select
        label={t('findings.fields.assignee')}
        value={search.assignee}
        allLabel={t('findings.anyAssignee')}
        options={assigneeChoices.map((a) => ({
          value: a,
          label: t(`findings.assigneeFilter.${a}`),
        }))}
        onChange={(assignee) => {
          set({ assignee });
        }}
      />
      <Select
        label={t('findings.fields.sla')}
        value={search.sla?.[0]}
        allLabel={t('sla.anyStatus')}
        options={slaStatuses.map((s) => ({ value: s, label: t(`sla.status.${s}`) }))}
        onChange={(sla) => {
          set({ sla: sla ? [sla] : undefined });
        }}
      />
      <Select
        label={t('findings.fields.fix')}
        value={search.fix?.[0]}
        allLabel={t('fix.anyState')}
        options={fixStates.map((s) => ({ value: s, label: t(`fix.state.${s}`) }))}
        onChange={(fix) => {
          set({ fix: fix ? [fix] : undefined });
        }}
      />
      <Select
        label={t('intel.filter.kev')}
        value={search.kev === undefined ? undefined : search.kev ? 'yes' : 'no'}
        allLabel={t('intel.filter.kevAny')}
        options={(['yes', 'no'] as const).map((v) => ({
          value: v,
          label: t(`intel.filter.kev_${v}`),
        }))}
        onChange={(kev) => {
          set({ kev: kev === undefined ? undefined : kev === 'yes' });
        }}
      />
      <Select
        label={t('intel.filter.epss')}
        value={search.epss}
        allLabel={t('intel.filter.epssAny')}
        options={epssThresholds.map((v) => ({
          value: v,
          label: t('intel.filter.epssAtLeast', { score: epssPercent(v, i18n.language) }),
        }))}
        onChange={(epss) => {
          set({ epss });
        }}
      />
      <Select
        label={t('risk.filter.priority')}
        value={search.priority?.[0]}
        allLabel={t('risk.filter.priorityAny')}
        options={priorities.map((p) => ({ value: p, label: t(`risk.priority.${p}`) }))}
        onChange={(priority) => {
          set({ priority: priority ? [priority] : undefined, riskMin: undefined });
        }}
      />
      <Select
        label={t('jira.filter.label')}
        value={search.jira?.[0]}
        allLabel={t('jira.filter.all')}
        options={jiraFilters.map((s) => ({ value: s, label: t(`jira.filter.${s}`) }))}
        onChange={(jira) => {
          set({ jira: jira ? [jira] : undefined });
        }}
      />
      <SeverityToggles
        value={search.severity}
        onChange={(severity) => {
          set({ severity });
        }}
      />
      <Select
        label={t('findings.fields.kind')}
        value={search.kind?.[0]}
        allLabel={t('findings.allKinds')}
        options={findingKinds.map((k) => ({ value: k, label: t(`findings.kind.${k}`) }))}
        onChange={(kind) => {
          set({ kind: kind ? [kind] : undefined });
        }}
      />
      <Select
        label={t('findings.fields.format')}
        value={search.format?.[0]}
        allLabel={t('findings.allFormats')}
        options={findingFormats.map((f) => ({ value: f, label: t(`scans.format.${f}`) }))}
        onChange={(format) => {
          set({ format: format ? [format] : undefined });
        }}
      />
      {!scope.assetId && (
        <>
          <TagFilter
            value={search.tag}
            onChange={(tag) => {
              set({ tag });
            }}
            compact
          />
          <Select
            label={t('catalog.fields.environment')}
            value={search.environment?.[0]}
            allLabel={t('findings.allEnvironments')}
            options={environments.map((e) => ({ value: e, label: t(`catalog.environment.${e}`) }))}
            onChange={(environment) => {
              set({ environment: environment ? [environment] : undefined });
            }}
          />
          <Select
            label={t('catalog.fields.exposure')}
            value={search.exposure?.[0]}
            allLabel={t('findings.allExposures')}
            options={exposures.map((e) => ({ value: e, label: t(`catalog.exposure.${e}`) }))}
            onChange={(exposure) => {
              set({ exposure: exposure ? [exposure] : undefined });
            }}
          />
        </>
      )}
      <div className="w-40">
        <DebouncedInput
          label={t('findings.fields.tool')}
          placeholder={t('findings.toolPlaceholder')}
          value={search.tool}
          maxLength={128}
          onChange={(tool) => {
            set({ tool });
          }}
        />
      </div>
      <Select
        label={t('findings.fields.sort')}
        value={search.sort ?? defaultSort}
        options={findingSorts.map((s) => ({ value: s, label: t(`findings.sort.${s}`) }))}
        onChange={(sort) => {
          set({ sort: sort === defaultSort ? undefined : sort });
        }}
      />
      <DashboardFilters search={search} set={set} />
      {isFiltered(search) && (
        <button
          type="button"
          onClick={() => {
            onSearchChange({ sort: search.sort });
          }}
          className={`${linkClass} pb-2 text-sm`}
        >
          {t('findings.resetFilters')}
        </button>
      )}
    </div>
  );
}

function FindingRow({
  finding,
  scope,
  date,
  selection,
  current,
  linkRef,
  onFocus,
}: {
  finding: Finding;
  scope: FindingListScope;
  date: Intl.DateTimeFormat;
  /** The row's checkbox, when findings can be selected. */
  selection?: { selected: boolean; onToggle: () => void } | undefined;
  /** The row the keyboard cursor (j / k) is on. */
  current: boolean;
  linkRef: (link: HTMLAnchorElement | null) => void;
  onFocus: () => void;
}) {
  const { t } = useTranslation();
  const subtitle = [finding.vulnerability_id, finding.package].filter(Boolean).join(' · ');
  return (
    <tr
      className={
        selection?.selected
          ? 'bg-brand-50 dark:bg-brand-950'
          : current
            ? 'bg-slate-50 dark:bg-slate-900'
            : undefined
      }
    >
      {selection && (
        <td className={`${tdClass} w-8`}>
          <input
            type="checkbox"
            checked={selection.selected}
            aria-label={t('bulk.selectFinding', { title: finding.title })}
            onChange={selection.onToggle}
          />
        </td>
      )}
      <td className={tdClass}>
        <RiskBadge risk={finding.risk} />
      </td>
      <td className={tdClass}>
        <SeverityBadge severity={finding.severity} />
      </td>
      <td className={tdClass}>
        <Link
          ref={linkRef}
          to="/findings/$findingId"
          params={{ findingId: String(finding.id) }}
          onFocus={onFocus}
          className={`${linkClass} break-words`}
        >
          {finding.title}
        </Link>
        {(subtitle || finding.rule_id) && (
          <span className="block font-mono text-xs break-all text-slate-500 dark:text-slate-400">
            {subtitle || finding.rule_id}
          </span>
        )}
        {((finding.kind === 'vulnerability' && finding.fix_state !== 'unknown') ||
          finding.kev ||
          finding.epss) && (
          <span className="mt-0.5 flex flex-wrap gap-1">
            {finding.kev && <KEVBadge />}
            {finding.epss && (
              <EPSSBadge score={finding.epss.score} percentile={finding.epss.percentile} />
            )}
            {finding.kind === 'vulnerability' && finding.fix_state !== 'unknown' && (
              <FixBadge state={finding.fix_state} />
            )}
          </span>
        )}
      </td>
      {scope.global && (
        <td className={tdClass}>
          <Link
            to="/products/$productId"
            params={{ productId: String(finding.product.id) }}
            className={linkClass}
          >
            {finding.product.name}
          </Link>
        </td>
      )}
      {!scope.assetId && (
        <td className={`${tdClass} break-all`}>
          <Link
            to="/assets/$assetId"
            params={{ assetId: String(finding.asset.id) }}
            className={linkClass}
          >
            {finding.asset.name}
          </Link>
        </td>
      )}
      <td className={tdClass}>
        <TriageBadge state={finding.triage_state} />
        {finding.triage_mixed && (
          <span className="block text-xs whitespace-nowrap text-slate-500 dark:text-slate-400">
            {t('findings.triageMixed')}
          </span>
        )}
        {finding.proposal_pending && (
          <span className="block text-xs whitespace-nowrap text-amber-700 dark:text-amber-400">
            {t('proposals.pendingMarker')}
          </span>
        )}
      </td>
      <td className={tdClass}>
        <StatusBadge status={finding.status} />
        {finding.occurrence_count > 1 && (
          <span className="block text-xs whitespace-nowrap text-slate-500 dark:text-slate-400">
            {t('findings.openIn', { open: finding.open_count, count: finding.occurrence_count })}
          </span>
        )}
      </td>
      <td className={tdClass}>
        {finding.assignee ? (
          <UserName user={finding.assignee} />
        ) : (
          <span className="text-slate-500 dark:text-slate-400">–</span>
        )}
      </td>
      <td className={tdClass}>
        <SLABadge sla={finding.sla} date={date} />
      </td>
      <td className={`${tdClass} whitespace-nowrap`}>{t(`findings.kindOne.${finding.kind}`)}</td>
      <td className={`${tdClass} whitespace-nowrap`}>
        <time dateTime={finding.last_seen_at}>{date.format(new Date(finding.last_seen_at))}</time>
      </td>
    </tr>
  );
}

/**
 * The findings of a scope with a filter bar. The state lives with the caller: in
 * the URL on the findings page, in component state where the list is embedded.
 *
 * Findings can be selected for bulk actions, and the list has keyboard shortcuts:
 * j / k move between rows (focusing the finding's link, so Enter opens
 * it), x selects, Shift+A selects all loaded rows, Esc clears the selection, / goes
 * to the search; with a selection, c / f / r decide, a assigns and m comments.
 */
export function FindingList({ scope, search, onSearchChange }: FindingListProps) {
  const { t, i18n } = useTranslation();
  const searchId = useId();
  const filter = {
    ...searchToFilter(search),
    ...(scope.productId ? { productIds: [scope.productId], teamIds: undefined } : {}),
    ...(scope.assetId ? { assetId: scope.assetId } : {}),
  };
  const grouped = search.group === 'rule';
  const findings = useInfiniteQuery({ ...findingsQuery(filter), enabled: !grouped });
  // The list's rows; none while grouped (the shortcuts and selection act on rows).
  const rows = grouped ? [] : (findings.data?.pages.flatMap((p) => p.items) ?? []);
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium' });
  const invalid = findings.error instanceof ApiError && findings.error.status === 422;
  // Expensive queries are bounded: a slow filter or a busy search is not a
  // server failure, and the user can do something about it.
  const unavailable =
    findings.error instanceof ApiError && findings.error.status === 503
      ? problemDetailValue(findings.error, 'reason')
      : undefined;
  const loadError = invalid
    ? t('findings.invalidFilter')
    : unavailable === 'query_timeout'
      ? t('findings.queryTimeout')
      : unavailable === 'search_busy'
        ? t('findings.searchBusy')
        : t('common.loadError');

  const allowed = useBulkPermissions();
  const selectable = allowed.decide || allowed.assign || allowed.comment || allowed.ticket;
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<number>>(new Set());
  const [dialog, setDialog] = useState<BulkDialog | null>(null);
  const [cursor, setCursor] = useState(-1);
  const links = useRef<(HTMLAnchorElement | null)[]>([]);
  // A different filter lists different findings: start over.
  const [prevSearch, setPrevSearch] = useState(search);
  if (search !== prevSearch) {
    setPrevSearch(search);
    setSelectedIds(new Set());
    setCursor(-1);
  }
  // The selected findings as currently loaded, so bulk actions use fresh revisions.
  const selected = rows.filter((r) => selectedIds.has(r.id));

  const toggle = (id: number) => {
    const next = new Set(selectedIds);
    if (!next.delete(id)) next.add(id);
    setSelectedIds(next);
  };
  const move = (delta: number) => {
    if (rows.length === 0) return;
    const next = Math.min(rows.length - 1, Math.max(0, cursor + delta));
    setCursor(next);
    links.current[next]?.focus();
  };
  const open = (d: BulkDialog, allowedHere: boolean) => () => {
    if (allowedHere && selected.length > 0) setDialog(d);
  };

  useShortcuts({
    j: () => {
      move(1);
    },
    k: () => {
      move(-1);
    },
    '/': () => {
      document.getElementById(searchId)?.focus();
    },
    ...(selectable && {
      x: () => {
        const row = rows[cursor];
        if (row) toggle(row.id);
      },
      A: () => {
        setSelectedIds(new Set(rows.map((r) => r.id)));
      },
      Escape: () => {
        setSelectedIds(new Set());
      },
      c: open({ name: 'decide', state: 'confirmed' }, allowed.decide),
      f: open({ name: 'decide', state: 'false_positive' }, allowed.decide),
      r: open({ name: 'decide', state: 'risk_accepted' }, allowed.decide),
      a: open({ name: 'assign' }, allowed.assign),
      m: open({ name: 'comment' }, allowed.comment),
    }),
  });

  const allSelected = rows.length > 0 && selected.length === rows.length;
  return (
    <div className="space-y-4">
      {scope.global && <SavedFilterMenu search={search} onApply={onSearchChange} />}
      <FilterBar
        scope={scope}
        search={search}
        onSearchChange={onSearchChange}
        searchId={searchId}
      />
      <div className="flex flex-wrap items-start justify-between gap-2">
        <button
          type="button"
          aria-pressed={grouped}
          className={secondaryButtonClass}
          onClick={() => {
            onSearchChange({ ...search, group: grouped ? undefined : 'rule' });
          }}
        >
          {t('findings.groups.toggle')}
        </button>
        <ExportButtons filter={filter} />
      </div>
      {!grouped && selected.length > 0 && (
        <BulkActions
          selected={selected}
          dialog={dialog}
          onDialogChange={setDialog}
          onClear={() => {
            setSelectedIds(new Set());
          }}
          onKeep={(ids) => {
            setSelectedIds(new Set(ids));
          }}
        />
      )}
      {grouped ? (
        <RuleGroups
          filter={filter}
          onPick={(g) => {
            onSearchChange({ ...search, group: undefined, rule: g.rule_id, tool: g.tool });
          }}
        />
      ) : findings.isPending ? (
        <Loading />
      ) : findings.isError ? (
        <ErrorAlert>{loadError}</ErrorAlert>
      ) : rows.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">
          {isFiltered(search) ? t('findings.noMatches') : t('findings.empty')}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                {selectable && (
                  <th className={`${thClass} w-8`}>
                    <input
                      type="checkbox"
                      checked={allSelected}
                      ref={(el) => {
                        if (el) el.indeterminate = selected.length > 0 && !allSelected;
                      }}
                      aria-label={t('bulk.selectAll')}
                      onChange={() => {
                        setSelectedIds(allSelected ? new Set() : new Set(rows.map((r) => r.id)));
                      }}
                    />
                  </th>
                )}
                <th className={thClass}>{t('findings.fields.risk')}</th>
                <th className={thClass}>{t('findings.fields.severity')}</th>
                <th className={thClass}>{t('findings.fields.title')}</th>
                {scope.global && <th className={thClass}>{t('findings.fields.product')}</th>}
                {!scope.assetId && <th className={thClass}>{t('findings.fields.asset')}</th>}
                <th className={thClass}>{t('findings.fields.triage')}</th>
                <th className={thClass}>{t('findings.fields.status')}</th>
                <th className={thClass}>{t('findings.fields.assignee')}</th>
                <th className={thClass}>{t('findings.fields.due')}</th>
                <th className={thClass}>{t('findings.fields.kind')}</th>
                <th className={thClass}>{t('findings.fields.lastSeen')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((finding, i) => (
                <FindingRow
                  key={finding.id}
                  finding={finding}
                  scope={scope}
                  date={date}
                  current={i === cursor}
                  linkRef={(el) => {
                    links.current[i] = el;
                  }}
                  onFocus={() => {
                    setCursor(i);
                  }}
                  selection={
                    selectable
                      ? {
                          selected: selectedIds.has(finding.id),
                          onToggle: () => {
                            toggle(finding.id);
                          },
                        }
                      : undefined
                  }
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!grouped && (
        <LoadMore
          hasNextPage={findings.hasNextPage}
          isFetching={findings.isFetchingNextPage}
          onLoadMore={() => void findings.fetchNextPage()}
        />
      )}
    </div>
  );
}

/** {@link FindingList} with its state in the component, for embedding in other pages. */
export function EmbeddedFindingList({ scope }: { scope: FindingListScope }) {
  const [search, setSearch] = useState<FindingsSearch>({});
  return <FindingList scope={scope} search={search} onSearchChange={setSearch} />;
}
