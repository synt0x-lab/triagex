import {
  type FindingFilter,
  type FindingFormat,
  type FindingKind,
  type FindingSeverity,
  type FindingSort,
  type FindingStatus,
  type FixState,
  type EPSSThreshold,
  type Priority,
  type JiraFilter,
  type SLAStatus,
  type TriageState,
  findingFormats,
  findingKinds,
  findingSeverities,
  findingSorts,
  findingStatuses,
  epssThresholds,
  fixStates,
  priorities,
  jiraFilters,
  defaultSort,
  listQuery,
  slaStatuses,
  triageStates,
} from '@/features/findings/api';
import { type Environment, environments, type Exposure, exposures } from '@/features/catalog/api';

/** "any" lists findings regardless of their status (the default). */
export type StatusChoice = FindingStatus | 'any';

/**
 * The triage filter: "active" (open and new or confirmed in some version: what
 * still needs work, the default), one state, or "any".
 */
export type TriageChoice = TriageState | 'active' | 'any';

/** The assignee filter: the caller or nobody (absent: anyone). */
export type AssigneeChoice = 'me' | 'none';

/**
 * The state of a finding list, kept in the URL of the findings page so that links
 * can be shared (and saved as filters later). Absent fields are defaults.
 */
export interface FindingsSearch {
  team?: number | undefined;
  product?: number | undefined;
  asset?: number | undefined;
  version?: number | undefined;
  status?: StatusChoice | undefined;
  triage?: TriageChoice | undefined;
  assignee?: AssigneeChoice | undefined;
  severity?: FindingSeverity[] | undefined;
  kind?: FindingKind[] | undefined;
  format?: FindingFormat[] | undefined;
  tool?: string | undefined;
  sla?: SLAStatus[] | undefined;
  /** Fix availability; package is an exact package key (remediation links). */
  fix?: FixState[] | undefined;
  package?: string | undefined;
  /** An exact rule ID, set from the rule groups. */
  rule?: string | undefined;
  /** Context of the asset: an effective tag, environments, exposures. */
  tag?: string | undefined;
  environment?: Environment[] | undefined;
  exposure?: Exposure[] | undefined;
  /** A tag of the product only, set by dashboard links (they count by product tags). */
  productTag?: string | undefined;
  /** Jira issues. */
  jira?: JiraFilter[] | undefined;
  /** Vulnerability intelligence. */
  kev?: boolean | undefined;
  epss?: EPSSThreshold | undefined;
  /** Risk score: priority bands, a minimum score. */
  priority?: Priority[] | undefined;
  riskMin?: number | undefined;
  /** "rule" shows the findings grouped by tool and rule instead of the list. */
  group?: 'rule' | undefined;
  /** Dashboard links: counted findings only, and UTC days (YYYY-MM-DD). */
  counted?: true | undefined;
  seenFrom?: string | undefined;
  mitigatedFrom?: string | undefined;
  q?: string | undefined;
  sort?: FindingSort | undefined;
}

export const defaultStatus: StatusChoice = 'any';
export const defaultTriage: TriageChoice = 'active';

export const statusChoices = ['any', ...findingStatuses] as const satisfies StatusChoice[];
export const triageChoices = ['active', ...triageStates, 'any'] as const satisfies TriageChoice[];
export const assigneeChoices = ['me', 'none'] as const satisfies AssigneeChoice[];

function id(value: unknown): number | undefined {
  const n = typeof value === 'number' ? value : Number(value);
  return Number.isSafeInteger(n) && n > 0 ? n : undefined;
}

function text(value: unknown, max: number): string | undefined {
  if (typeof value === 'number') {
    return String(value);
  }
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed !== '' && trimmed.length <= max ? trimmed : undefined;
}

/** A calendar day (YYYY-MM-DD) that exists. */
function day(value: unknown): string | undefined {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return undefined;
  }
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value) ? value : undefined;
}

/** The start of a UTC day as the API's date-time. */
export function dayStart(value: string): string {
  return `${value}T00:00:00Z`;
}

/** A tag name, key or key:value, lowered like the server does. */
function tag(value: unknown): string | undefined {
  const name = text(value, 129)?.toLowerCase();
  return name && /^[a-z0-9._-]{1,64}(?::[a-z0-9._-]{1,64})?$/.test(name) ? name : undefined;
}

/** A risk score from 0 to 100. */
function score(value: unknown): number | undefined {
  const n = typeof value === 'number' ? value : typeof value === 'string' ? Number(value) : NaN;
  return Number.isInteger(n) && n >= 0 && n <= 100 ? n : undefined;
}

/** A boolean parameter: true or false (absent otherwise). */
function bool(value: unknown): boolean | undefined {
  if (value === true || value === 'true') {
    return true;
  }
  return value === false || value === 'false' ? false : undefined;
}

function oneOf<T extends string>(allowed: readonly T[], value: unknown): T | undefined {
  return allowed.find((a) => a === value);
}

/** Known values of a list parameter (an array, or a single value), without repeats. */
function someOf<T extends string>(allowed: readonly T[], value: unknown): T[] | undefined {
  const values = Array.isArray(value) ? (value as unknown[]) : [value];
  const out = allowed.filter((a) => values.includes(a));
  return out.length > 0 ? out : undefined;
}

/** Validates the search parameters of the findings page; invalid values are dropped. */
export function validateFindingsSearch(search: Record<string, unknown>): FindingsSearch {
  const status = oneOf(statusChoices, search.status);
  const triage = oneOf(triageChoices, search.triage);
  const sort = oneOf(findingSorts, search.sort);
  return {
    team: id(search.team),
    product: id(search.product),
    asset: id(search.asset),
    version: id(search.version),
    status: status === defaultStatus ? undefined : status,
    triage: triage === defaultTriage ? undefined : triage,
    assignee: oneOf(assigneeChoices, search.assignee),
    severity: someOf(findingSeverities, search.severity),
    kind: someOf(findingKinds, search.kind),
    format: someOf(findingFormats, search.format),
    tool: text(search.tool, 128),
    sla: someOf(slaStatuses, search.sla),
    fix: someOf(fixStates, search.fix),
    package: text(search.package, 512),
    rule: text(search.rule, 255),
    tag: tag(search.tag),
    environment: someOf(environments, search.environment),
    exposure: someOf(exposures, search.exposure),
    productTag: tag(search.productTag),
    jira: someOf(jiraFilters, search.jira),
    kev: bool(search.kev),
    epss: oneOf(
      epssThresholds,
      typeof search.epss === 'number' ? String(search.epss) : search.epss,
    ),
    priority: someOf(priorities, search.priority),
    riskMin: score(search.riskMin),
    group: search.group === 'rule' ? 'rule' : undefined,
    counted: search.counted === true || search.counted === 'true' ? true : undefined,
    seenFrom: day(search.seenFrom),
    mitigatedFrom: day(search.mitigatedFrom),
    q: text(search.q, 256),
    sort: sort === defaultSort ? undefined : sort,
  };
}

/** The API filter of a search. */
export function searchToFilter(search: FindingsSearch): FindingFilter {
  const status = search.status ?? defaultStatus;
  const triage = search.triage ?? defaultTriage;
  return {
    teamIds: search.team ? [search.team] : undefined,
    productIds: search.product ? [search.product] : undefined,
    assetId: search.asset,
    versionId: search.version,
    status: status === 'any' ? undefined : status,
    triage: triage === 'any' ? undefined : [triage],
    assignee: search.assignee,
    severities: search.severity,
    kinds: search.kind,
    formats: search.format,
    tools: search.tool ? [search.tool] : undefined,
    sla: search.sla,
    fixStates: search.fix,
    package: search.package,
    rule: search.rule,
    tags: search.tag ? [search.tag] : undefined,
    environments: search.environment,
    exposures: search.exposure,
    productTags: search.productTag ? [search.productTag] : undefined,
    jira: search.jira,
    kev: search.kev,
    epssMin: search.epss,
    priorities: search.priority,
    riskMin: search.riskMin,
    counted: search.counted,
    firstSeenFrom: search.seenFrom ? dayStart(search.seenFrom) : undefined,
    mitigatedFrom: search.mitigatedFrom ? dayStart(search.mitigatedFrom) : undefined,
    q: search.q,
    sort: search.sort,
  };
}

/** Reports whether a search filters anything beyond the defaults (and the sort). */
export function isFiltered(search: FindingsSearch): boolean {
  return Object.entries(search).some(
    ([key, value]) => key !== 'sort' && key !== 'group' && value !== undefined,
  );
}

/**
 * The list-findings query string of a search, as saved filters store it (the
 * server canonicalizes it). The UI's default triage filter ("active") is explicit
 * in the query, since the API lists all triage states by default.
 */
export function searchToQuery(search: FindingsSearch): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(listQuery(searchToFilter(search)))) {
    for (const v of Array.isArray(value) ? (value as unknown[]) : [value]) {
      params.append(key, String(v));
    }
  }
  params.sort();
  return params.toString();
}

/**
 * The search of a saved list-findings query. Values the findings page cannot show
 * (a second team, a user ID as assignee) are dropped; the rest is validated as the
 * page's URL is.
 */
export function queryToSearch(query: string): FindingsSearch {
  const params = new URLSearchParams(query);
  const all = (key: string) => params.getAll(key);
  const first = (key: string) => params.get(key) ?? undefined;
  // Saved times are the starts of UTC days when they come from the findings page.
  const startOfDay = (key: string) => first(key)?.match(/^(\d{4}-\d{2}-\d{2})T00:00:00Z$/)?.[1];
  return validateFindingsSearch({
    team: first('team_id'),
    product: first('product_id'),
    asset: first('asset_id'),
    version: first('version_id'),
    status: first('status') ?? 'any',
    // No triage parameter lists every state; the page's default is "active".
    triage: first('triage') ?? 'any',
    assignee: first('assignee'),
    severity: all('severity'),
    kind: all('kind'),
    format: all('format'),
    tool: first('tool'),
    sla: all('sla_status'),
    fix: all('fix'),
    package: first('package'),
    rule: first('rule'),
    tag: first('tag'),
    environment: all('environment'),
    exposure: all('exposure'),
    productTag: first('product_tag'),
    jira: all('jira'),
    kev: first('kev'),
    epss: first('epss_min'),
    priority: all('priority'),
    riskMin: first('risk_min'),
    counted: first('counted'),
    seenFrom: startOfDay('first_seen_from'),
    mitigatedFrom: startOfDay('mitigated_from'),
    q: first('q'),
    sort: first('sort'),
  });
}
