import {
  infiniteQueryOptions,
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query';

import { api, ApiError, expectOk, unwrap } from '@/api/client';
import type { components, operations } from '@/api/schema';
import type { Environment, Exposure } from '@/features/catalog/api';

type Schemas = components['schemas'];
type ListQuery = NonNullable<operations['list-findings']['parameters']['query']>;

export type Finding = Schemas['Finding'];
export type FindingDetail = Schemas['FindingDetail'];
export type FindingSource = Schemas['FindingSource'];
export type FindingOccurrence = Schemas['FindingOccurrence'];
export type FindingScan = Schemas['FindingScan'];
export type FindingSeverity = Finding['severity'];
export type FindingKind = Finding['kind'];
export type FindingStatus = Finding['status'];
export type FindingFormat = FindingSource['format'];
export type FindingSort = NonNullable<ListQuery['sort']>;
export type FindingUser = Schemas['FindingUser'];
export type FindingDecision = Schemas['FindingDecision'];
export type FindingEvent = Schemas['FindingEvent'];
export type FindingComment = Schemas['FindingComment'];
export type TriageState = Finding['triage_state'];
export type DecidedState = FindingDecision['state'];
export type VersionScope = FindingDecision['version_scope'];
export type FindingAction = FindingDetail['allowed_actions'][number];
/** A triage filter value: a state, or "active" (open and new or confirmed). */
export type TriageFilterValue = NonNullable<ListQuery['triage']>[number];
export type TriageOptions = Schemas['TriageOptions'];
/** What the approval policy lets the caller do with a change. */
export type TriageOutcome = TriageOptions['remove_override'];
export type Proposal = Schemas['Proposal'];
export type ProposalStatus = Proposal['status'];
export type ProposalView = operations['list-proposals']['parameters']['query']['view'];
export type TriagePolicy = Schemas['TriagePolicy'];
export type TriagePolicyDocument = Schemas['TriagePolicyDocument'];
export type TriagePolicyRule = Schemas['TriagePolicyRule'];
export type PolicyChange = keyof Schemas['TriagePolicyRules'];
export type PolicyMode = TriagePolicyRule['mode'];
export type PolicyThreshold = NonNullable<TriagePolicyRule['champion_max_severity']>;
export type PolicySeverity = keyof Schemas['RiskAcceptanceDays'];
export type FindingSLA = Schemas['FindingSLA'];
export type SLAStatus = FindingSLA['status'];
export type SLAPolicy = Schemas['SLAPolicy'];
export type SLAPolicyDocument = Schemas['SLAPolicyDocument'];
export type SLASeverity = keyof Schemas['SLADays'];
export type SLACriticality = keyof Schemas['SLARow'];
/** Whether a tool reports a fixed version. */
export type FixState = Finding['fix_state'];
export type FindingOccurrenceSource = Schemas['FindingOccurrenceSource'];
export type Remediation = Schemas['Remediation'];
export type RemediationGroup = Schemas['RemediationGroup'];
export type FindingGroups = Schemas['FindingGroups'];
export type FindingGroup = Schemas['FindingGroup'];

// Enum values in display order, typed against the API schema.
export const findingSeverities = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
  'unknown',
] as const satisfies FindingSeverity[];
export const findingKinds = [
  'vulnerability',
  'weakness',
  'misconfiguration',
  'secret',
  'license',
] as const satisfies FindingKind[];
export const findingStatuses = ['open', 'mitigated'] as const satisfies FindingStatus[];
export const fixStates = ['available', 'none', 'unknown'] as const satisfies FixState[];

/** The Jira filter: no issue, any issue, or one in a status category. */
export type JiraFilter = NonNullable<ListQuery['jira']>[number];
export const jiraFilters = [
  'none',
  'any',
  'todo',
  'in_progress',
  'done',
] as const satisfies JiraFilter[];
export const findingFormats = [
  'sarif',
  'trivy',
  'zap-json',
  'zap-xml',
  'burp-xml',
  'nessus',
  'cyclonedx',
  'spdx',
  // Findings entered by hand.
  'manual',
] as const satisfies FindingFormat[];
export const findingSorts = [
  '-risk',
  'risk',
  '-severity',
  'severity',
  '-last_seen',
  'last_seen',
  '-first_seen',
  'first_seen',
  '-id',
  'id',
  'due',
  '-due',
  '-epss',
  'epss',
] as const satisfies FindingSort[];
/**
 * The EPSS thresholds the filter and gate rules accept: findings are
 * filtered by their band, 0.01 steps below 0.1 and 0.05 steps above.
 */
export const epssThresholds = ['0.01', '0.05', '0.1', '0.2', '0.3', '0.5', '0.7', '0.9'] as const;
export type EPSSThreshold = (typeof epssThresholds)[number];
/** The priority bands of the risk score, most urgent first. */
export const priorities = ['p1', 'p2', 'p3', 'p4'] as const satisfies NonNullable<
  ListQuery['priority']
>;
export type Priority = (typeof priorities)[number];
/** SLA statuses in display order: what needs attention first. */
export const slaStatuses = [
  'overdue',
  'due_soon',
  'on_track',
  'none',
] as const satisfies SLAStatus[];
export const slaSeverities = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
] as const satisfies SLASeverity[];
export const slaCriticalities = [
  'critical',
  'high',
  'medium',
  'low',
] as const satisfies SLACriticality[];
/** Bounds of an SLA policy enforced by the server. */
export const slaLimits = {
  maxDays: 3650,
  maxAssessmentDays: 365,
  maxGraceDays: 365,
  maxWarningDays: 90,
} as const;

export const triageStates = [
  'new',
  'confirmed',
  'false_positive',
  'risk_accepted',
  'not_applicable',
  'duplicate',
] as const satisfies TriageState[];
/** The states a person can decide (new is only the initial state). */
export const decidedStates = [
  'confirmed',
  'false_positive',
  'risk_accepted',
  'not_applicable',
  'duplicate',
] as const satisfies DecidedState[];

export const proposalStatuses = [
  'pending',
  'approved',
  'rejected',
  'withdrawn',
  'superseded',
] as const satisfies ProposalStatus[];

/** The changes an approval policy rules, in display order. */
export const policyChanges = [
  'false_positive',
  'not_applicable',
  'risk_accepted',
  'duplicate',
  'severity',
] as const satisfies PolicyChange[];
export const policyModes = [
  'approval_required',
  'self_service',
  'security_only',
] as const satisfies PolicyMode[];
export const policyThresholds = [
  'none',
  'info',
  'low',
  'medium',
  'high',
  'critical',
] as const satisfies PolicyThreshold[];
export const policySeverities = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
] as const satisfies PolicySeverity[];

/**
 * A policy rule in another mode, keeping what still applies: thresholds the new
 * mode needs default to none (the strictest), those it does not allow are dropped
 * (the server rejects them).
 */
export function withMode(rule: TriagePolicyRule, mode: PolicyMode): TriagePolicyRule {
  const next: TriagePolicyRule = { mode };
  if (mode === 'self_service') {
    next.self_service_max_severity = rule.self_service_max_severity ?? 'none';
  }
  if (mode !== 'security_only') {
    next.champion_max_severity = rule.champion_max_severity ?? 'none';
  }
  return next;
}

/** Limits enforced by the server. */
export const triageLimits = {
  justification: 4000,
  comment: 10_000,
  riskAcceptanceYears: 3,
  reason: 4000,
  maxMitigationHoldCount: 1_000_000,
} as const;

/** The server's default sort: highest risk score first. */
export const defaultSort: FindingSort = '-risk';

/** Filters of the finding list; undefined and empty values do not filter. */
export interface FindingFilter {
  teamIds?: readonly number[] | undefined;
  productIds?: readonly number[] | undefined;
  assetId?: number | undefined;
  versionId?: number | undefined;
  status?: FindingStatus | undefined;
  severities?: readonly FindingSeverity[] | undefined;
  kinds?: readonly FindingKind[] | undefined;
  formats?: readonly FindingFormat[] | undefined;
  tools?: readonly string[] | undefined;
  triage?: readonly TriageFilterValue[] | undefined;
  /** A user ID, "me" or "none" (unassigned). */
  assignee?: number | 'me' | 'none' | undefined;
  sla?: readonly SLAStatus[] | undefined;
  /** Fix states: the finding's, or the version's with versionId. */
  fixStates?: readonly FixState[] | undefined;
  /** An exact package key (remediation links). */
  package?: string | undefined;
  /** An exact rule ID (rule groups). */
  rule?: string | undefined;
  /** Context of the finding's asset: effective tags, environment, exposure. */
  tags?: readonly string[] | undefined;
  environments?: readonly Environment[] | undefined;
  exposures?: readonly Exposure[] | undefined;
  /** Tags of the finding's product only: the dashboards' tag filter. */
  productTags?: readonly string[] | undefined;
  /** Jira issues of the findings. */
  jira?: readonly JiraFilter[] | undefined;
  /** Vulnerability intelligence: in the KEV catalog, a minimum EPSS score. */
  kev?: boolean | undefined;
  epssMin?: EPSSThreshold | undefined;
  /** Risk score: a minimum score, priority bands. */
  riskMin?: number | undefined;
  priorities?: readonly Priority[] | undefined;
  /** Only findings that SLAs and dashboards count. */
  counted?: boolean | undefined;
  /** RFC 3339 times: first seen / last mitigated at or after (dashboard windows). */
  firstSeenFrom?: string | undefined;
  mitigatedFrom?: string | undefined;
  q?: string | undefined;
  sort?: FindingSort | undefined;
}

/** The query parameters of a filter (repeated parameters for several values). */
export function listQuery(filter: FindingFilter): ListQuery {
  const query: ListQuery = {};
  const many = <T>(values: readonly T[] | undefined) =>
    values && values.length > 0 ? [...values] : undefined;
  const teamIds = many(filter.teamIds);
  const productIds = many(filter.productIds);
  const severities = many(filter.severities);
  const kinds = many(filter.kinds);
  const formats = many(filter.formats);
  const tools = many(filter.tools);
  const triage = many(filter.triage);
  const sla = many(filter.sla);
  const fix = many(filter.fixStates);
  const tags = many(filter.tags);
  const environments = many(filter.environments);
  const exposures = many(filter.exposures);
  const productTags = many(filter.productTags);
  const jira = many(filter.jira);
  const bands = many(filter.priorities);
  const q = filter.q?.trim();
  if (teamIds) query.team_id = teamIds;
  if (productIds) query.product_id = productIds;
  if (filter.assetId) query.asset_id = filter.assetId;
  if (filter.versionId) query.version_id = filter.versionId;
  if (filter.status) query.status = filter.status;
  if (severities) query.severity = severities;
  if (kinds) query.kind = kinds;
  if (formats) query.format = formats;
  if (tools) query.tool = tools;
  if (triage) query.triage = triage;
  if (filter.assignee !== undefined) query.assignee = String(filter.assignee);
  if (sla) query.sla_status = sla;
  if (fix) query.fix = fix;
  if (filter.package) query.package = filter.package;
  if (filter.rule) query.rule = [filter.rule];
  if (tags) query.tag = tags;
  if (environments) query.environment = environments;
  if (exposures) query.exposure = exposures;
  if (productTags) query.product_tag = productTags;
  if (jira) query.jira = jira;
  if (filter.kev !== undefined) query.kev = filter.kev ? 'true' : 'false';
  if (filter.epssMin) query.epss_min = filter.epssMin;
  if (filter.riskMin !== undefined) query.risk_min = String(filter.riskMin);
  if (bands) query.priority = bands;
  if (filter.counted) query.counted = true;
  if (filter.firstSeenFrom) query.first_seen_from = filter.firstSeenFrom;
  if (filter.mitigatedFrom) query.mitigated_from = filter.mitigatedFrom;
  if (q) query.q = q;
  if (filter.sort && filter.sort !== defaultSort) query.sort = filter.sort;
  return query;
}

/** Query keys; every finding key starts with "findings". */
export const findingsKey = ['findings'] as const;
/** Query keys of proposal lists. */
export const proposalsKey = [...findingsKey, 'proposals'] as const;

/** A page-by-page list of findings. */
export const findingsQuery = (filter: FindingFilter) =>
  infiniteQueryOptions({
    queryKey: [...findingsKey, 'list', listQuery(filter)],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/findings', {
          params: { query: { ...listQuery(filter), ...(pageParam ? { cursor: pageParam } : {}) } },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/**
 * The findings of a filter grouped by tool and rule: a DAST rule's
 * findings are one per URL. The sort does not apply.
 */
export const findingGroupsQuery = (filter: FindingFilter) => {
  const query = listQuery({ ...filter, sort: undefined });
  return queryOptions({
    queryKey: [...findingsKey, 'groups', query],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings/groups', { params: { query: { ...query, by: 'rule' } }, signal }),
      ),
  });
};

/** One finding with its sources, occurrences and scans. */
export const findingQuery = (id: number) =>
  queryOptions({
    queryKey: [...findingsKey, 'finding', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/findings/{id}', { params: { path: { id } }, signal })),
  });

/** The remediation view of a version. */
export const versionRemediationQuery = (versionId: number) =>
  queryOptions({
    queryKey: [...findingsKey, 'remediation', 'version', versionId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/versions/{id}/remediation', {
          params: { path: { id: versionId } },
          signal,
        }),
      ),
  });

/** The remediation view over the default versions of a product's assets. */
export const productRemediationQuery = (productId: number) =>
  queryOptions({
    queryKey: [...findingsKey, 'remediation', 'product', productId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/products/{id}/remediation', {
          params: { path: { id: productId } },
          signal,
        }),
      ),
  });

/** The history of a finding, newest first, page by page. */
export const findingEventsQuery = (id: number) =>
  infiniteQueryOptions({
    queryKey: [...findingsKey, 'events', id],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/findings/{id}/events', {
          params: { path: { id }, query: pageParam ? { cursor: pageParam } : {} },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/** People the finding can be assigned to whose name contains q. */
export const assignableUsersQuery = (id: number, q: string) =>
  queryOptions({
    queryKey: [...findingsKey, 'assignable', id, q],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings/{id}/assignable-users', {
          params: { path: { id }, query: q ? { q } : {} },
          signal,
        }),
      ).items,
  });

/** The findings a duplicate may point to: the active ones of the product, by risk. */
export const duplicateCandidatesQuery = (productId: number, q: string) =>
  queryOptions({
    queryKey: [...findingsKey, 'duplicate-candidates', productId, q],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/findings', {
          params: {
            query: { product_id: [productId], counted: true, limit: 20, ...(q ? { q } : {}) },
          },
          signal,
        }),
      ).items,
  });

/** Reports whether a response is the updated finding (triage changes return it). */
function isDetail(data: unknown): data is FindingDetail {
  return typeof data === 'object' && data !== null && 'allowed_actions' in data;
}

/**
 * A change of a finding. The mutation key starts with "findings", so an expired
 * session is handled globally (see main.tsx). A returned finding replaces the
 * cached one; lists and the history are refreshed. A conflict (409: someone else
 * changed the finding) reloads it, so the next attempt uses the new revision.
 */
function useFindingMutation<TVariables, TData>(
  id: number,
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  const refresh = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: [...findingsKey, 'list'] }),
      queryClient.invalidateQueries({ queryKey: [...findingsKey, 'events', id] }),
      queryClient.invalidateQueries({ queryKey: proposalsKey }),
      // Comments, decisions and proposals bind attachments.
      queryClient.invalidateQueries({ queryKey: [...findingsKey, 'attachments', id] }),
    ]);
  };
  return useMutation({
    mutationKey: [...findingsKey, name],
    mutationFn,
    onSuccess: async (data) => {
      if (isDetail(data)) {
        queryClient.setQueryData(findingQuery(id).queryKey, data);
      } else {
        await queryClient.invalidateQueries({ queryKey: findingQuery(id).queryKey });
      }
      await refresh();
    },
    onError: async (error) => {
      if (error instanceof ApiError && error.status === 409) {
        await queryClient.invalidateQueries({ queryKey: findingQuery(id).queryKey });
      }
    },
  });
}

export type DecisionBody = NonNullable<
  operations['decide-finding']['requestBody']
>['content']['application/json'];

export const useDecide = (id: number) =>
  useFindingMutation(id, 'decide', async (body: DecisionBody) =>
    unwrap(await api.POST('/findings/{id}/decisions', { params: { path: { id } }, body })),
  );

export const useSetSeverityOverride = (id: number) =>
  useFindingMutation(
    id,
    'set-severity-override',
    async (body: { severity: FindingSeverity; justification: string; revision: number }) =>
      unwrap(await api.PUT('/findings/{id}/severity-override', { params: { path: { id } }, body })),
  );

export const useRemoveSeverityOverride = (id: number) =>
  useFindingMutation(
    id,
    'remove-severity-override',
    async ({ revision, justification }: { revision: number; justification?: string }) =>
      unwrap(
        await api.DELETE('/findings/{id}/severity-override', {
          params: {
            path: { id },
            query: { revision, ...(justification ? { justification } : {}) },
          },
        }),
      ),
  );

export const useSetAssignee = (id: number) =>
  useFindingMutation(
    id,
    'set-assignee',
    async ({ userId, revision }: { userId: number | null; revision: number }) =>
      unwrap(
        await api.PUT('/findings/{id}/assignee', {
          params: { path: { id } },
          body: { user_id: userId, revision },
        }),
      ),
  );

/** A comment's text and the IDs of pending attachments it binds. */
export interface CommentInput {
  body: string;
  attachmentIds: number[];
}

const commentBody = ({ body, attachmentIds }: CommentInput) =>
  attachmentIds.length > 0 ? { body, attachment_ids: attachmentIds } : { body };

export const useAddComment = (id: number) =>
  useFindingMutation(id, 'add-comment', async (input: CommentInput) =>
    unwrap(
      await api.POST('/findings/{id}/comments', {
        params: { path: { id } },
        body: commentBody(input),
      }),
    ),
  );

export const useEditComment = (findingId: number) =>
  useFindingMutation(
    findingId,
    'edit-comment',
    async ({ id, ...input }: CommentInput & { id: number }) =>
      unwrap(
        await api.PATCH('/comments/{id}', { params: { path: { id } }, body: commentBody(input) }),
      ),
  );

export const useDeleteComment = (findingId: number) =>
  useFindingMutation(findingId, 'delete-comment', async (id: number) => {
    expectOk(await api.DELETE('/comments/{id}', { params: { path: { id } } }));
  });

export type ProposeBody = NonNullable<
  operations['propose-triage-change']['requestBody']
>['content']['application/json'];

/** Proposes a decision or severity change for approval by someone else. */
export const usePropose = (id: number) =>
  useFindingMutation(id, 'propose', async (body: ProposeBody) =>
    unwrap(await api.POST('/findings/{id}/proposals', { params: { path: { id } }, body })),
  );

export const useApproveProposal = (findingId: number) =>
  useFindingMutation(findingId, 'approve-proposal', async (id: number) =>
    unwrap(await api.POST('/proposals/{id}/approve', { params: { path: { id } } })),
  );

export const useRejectProposal = (findingId: number) =>
  useFindingMutation(
    findingId,
    'reject-proposal',
    async ({ id, reason }: { id: number; reason: string }) =>
      unwrap(
        await api.POST('/proposals/{id}/reject', { params: { path: { id } }, body: { reason } }),
      ),
  );

export const useWithdrawProposal = (findingId: number) =>
  useFindingMutation(findingId, 'withdraw-proposal', async (id: number) =>
    unwrap(await api.POST('/proposals/{id}/withdraw', { params: { path: { id } } })),
  );

/** Proposals to review or the caller's own, newest first, page by page. */
export const proposalsQuery = (view: ProposalView, status?: ProposalStatus) =>
  infiniteQueryOptions({
    queryKey: [...proposalsKey, view, status ?? ''],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/proposals', {
          params: {
            query: {
              view,
              ...(status ? { status } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/** Query keys of approval policies. */
export const policyKey = ['triage-policy'] as const;

/** The instance default policy (triage_policy.manage). */
export const instancePolicyQuery = queryOptions({
  queryKey: [...policyKey, 'instance'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/triage-policy', { signal })),
});

/** The policy in force for a product: its own or the inherited default. */
export const productPolicyQuery = (productId: number) =>
  queryOptions({
    queryKey: [...policyKey, 'product', productId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/products/{id}/triage-policy', {
          params: { path: { id: productId } },
          signal,
        }),
      ),
  });

export interface PolicyChangeBody {
  document: TriagePolicyDocument;
  revision: number;
}

/**
 * A change of a policy. Any policy change may change what the caller can do with
 * findings, so cached findings are refreshed too. A conflict reloads the policy.
 */
function usePolicyMutation<TVariables>(
  name: string,
  queryKey: readonly unknown[],
  mutationFn: (variables: TVariables) => Promise<TriagePolicy>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...policyKey, name],
    mutationFn,
    onSuccess: async (data) => {
      queryClient.setQueryData(queryKey, data);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: policyKey }),
        queryClient.invalidateQueries({ queryKey: findingsKey }),
      ]);
    },
    onError: async (error) => {
      if (error instanceof ApiError && error.status === 409) {
        await queryClient.invalidateQueries({ queryKey });
      }
    },
  });
}

export const useSetInstancePolicy = () =>
  usePolicyMutation('set-instance', instancePolicyQuery.queryKey, async (body: PolicyChangeBody) =>
    unwrap(await api.PUT('/triage-policy', { body })),
  );

export const useSetProductPolicy = (productId: number) =>
  usePolicyMutation(
    'set-product',
    productPolicyQuery(productId).queryKey,
    async (body: PolicyChangeBody) =>
      unwrap(
        await api.PUT('/products/{id}/triage-policy', {
          params: { path: { id: productId } },
          body,
        }),
      ),
  );

export const useDeleteProductPolicy = (productId: number) =>
  usePolicyMutation('delete-product', productPolicyQuery(productId).queryKey, async () =>
    unwrap(
      await api.DELETE('/products/{id}/triage-policy', { params: { path: { id: productId } } }),
    ),
  );

/** Query keys of SLA policies. */
export const slaPolicyKey = ['sla-policy'] as const;

/** The instance SLA policy (sla_policy.manage). */
export const instanceSLAPolicyQuery = queryOptions({
  queryKey: [...slaPolicyKey, 'instance'],
  queryFn: async ({ signal }) => unwrap(await api.GET('/sla-policy', { signal })),
});

/** The SLA policy in force for a product: its own or the inherited instance policy. */
export const productSLAPolicyQuery = (productId: number) =>
  queryOptions({
    queryKey: [...slaPolicyKey, 'product', productId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/products/{id}/sla-policy', {
          params: { path: { id: productId } },
          signal,
        }),
      ),
  });

export interface SLAPolicyChangeBody {
  document: SLAPolicyDocument;
  revision: number;
}

/**
 * A change of an SLA policy. Due dates follow in the background (recompute_pending),
 * so findings are not refreshed here. A conflict reloads the policy.
 */
function useSLAPolicyMutation<TVariables>(
  name: string,
  queryKey: readonly unknown[],
  mutationFn: (variables: TVariables) => Promise<SLAPolicy>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...slaPolicyKey, name],
    mutationFn,
    onSuccess: async (data) => {
      queryClient.setQueryData(queryKey, data);
      await queryClient.invalidateQueries({ queryKey: slaPolicyKey });
    },
    onError: async (error) => {
      if (error instanceof ApiError && error.status === 409) {
        await queryClient.invalidateQueries({ queryKey });
      }
    },
  });
}

export const useSetInstanceSLAPolicy = () =>
  useSLAPolicyMutation(
    'set-instance',
    instanceSLAPolicyQuery.queryKey,
    async (body: SLAPolicyChangeBody) => unwrap(await api.PUT('/sla-policy', { body })),
  );

export const useSetProductSLAPolicy = (productId: number) =>
  useSLAPolicyMutation(
    'set-product',
    productSLAPolicyQuery(productId).queryKey,
    async (body: SLAPolicyChangeBody) =>
      unwrap(
        await api.PUT('/products/{id}/sla-policy', {
          params: { path: { id: productId } },
          body,
        }),
      ),
  );

export const useDeleteProductSLAPolicy = (productId: number) =>
  useSLAPolicyMutation('delete-product', productSLAPolicyQuery(productId).queryKey, async () =>
    unwrap(await api.DELETE('/products/{id}/sla-policy', { params: { path: { id: productId } } })),
  );

export type BulkOutput = Schemas['BulkOutputBody'];
export type BulkResult = Schemas['BulkResult'];
export type BulkOutcome = BulkResult['outcome'];
export type BulkDecisionBody = NonNullable<
  operations['bulk-decide-findings']['requestBody']
>['content']['application/json'];
export type BulkMode = BulkDecisionBody['mode'];
/** The states that can be decided in bulk (duplicates need their own original). */
export const bulkStates = [
  'confirmed',
  'false_positive',
  'risk_accepted',
  'not_applicable',
] as const satisfies BulkDecisionBody['state'][];
export const bulkOutcomes = [
  'applied',
  'proposed',
  'unchanged',
  'forbidden',
  'conflict',
  'invalid',
  'not_found',
] as const satisfies BulkOutcome[];
/** The maximum number of findings of one bulk action. */
export const maxBulkItems = 500;

/** A finding of a bulk change and the revision the change is based on. */
export interface BulkItem {
  id: number;
  revision: number;
}

/**
 * A change of many findings. Every outcome is reported per finding, so the request
 * succeeds even when some findings were not changed; all finding data is refreshed.
 */
function useBulkMutation<TVariables>(
  name: string,
  mutationFn: (variables: TVariables) => Promise<BulkOutput>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...findingsKey, 'bulk', name],
    mutationFn,
    onSettled: async () => {
      await queryClient.invalidateQueries({ queryKey: findingsKey });
    },
  });
}

export const useBulkDecide = () =>
  useBulkMutation('decide', async (body: BulkDecisionBody) =>
    unwrap(await api.POST('/findings/bulk/decisions', { body })),
  );

export const useBulkAssign = () =>
  useBulkMutation(
    'assign',
    async ({ items, userId }: { items: BulkItem[]; userId: number | null }) =>
      unwrap(await api.POST('/findings/bulk/assignee', { body: { items, user_id: userId } })),
  );

export const useBulkComment = () =>
  useBulkMutation('comment', async ({ ids, body }: { ids: number[]; body: string }) =>
    unwrap(await api.POST('/findings/bulk/comments', { body: { finding_ids: ids, body } })),
  );

export type SavedFilter = Schemas['SavedFilter'];

/** Query keys of saved filters. */
export const savedFiltersKey = ['saved-filters'] as const;

/**
 * The saved filters the caller can use: personal, of the caller's teams
 * and of the instance, grouped by scope. teamId adds a team's filters for callers
 * whose roles are global.
 */
export const savedFiltersQuery = (teamId?: number) =>
  queryOptions({
    queryKey: [...savedFiltersKey, teamId ?? null],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET('/saved-filters', {
          params: { query: teamId === undefined ? {} : { team_id: teamId } },
          signal,
        }),
      ).items,
  });

function useSavedFilterMutation<TVariables, TData>(
  name: string,
  mutationFn: (variables: TVariables) => Promise<TData>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...savedFiltersKey, name],
    mutationFn,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: savedFiltersKey });
    },
  });
}

export type NewSavedFilter = Schemas['NewSavedFilterBody'];

export const useCreateSavedFilter = () =>
  useSavedFilterMutation('create', async (body: NewSavedFilter) =>
    unwrap(await api.POST('/saved-filters', { body })),
  );

export const useUpdateSavedFilter = () =>
  useSavedFilterMutation(
    'update',
    async ({ id, ...body }: { id: number; name: string; query: string }) =>
      unwrap(await api.PUT('/saved-filters/{id}', { params: { path: { id } }, body })),
  );

export const useDeleteSavedFilter = () =>
  useSavedFilterMutation('delete', async (id: number) => {
    expectOk(await api.DELETE('/saved-filters/{id}', { params: { path: { id } } }));
  });
