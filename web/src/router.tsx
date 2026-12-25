import type { QueryClient } from '@tanstack/react-query';
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  notFound,
  redirect,
} from '@tanstack/react-router';

import { AppShell } from '@/components/app-shell';
import { ServiceAccountPage } from '@/features/access/service-account-page';
import { ServiceAccountsPage } from '@/features/access/service-accounts-page';
import { UserPage } from '@/features/access/user-page';
import { UsersPage } from '@/features/access/users-page';
import { type AuditSearch, AuditPage } from '@/features/audit/audit-page';
import { AccountPage } from '@/features/auth/account-page';
import { LoginPage } from '@/features/auth/login-page';
import { safeRedirect } from '@/features/auth/safe-redirect';
import { parseSSOError, type SSOErrorReason } from '@/features/auth/sso';
import { type CurrentUser, restrictionPaths, sessionQuery } from '@/features/auth/session';
import { MFASetupPage, PasswordSetupPage } from '@/features/auth/setup-pages';
import { AssessmentPage } from '@/features/assessments/assessment-page';
import { AssessmentsPage, NewAssessmentPage } from '@/features/assessments/assessments-page';
import { DraftPage, NewDraftPage } from '@/features/assessments/draft-page';
import { AssetPage } from '@/features/catalog/asset-page';
import { ProductPage } from '@/features/catalog/product-page';
import { ProductsPage } from '@/features/catalog/products-page';
import { TagsPage } from '@/features/catalog/tags-page';
import { TeamPage } from '@/features/catalog/team-page';
import { TeamsPage } from '@/features/catalog/teams-page';
import { ComponentPage } from '@/features/components/component-page';
import { ComponentsPage } from '@/features/components/components-page';
import { validateComponentSearch, validateComponentsSearch } from '@/features/components/search';
import { FindingPage } from '@/features/findings/finding-page';
import { FindingsPage } from '@/features/findings/findings-page';
import { InstancePolicyPage } from '@/features/findings/policy';
import { InstanceSLAPolicyPage } from '@/features/findings/sla';
import { IntelPage } from '@/features/intel/intel-page';
import { LicensePolicyPage } from '@/features/licenses/license-policy';
import { RiskPolicyPage } from '@/features/risk/risk-policy';
import { ProposalsPage } from '@/features/findings/proposals-page';
import { validateFindingsSearch } from '@/features/findings/search';
import { HomePage } from '@/features/home/home-page';
import { NewFindingPage } from '@/features/manual/new-finding-page';
import { NotFoundPage } from '@/features/not-found/not-found-page';
import { JiraConnectionsPage } from '@/features/jira/connections-page';
import { EmailDeliveriesPage } from '@/features/notifications/email-deliveries-page';
import { NotificationsPage } from '@/features/notifications/notifications-page';
import { ScanPage } from '@/features/scans/scan-page';
import { ScansPage } from '@/features/scans/scans-page';

export interface RouterContext {
  queryClient: QueryClient;
}

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: AppShell,
  notFoundComponent: NotFoundPage,
});

interface LoginSearch {
  redirect?: string | undefined;
  /** The reason of a failed single sign-on login. */
  sso_error?: SSOErrorReason | undefined;
}

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  validateSearch: (search: Record<string, unknown>): LoginSearch => ({
    redirect: typeof search.redirect === 'string' ? search.redirect : undefined,
    sso_error: parseSSOError(search.sso_error),
  }),
  beforeLoad: async ({ context, search }) => {
    // Already logged in: go straight to the target.
    if (await currentUser(context.queryClient)) {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- TanStack Router's redirect API.
      throw redirect({ href: safeRedirect(search.redirect) });
    }
  },
  component: LoginPage,
});

/** Returns the cached session, asking the server only if nothing is cached yet. */
function currentUser(queryClient: QueryClient) {
  return queryClient.query({ ...sessionQuery, staleTime: 'static' });
}

/**
 * Layout route for everything that requires a session. A restricted session is kept
 * on the page of its restriction: the server refuses everything else.
 */
const authenticatedRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'authenticated',
  beforeLoad: async ({ context, location }) => {
    const user = await currentUser(context.queryClient);
    if (!user) {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- TanStack Router's redirect API.
      throw redirect({ to: '/login', search: { redirect: location.href } });
    }
    const required = user.restriction && restrictionPaths[user.restriction];
    if (required && location.pathname !== required) {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- TanStack Router's redirect API.
      throw redirect({ to: required });
    }
    return { user };
  },
});

/** A setup page without its restriction (done, or opened directly) leads home. */
function leaveUnlessRestricted(user: CurrentUser, path: string) {
  if (!user.restriction || restrictionPaths[user.restriction] !== path) {
    // eslint-disable-next-line @typescript-eslint/only-throw-error -- TanStack Router's redirect API.
    throw redirect({ to: '/' });
  }
}

const passwordSetupRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/setup/password',
  beforeLoad: ({ context }) => {
    leaveUnlessRestricted(context.user, '/setup/password');
  },
  component: PasswordSetupPage,
});

const mfaSetupRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/setup/mfa',
  beforeLoad: ({ context }) => {
    leaveUnlessRestricted(context.user, '/setup/mfa');
  },
  component: MFASetupPage,
});

/**
 * Parses an object ID path parameter. IDs stay strings in the route params (so
 * links can be built from them directly) and are validated here; anything that
 * is not a positive integer is a "page not found".
 */
function parseId(value: string): number {
  const id = Number(value);
  if (!/^[1-9][0-9]{0,18}$/.test(value) || !Number.isSafeInteger(id)) {
    // eslint-disable-next-line @typescript-eslint/only-throw-error -- TanStack Router's notFound API.
    throw notFound();
  }
  return id;
}

const indexRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/',
  component: HomePage,
});

const accountRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/account',
  component: AccountPage,
});

const teamsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/teams',
  component: TeamsPage,
});

const teamRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/teams/$teamId',
  beforeLoad: ({ params }) => ({ teamId: parseId(params.teamId) }),
  component: function TeamRoute() {
    const { teamId } = teamRoute.useRouteContext();
    // Keyed by ID: navigating between teams starts with fresh page state.
    return <TeamPage key={teamId} teamId={teamId} />;
  },
});

const productsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/products',
  component: ProductsPage,
});

const productRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/products/$productId',
  beforeLoad: ({ params }) => ({ productId: parseId(params.productId) }),
  component: function ProductRoute() {
    const { productId } = productRoute.useRouteContext();
    return <ProductPage key={productId} productId={productId} />;
  },
});

const assetRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/assets/$assetId',
  beforeLoad: ({ params }) => ({ assetId: parseId(params.assetId) }),
  component: function AssetRoute() {
    const { assetId } = assetRoute.useRouteContext();
    return <AssetPage key={assetId} assetId={assetId} />;
  },
});

/** Enters a finding by hand on the asset. */
const newFindingRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/assets/$assetId/findings/new',
  beforeLoad: ({ params }) => ({ assetId: parseId(params.assetId) }),
  component: function NewFindingRoute() {
    const { assetId } = newFindingRoute.useRouteContext();
    return <NewFindingPage key={assetId} assetId={assetId} />;
  },
});

/** Assessments, their drafts and publication. */
const assessmentsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/assessments',
  component: AssessmentsPage,
});

const newAssessmentRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/assessments/new',
  component: NewAssessmentPage,
});

const assessmentRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/assessments/$assessmentId',
  beforeLoad: ({ params }) => ({ assessmentId: parseId(params.assessmentId) }),
  component: function AssessmentRoute() {
    const { assessmentId } = assessmentRoute.useRouteContext();
    return <AssessmentPage key={assessmentId} assessmentId={assessmentId} />;
  },
});

const newDraftRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/assessments/$assessmentId/drafts/new',
  beforeLoad: ({ params }) => ({ assessmentId: parseId(params.assessmentId) }),
  component: function NewDraftRoute() {
    const { assessmentId } = newDraftRoute.useRouteContext();
    return <NewDraftPage key={assessmentId} assessmentId={assessmentId} />;
  },
});

const draftRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/drafts/$draftId',
  beforeLoad: ({ params }) => ({ draftId: parseId(params.draftId) }),
  component: function DraftRoute() {
    const { draftId } = draftRoute.useRouteContext();
    return <DraftPage key={draftId} draftId={draftId} />;
  },
});

const scansRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/scans',
  component: ScansPage,
});

/** triagexctl prints links to this page. */
const scanRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/scans/$scanId',
  beforeLoad: ({ params }) => ({ scanId: parseId(params.scanId) }),
  component: function ScanRoute() {
    const { scanId } = scanRoute.useRouteContext();
    return <ScanPage key={scanId} scanId={scanId} />;
  },
});

const componentsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/components',
  validateSearch: validateComponentsSearch,
  component: function ComponentsRoute() {
    const search = componentsRoute.useSearch();
    const navigate = componentsRoute.useNavigate();
    return (
      <ComponentsPage
        search={search}
        onSearchChange={(next) => void navigate({ search: next, replace: true })}
      />
    );
  },
});

const componentRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/components/$componentId',
  validateSearch: validateComponentSearch,
  beforeLoad: ({ params }) => ({ componentId: parseId(params.componentId) }),
  component: function ComponentRoute() {
    const { componentId } = componentRoute.useRouteContext();
    const search = componentRoute.useSearch();
    const navigate = componentRoute.useNavigate();
    return (
      <ComponentPage
        key={componentId}
        componentId={componentId}
        search={search}
        onSearchChange={(next) => void navigate({ search: next, replace: true })}
      />
    );
  },
});

const findingsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/findings',
  validateSearch: validateFindingsSearch,
  component: function FindingsRoute() {
    const search = findingsRoute.useSearch();
    const navigate = findingsRoute.useNavigate();
    return (
      <FindingsPage
        search={search}
        onSearchChange={(next) => void navigate({ search: next, replace: true })}
      />
    );
  },
});

const findingRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/findings/$findingId',
  beforeLoad: ({ params }) => ({ findingId: parseId(params.findingId) }),
  component: function FindingRoute() {
    const { findingId } = findingRoute.useRouteContext();
    return <FindingPage key={findingId} findingId={findingId} />;
  },
});

const proposalsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/proposals',
  component: ProposalsPage,
});

const triagePolicyRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/triage-policy',
  component: InstancePolicyPage,
});

const slaPolicyRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/sla-policy',
  component: InstanceSLAPolicyPage,
});

const licensePolicyRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/license-policy',
  component: LicensePolicyPage,
});

const riskPolicyRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/risk-policy',
  component: RiskPolicyPage,
});

const intelRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/vulnerability-intelligence',
  component: IntelPage,
});

const tagsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/tags',
  component: TagsPage,
});

export interface UsersSearch {
  /** Only the people disabled for single sign-on inactivity. */
  disabled?: 'sso_inactive';
}

const usersRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/users',
  validateSearch: (search: Record<string, unknown>): UsersSearch =>
    search.disabled === 'sso_inactive' ? { disabled: 'sso_inactive' } : {},
  component: function UsersRoute() {
    const { disabled } = usersRoute.useSearch();
    return <UsersPage ssoInactive={disabled === 'sso_inactive'} />;
  },
});

const userRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/users/$userId',
  beforeLoad: ({ params }) => ({ userId: parseId(params.userId) }),
  component: function UserRoute() {
    const { userId } = userRoute.useRouteContext();
    return <UserPage key={userId} userId={userId} />;
  },
});

/** A positive integer search parameter, or undefined. */
function searchId(value: unknown): number | undefined {
  const id = typeof value === 'number' ? value : Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : undefined;
}

/** A short string search parameter, or undefined. */
function searchText(value: unknown): string | undefined {
  if (typeof value === 'number') {
    return String(value);
  }
  return typeof value === 'string' && value !== '' && value.length <= 128 ? value : undefined;
}

interface ServiceAccountsSearch {
  team?: number | undefined;
}

const serviceAccountsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/service-accounts',
  validateSearch: (search: Record<string, unknown>): ServiceAccountsSearch => ({
    team: searchId(search.team),
  }),
  component: function ServiceAccountsRoute() {
    const { team } = serviceAccountsRoute.useSearch();
    // Keyed by team: following a link from another team page resets the filter.
    return <ServiceAccountsPage key={team ?? 0} teamId={team ?? 0} />;
  },
});

const serviceAccountRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/service-accounts/$serviceAccountId',
  beforeLoad: ({ params }) => ({ serviceAccountId: parseId(params.serviceAccountId) }),
  component: function ServiceAccountRoute() {
    const { serviceAccountId } = serviceAccountRoute.useRouteContext();
    return <ServiceAccountPage key={serviceAccountId} serviceAccountId={serviceAccountId} />;
  },
});

const auditRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/audit',
  validateSearch: (search: Record<string, unknown>): AuditSearch => {
    const targetType = searchText(search.targetType);
    return {
      actor: searchId(search.actor),
      targetType,
      targetId: targetType ? searchText(search.targetId) : undefined,
    };
  },
  component: function AuditRoute() {
    return <AuditPage search={auditRoute.useSearch()} />;
  },
});

const notificationsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/notifications',
  component: NotificationsPage,
});

const emailDeliveriesRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/email-deliveries',
  component: EmailDeliveriesPage,
});

const jiraConnectionsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: '/jira-connections',
  component: JiraConnectionsPage,
});

const routeTree = rootRoute.addChildren([
  loginRoute,
  authenticatedRoute.addChildren([
    indexRoute,
    passwordSetupRoute,
    mfaSetupRoute,
    accountRoute,
    teamsRoute,
    teamRoute,
    productsRoute,
    productRoute,
    assetRoute,
    newFindingRoute,
    assessmentsRoute,
    newAssessmentRoute,
    assessmentRoute,
    newDraftRoute,
    draftRoute,
    scansRoute,
    scanRoute,
    findingsRoute,
    findingRoute,
    componentsRoute,
    componentRoute,
    proposalsRoute,
    triagePolicyRoute,
    slaPolicyRoute,
    licensePolicyRoute,
    riskPolicyRoute,
    intelRoute,
    tagsRoute,
    usersRoute,
    userRoute,
    serviceAccountsRoute,
    serviceAccountRoute,
    auditRoute,
    notificationsRoute,
    emailDeliveriesRoute,
    jiraConnectionsRoute,
  ]),
]);

export function createAppRouter(queryClient: QueryClient) {
  return createRouter({
    routeTree,
    context: { queryClient },
    defaultPreload: 'intent',
    // Route loaders use TanStack Query, which has its own cache.
    defaultPreloadStaleTime: 0,
    scrollRestoration: true,
  });
}

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
