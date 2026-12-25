import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import type { FindingDetail } from '@/features/findings/api';
import { queryToSearch, searchToQuery, validateFindingsSearch } from '@/features/findings/search';
import { renderWithQuery, renderWithRouter } from '@/test/render';

import type { RiskPolicy, RiskPolicyDocument } from './api';
import { RiskBadge } from './badges';
import { FindingRiskPanel } from './finding-risk';
import { RiskPolicyPage } from './risk-policy';

const document: RiskPolicyDocument = {
  schema_version: 1,
  severity: { critical: 70, high: 50, medium: 30, low: 10, info: 0, unknown: 50 },
  kev: 30,
  epss: { points: 25, full_at: 0.5 },
  criticality: { critical: 1.25, high: 1.1, medium: 1, low: 0.8 },
  exposure: { internet_facing: 1.25, internal: 1, isolated: 0.7, unknown: 1 },
  environment: { production: 1, staging: 0.9, development: 0.7, test: 0.7, none: 1 },
  tags: [{ tag: 'pci', modifier: 10 }],
  priorities: { p1: 80, p2: 60, p3: 35 },
};

function policy(overrides: Partial<RiskPolicy> = {}): RiskPolicy {
  return { document, revision: 0, formula_version: 1, pending_products: 0, ...overrides };
}

function user(permissions: CurrentUser['permissions']): CurrentUser {
  return { id: 1, username: 'alice', display_name: 'Alice', service_account: false, permissions };
}

const lead = user([{ permission: 'risk_policy.manage', scope_type: 'global' }]);
const member = user([{ permission: 'finding.view', scope_type: 'team', scope_id: 1 }]);

interface Call {
  method: string;
  path: string;
  body: unknown;
}

function mockApi(routes: Record<string, (call: Call) => Response>) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request;
    const url = new URL(request.url);
    const text = request.method === 'GET' ? '' : await request.text();
    const call = {
      method: request.method,
      path: url.pathname,
      body: text ? (JSON.parse(text) as unknown) : undefined,
    };
    calls.push(call);
    const route = routes[`${request.method} ${url.pathname}`];
    return route
      ? route(call)
      : Response.json({ title: 'Not Found', status: 404 }, { status: 404 });
  });
  return calls;
}

describe('RiskBadge', () => {
  it('shows the band and the score', () => {
    renderWithQuery(<RiskBadge risk={{ score: 87, priority: 'p1' }} />);
    const badge = screen.getByTitle('Risk score 87 of 100: P1 – act now');
    expect(badge).toHaveTextContent('P187');
  });

  it('shows a dash without a score', () => {
    renderWithQuery(<RiskBadge risk={undefined} />);
    expect(screen.getByText('–')).toBeInTheDocument();
  });
});

describe('FindingRiskPanel', () => {
  const finding = {
    risk: { score: 70, priority: 'p2' },
    risk_breakdown: {
      formula_version: 1,
      score: 87,
      pending: true,
      severity: 'high',
      base: 50,
      threat_source: 'epss',
      threat: 12.5,
      epss_band: '0.25',
      criticality: 'high',
      criticality_multiplier: 1.1,
      exposure: 'internet_facing',
      exposure_multiplier: 1.25,
      environment: 'production',
      environment_multiplier: 1,
      tags: [{ tag: 'pci', modifier: 10 }],
      tag_total: 10,
    },
  } as unknown as FindingDetail;

  it('explains the score and says when the stored one is being updated', async () => {
    renderWithRouter(<FindingRiskPanel finding={finding} />);
    const panel = await screen.findByRole('region', { name: /Risk score 87/ });
    expect(within(panel).getByText('50 points (High)')).toBeInTheDocument();
    expect(
      within(panel).getByText('+12.5 points from the EPSS score (band 0.25)'),
    ).toBeInTheDocument();
    expect(within(panel).getByText('Internet-facing: × 1.25')).toBeInTheDocument();
    expect(within(panel).getByText(/pci \+10/)).toBeInTheDocument();
    expect(within(panel).getByText(/formula version 1/)).toBeInTheDocument();
    expect(within(panel).getByText(/stored score \(70\) is being updated/)).toBeInTheDocument();
  });

  it('shows nothing without a breakdown', () => {
    const without: FindingDetail = { ...finding };
    delete without.risk_breakdown;
    renderWithQuery(<FindingRiskPanel finding={without} />);
    expect(screen.queryByRole('region')).toBeNull();
  });
});

describe('RiskPolicyPage', () => {
  it('shows the weights read-only to people who view findings', async () => {
    mockApi({ 'GET /api/v1/risk-policy': () => Response.json(policy({ pending_products: 2 })) });
    renderWithQuery(<RiskPolicyPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, member);
    });

    const kev = await screen.findByLabelText('KEV points');
    expect(kev).toHaveValue(30);
    expect(kev).toBeDisabled();
    expect(screen.getByText('The scores of 2 products are being updated.')).toBeInTheDocument();
    expect(screen.getByRole('row', { name: /pci/ })).toHaveTextContent('+10');
    expect(screen.queryByRole('button', { name: 'Save risk policy' })).toBeNull();
  });

  it('changes weights and tags and saves them with the revision', async () => {
    let current = policy();
    const calls = mockApi({
      'GET /api/v1/risk-policy': () => Response.json(current),
      'GET /api/v1/tags': () =>
        Response.json({
          items: [
            { id: 1, name: 'pci', key: 'pci', value: '', products: 0, assets: 1 },
            { id: 2, name: 'env:legacy', key: 'env', value: 'legacy', products: 1, assets: 0 },
          ],
        }),
      'PUT /api/v1/risk-policy': (call) => {
        current = policy({
          revision: 1,
          pending_products: 3,
          document: (call.body as { document: RiskPolicyDocument }).document,
        });
        return Response.json(current);
      },
    });
    renderWithQuery(<RiskPolicyPage />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, lead);
    });
    const ui = userEvent.setup();

    const kev = await screen.findByLabelText('KEV points');
    await ui.clear(kev);
    await ui.type(kev, '40');
    const tag = screen.getByLabelText('Tag');
    await ui.type(tag, 'nope');
    await ui.click(screen.getByRole('button', { name: 'Add' }));
    expect(screen.getByRole('alert')).toHaveTextContent('nope is not a tag of the catalog.');
    await ui.clear(tag);
    await ui.type(tag, 'env:legacy');
    const modifier = screen.getByLabelText('Modifier');
    await ui.clear(modifier);
    await ui.type(modifier, '-5');
    await ui.click(screen.getByRole('button', { name: 'Add' }));
    await ui.click(screen.getByRole('button', { name: 'Remove pci' }));
    await ui.click(screen.getByRole('button', { name: 'Save risk policy' }));

    expect(
      await screen.findByText('The risk policy was saved. Stored scores are being updated.'),
    ).toBeInTheDocument();
    const put = calls.find((c) => c.method === 'PUT');
    expect(put?.body).toEqual({
      revision: 0,
      document: { ...document, kev: 40, tags: [{ tag: 'env:legacy', modifier: -5 }] },
    });
    expect(screen.getByText('The scores of 3 products are being updated.')).toBeInTheDocument();
  });
});

describe('risk filters in the findings search', () => {
  it('keeps priorities and a minimum score, and drops invalid ones', () => {
    expect(
      validateFindingsSearch({ priority: ['p1', 'p9', 'p3'], riskMin: '80', sort: '-risk' }),
    ).toMatchObject({ priority: ['p1', 'p3'], riskMin: 80, sort: undefined });
    expect(validateFindingsSearch({ riskMin: '101' }).riskMin).toBeUndefined();
    const query = searchToQuery({ priority: ['p1'], riskMin: 50, sort: 'severity' });
    expect(query).toBe('priority=p1&risk_min=50&sort=severity&triage=active');
    expect(queryToSearch(query)).toMatchObject({ priority: ['p1'], riskMin: 50, sort: 'severity' });
  });
});
