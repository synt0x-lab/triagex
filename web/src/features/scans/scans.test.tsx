import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { api } from '@/api/client';
import { type CurrentUser, sessionQueryKey } from '@/features/auth/session';
import { renderWithQuery, renderWithRouter } from '@/test/render';

import { type Scan, uploadForm } from './api';
import { formatBytes, guessFormat, scanTool } from './format';
import { ScanList } from './scan-list';
import { ScanPage } from './scan-page';
import { UploadForm } from './upload-form';

const at = '2026-11-14T09:00:00Z';

/** A scan before processing: no asset, tool or counts yet. */
function queuedScan(overrides: Partial<Scan> = {}): Scan {
  return {
    id: 42,
    product: { id: 2, slug: 'checkout', name: 'Checkout' },
    format: 'sarif',
    status: 'queued',
    close_missing: true,
    requested: {},
    target_count: 0,
    report: { compressed: true, sha256: 'ab'.repeat(32), size: 2048 },
    uploaded_at: at,
    uploader: { id: 9, name: 'checkout-ci', token_id: 3 },
    ...overrides,
  };
}

function scan(overrides: Partial<Scan> = {}): Scan {
  return queuedScan({
    status: 'succeeded',
    asset: { id: 5, name: 'github.com/acme/checkout', type: 'repository' },
    version: { id: 10, name: 'main' },
    target_count: 1,
    tool: { name: 'golangci-lint', version: '2.6.0' },
    report: { compressed: true, sha256: 'ab'.repeat(32), size: 2048, contains_secrets: false },
    stats: {
      findings: 3,
      by_severity: { critical: 0, high: 1, medium: 2, low: 0, info: 0, unknown: 0 },
      by_kind: { vulnerability: 0, weakness: 3, misconfiguration: 0, secret: 0, license: 0 },
      changes: {
        new: 2,
        unchanged: 1,
        reopened: 0,
        mitigated: 4,
        held: 0,
        duplicates: 0,
        assigned: 0,
      },
      skipped: {},
      targets: [],
      warnings: [],
      unknown_targets: 0,
      tools: [{ name: 'golangci-lint', version: '2.6.0' }],
      asset_created: false,
      version_created: true,
      version_reactivated: false,
    },
    ...overrides,
  });
}

function user(permissions: CurrentUser['permissions']): CurrentUser {
  return { id: 1, username: 'ada', display_name: 'Ada', service_account: false, permissions };
}

const viewer = user([{ permission: 'scan.view', scope_type: 'product', scope_id: 2 }]);
const reader = user([
  { permission: 'scan.view', scope_type: 'team', scope_id: 1 },
  { permission: 'scan.report.read', scope_type: 'team', scope_id: 1 },
]);
const analyst = user([
  { permission: 'scan.view', scope_type: 'team', scope_id: 1 },
  { permission: 'scan.report.read', scope_type: 'team', scope_id: 1 },
  { permission: 'scan.report.read_sensitive', scope_type: 'team', scope_id: 1 },
]);
const secretReport = {
  compressed: false,
  sha256: 'cd'.repeat(32),
  size: 512,
  contains_secrets: true,
};

const product = {
  id: 2,
  team: { id: 1, slug: 'payments', name: 'Payments', archived: false },
  slug: 'checkout',
  name: 'Checkout',
  criticality: 'high',
  auto_create_assets: true,
  archived: false,
};

/** Answers GET requests by path and records the others. */
function mockApi(responses: Record<string, unknown>) {
  const requests: Request[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const request = input as Request;
    const path = new URL(request.url).pathname;
    if (request.method !== 'GET') {
      requests.push(request);
      return Promise.resolve(Response.json(queuedScan(), { status: 202 }));
    }
    const body = responses[path];
    return Promise.resolve(
      body === undefined
        ? Response.json({ title: 'Not Found', status: 404 }, { status: 404 })
        : Response.json(body),
    );
  });
  return requests;
}

describe('format helpers', () => {
  it('guesses the format from the file name', () => {
    expect(guessFormat('golangci-lint.sarif')).toBe('sarif');
    expect(guessFormat('results.SARIF.json.gz')).toBe('sarif');
    expect(guessFormat('image.trivy.json')).toBe('trivy');
    expect(guessFormat('weekly_abc123.nessus')).toBe('nessus');
    expect(guessFormat('zap-report.json')).toBe('zap-json');
    expect(guessFormat('ZAP-report.xml.gz')).toBe('zap-xml');
    expect(guessFormat('burp-issues.xml')).toBe('burp-xml');
    expect(guessFormat('issues.xml')).toBeUndefined();
    expect(guessFormat('report.json')).toBeUndefined();
  });

  it('formats sizes with binary units', () => {
    expect(formatBytes(512, 'en')).toBe('512 byte');
    expect(formatBytes(2048, 'en')).toBe('2 kB');
    expect(formatBytes(1.5 * 1024 * 1024, 'en')).toBe('1.5 MB');
  });

  it('names the tool, or the format before processing', () => {
    expect(scanTool(scan())).toBe('golangci-lint 2.6.0');
    expect(scanTool(queuedScan({ format: 'trivy' }))).toBe('TRIVY');
  });
});

describe('uploadForm', () => {
  it('sends the file last and leaves out empty fields', () => {
    const file = new File(['{}'], 'r.sarif');
    const form = uploadForm({
      product: 'checkout',
      format: 'sarif',
      file,
      asset: '  ',
      version: ' main ',
      full: true,
    });
    expect([...form.keys()]).toEqual(['product', 'format', 'version', 'close_missing', 'file']);
    expect(form.get('version')).toBe('main');
    expect(form.get('close_missing')).toBe('true');
  });
});

describe('UploadForm', () => {
  it('uploads the chosen file with the guessed format', async () => {
    // jsdom's FormData and File are foreign to Node's fetch, which would serialize
    // the form as a string: check the form handed to the API client instead.
    const post = vi
      .spyOn(api, 'POST')
      .mockResolvedValue({ data: queuedScan(), response: new Response() });
    const onDone = vi.fn();
    renderWithQuery(<UploadForm product="checkout" onDone={onDone} onCancel={vi.fn()} />);

    const ui = userEvent.setup();
    const upload = screen.getByRole('button', { name: 'Upload' });
    expect(upload).toBeDisabled();
    await ui.upload(
      screen.getByLabelText('Report file'),
      new File(['{}'], 'image.trivy.json', { type: 'application/json' }),
    );
    expect(screen.getByLabelText('Format')).toHaveValue('trivy');
    await ui.click(upload);

    await vi.waitFor(() => {
      expect(onDone).toHaveBeenCalledOnce();
    });
    expect(post).toHaveBeenCalledOnce();
    // The client's overloads defeat the mock's argument types.
    const [path, init] = post.mock.lastCall as unknown as [string, { body: unknown }];
    expect(path).toBe('/scans');
    const form = init.body as FormData;
    expect(form).toBeInstanceOf(FormData);
    expect([...form.keys()]).toEqual(['product', 'format', 'close_missing', 'file']);
    // People upload partial scans unless they choose a full one.
    expect(form.get('close_missing')).toBe('false');
    expect(form.get('product')).toBe('checkout');
    expect(form.get('format')).toBe('trivy');
    expect((form.get('file') as File).name).toBe('image.trivy.json');
  });

  it('explains a rejected upload', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json(
        {
          title: 'Conflict',
          status: 409,
          errors: [{ message: 'archived', value: { reason: 'archived' } }],
        },
        { status: 409 },
      ),
    );
    renderWithQuery(<UploadForm product="checkout" onDone={vi.fn()} onCancel={vi.fn()} />);

    const ui = userEvent.setup();
    await ui.upload(screen.getByLabelText('Report file'), new File(['{}'], 'r.sarif'));
    await ui.click(screen.getByRole('button', { name: 'Upload' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The product or asset is archived and accepts no uploads.',
    );
  });

  it('explains that a full scan needs the triage permission', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json(
        {
          title: 'Forbidden',
          status: 403,
          errors: [{ message: 'full_scan', value: { reason: 'full_scan' } }],
        },
        { status: 403 },
      ),
    );
    renderWithQuery(<UploadForm product="checkout" onDone={vi.fn()} onCancel={vi.fn()} />);

    const ui = userEvent.setup();
    await ui.upload(screen.getByLabelText('Report file'), new File(['{}'], 'r.sarif'));
    await ui.click(screen.getByLabelText('Full scan'));
    await ui.click(screen.getByRole('button', { name: 'Upload' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Uploading a full scan needs the permission to triage findings in this product.',
    );
  });
});

describe('ScanList', () => {
  it('lists scans with their changes', async () => {
    mockApi({ '/api/v1/scans': { items: [scan()] } });
    renderWithRouter(<ScanList filter={{ productId: 2 }} showProduct />);

    expect(await screen.findByText('Succeeded')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Checkout' })).toHaveAttribute('href', '/products/2');
    expect(screen.getByRole('link', { name: 'github.com/acme/checkout' })).toHaveAttribute(
      'href',
      '/assets/5',
    );
    expect(screen.getByText('2 new, 0 reopened, 4 mitigated')).toBeInTheDocument();
  });
});

describe('ScanPage', () => {
  it('shows the result and offers the report to permitted users', async () => {
    mockApi({ '/api/v1/scans/42': scan(), '/api/v1/products/2': product });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, reader);
    });

    expect(await screen.findByRole('heading', { name: 'Scan 42' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Result: 3 findings' })).toBeInTheDocument();
    expect(screen.getByText('The import created the version.')).toBeInTheDocument();
    // The team-wide grant applies once the product's team is known.
    expect(await screen.findByRole('link', { name: 'Download' })).toHaveAttribute(
      'href',
      '/api/v1/scans/42/report',
    );
  });

  it('lists the assets of a report with several scan targets and its warnings', async () => {
    const stats = scan().stats;
    if (!stats) {
      throw new Error('the fixture has stats');
    }
    mockApi({
      '/api/v1/scans/42': queuedScan({
        status: 'succeeded',
        format: 'nessus',
        target_count: 2,
        targets: [
          {
            asset: { id: 5, name: 'a.example.internal', type: 'host' },
            version: { id: 10, name: 'current' },
            status: 'applied',
            findings: 2,
            changes: {
              new: 2,
              unchanged: 0,
              reopened: 0,
              mitigated: 0,
              held: 0,
              duplicates: 0,
              assigned: 0,
            },
            partial: true,
          },
          {
            asset: { id: 6, name: 'b.example.internal', type: 'host' },
            version: { id: 11, name: 'current' },
            status: 'superseded',
            findings: 1,
            partial: false,
          },
        ],
        stats: {
          ...stats,
          skipped: { informational: 4, other_target: 30 },
          warnings: [
            { code: 'credentialed_checks_failed', asset_type: 'host', asset: 'a.example.internal' },
            { code: 'unknown_target', asset_type: 'host', asset: 'c.example.internal' },
          ],
          unknown_targets: 22,
        },
      }),
      '/api/v1/products/2': product,
    });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, reader);
    });

    expect(
      await screen.findByRole('heading', { name: 'Imported into 2 assets' }),
    ).toBeInTheDocument();
    expect(screen.getByText('2 scan targets')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'b.example.internal' })).toHaveAttribute(
      'href',
      '/assets/6',
    );
    expect(screen.getByText('Superseded')).toBeInTheDocument();
    expect(screen.getByText('Informational (Nessus)')).toBeInTheDocument();
    expect(screen.getByText('Applied, partial: nothing mitigated')).toBeInTheDocument();
    const warnings = screen.getByRole('status');
    expect(warnings).toHaveTextContent('Credentialed checks failed on a.example.internal');
    expect(warnings).toHaveTextContent('Unknown target c.example.internal');
    expect(warnings).toHaveTextContent('… and 21 more unknown targets.');
  });

  it('explains a scan without any target, and the limit of Burp reports', async () => {
    const stats = scan().stats;
    if (!stats) {
      throw new Error('the fixture has stats');
    }
    mockApi({
      '/api/v1/scans/42': queuedScan({
        status: 'succeeded',
        format: 'burp-xml',
        target_count: 0,
        stats: {
          ...stats,
          findings: 0,
          unknown_targets: 1,
          warnings: [
            { code: 'unknown_target', asset_type: 'web_application', asset: 'https://cdn.example' },
          ],
        },
      }),
      '/api/v1/products/2': product,
    });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, reader);
    });

    expect(
      await screen.findByText(/None of the scan targets in the report is an asset of this product/),
    ).toBeInTheDocument();
    expect(screen.getByText(/Burp Suite reports list issues only/)).toBeInTheDocument();
    expect(screen.queryByText(/more unknown target/)).not.toBeInTheDocument();
  });

  it('explains a failed scan and hides the report without permission', async () => {
    mockApi({
      '/api/v1/scans/42': queuedScan({
        status: 'failed',
        requested: { version: 'main' },
        error: { code: 'no_asset', message: 'the report names no asset' },
      }),
      '/api/v1/products/2': product,
    });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, viewer);
    });

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Neither the upload nor the report names the scanned asset.');
    expect(alert).toHaveTextContent('the report names no asset');
    expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
  });

  it('marks reports with secrets and offers them only to security roles', async () => {
    mockApi({ '/api/v1/scans/42': scan({ report: secretReport }), '/api/v1/products/2': product });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, reader);
    });

    expect(await screen.findByText('Contains secrets')).toBeInTheDocument();
    expect(
      await screen.findByText('The report contains secrets: only security roles can download it.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
  });

  it('treats reports of unknown content as sensitive', async () => {
    mockApi({
      '/api/v1/scans/42': queuedScan({
        status: 'failed',
        error: { code: 'invalid_json', message: 'x' },
      }),
      '/api/v1/products/2': product,
    });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, reader);
    });

    expect(
      await screen.findByText(
        'The content of the report is not known yet: only security roles can download it.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText('Contains secrets')).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
  });

  it('offers reports with secrets to holders of scan.report.read_sensitive', async () => {
    mockApi({ '/api/v1/scans/42': scan({ report: secretReport }), '/api/v1/products/2': product });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, analyst);
    });

    expect(await screen.findByRole('link', { name: 'Download' })).toHaveAttribute(
      'href',
      '/api/v1/scans/42/report',
    );
  });

  it('asks a second person to confirm held mitigations', async () => {
    const held = scan({
      uploader: { id: 9, name: 'checkout-ci', token_id: 3, token_name: 'pipeline' },
      held: { status: 'held', count: 12 },
    });
    const requests: string[] = [];
    let current = held;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const request = input as Request;
      const url = new URL(request.url);
      requests.push(`${request.method} ${url.pathname}${url.search}`);
      if (request.method === 'POST') {
        current = {
          ...held,
          held: {
            status: 'confirmed',
            count: 12,
            resolved_by: { id: 1, username: 'ada', display_name: 'Ada' },
            resolved_at: at,
          },
        };
        return Promise.resolve(Response.json(current));
      }
      const body: unknown =
        url.pathname === '/api/v1/scans/42'
          ? current
          : url.pathname === '/api/v1/products/2'
            ? product
            : {
                items: [
                  {
                    occurrence_id: 7,
                    finding_id: 70,
                    title: 'Hard-coded credentials',
                    kind: 'weakness',
                    severity: 'high',
                    status: 'open',
                  },
                ],
              };
      return Promise.resolve(Response.json(body));
    });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(
        sessionQueryKey,
        user([
          { permission: 'scan.view', scope_type: 'team', scope_id: 1 },
          { permission: 'finding.view', scope_type: 'team', scope_id: 1 },
          { permission: 'finding.triage', scope_type: 'team', scope_id: 1 },
        ]),
      );
    });

    expect(await screen.findByText(/would have mitigated 12 findings at once/)).toBeInTheDocument();
    expect(screen.getByText(/via token “pipeline”/)).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: 'Hard-coded credentials' })).toHaveAttribute(
      'href',
      '/findings/70',
    );
    expect(requests).toContain('GET /api/v1/scans/42/mitigations?view=held');

    const ui = userEvent.setup();
    await ui.click(await screen.findByRole('button', { name: 'Confirm 12 mitigations' }));
    expect(
      await screen.findByText(/The held mitigations were confirmed and applied/),
    ).toBeInTheDocument();
    expect(requests).toContain('POST /api/v1/scans/42/held-mitigations/confirm');
    expect(screen.queryByRole('button', { name: 'Discard' })).not.toBeInTheDocument();
  });

  it('does not let the uploader or a viewer decide on held mitigations', async () => {
    const held = scan({ uploader: { id: 1, name: 'ada' }, held: { status: 'held', count: 12 } });
    mockApi({ '/api/v1/scans/42': held, '/api/v1/products/2': product });
    const { unmount } = renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(
        sessionQueryKey,
        user([{ permission: 'finding.triage', scope_type: 'team', scope_id: 1 }]),
      );
    });
    expect(
      await screen.findByText(
        'You uploaded this scan: someone else has to confirm or discard its mitigations.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Confirm/ })).not.toBeInTheDocument();
    unmount();

    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, viewer);
    });
    expect(await screen.findByText(/would have mitigated 12 findings at once/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Confirm/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/You uploaded this scan/)).not.toBeInTheDocument();
  });

  it('says why a report was deleted', async () => {
    mockApi({
      '/api/v1/scans/42': scan({
        report: { ...secretReport, deleted_at: at, deleted_reason: 'secret_retention' },
      }),
      '/api/v1/products/2': product,
    });
    renderWithRouter(<ScanPage scanId={42} />, (queryClient) => {
      queryClient.setQueryData(sessionQueryKey, analyst);
    });

    expect(await screen.findByText(/Deleted because it contained secrets, on/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
  });
});
