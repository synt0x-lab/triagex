import {
  infiniteQueryOptions,
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query';

import { api, unwrap } from '@/api/client';
import type { components, operations } from '@/api/schema';

type Schemas = components['schemas'];

export type Scan = Schemas['Scan'];
export type ScanHeld = Schemas['ScanHeld'];
export type HeldStatus = ScanHeld['status'];
export type ScanMitigation = Schemas['ScanMitigation'];
export type MitigationsView = NonNullable<
  NonNullable<operations['list-scan-mitigations']['parameters']['query']>['view']
>;
export type ScanStatus = Scan['status'];
export type ScanFormat = Scan['format'];
export type ScanErrorCode = Schemas['ScanError']['code'];
export type ScanApplied = Schemas['ScanApplied'];
export type ScanWarning = Schemas['ScanWarning'];
export type Severity = keyof Schemas['SeverityCounts'];
export type FindingKind = keyof Schemas['KindCounts'];
type UploadForm = operations['upload-scan']['requestBody']['content']['multipart/form-data'];
export type UploadAssetType = NonNullable<UploadForm['asset_type']>;
export type UploadVersionKind = NonNullable<UploadForm['version_kind']>;

// Enum values in display order, typed against the API schema.
export const scanStatuses = [
  'queued',
  'processing',
  'succeeded',
  'failed',
  'superseded',
] as const satisfies ScanStatus[];
/** The formats of uploads; manual scans are not uploaded. */
export const scanFormats = [
  'sarif',
  'trivy',
  'zap-json',
  'zap-xml',
  'burp-xml',
  'nessus',
  'cyclonedx',
  'spdx',
] as const satisfies ScanFormat[];
export const heldStatuses = [
  'held',
  'confirmed',
  'discarded',
  'void',
] as const satisfies HeldStatus[];
export const severities = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
  'unknown',
] as const satisfies Severity[];
export const findingKinds = [
  'vulnerability',
  'weakness',
  'misconfiguration',
  'secret',
  'license',
] as const satisfies FindingKind[];
export const scanErrorCodes = [
  'invalid_json',
  'invalid_xml',
  'invalid_report',
  'unsupported_report',
  'parser_failure',
  'invalid_gzip',
  'report_too_large',
  'element_too_large',
  'too_many_findings',
  'report_missing',
  'unsupported_format',
  'processing_failed',
  'no_asset',
  'invalid_target',
  'asset_not_found',
  'asset_archived',
  'product_archived',
  'not_versioned',
  'limit_reached',
  'too_many_targets',
  'target_not_in_report',
  'too_many_components',
] as const satisfies ScanErrorCode[];

/** Reports whether processing of the scan has ended (successfully or not). */
export const isFinished = (status: ScanStatus) => status !== 'queued' && status !== 'processing';

export interface ScanFilter {
  productId?: number | undefined;
  assetId?: number | undefined;
  status?: ScanStatus | undefined;
  /** Only scans whose held mitigations are in this state (held: waiting). */
  held?: HeldStatus | undefined;
}

/** Query keys; every scan key starts with "scans". */
export const scansKey = ['scans'] as const;

/** How often an unfinished scan is polled, in milliseconds. */
export const pollInterval = 3000;

/** Scans, newest first. Refreshed while any scan on the first page is unfinished. */
export const scansQuery = (filter: ScanFilter) =>
  infiniteQueryOptions({
    queryKey: [...scansKey, 'list', filter],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/scans', {
          params: {
            query: {
              ...(filter.productId ? { product_id: filter.productId } : {}),
              ...(filter.assetId ? { asset_id: filter.assetId } : {}),
              ...(filter.status ? { status: filter.status } : {}),
              ...(filter.held ? { held: filter.held } : {}),
              ...(pageParam ? { cursor: pageParam } : {}),
            },
          },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
    refetchInterval: (query) =>
      query.state.data?.pages[0]?.items.some((s) => !isFinished(s.status)) ? pollInterval : false,
  });

/** One scan, polled until it is processed. */
export const scanQuery = (id: number) =>
  queryOptions({
    queryKey: [...scansKey, 'scan', id],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET('/scans/{id}', { params: { path: { id } }, signal })),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status && !isFinished(status) ? pollInterval : false;
    },
  });

/** The URL of a scan's original report (a plain link: the browser downloads it). */
export const reportUrl = (id: number) => `/api/v1/scans/${String(id)}/report`;

export interface UploadInput {
  /** Product slug or ID. */
  product: string;
  format: ScanFormat;
  file: File;
  assetType?: UploadAssetType | undefined;
  asset?: string | undefined;
  version?: string | undefined;
  versionKind?: UploadVersionKind | undefined;
  /**
   * A full scan mitigates the findings it no longer reports; uploading one needs
   * finding.triage. Uploads are partial unless set.
   */
  full?: boolean | undefined;
  /** An optional CODEOWNERS file of the repository. */
  codeowners?: File | null | undefined;
}

/**
 * The multipart form of an upload. The file comes last: the server authorizes the
 * request from the fields before it reads the file.
 */
export function uploadForm(input: UploadInput): FormData {
  const form = new FormData();
  form.set('product', input.product);
  form.set('format', input.format);
  const optional = {
    asset_type: input.assetType,
    asset: input.asset?.trim(),
    version: input.version?.trim(),
    version_kind: input.versionKind,
  };
  for (const [name, value] of Object.entries(optional)) {
    if (value) {
      form.set(name, value);
    }
  }
  // Explicit either way: the default differs between people and pipelines.
  form.set('close_missing', input.full ? 'true' : 'false');
  if (input.codeowners) {
    form.set('codeowners', input.codeowners);
  }
  form.set('file', input.file);
  return form;
}

/**
 * Uploads a report. The mutation key starts with "scans", so an expired session is
 * handled globally (see main.tsx); scan lists are refreshed afterwards.
 */
export function useUploadScan() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationKey: [...scansKey, 'upload'],
    mutationFn: async (input: UploadInput) =>
      unwrap(
        await api.POST('/scans', {
          // openapi-fetch sends a FormData body as is and lets the browser set the
          // multipart boundary; the generated type only describes the fields.
          body: uploadForm(input) as unknown as UploadForm,
        }),
      ),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: scansKey });
    },
  });
}

/** The findings a scan mitigated, or held for confirmation, with their current status. */
export const scanMitigationsQuery = (id: number, view: MitigationsView) =>
  infiniteQueryOptions({
    queryKey: [...scansKey, 'scan', id, 'mitigations', view],
    queryFn: async ({ pageParam, signal }) =>
      unwrap(
        await api.GET('/scans/{id}/mitigations', {
          params: { path: { id }, query: { view, ...(pageParam ? { cursor: pageParam } : {}) } },
          signal,
        }),
      ),
    initialPageParam: '',
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  });

/**
 * Confirms or discards the held mitigations of a scan. Confirming
 * mitigates findings, so finding queries are refreshed as well.
 */
export function useResolveHeld(id: number) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (action: 'confirm' | 'discard') =>
      unwrap(
        action === 'confirm'
          ? await api.POST('/scans/{id}/held-mitigations/confirm', { params: { path: { id } } })
          : await api.POST('/scans/{id}/held-mitigations/discard', { params: { path: { id } } }),
      ),
    onSuccess: async (scan) => {
      queryClient.setQueryData(scanQuery(id).queryKey, scan);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: scansKey }),
        queryClient.invalidateQueries({ queryKey: ['findings'] }),
      ]);
    },
  });
}
