import { useMutation } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';

import { api, ApiError, problemDetailValue, unwrap } from '@/api/client';
import { ErrorAlert } from '@/components/feedback';
import { secondaryButtonClass } from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { type FindingFilter, listQuery } from '@/features/findings/api';
import { saveDownload } from '@/lib/download';

export type ExportOutput = 'csv' | 'json';

/** The file name the server chose (Content-Disposition), or a fallback. */
function fileName(response: Response, output: ExportOutput): string {
  const header = response.headers.get('Content-Disposition') ?? '';
  const match = /filename="?([^";]+)"?/.exec(header);
  return match?.[1] ?? `triagex-findings.${output}`;
}

/** Exports the findings of a filter and downloads the file. */
function useExportFindings(filter: FindingFilter) {
  return useMutation({
    mutationFn: async (output: ExportOutput) => {
      const result = await api.GET('/findings/export', {
        params: { query: { ...listQuery(filter), output } },
        parseAs: 'blob',
      });
      const blob = unwrap<Blob>(result);
      saveDownload(blob, fileName(result.response, output));
    },
  });
}

/**
 * Buttons that export the list as it is filtered and sorted, for holders of
 * finding.export. The server counts the rows first and refuses large
 * exports, so the file arrives complete or not at all; it holds only findings of
 * products where the user may export.
 */
export function ExportButtons({ filter }: { filter: FindingFilter }) {
  const { t } = useTranslation();
  const { canSomewhere } = usePermissions();
  const exporting = useExportFindings(filter);
  if (!canSomewhere('finding.export')) {
    return null;
  }

  const error = exporting.error;
  let message: string | undefined;
  if (error) {
    const reason = problemDetailValue(error, 'reason');
    if (reason === 'export_too_large') {
      const max = problemDetailValue(error, 'max_rows');
      message = t('findings.export.tooLarge', { max: typeof max === 'number' ? max : 100_000 });
    } else if (reason === 'export_busy') {
      message = t('findings.export.busy');
    } else if (reason === 'query_timeout') {
      message = t('findings.export.queryTimeout');
    } else if (error instanceof ApiError && error.status === 422) {
      message = t('findings.invalidFilter');
    } else {
      message = t('findings.export.failed');
    }
  }

  return (
    <div className="space-y-2">
      <div role="group" aria-label={t('findings.export.label')} className="flex flex-wrap gap-2">
        {(['csv', 'json'] as const).map((output) => (
          <button
            key={output}
            type="button"
            className={secondaryButtonClass}
            disabled={exporting.isPending}
            title={t('findings.export.scopeNote')}
            onClick={() => {
              exporting.mutate(output);
            }}
          >
            {exporting.isPending && exporting.variables === output
              ? t('findings.export.running')
              : t(`findings.export.${output}`)}
          </button>
        ))}
      </div>
      {message && <ErrorAlert>{message}</ErrorAlert>}
    </div>
  );
}
