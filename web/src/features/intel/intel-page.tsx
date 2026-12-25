import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ApiError } from '@/api/client';
import { Badge, ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import {
  inputClass,
  primaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { LoadFailed } from '@/features/catalog/load-failed';
import { useDateFormat } from '@/features/findings/date-format';
import {
  type IntelKind,
  type IntelKindStatus,
  type IntelLoad,
  intelKinds,
  intelStatusQuery,
  maxIntelFileSize,
  useLoadIntel,
  useSetIntelDownload,
} from '@/features/intel/api';

/**
 * Vulnerability intelligence: the CISA KEV catalog and the FIRST EPSS
 * scores behind the badges, filters and gate rules. Everybody who views findings
 * sees how fresh they are; Instance Admins (settings.manage) load files and switch
 * the daily download.
 */
export function IntelPage() {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const status = useQuery(intelStatusQuery);
  const manage = can('settings.manage');
  if (status.isPending) {
    return <Loading />;
  }
  if (status.isError) {
    return <LoadFailed error={status.error} />;
  }
  const s = status.data;
  return (
    <div className="max-w-5xl space-y-6">
      <PageHeader title={t('intel.title')}>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">{t('intel.intro')}</p>
      </PageHeader>
      {intelKinds.map((kind) => (
        <KindSection key={kind} kind={kind} status={s[kind]} manage={manage} />
      ))}
      <DownloadSection enabled={s.download_enabled} manage={manage} />
    </div>
  );
}

function KindSection({
  kind,
  status,
  manage,
}: {
  kind: IntelKind;
  status: IntelKindStatus;
  manage: boolean;
}) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const headingId = useId();
  const cur = status.current;
  return (
    <section aria-labelledby={headingId} className={sectionClass}>
      <div className="flex flex-wrap items-center gap-2">
        <h2 id={headingId} className="text-lg font-medium">
          {t(`intel.kind.${kind}`)}
        </h2>
        {status.stale && <Badge>{t('intel.stale')}</Badge>}
        {status.applying && <Badge>{t('intel.applying')}</Badge>}
      </div>
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t(`intel.kindIntro.${kind}`)}
      </p>
      {cur ? (
        <p className="text-sm">
          {t('intel.current', {
            entries: cur.entries,
            date: date(cur.file_date),
            version: cur.file_version,
          })}
        </p>
      ) : (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('intel.none')}</p>
      )}
      {status.stale && <Notice>{t('intel.staleHint', { days: status.stale_after_days })}</Notice>}
      {status.download_error && status.download_failing_since && (
        <ErrorAlert>
          {t('intel.downloadFailing', {
            since: date(status.download_failing_since),
            error: status.download_error,
          })}
        </ErrorAlert>
      )}
      {status.download_succeeded_at && (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('intel.downloadedAt', { at: date(status.download_succeeded_at) })}
        </p>
      )}
      {manage && <UploadForm kind={kind} />}
      {status.loads.length > 0 && <LoadTable loads={status.loads} />}
    </section>
  );
}

/** The message of a refused load: the file's problem, or why it looks implausible. */
function loadError(error: unknown, t: (key: 'intel.loadFailed') => string): string {
  if (error instanceof ApiError) {
    return error.problem?.errors?.[0]?.message && error.status === 422
      ? error.problem.errors[0].message
      : (error.problem?.title ?? t('intel.loadFailed'));
  }
  return t('intel.loadFailed');
}

function UploadForm({ kind }: { kind: IntelKind }) {
  const { t } = useTranslation();
  const load = useLoadIntel();
  const inputId = useId();
  const [file, setFile] = useState<File | undefined>();
  const [force, setForce] = useState(false);
  const implausible = load.error instanceof ApiError && load.error.status === 409;
  const tooLarge = file !== undefined && file.size > maxIntelFileSize;
  const result = load.data;
  return (
    <form
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (file && !tooLarge) {
          load.mutate({ kind, file, force });
        }
      }}
    >
      <label htmlFor={inputId} className="block text-sm font-medium">
        {t(`intel.upload.${kind}`)}
      </label>
      <div className="flex flex-wrap items-center gap-3">
        <input
          id={inputId}
          type="file"
          accept={kind === 'kev' ? '.json,application/json' : '.csv,.gz,text/csv,application/gzip'}
          className={inputClass}
          onChange={(e) => {
            setFile(e.target.files?.[0]);
            setForce(false);
            load.reset();
          }}
        />
        <button
          type="submit"
          className={primaryButtonClass}
          disabled={!file || tooLarge || load.isPending}
        >
          {t('intel.upload.submit')}
        </button>
      </div>
      {tooLarge && <ErrorAlert>{t('intel.upload.tooLarge')}</ErrorAlert>}
      {load.isError && (
        <ErrorAlert>
          {implausible ? t('intel.upload.implausible') : loadError(load.error, t)}
        </ErrorAlert>
      )}
      {implausible && (
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={force}
            onChange={(e) => {
              setForce(e.target.checked);
            }}
          />
          {t('intel.upload.force')}
        </label>
      )}
      {result && (
        <Notice>
          {result.unchanged
            ? t('intel.upload.unchanged')
            : t('intel.upload.staged', { entries: result.load.entries })}
        </Notice>
      )}
    </form>
  );
}

function LoadTable({ loads }: { loads: IntelLoad[] }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  return (
    <details>
      <summary className="cursor-pointer text-sm">{t('intel.loads.title')}</summary>
      <div className="mt-2 overflow-x-auto">
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('intel.loads.state')}</th>
              <th className={thClass}>{t('intel.loads.fileDate')}</th>
              <th className={thClass}>{t('intel.loads.entries')}</th>
              <th className={thClass}>{t('intel.loads.source')}</th>
              <th className={thClass}>{t('intel.loads.loadedAt')}</th>
              <th className={thClass}>{t('intel.loads.sha256')}</th>
            </tr>
          </thead>
          <tbody>
            {loads.map((l) => (
              <tr key={l.id}>
                <td className={tdClass}>{t(`intel.loadState.${l.state}`)}</td>
                <td className={tdClass}>{date(l.file_date)}</td>
                <td className={tdClass}>{l.entries}</td>
                <td className={tdClass}>
                  {t(`intel.source.${l.source}`)} ({l.loaded_by})
                </td>
                <td className={tdClass}>{date(l.created_at)}</td>
                <td className={`${tdClass} font-mono text-xs`} title={l.sha256}>
                  {l.sha256.slice(0, 12)}…
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}

function DownloadSection({ enabled, manage }: { enabled: boolean; manage: boolean }) {
  const { t } = useTranslation();
  const set = useSetIntelDownload();
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className={sectionClass}>
      <h2 id={headingId} className="text-lg font-medium">
        {t('intel.download.title')}
      </h2>
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('intel.download.intro')}
      </p>
      {manage ? (
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={enabled}
            disabled={set.isPending}
            onChange={(e) => {
              set.mutate(e.target.checked);
            }}
          />
          {t('intel.download.enabled')}
        </label>
      ) : (
        <p className="text-sm">{enabled ? t('intel.download.on') : t('intel.download.off')}</p>
      )}
      {set.isError && <ErrorAlert>{t('intel.download.failed')}</ErrorAlert>}
    </section>
  );
}
