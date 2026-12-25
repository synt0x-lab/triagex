import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { problemDetailValue } from '@/api/client';
import { SelectField, TextAreaField } from '@/components/fields';
import { ErrorAlert, Loading } from '@/components/feedback';
import { MarkdownText } from '@/components/markdown';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import {
  type Attachment,
  downloadUrl,
  findingAttachmentsQuery,
  previewUrl,
} from '@/features/attachments/api';
import { AttachmentList, AttachmentPicker } from '@/features/attachments/attachments';
import { usePermissions } from '@/features/auth/permissions';
import type { FindingDetail } from '@/features/findings/api';
import { SeverityBadge, UserName } from '@/features/findings/badges';
import { useDateFormat } from '@/features/findings/date-format';
import { ExternalLink } from '@/features/findings/format';
import {
  type ManualFinding,
  type RetestResult,
  manualFindingQuery,
  manualLimits,
  retestResults,
  useRetestFinding,
  useUpdateManualFinding,
} from '@/features/manual/api';
import { ContentFields } from '@/features/manual/content-form';
import { type ContentValues, contentInput, contentValues } from '@/features/manual/content-values';
import { useManualErrorMessage } from '@/features/manual/errors';
import { attachmentMap, useDayFormat } from '@/features/manual/format';
import { useAssetVersions } from '@/features/manual/use-asset-versions';

/** The content of a manual finding or draft: Markdown, references, CWEs and rating. */
export function ManualContentView({
  content,
  files,
}: {
  content: ManualFinding['content'];
  files?: readonly Attachment[] | undefined;
}) {
  const { t } = useTranslation();
  const attachments = attachmentMap(files);
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <SeverityBadge severity={content.severity} />
        {content.cvss ? (
          <span>
            {t('cvss.score', { score: content.cvss.score.toFixed(1) })}{' '}
            <span className="font-mono break-all text-slate-500">{content.cvss.vector}</span>
          </span>
        ) : (
          <span className="text-slate-500">{t('manual.rating.severity')}</span>
        )}
      </div>
      {content.description && (
        <MarkdownText
          text={content.description}
          attachments={attachments}
          downloadUrl={downloadUrl}
          previewUrl={previewUrl}
        />
      )}
      {content.remediation && (
        <div className="space-y-1">
          <h4 className="text-sm font-medium">{t('findings.remediation')}</h4>
          <MarkdownText
            text={content.remediation}
            attachments={attachments}
            downloadUrl={downloadUrl}
            previewUrl={previewUrl}
          />
        </div>
      )}
      {content.references.length > 0 && (
        <div className="space-y-1">
          <h4 className="text-sm font-medium">{t('manual.fields.references')}</h4>
          <ul className="list-disc space-y-1 pl-6 text-sm">
            {content.references.map((r) => (
              <li key={r}>
                <ExternalLink url={r} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {content.cwes.length > 0 && (
        <p className="text-sm">
          <span className="text-slate-500">{t('findings.cwes')}: </span>
          {content.cwes.map((c) => `CWE-${String(c)}`).join(', ')}
        </p>
      )}
    </div>
  );
}

/** Changes the content of a manual finding and adds evidence. */
function EditForm({
  finding,
  manual,
  onDone,
}: {
  finding: FindingDetail;
  manual: ManualFinding;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const dayId = useId();
  const update = useUpdateManualFinding(finding.id);
  const message = useManualErrorMessage();
  const [content, setContent] = useState<ContentValues>(() => contentValues(manual.content));
  const [discoveredOn, setDiscoveredOn] = useState(manual.discovered_on ?? '');
  const [evidence, setEvidence] = useState<Attachment[]>([]);

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    update.mutate(
      {
        ...contentInput(content),
        ...(discoveredOn ? { discovered_on: discoveredOn } : {}),
        revision: manual.revision,
        attachment_ids: evidence.map((a) => a.id),
      },
      { onSuccess: onDone },
    );
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <ContentFields value={content} onChange={setContent} kindLocked />
      <div className="space-y-1">
        <label htmlFor={dayId} className="block text-sm font-medium">
          {t('manual.fields.discoveredOn')}
        </label>
        <input
          id={dayId}
          type="date"
          value={discoveredOn}
          onChange={(event) => {
            setDiscoveredOn(event.target.value);
          }}
          className={`${inputClass} max-w-xs`}
        />
      </div>
      <div className="space-y-1">
        <p className="text-sm font-medium">{t('manual.addEvidence')}</p>
        <AttachmentPicker findingId={finding.id} value={evidence} onChange={setEvidence} />
      </div>
      {update.isError && <ErrorAlert>{message(update.error)}</ErrorAlert>}
      {update.isError && problemDetailValue(update.error, 'reason') === 'stale_revision' && (
        <p className="text-sm">{t('manual.staleHint')}</p>
      )}
      <div className="flex gap-2">
        <button type="submit" disabled={update.isPending} className={primaryButtonClass}>
          {t('common.save')}
        </button>
        <button type="button" className={secondaryButtonClass} onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/** Records a retest of the finding in a version. */
function RetestForm({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const { t } = useTranslation();
  const retest = useRetestFinding(finding.id);
  const message = useManualErrorMessage();
  const { versions } = useAssetVersions(finding.asset.id);
  // The versions it is known in first, then the asset's other active versions.
  const known = finding.occurrences.map((o) => o.version);
  const options = [
    ...known.map((v) => v.id),
    ...versions.filter((v) => !known.some((k) => k.id === v.id)).map((v) => v.id),
  ];
  const names = new Map([...versions, ...known].map((v) => [v.id, v.name]));
  const [versionId, setVersionId] = useState(options[0] ?? 0);
  const [result, setResult] = useState<RetestResult>('fixed');
  const [note, setNote] = useState('');

  return (
    <form
      className="space-y-3"
      onSubmit={(event) => {
        event.preventDefault();
        retest.mutate(
          { version_id: versionId, result, ...(note.trim() ? { note: note.trim() } : {}) },
          { onSuccess: onDone },
        );
      }}
    >
      <SelectField<number>
        label={t('findings.fields.version')}
        value={versionId}
        options={options}
        optionLabel={(id) => names.get(id) ?? String(id)}
        onChange={setVersionId}
      />
      <SelectField<RetestResult>
        label={t('manual.retest.result')}
        value={result}
        options={retestResults}
        optionLabel={(r) => t(`manual.retest.results.${r}`)}
        onChange={setResult}
        hint={t(`manual.retest.hints.${result}`)}
      />
      <TextAreaField
        label={t('manual.retest.note')}
        value={note}
        onChange={setNote}
        maxLength={manualLimits.note}
      />
      {retest.isError && <ErrorAlert>{message(retest.error)}</ErrorAlert>}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={retest.isPending || versionId === 0}
          className={primaryButtonClass}
        >
          {t('manual.retest.record')}
        </button>
        <button type="button" className={secondaryButtonClass} onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/** The retests of a manual finding, latest first. */
function Retests({ manual }: { manual: ManualFinding }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  if (manual.retests.length === 0) {
    return <p className="text-sm text-slate-500">{t('manual.retest.none')}</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className={tableClass}>
        <thead>
          <tr>
            <th className={thClass}>{t('manual.retest.at')}</th>
            <th className={thClass}>{t('findings.fields.version')}</th>
            <th className={thClass}>{t('manual.retest.result')}</th>
            <th className={thClass}>{t('manual.retest.by')}</th>
            <th className={thClass}>{t('manual.retest.note')}</th>
          </tr>
        </thead>
        <tbody>
          {manual.retests.map((r) => (
            <tr key={r.id}>
              <td className={`${tdClass} whitespace-nowrap`}>
                <Link
                  to="/scans/$scanId"
                  params={{ scanId: String(r.scan_id) }}
                  className={linkClass}
                >
                  {date(r.at)}
                </Link>
              </td>
              <td className={`${tdClass} font-mono`}>{r.version_name}</td>
              <td className={tdClass}>{t(`manual.retest.results.${r.result}`)}</td>
              <td className={tdClass}>
                <UserName user={r.by} />
              </td>
              <td className={`${tdClass} whitespace-pre-line`}>{r.note ?? ''}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * The manual part of a finding entered by hand: its Markdown content,
 * who entered it and from which assessment, its evidence and its retests.
 */
export function ManualFindingPanel({ finding }: { finding: FindingDetail }) {
  const { t } = useTranslation();
  const day = useDayFormat();
  const { can } = usePermissions();
  const manual = useQuery(manualFindingQuery(finding.id));
  const files = useQuery(findingAttachmentsQuery(finding.id));
  const [mode, setMode] = useState<'view' | 'edit' | 'retest'>('view');
  if (finding.source_type !== 'manual') {
    return null;
  }
  if (manual.isPending) {
    return <Loading />;
  }
  if (manual.isError) {
    return null;
  }
  const m = manual.data;
  const canEdit = m.can_edit;
  const canRetest = finding.allowed_actions.includes('triage');
  // Purges need finding.triage in the global scope.
  const canPurge = can('finding.triage');
  const evidence = (files.data ?? []).filter((a) => a.parent?.type === 'evidence');

  return (
    <section aria-labelledby="manual-heading" className={sectionClass}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="manual-heading" className="text-lg font-semibold">
          {t('manual.title')}
        </h2>
        {mode === 'view' && (
          <div className="flex gap-2">
            {canEdit && (
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() => {
                  setMode('edit');
                }}
              >
                {t('manual.edit')}
              </button>
            )}
            {canRetest && (
              <button
                type="button"
                className={secondaryButtonClass}
                onClick={() => {
                  setMode('retest');
                }}
              >
                {t('manual.retest.action')}
              </button>
            )}
          </div>
        )}
      </div>
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {t('manual.enteredBy')} <UserName user={m.created_by} />
        {m.discovered_on && (
          <>
            {' · '}
            {t('manual.fields.discoveredOn')}: {day(m.discovered_on)}
          </>
        )}
        {m.assessment_id && (
          <>
            {' · '}
            {t('manual.fromAssessment')}{' '}
            <Link
              to="/assessments/$assessmentId"
              params={{ assessmentId: String(m.assessment_id) }}
              className={linkClass}
            >
              {m.assessment_name}
            </Link>
          </>
        )}
      </p>
      {mode === 'edit' ? (
        <EditForm
          finding={finding}
          manual={m}
          onDone={() => {
            setMode('view');
          }}
        />
      ) : (
        <ManualContentView content={m.content} files={files.data} />
      )}
      {evidence.length > 0 && (
        <div className="space-y-2">
          <h3 className="font-medium">{t('manual.evidence')}</h3>
          <AttachmentList
            findingId={finding.id}
            attachments={evidence}
            canDelete={false}
            canPurge={canPurge}
          />
        </div>
      )}
      <div className="space-y-2">
        <h3 className="font-medium">{t('manual.retest.title')}</h3>
        {mode === 'retest' && (
          <RetestForm
            finding={finding}
            onDone={() => {
              setMode('view');
            }}
          />
        )}
        <Retests manual={m} />
      </div>
    </section>
  );
}
