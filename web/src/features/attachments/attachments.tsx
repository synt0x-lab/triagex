import { useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert } from '@/components/feedback';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import {
  type Attachment,
  acceptedFiles,
  attachmentLimits,
  downloadUrl,
  previewUrl,
  useDeleteAttachment,
  usePurgeAttachment,
  useUploadAttachment,
} from '@/features/attachments/api';
import { useAttachmentErrorMessage } from '@/features/attachments/errors';
import { UserName } from '@/features/findings/badges';
import { formatBytes } from '@/features/scans/format';

/**
 * Picks and uploads files for a comment, decision or proposal. Files are
 * uploaded at once as pending attachments of the caller; the form that is
 * submitted binds the IDs in value. Removing a file deletes the pending upload.
 */
export function AttachmentPicker({
  findingId,
  value,
  onChange,
}: {
  findingId: number;
  value: readonly Attachment[];
  onChange: (next: Attachment[]) => void;
}) {
  const { t, i18n } = useTranslation();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const upload = useUploadAttachment(findingId);
  const remove = useDeleteAttachment(findingId);
  const message = useAttachmentErrorMessage();
  const [failed, setFailed] = useState<string | null>(null);
  const room = attachmentLimits.perParent - value.length;

  const add = async (files: FileList | null) => {
    setFailed(null);
    let next = [...value];
    for (const file of Array.from(files ?? []).slice(0, Math.max(0, room))) {
      try {
        next = [...next, await upload.mutateAsync(file)];
        onChange(next);
      } catch (error) {
        setFailed(`${file.name}: ${message(error)}`);
        break;
      }
    }
    if (input.current) {
      input.current.value = '';
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <input
          ref={input}
          id={id}
          type="file"
          multiple
          accept={acceptedFiles}
          disabled={upload.isPending || room <= 0}
          className="peer sr-only"
          onChange={(event) => void add(event.target.files)}
        />
        <label
          htmlFor={id}
          className={`${secondaryButtonClass} cursor-pointer peer-focus-visible:ring-2 peer-focus-visible:ring-brand-500 peer-disabled:cursor-not-allowed peer-disabled:opacity-50`}
        >
          {upload.isPending ? t('attachments.uploading') : t('attachments.attach')}
        </label>
        <span className="text-xs text-slate-500 dark:text-slate-400">
          {t('attachments.hint', { count: attachmentLimits.perParent })}
        </span>
      </div>
      {value.length > 0 && (
        <ul className="space-y-1 text-sm" aria-label={t('attachments.selected')}>
          {value.map((a) => (
            <li key={a.id} className="flex items-center gap-2">
              <span className="break-all">{a.file_name}</span>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {formatBytes(a.size, i18n.language)}
              </span>
              <button
                type="button"
                className={linkClass}
                disabled={remove.isPending}
                onClick={() => {
                  remove.mutate(a.id, {
                    onSuccess: () => {
                      onChange(value.filter((v) => v.id !== a.id));
                    },
                  });
                }}
              >
                {t('attachments.remove')}
                <span className="sr-only"> {a.file_name}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      <p className="text-xs text-amber-800 dark:text-amber-300">
        {t('attachments.metadataWarning')}
      </p>
      {failed && <ErrorAlert>{failed}</ErrorAlert>}
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
    </div>
  );
}

/** Purges a file with a reason (security team). */
function PurgeForm({ findingId, attachment }: { findingId: number; attachment: Attachment }) {
  const { t } = useTranslation();
  const id = useId();
  const purge = usePurgeAttachment(findingId);
  const message = useAttachmentErrorMessage();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  if (!open) {
    return (
      <button
        type="button"
        className={linkClass}
        onClick={() => {
          setOpen(true);
        }}
      >
        {t('attachments.purge')}
        <span className="sr-only"> {attachment.file_name}</span>
      </button>
    );
  }
  return (
    <form
      className="mt-2 w-full space-y-2"
      onSubmit={(event) => {
        event.preventDefault();
        purge.mutate({ id: attachment.id, reason: reason.trim() });
      }}
    >
      <label htmlFor={id} className="block text-sm font-medium">
        {t('attachments.purgeReason')}
      </label>
      <input
        id={id}
        value={reason}
        required
        maxLength={1000}
        onChange={(event) => {
          setReason(event.target.value);
        }}
        className={inputClass}
      />
      <p className="text-xs text-slate-600 dark:text-slate-400">{t('attachments.purgeHint')}</p>
      {purge.isError && <ErrorAlert>{message(purge.error)}</ErrorAlert>}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={purge.isPending || reason.trim() === ''}
          className={primaryButtonClass}
        >
          {t('attachments.purge')}
        </button>
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => {
            setOpen(false);
          }}
        >
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/**
 * The files of a comment, decision or proposal: images as thumbnails served by
 * TriageX itself, every file as a download, removed files as placeholders.
 */
export function AttachmentList({
  findingId,
  attachments,
  canDelete,
  canPurge,
}: {
  findingId: number;
  attachments: readonly Attachment[];
  /** Whether the caller may delete these files (their own comment's). */
  canDelete: boolean;
  /** Whether the caller may purge files (finding.triage in the global scope). */
  canPurge: boolean;
}) {
  const { t, i18n } = useTranslation();
  const remove = useDeleteAttachment(findingId);
  const message = useAttachmentErrorMessage();
  if (attachments.length === 0) {
    return null;
  }
  return (
    <div className="space-y-2">
      <ul className="flex flex-wrap gap-3" aria-label={t('attachments.title')}>
        {attachments.map((a) =>
          a.removal ? (
            <li
              key={a.id}
              className="rounded-md border border-dashed border-slate-300 p-2 text-sm text-slate-500 italic dark:border-slate-700 dark:text-slate-400"
            >
              <span>{t(`attachments.removed.${a.removal}`, { name: a.file_name })}</span>
              {a.removed_by && (
                <>
                  {' '}
                  (<UserName user={a.removed_by} />)
                </>
              )}
              {a.removal_reason && <span className="block not-italic">{a.removal_reason}</span>}
            </li>
          ) : (
            <li
              key={a.id}
              className="max-w-xs space-y-1 rounded-md border border-slate-200 p-2 text-sm dark:border-slate-800"
            >
              {a.previewable && (
                <a href={previewUrl(a.id)} target="_blank" rel="noopener noreferrer">
                  <img
                    src={previewUrl(a.id)}
                    alt={a.file_name}
                    loading="lazy"
                    referrerPolicy="no-referrer"
                    className="max-h-40 max-w-full rounded border border-slate-200 object-contain dark:border-slate-800"
                  />
                </a>
              )}
              <a href={downloadUrl(a.id)} className={`${linkClass} block break-all`} download>
                {a.file_name}
              </a>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {formatBytes(a.size, i18n.language)} ·{' '}
                <span className="font-mono" title={`SHA-256 ${a.sha256}`}>
                  {a.sha256.slice(0, 12)}…
                </span>
              </p>
              <div className="flex flex-wrap gap-3">
                {canDelete && (
                  <ConfirmButton
                    label={t('common.delete')}
                    disabled={remove.isPending}
                    onConfirm={() => {
                      remove.mutate(a.id);
                    }}
                  />
                )}
                {canPurge && <PurgeForm findingId={findingId} attachment={a} />}
              </div>
            </li>
          ),
        )}
      </ul>
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
    </div>
  );
}
