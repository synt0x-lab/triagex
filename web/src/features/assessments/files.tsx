import { useQuery } from '@tanstack/react-query';
import { useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Loading } from '@/components/feedback';
import { linkClass, secondaryButtonClass } from '@/components/styles';
import {
  type FileOwner,
  ownerFilesQuery,
  useDeleteOwnerFile,
  useUploadOwnerFile,
} from '@/features/assessments/api';
import { acceptedFiles, downloadUrl, previewUrl } from '@/features/attachments/api';
import { useAttachmentErrorMessage } from '@/features/attachments/errors';
import { UserName } from '@/features/findings/badges';
import { formatBytes } from '@/features/scans/format';

/**
 * The files of a draft or an assessment: uploaded and bound at once.
 * A draft's files become evidence of its finding when it is published; removing a
 * file of a draft or an assessment deletes it (a purge applies only to findings).
 */
export function OwnerFiles({
  owner,
  canUpload,
  canDelete,
}: {
  owner: FileOwner;
  canUpload: boolean;
  /** Whether the caller may delete files: whoever may change the owner, whoever uploaded them. */
  canDelete: boolean;
}) {
  const { t, i18n } = useTranslation();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const files = useQuery(ownerFilesQuery(owner));
  const upload = useUploadOwnerFile(owner);
  const remove = useDeleteOwnerFile();
  const message = useAttachmentErrorMessage();
  const [failed, setFailed] = useState<string | null>(null);

  const add = async (list: FileList | null) => {
    setFailed(null);
    for (const file of Array.from(list ?? [])) {
      try {
        await upload.mutateAsync(file);
      } catch (error) {
        setFailed(`${file.name}: ${message(error)}`);
        break;
      }
    }
    if (input.current) {
      input.current.value = '';
    }
  };

  if (files.isPending) {
    return <Loading />;
  }
  if (files.isError) {
    return <ErrorAlert>{message(files.error)}</ErrorAlert>;
  }
  const shown = files.data.filter((a) => !a.removal);
  return (
    <div className="space-y-3">
      {canUpload && (
        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={input}
            id={id}
            type="file"
            multiple
            accept={acceptedFiles}
            disabled={upload.isPending}
            className="peer sr-only"
            onChange={(event) => void add(event.target.files)}
          />
          <label
            htmlFor={id}
            className={`${secondaryButtonClass} cursor-pointer peer-focus-visible:ring-2 peer-focus-visible:ring-brand-500 peer-disabled:cursor-not-allowed peer-disabled:opacity-50`}
          >
            {upload.isPending ? t('attachments.uploading') : t('attachments.attach')}
          </label>
          <span className="text-xs text-amber-800 dark:text-amber-300">
            {t('attachments.metadataWarning')}
          </span>
        </div>
      )}
      {failed && <ErrorAlert>{failed}</ErrorAlert>}
      {shown.length === 0 ? (
        <p className="text-sm text-slate-500">{t('assessments.files.none')}</p>
      ) : (
        <ul className="flex flex-wrap gap-3" aria-label={t('attachments.title')}>
          {shown.map((a) => (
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
                {formatBytes(a.size, i18n.language)} · <UserName user={a.uploaded_by} /> ·{' '}
                <span className="font-mono" title={`SHA-256 ${a.sha256}`}>
                  {a.sha256.slice(0, 12)}…
                </span>
              </p>
              {canDelete && (
                <ConfirmButton
                  label={t('common.delete')}
                  disabled={remove.isPending}
                  onConfirm={() => {
                    remove.mutate(a.id);
                  }}
                />
              )}
            </li>
          ))}
        </ul>
      )}
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
    </div>
  );
}
