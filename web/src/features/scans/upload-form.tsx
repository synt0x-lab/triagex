import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { CheckboxField, SelectField, TextField } from '@/components/fields';
import { ErrorAlert } from '@/components/feedback';
import { inputClass, primaryButtonClass, secondaryButtonClass } from '@/components/styles';
import { assetTypes, versionKinds } from '@/features/catalog/api';
import {
  type Scan,
  type ScanFormat,
  scanFormats,
  type UploadAssetType,
  type UploadVersionKind,
  useUploadScan,
} from '@/features/scans/api';
import { useUploadErrorMessage } from '@/features/scans/errors';
import { guessFormat } from '@/features/scans/format';

interface UploadFormProps {
  /** Product slug. */
  product: string;
  onDone: (scan: Scan) => void;
  onCancel: () => void;
}

/**
 * Uploads a report into a product. Asset and version are inferred from the report
 * unless given; CI pipelines use triagexctl instead (docs/guides/ci.md).
 */
export function UploadForm({ product, onDone, onCancel }: UploadFormProps) {
  const { t } = useTranslation();
  const id = useId();
  const message = useUploadErrorMessage();
  const upload = useUploadScan();
  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState<ScanFormat>('sarif');
  const [assetType, setAssetType] = useState<UploadAssetType | ''>('');
  const [asset, setAsset] = useState('');
  const [version, setVersion] = useState('');
  const [versionKind, setVersionKind] = useState<UploadVersionKind | ''>('');
  const [full, setFull] = useState(false);
  const [codeowners, setCodeowners] = useState<File | null>(null);

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) {
      return;
    }
    upload.mutate(
      {
        product,
        format,
        file,
        // Hidden fields keep their values but are not sent.
        assetType: assetType || undefined,
        asset: assetType ? asset : undefined,
        version,
        versionKind: (version.trim() && versionKind) || undefined,
        full,
        codeowners,
      },
      { onSuccess: onDone },
    );
  }

  return (
    <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
      {upload.error !== null && <ErrorAlert>{message(upload.error)}</ErrorAlert>}
      <div className="space-y-1">
        <label htmlFor={`${id}-file`} className="block text-sm font-medium">
          {t('scans.fields.file')}
        </label>
        <input
          id={`${id}-file`}
          type="file"
          required
          accept=".sarif,.json,.xml,.nessus,.gz,application/json,application/xml,text/xml,application/gzip"
          aria-describedby={`${id}-file-hint`}
          onChange={(event) => {
            const selected = event.target.files?.[0] ?? null;
            setFile(selected);
            const guessed = selected && guessFormat(selected.name);
            if (guessed) {
              setFormat(guessed);
            }
          }}
          className={inputClass}
        />
        <p id={`${id}-file-hint`} className="text-xs text-slate-500 dark:text-slate-400">
          {t('scans.hints.file')}
        </p>
      </div>
      <SelectField
        label={t('scans.fields.format')}
        value={format}
        options={scanFormats}
        optionLabel={(f) => t(`scans.format.${f}`)}
        onChange={setFormat}
      />
      <SelectField
        label={t('scans.fields.assetType')}
        value={assetType}
        options={['', ...assetTypes]}
        optionLabel={(type) => (type ? t(`catalog.assetType.${type}`) : t('scans.fromReport'))}
        onChange={setAssetType}
        hint={t('scans.hints.target')}
      />
      {assetType && (
        <TextField
          label={t('scans.fields.asset')}
          value={asset}
          onChange={setAsset}
          hint={t('catalog.hints.identifier')}
          maxLength={512}
          mono
        />
      )}
      <TextField
        label={t('scans.fields.version')}
        value={version}
        onChange={setVersion}
        hint={t('scans.hints.version')}
        maxLength={255}
        mono
      />
      {version.trim() !== '' && (
        <SelectField
          label={t('scans.fields.versionKind')}
          value={versionKind}
          options={['', ...versionKinds]}
          optionLabel={(kind) => (kind ? t(`catalog.versionKind.${kind}`) : t('scans.fromReport'))}
          onChange={setVersionKind}
        />
      )}
      <div className="space-y-1">
        <label htmlFor={`${id}-codeowners`} className="block text-sm font-medium">
          {t('scans.fields.codeowners')}
          <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
            ({t('common.optional')})
          </span>
        </label>
        <input
          id={`${id}-codeowners`}
          type="file"
          aria-describedby={`${id}-codeowners-hint`}
          onChange={(event) => {
            setCodeowners(event.target.files?.[0] ?? null);
          }}
          className={inputClass}
        />
        <p id={`${id}-codeowners-hint`} className="text-xs text-slate-500 dark:text-slate-400">
          {t('scans.hints.codeowners')}
        </p>
      </div>
      <CheckboxField
        label={t('scans.fields.full')}
        checked={full}
        onChange={setFull}
        hint={t('scans.hints.full')}
      />
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={upload.isPending || !file || (assetType !== '' && asset.trim() === '')}
          className={primaryButtonClass}
        >
          {upload.isPending ? t('scans.uploading') : t('scans.upload')}
        </button>
        <button type="button" onClick={onCancel} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
