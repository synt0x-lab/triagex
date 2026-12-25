import { useTranslation } from 'react-i18next';

import { manualLimits } from '@/features/manual/api';
import { useAssetVersions } from '@/features/manual/use-asset-versions';

/**
 * Picks the versions a manual finding or draft is reported in; none
 * means the asset's default version.
 */
export function VersionPicker({
  assetId,
  value,
  onChange,
}: {
  assetId: number;
  value: readonly number[];
  onChange: (next: number[]) => void;
}) {
  const { t } = useTranslation();
  const { versions, isPending } = useAssetVersions(assetId);
  if (isPending) {
    return null;
  }
  return (
    <fieldset className="space-y-1">
      <legend className="text-sm font-medium">
        {t('manual.fields.versions')}
        <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
          ({t('common.optional')})
        </span>
      </legend>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
        {versions.map((v) => (
          <label key={v.id} className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={value.includes(v.id)}
              disabled={!value.includes(v.id) && value.length >= manualLimits.versions}
              onChange={(event) => {
                onChange(
                  event.target.checked ? [...value, v.id] : value.filter((id) => id !== v.id),
                );
              }}
            />
            <span className="font-mono">{v.name}</span>
          </label>
        ))}
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">{t('manual.versionsHint')}</p>
    </fieldset>
  );
}
