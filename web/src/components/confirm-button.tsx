import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { dangerButtonClass, secondaryButtonClass } from '@/components/styles';

interface ConfirmButtonProps {
  label: string;
  onConfirm: () => void;
  disabled?: boolean | undefined;
  /** The question asked before confirming; defaults to asking about deletion. */
  question?: string | undefined;
  /** The confirming button; defaults to "Yes, delete". */
  confirmLabel?: string | undefined;
}

/**
 * A destructive action that needs a second click. Unlike window.confirm it is
 * accessible, testable and styled like the rest of the UI.
 */
export function ConfirmButton({
  label,
  onConfirm,
  disabled,
  question,
  confirmLabel,
}: ConfirmButtonProps) {
  const { t } = useTranslation();
  const [asking, setAsking] = useState(false);
  const prompt = question ?? t('common.confirmDelete');

  if (!asking) {
    return (
      <button
        type="button"
        disabled={disabled}
        onClick={() => {
          setAsking(true);
        }}
        className={dangerButtonClass}
      >
        {label}
      </button>
    );
  }
  return (
    <span role="group" aria-label={prompt} className="flex flex-wrap items-center gap-2">
      <span className="max-w-prose text-sm">{prompt}</span>
      <button
        type="button"
        disabled={disabled}
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
        className={dangerButtonClass}
      >
        {confirmLabel ?? t('common.confirmDeleteYes')}
      </button>
      <button
        type="button"
        onClick={() => {
          setAsking(false);
        }}
        className={secondaryButtonClass}
      >
        {t('common.cancel')}
      </button>
    </span>
  );
}
