import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { problemDetailValue } from '@/api/client';
import {
  inputClass,
  linkClass,
  primaryButtonClass,
  secondaryButtonClass,
} from '@/components/styles';
import {
  emptyProof,
  mfaErrorMessage,
  type Proof,
  proofFields,
  recoveryCodesFile,
  type TOTPEnrollment,
  useConfirmTOTP,
  useStartTOTP,
} from '@/features/auth/mfa';
import { QRCode } from '@/features/auth/qr-code';

export function ErrorText({ children }: { children: string }) {
  return (
    <p
      role="alert"
      className="rounded-md bg-red-50 p-3 text-sm text-red-800 dark:bg-red-950 dark:text-red-200"
    >
      {children}
    </p>
  );
}

/** A labelled password field for the current password. */
export function CurrentPasswordField({
  value,
  onChange,
}: {
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">
        {t('auth.password.current')}
      </label>
      <input
        id={id}
        type="password"
        autoComplete="current-password"
        required
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
        className={inputClass}
      />
    </div>
  );
}

/** A code of the authenticator app, or (switchable) one of the recovery codes. */
export function ProofField({
  value,
  onChange,
}: {
  value: Proof;
  onChange: (value: Proof) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">
        {value.recovery ? t('auth.mfa.recoveryCode') : t('auth.mfa.code')}
      </label>
      <input
        id={id}
        inputMode={value.recovery ? 'text' : 'numeric'}
        autoComplete={value.recovery ? 'off' : 'one-time-code'}
        spellCheck={false}
        required
        maxLength={value.recovery ? 64 : 16}
        value={value.value}
        onChange={(event) => {
          onChange({ ...value, value: event.target.value });
        }}
        className={`${inputClass} max-w-xs font-mono`}
      />
      <button
        type="button"
        className={`${linkClass} text-sm`}
        onClick={() => {
          onChange({ recovery: !value.recovery, value: '' });
        }}
      >
        {value.recovery ? t('auth.mfaLogin.useCode') : t('auth.mfaLogin.useRecoveryCode')}
      </button>
    </div>
  );
}

/** The key in groups of four characters, easier to type into an app by hand. */
function grouped(secret: string): string {
  return secret.replace(/(.{4})(?=.)/g, '$1 ');
}

/**
 * Shows new recovery codes once, with copying and downloading. The parent decides
 * when the user may go on; the codes cannot be shown again.
 */
export function RecoveryCodesView({ codes, username }: { codes: string[]; username: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);

  function download() {
    const blob = new Blob([recoveryCodesFile(codes, username, new Date())], {
      type: 'text/plain;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `triagex-recovery-codes-${username}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-3">
      <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
        {t('auth.mfa.recoveryCodesIntro')}
      </p>
      <ul
        aria-label={t('auth.mfa.recoveryCodes')}
        className="grid max-w-md grid-cols-2 gap-x-6 gap-y-1 rounded-md bg-slate-50 p-3 font-mono text-sm dark:bg-slate-900"
      >
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          className={secondaryButtonClass}
          onClick={() => {
            void navigator.clipboard.writeText(codes.join('\n')).then(() => {
              setCopied(true);
            });
          }}
        >
          {t('auth.mfa.copy')}
        </button>
        <button type="button" className={secondaryButtonClass} onClick={download}>
          {t('auth.mfa.download')}
        </button>
        {copied && (
          <span role="status" className="text-sm text-slate-600 dark:text-slate-400">
            {t('auth.mfa.copied')}
          </span>
        )}
      </div>
    </div>
  );
}

interface MFASetupProps {
  username: string;
  /** Replacing an existing factor needs a code of it as well. */
  enrolled: boolean;
  /** After the user has seen the recovery codes. */
  onDone: () => void;
  onCancel?: (() => void) | undefined;
}

/**
 * Sets up the authenticator app: the current password (and a code of
 * the current factor when replacing it), then the key as a QR code and as text,
 * a code to confirm it, and the new recovery codes.
 */
export function MFASetup({ username, enrolled, onDone, onCancel }: MFASetupProps) {
  const [enrollment, setEnrollment] = useState<TOTPEnrollment>();
  const [codes, setCodes] = useState<string[]>();

  if (codes) {
    return <RecoveryCodesStep codes={codes} username={username} onDone={onDone} />;
  }
  if (enrollment) {
    return (
      <ConfirmStep
        enrollment={enrollment}
        onConfirmed={setCodes}
        onExpired={() => {
          setEnrollment(undefined);
        }}
      />
    );
  }
  return <StartStep enrolled={enrolled} onStarted={setEnrollment} onCancel={onCancel} />;
}

function StartStep({
  enrolled,
  onStarted,
  onCancel,
}: {
  enrolled: boolean;
  onStarted: (e: TOTPEnrollment) => void;
  onCancel?: (() => void) | undefined;
}) {
  const { t } = useTranslation();
  const [password, setPassword] = useState('');
  const [proof, setProof] = useState<Proof>(emptyProof);
  const start = useStartTOTP();

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    start.mutate(
      { current_password: password, ...proofFields(proof) },
      {
        onSuccess: onStarted,
        onSettled: () => {
          setPassword('');
          setProof(emptyProof);
        },
      },
    );
  }

  return (
    <form onSubmit={submit} className="max-w-sm space-y-4" noValidate>
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {enrolled ? t('auth.mfa.replaceIntro') : t('auth.mfa.setupIntro')}
      </p>
      {start.isError && <ErrorText>{mfaErrorMessage(start.error, t)}</ErrorText>}
      <CurrentPasswordField value={password} onChange={setPassword} />
      {enrolled && <ProofField value={proof} onChange={setProof} />}
      <div className="flex gap-3">
        <button
          type="submit"
          disabled={start.isPending || password === '' || (enrolled && proof.value.trim() === '')}
          className={primaryButtonClass}
        >
          {t('auth.mfa.continue')}
        </button>
        {onCancel && (
          <button type="button" className={secondaryButtonClass} onClick={onCancel}>
            {t('common.cancel')}
          </button>
        )}
      </div>
    </form>
  );
}

function ConfirmStep({
  enrollment,
  onConfirmed,
  onExpired,
}: {
  enrollment: TOTPEnrollment;
  onConfirmed: (codes: string[]) => void;
  onExpired: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [code, setCode] = useState('');
  const confirm = useConfirmTOTP();

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    confirm.mutate(code, {
      onSuccess: onConfirmed,
      onError: (error) => {
        setCode('');
        if (problemDetailValue(error, 'reason') === 'no_pending_enrollment') {
          onExpired();
        }
      },
    });
  }

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <ol className="max-w-prose list-decimal space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-400">
        <li>{t('auth.mfa.scanStep')}</li>
        <li>{t('auth.mfa.confirmStep')}</li>
      </ol>
      <QRCode value={enrollment.uri} label={t('auth.mfa.qrLabel')} />
      <details className="text-sm">
        <summary className="cursor-pointer">{t('auth.mfa.manualEntry')}</summary>
        <p className="mt-2 font-mono break-all select-all" aria-label={t('auth.mfa.secret')}>
          {grouped(enrollment.secret)}
        </p>
        <p className="mt-1 text-slate-500">{t('auth.mfa.manualHint')}</p>
      </details>
      {confirm.isError && <ErrorText>{mfaErrorMessage(confirm.error, t)}</ErrorText>}
      <div className="max-w-sm space-y-1">
        <label htmlFor={id} className="block text-sm font-medium">
          {t('auth.mfa.code')}
        </label>
        <input
          id={id}
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          maxLength={16}
          value={code}
          onChange={(event) => {
            setCode(event.target.value);
          }}
          className={`${inputClass} max-w-xs font-mono tracking-widest`}
        />
      </div>
      <button
        type="submit"
        disabled={confirm.isPending || code.trim() === ''}
        className={primaryButtonClass}
      >
        {t('auth.mfa.confirm')}
      </button>
    </form>
  );
}

function RecoveryCodesStep({
  codes,
  username,
  onDone,
}: {
  codes: string[];
  username: string;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const [stored, setStored] = useState(false);
  return (
    <div className="space-y-4">
      <p
        role="status"
        className="max-w-prose rounded-md bg-green-50 p-3 text-sm text-green-800 dark:bg-green-950 dark:text-green-200"
      >
        {t('auth.mfa.enrolled')}
      </p>
      <RecoveryCodesView codes={codes} username={username} />
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={stored}
          onChange={(event) => {
            setStored(event.target.checked);
          }}
        />
        {t('auth.mfa.stored')}
      </label>
      <button type="button" disabled={!stored} className={primaryButtonClass} onClick={onDone}>
        {t('auth.mfa.finish')}
      </button>
    </div>
  );
}
