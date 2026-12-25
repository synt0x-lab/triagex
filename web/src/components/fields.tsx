import { type ReactNode, useId } from 'react';
import { useTranslation } from 'react-i18next';

import { inputClass } from '@/components/styles';

interface FieldShellProps {
  id: string;
  label: string;
  hint?: string | undefined;
  optional?: boolean | undefined;
  children: ReactNode;
}

function FieldShell({ id, label, hint, optional, children }: FieldShellProps) {
  const { t } = useTranslation();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
        {optional && (
          <span className="ml-1 font-normal text-slate-500 dark:text-slate-400">
            ({t('common.optional')})
          </span>
        )}
      </label>
      {children}
      {hint && (
        <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
          {hint}
        </p>
      )}
    </div>
  );
}

interface TextFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: string | undefined;
  required?: boolean | undefined;
  maxLength?: number | undefined;
  pattern?: string | undefined;
  placeholder?: string | undefined;
  /** Monospace input for technical values (slugs, URLs). */
  mono?: boolean | undefined;
  type?: 'text' | 'email' | 'password' | undefined;
  autoComplete?: string | undefined;
}

export function TextField({
  label,
  value,
  onChange,
  hint,
  required,
  maxLength,
  pattern,
  placeholder,
  mono,
  type = 'text',
  autoComplete,
}: TextFieldProps) {
  const id = useId();
  return (
    <FieldShell id={id} label={label} hint={hint} optional={!required}>
      <input
        id={id}
        type={type}
        autoComplete={autoComplete}
        value={value}
        required={required}
        maxLength={maxLength}
        pattern={pattern}
        placeholder={placeholder}
        spellCheck={!mono}
        autoCapitalize={mono ? 'none' : undefined}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(event) => {
          onChange(event.target.value);
        }}
        className={`${inputClass} ${mono ? 'font-mono' : ''}`}
      />
    </FieldShell>
  );
}

interface TextAreaFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  maxLength?: number | undefined;
}

export function TextAreaField({ label, value, onChange, maxLength }: TextAreaFieldProps) {
  const id = useId();
  return (
    <FieldShell id={id} label={label} optional>
      <textarea
        id={id}
        value={value}
        rows={3}
        maxLength={maxLength}
        onChange={(event) => {
          onChange(event.target.value);
        }}
        className={inputClass}
      />
    </FieldShell>
  );
}

interface SelectFieldProps<T extends string | number> {
  label: string;
  value: T;
  options: readonly T[];
  optionLabel: (value: T) => string;
  onChange: (value: T) => void;
  hint?: string | undefined;
}

export function SelectField<T extends string | number>({
  label,
  value,
  options,
  optionLabel,
  onChange,
  hint,
}: SelectFieldProps<T>) {
  const id = useId();
  return (
    <FieldShell id={id} label={label} hint={hint}>
      <select
        id={id}
        value={String(value)}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(event) => {
          // The value always is one of the options.
          const selected = options.find((o) => String(o) === event.target.value);
          if (selected !== undefined) {
            onChange(selected);
          }
        }}
        className={inputClass}
      >
        {options.map((o) => (
          <option key={String(o)} value={String(o)}>
            {optionLabel(o)}
          </option>
        ))}
      </select>
    </FieldShell>
  );
}

interface CheckboxFieldProps {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  hint?: string | undefined;
}

export function CheckboxField({ label, checked, onChange, hint }: CheckboxFieldProps) {
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="flex items-center gap-2 text-sm font-medium">
        <input
          id={id}
          type="checkbox"
          checked={checked}
          aria-describedby={hint ? `${id}-hint` : undefined}
          onChange={(event) => {
            onChange(event.target.checked);
          }}
        />
        {label}
      </label>
      {hint && (
        <p id={`${id}-hint`} className="text-xs text-slate-500 dark:text-slate-400">
          {hint}
        </p>
      )}
    </div>
  );
}
