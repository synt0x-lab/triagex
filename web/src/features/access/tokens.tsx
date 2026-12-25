import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { SelectField, TextField } from '@/components/fields';
import { Badge, ErrorAlert, Loading } from '@/components/feedback';
import { secondaryButtonClass, tableClass, tdClass, thClass } from '@/components/styles';
import {
  type APIToken,
  type CreatedAPIToken,
  tokensQuery,
  useCreateToken,
  useRevokeToken,
} from '@/features/access/api';
import { useAccessErrorMessage } from '@/features/access/errors';
import { FormShell } from '@/features/access/user-forms';

/** Offered token lifetimes in days; the server limit is auth.api_token_max_lifetime. */
const tokenLifetimes = [7, 30, 90, 180, 365] as const;
type Lifetime = (typeof tokenLifetimes)[number];

const day = 24 * 60 * 60 * 1000;

/** The secret of a newly created token, shown once with a copy button. */
function NewTokenNotice({ token, onDismiss }: { token: CreatedAPIToken; onDismiss: () => void }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return (
    <div
      role="status"
      className="space-y-3 rounded-md border border-green-300 bg-green-50 p-4 text-sm text-green-900 dark:border-green-800 dark:bg-green-950 dark:text-green-100"
    >
      <p className="font-medium">{t('access.tokens.created', { name: token.name })}</p>
      <p>{t('access.tokens.copyNow')}</p>
      <div className="flex flex-wrap items-center gap-2">
        <code
          aria-label={t('access.tokens.secret')}
          className="rounded bg-white px-2 py-1 font-mono break-all select-all dark:bg-slate-900"
        >
          {token.token}
        </code>
        <button
          type="button"
          onClick={() => {
            void navigator.clipboard.writeText(token.token).then(() => {
              setCopied(true);
            });
          }}
          className={secondaryButtonClass}
        >
          {copied ? t('access.tokens.copied') : t('access.tokens.copy')}
        </button>
      </div>
      <button type="button" onClick={onDismiss} className={secondaryButtonClass}>
        {t('access.tokens.dismiss')}
      </button>
    </div>
  );
}

function CreateTokenForm({
  serviceAccountId,
  onCreated,
}: {
  serviceAccountId: number;
  onCreated: (token: CreatedAPIToken) => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState('');
  const [lifetime, setLifetime] = useState<Lifetime>(90);
  const create = useCreateToken(serviceAccountId);

  return (
    <FormShell
      submitLabel={t('access.tokens.create')}
      pendingLabel={t('common.creating')}
      onSubmit={() => {
        create.mutate(
          {
            name: name.trim(),
            expires_at: new Date(Date.now() + lifetime * day).toISOString(),
          },
          {
            onSuccess: (token) => {
              setName('');
              onCreated(token);
            },
          },
        );
      }}
      pending={create.isPending}
      error={create.error}
      canSubmit={name.trim() !== ''}
    >
      <TextField
        label={t('access.fields.tokenName')}
        value={name}
        onChange={setName}
        hint={t('access.tokens.nameHint')}
        required
        maxLength={128}
        autoComplete="off"
      />
      <SelectField
        label={t('access.fields.expiresAt')}
        value={lifetime}
        options={tokenLifetimes}
        optionLabel={(days) => t('access.tokens.days', { count: days })}
        hint={t('access.tokens.lifetimeHint')}
        onChange={setLifetime}
      />
    </FormShell>
  );
}

function TokenRow({
  token,
  now,
  onRevoke,
  revoking,
}: {
  token: APIToken;
  /** The time expiry is judged against, in milliseconds since the epoch. */
  now: number;
  onRevoke: () => void;
  revoking: boolean;
}) {
  const { t, i18n } = useTranslation();
  const date = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
  const expired = new Date(token.expires_at).getTime() <= now;
  return (
    <tr>
      <td className={tdClass}>
        {token.name}{' '}
        <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{token.hint}…</span>{' '}
        {expired && <Badge>{t('access.tokens.expired')}</Badge>}
      </td>
      <td className={tdClass}>
        {date.format(new Date(token.created_at))}
        {token.created_by && (
          <span className="block text-xs text-slate-500 dark:text-slate-400">
            {token.created_by.display_name}
          </span>
        )}
      </td>
      <td className={tdClass}>{date.format(new Date(token.expires_at))}</td>
      <td className={tdClass}>
        {token.last_used_at ? (
          <>
            {date.format(new Date(token.last_used_at))}
            {token.last_used_ip && (
              <span className="block font-mono text-xs text-slate-500 dark:text-slate-400">
                {token.last_used_ip}
              </span>
            )}
          </>
        ) : (
          t('access.users.never')
        )}
      </td>
      <td className={tdClass}>
        <ConfirmButton
          label={t('access.tokens.revoke')}
          question={t('access.tokens.confirmRevoke')}
          confirmLabel={t('access.tokens.confirmRevokeYes')}
          disabled={revoking}
          onConfirm={onRevoke}
        />
      </td>
    </tr>
  );
}

/**
 * The API tokens of a service account: list, create (the secret is shown once)
 * and revoke. Only shown to callers who manage the service account.
 */
export function TokenSection({ serviceAccountId }: { serviceAccountId: number }) {
  const { t } = useTranslation();
  const message = useAccessErrorMessage();
  const tokens = useQuery(tokensQuery(serviceAccountId));
  const revoke = useRevokeToken(serviceAccountId);
  const [created, setCreated] = useState<CreatedAPIToken | null>(null);
  // Rendering must be pure; the list is refetched after every change anyway.
  const [now] = useState(() => Date.now());

  return (
    <section aria-labelledby="tokens" className="space-y-4">
      <div className="space-y-1">
        <h2 id="tokens" className="text-lg font-medium">
          {t('access.tokens.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('access.tokens.intro')}
        </p>
      </div>
      {created && (
        <NewTokenNotice
          token={created}
          onDismiss={() => {
            setCreated(null);
          }}
        />
      )}
      {revoke.isError && <ErrorAlert>{message(revoke.error)}</ErrorAlert>}
      {tokens.isPending ? (
        <Loading />
      ) : tokens.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : tokens.data.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t('access.tokens.empty')}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('access.fields.tokenName')}</th>
              <th className={thClass}>{t('access.fields.createdAt')}</th>
              <th className={thClass}>{t('access.fields.expiresAt')}</th>
              <th className={thClass}>{t('access.fields.lastUsed')}</th>
              <th className={thClass}>{t('catalog.fields.actions')}</th>
            </tr>
          </thead>
          <tbody>
            {tokens.data.map((token) => (
              <TokenRow
                key={token.id}
                token={token}
                now={now}
                revoking={revoke.isPending}
                onRevoke={() => {
                  revoke.mutate(token.id);
                }}
              />
            ))}
          </tbody>
        </table>
      )}
      <div className="space-y-2">
        <h3 className="font-medium">{t('access.tokens.new')}</h3>
        <CreateTokenForm serviceAccountId={serviceAccountId} onCreated={setCreated} />
      </div>
    </section>
  );
}
