import { useQuery } from '@tanstack/react-query';
import { type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Loading } from '@/components/feedback';
import { TextField } from '@/components/fields';
import { PageHeader } from '@/components/page-header';
import {
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import {
  type Tag,
  tagsQuery,
  useCreateTag,
  useDeleteTag,
  useUpdateTag,
} from '@/features/catalog/api';
import { useCatalogErrorMessage } from '@/features/catalog/errors';
import { LoadFailed } from '@/features/catalog/load-failed';

/** Tag names: key or key:value (validated again by the server, which lowers them). */
const tagPattern = '[A-Za-z0-9._\\-]{1,64}(?::[A-Za-z0-9._\\-]{1,64})?';

function NewTagForm({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const message = useCatalogErrorMessage();
  const create = useCreateTag();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    create.mutate(
      { name, ...(description.trim() ? { description } : {}) },
      {
        onSuccess: () => {
          setName('');
          setDescription('');
          onDone();
        },
      },
    );
  }
  return (
    <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
      {create.isError && <ErrorAlert>{message(create.error)}</ErrorAlert>}
      <TextField
        label={t('catalog.tags.name')}
        value={name}
        onChange={setName}
        hint={t('catalog.tags.nameHint')}
        required
        maxLength={129}
        pattern={tagPattern}
        placeholder="data:pii"
        mono
      />
      <TextField
        label={t('catalog.fields.description')}
        value={description}
        onChange={setDescription}
        maxLength={500}
      />
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={create.isPending || name.trim() === ''}
          className={primaryButtonClass}
        >
          {create.isPending ? t('common.creating') : t('common.create')}
        </button>
        <button type="button" onClick={onDone} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function TagRow({ tag, manage }: { tag: Tag; manage: boolean }) {
  const { t } = useTranslation();
  const message = useCatalogErrorMessage();
  const update = useUpdateTag();
  const remove = useDeleteTag();
  const [editing, setEditing] = useState(false);
  const [description, setDescription] = useState(tag.description);
  const failed = update.isError ? update.error : remove.isError ? remove.error : null;
  const usage = tag.usage;
  return (
    <tr>
      <td className={`${tdClass} font-mono`}>{tag.name}</td>
      <td className={tdClass}>
        {editing ? (
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              update.mutate(
                { id: tag.id, description },
                {
                  onSuccess: () => {
                    setEditing(false);
                  },
                },
              );
            }}
          >
            <label className="sr-only" htmlFor={`tag-${tag.id}-description`}>
              {t('catalog.fields.description')}
            </label>
            <input
              id={`tag-${tag.id}-description`}
              value={description}
              maxLength={500}
              onChange={(event) => {
                setDescription(event.target.value);
              }}
              className={`${inputClass} max-w-md py-1`}
            />
            <button type="submit" disabled={update.isPending} className={secondaryButtonClass}>
              {update.isPending ? t('common.saving') : t('common.save')}
            </button>
            <button
              type="button"
              onClick={() => {
                setEditing(false);
                setDescription(tag.description);
              }}
              className={secondaryButtonClass}
            >
              {t('common.cancel')}
            </button>
          </form>
        ) : (
          tag.description || <span className="text-slate-500 dark:text-slate-400">–</span>
        )}
        {failed !== null && <ErrorAlert>{message(failed)}</ErrorAlert>}
      </td>
      {manage && (
        <>
          <td className={`${tdClass} whitespace-nowrap tabular-nums`}>
            {usage
              ? t('catalog.tags.usage', { products: usage.products, assets: usage.assets })
              : ''}
          </td>
          <td className={`${tdClass} text-xs text-slate-500 dark:text-slate-400`}>
            {tag.updated_by ?? tag.created_by ?? ''}
          </td>
          <td className={tdClass}>
            <div className="flex flex-wrap gap-2">
              {!editing && (
                <button
                  type="button"
                  onClick={() => {
                    setEditing(true);
                  }}
                  className={secondaryButtonClass}
                  aria-label={t('catalog.tags.editDescription', { name: tag.name })}
                >
                  {t('common.edit')}
                </button>
              )}
              <ConfirmButton
                label={t('common.delete')}
                disabled={remove.isPending}
                question={
                  usage && usage.products + usage.assets > 0
                    ? t('catalog.tags.deleteUsed', {
                        name: tag.name,
                        products: usage.products,
                        assets: usage.assets,
                      })
                    : t('catalog.tags.deleteUnused', { name: tag.name })
                }
                onConfirm={() => {
                  remove.mutate(tag.id);
                }}
              />
            </div>
          </td>
        </>
      )}
    </tr>
  );
}

/**
 * The tag catalog: readable by everyone who sees part of the catalog,
 * kept by the holders of tag.manage (the Security Lead).
 */
export function TagsPage() {
  const { t } = useTranslation();
  const { can } = usePermissions();
  const manage = can('tag.manage');
  const tags = useQuery(tagsQuery);
  const [creating, setCreating] = useState(false);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('catalog.tags.title')}
        actions={
          manage &&
          !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('catalog.tags.new')}
            </button>
          )
        }
      >
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('catalog.tags.intro')}</p>
        {!manage && (
          <p className="max-w-prose text-sm text-slate-500 dark:text-slate-400">
            {t('catalog.tags.readOnly')}
          </p>
        )}
      </PageHeader>
      {creating && (
        <NewTagForm
          onDone={() => {
            setCreating(false);
          }}
        />
      )}
      {tags.isPending ? (
        <Loading />
      ) : tags.isError ? (
        <LoadFailed error={tags.error} />
      ) : tags.data.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">{t('catalog.tags.empty')}</p>
      ) : (
        <table className={tableClass}>
          <thead>
            <tr>
              <th className={thClass}>{t('catalog.tags.name')}</th>
              <th className={thClass}>{t('catalog.fields.description')}</th>
              {manage && (
                <>
                  <th className={thClass}>{t('catalog.tags.usedBy')}</th>
                  <th className={thClass}>{t('catalog.tags.changedBy')}</th>
                  <th className={thClass}>{t('catalog.fields.actions')}</th>
                </>
              )}
            </tr>
          </thead>
          <tbody>
            {tags.data.map((tag) => (
              <TagRow key={tag.id} tag={tag} manage={manage} />
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
