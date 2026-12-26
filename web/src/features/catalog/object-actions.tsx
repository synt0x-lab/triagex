import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { secondaryButtonClass } from '@/components/styles';

interface ObjectActionsProps {
  archived: boolean;
  /** An ancestor is archived: the object can neither change nor be restored. */
  parentArchived: boolean;
  editing: boolean;
  busy: boolean;
  onEdit: () => void;
  onArchive: (archived: boolean) => void;
  onDelete: () => void;
}

/** Edit, archive / restore and delete buttons of a team, product or asset page. */
export function ObjectActions(props: ObjectActionsProps) {
  const { t } = useTranslation();
  const { archived, parentArchived, editing, busy } = props;
  return (
    <>
      {!archived && !parentArchived && !editing && (
        <button
          type="button"
          onClick={props.onEdit}
          disabled={busy}
          className={secondaryButtonClass}
        >
          {t('common.edit')}
        </button>
      )}
      {!parentArchived && archived && (
        <button
          type="button"
          disabled={busy}
          onClick={() => {
            props.onArchive(false);
          }}
          className={secondaryButtonClass}
        >
          {t('common.restore')}
        </button>
      )}
      {!parentArchived && !archived && (
        <ConfirmButton
          label={t('common.archive')}
          question={t('catalog.archiveConfirm')}
          confirmLabel={t('catalog.archiveYes')}
          disabled={busy}
          onConfirm={() => {
            props.onArchive(true);
          }}
        />
      )}
      {/* Deleting ignores archiving, so that archived objects can be cleaned up. */}
      <ConfirmButton label={t('common.delete')} disabled={busy} onConfirm={props.onDelete} />
    </>
  );
}
