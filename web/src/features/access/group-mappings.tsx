import { useQuery } from '@tanstack/react-query';
import { type SubmitEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { SelectField, TextField } from '@/components/fields';
import { ErrorAlert, Loading } from '@/components/feedback';
import {
  primaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import {
  type GroupMapping,
  groupMappingsQuery,
  type ScopeType,
  useCreateGroupMapping,
  useDeleteGroupMapping,
} from '@/features/access/api';
import { useAccessErrorMessage } from '@/features/access/errors';
import { productOptionsQuery, teamOptionsQuery } from '@/features/catalog/api';

type MappableRole = GroupMapping['role'];

/**
 * Roles a group can map to in each scope type: the human roles allowed there (see
 * internal/authz/roles.go), without instance administrators.
 */
const mappableRoles: Record<ScopeType, readonly MappableRole[]> = {
  global: ['security_lead', 'security_analyst', 'security_auditor'],
  team: [
    'security_analyst',
    'security_auditor',
    'security_champion',
    'security_tester',
    'team_owner',
    'team_member',
    'team_viewer',
  ],
  product: [
    'security_analyst',
    'security_auditor',
    'security_champion',
    'security_tester',
    'team_member',
    'team_viewer',
  ],
};

const scopeTypes: readonly ScopeType[] = ['global', 'team', 'product'];

/**
 * The groups of the identity provider mapped to roles (user.manage in the global
 * scope). A mapping applies at the next single sign-on login of each member;
 * deleting one takes its roles at once.
 */
export function GroupMappingsSection() {
  const { t } = useTranslation();
  const mappings = useQuery(groupMappingsQuery);
  return (
    <section aria-labelledby="group-mappings" className={sectionClass}>
      <div className="space-y-1">
        <h2 id="group-mappings" className="text-lg font-medium">
          {t('access.groupMappings.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('access.groupMappings.intro')}
        </p>
      </div>
      {mappings.isPending ? (
        <Loading />
      ) : mappings.isError ? (
        <ErrorAlert>{t('common.loadError')}</ErrorAlert>
      ) : (
        <GroupMappingList mappings={mappings.data} />
      )}
      <GroupMappingForm />
    </section>
  );
}

function GroupMappingList({ mappings }: { mappings: GroupMapping[] }) {
  const { t } = useTranslation();
  const message = useAccessErrorMessage();
  const remove = useDeleteGroupMapping();
  if (mappings.length === 0) {
    return (
      <p className="text-sm text-slate-500 dark:text-slate-400">
        {t('access.groupMappings.empty')}
      </p>
    );
  }
  return (
    <div className="space-y-2">
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
      <table className={tableClass}>
        <thead>
          <tr>
            <th className={thClass}>{t('access.fields.group')}</th>
            <th className={thClass}>{t('access.fields.role')}</th>
            <th className={thClass}>{t('access.fields.scope')}</th>
            <th className={thClass}>{t('catalog.fields.actions')}</th>
          </tr>
        </thead>
        <tbody>
          {mappings.map((m) => (
            <tr key={m.id}>
              <td className={`${tdClass} font-mono`}>{m.group}</td>
              <td className={tdClass}>{t(`access.roles.${m.role}`)}</td>
              <td className={tdClass}>
                {m.team
                  ? `${t('access.scope.team')}: ${m.team.name}`
                  : m.product
                    ? `${t('access.scope.product')}: ${m.product.name}`
                    : t('access.scope.global')}
              </td>
              <td className={tdClass}>
                <ConfirmButton
                  label={t('common.delete')}
                  question={t('access.groupMappings.confirmDelete')}
                  confirmLabel={t('access.groupMappings.confirmDeleteYes')}
                  disabled={remove.isPending}
                  onConfirm={() => {
                    remove.mutate(m.id);
                  }}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function GroupMappingForm() {
  const { t } = useTranslation();
  const message = useAccessErrorMessage();
  const create = useCreateGroupMapping();
  const teams = useQuery(teamOptionsQuery);
  const products = useQuery(productOptionsQuery);
  const [group, setGroup] = useState('');
  const [scopeType, setScopeType] = useState<ScopeType>('team');
  const [teamId, setTeamId] = useState(0);
  const [productId, setProductId] = useState(0);
  const [role, setRole] = useState<MappableRole>('team_member');

  const teamIds = (teams.data ?? []).map((tm) => tm.id);
  const productIds = (products.data ?? []).map((p) => p.id);
  const chosenTeam = teamIds.includes(teamId) ? teamId : (teamIds[0] ?? 0);
  const chosenProduct = productIds.includes(productId) ? productId : (productIds[0] ?? 0);
  const roles = mappableRoles[scopeType];
  const chosenRole = roles.includes(role) ? role : roles[0];
  const scopeID = scopeType === 'team' ? chosenTeam : scopeType === 'product' ? chosenProduct : 0;
  const ready =
    group.trim() !== '' && chosenRole !== undefined && (scopeType === 'global' || scopeID > 0);

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!ready) {
      return;
    }
    create.mutate(
      {
        group: group.trim(),
        role: chosenRole,
        scope_type: scopeType,
        ...(scopeType === 'global' ? {} : { scope_id: scopeID }),
      },
      {
        onSuccess: () => {
          setGroup('');
        },
      },
    );
  }

  return (
    <form onSubmit={submit} className="max-w-xl space-y-4" noValidate>
      <h3 className="font-medium">{t('access.groupMappings.add')}</h3>
      {create.isError && <ErrorAlert>{message(create.error)}</ErrorAlert>}
      <TextField
        label={t('access.fields.group')}
        value={group}
        onChange={setGroup}
        maxLength={255}
        required
        mono
        hint={t('access.groupMappings.groupHint')}
      />
      <SelectField
        label={t('access.fields.scope')}
        value={scopeType}
        options={scopeTypes}
        optionLabel={(v) => t(`access.scope.${v}`)}
        onChange={setScopeType}
      />
      {scopeType === 'team' && (
        <SelectField
          label={t('access.scope.team')}
          value={chosenTeam}
          options={teamIds}
          optionLabel={(id) => teams.data?.find((tm) => tm.id === id)?.name ?? ''}
          onChange={setTeamId}
        />
      )}
      {scopeType === 'product' && (
        <SelectField
          label={t('access.scope.product')}
          value={chosenProduct}
          options={productIds}
          optionLabel={(id) => {
            const p = products.data?.find((x) => x.id === id);
            return p ? `${p.name} (${p.team.name})` : '';
          }}
          onChange={setProductId}
        />
      )}
      {chosenRole && (
        <SelectField
          label={t('access.fields.role')}
          value={chosenRole}
          options={roles}
          optionLabel={(r) => t(`access.roles.${r}`)}
          hint={t(`access.roleHints.${chosenRole}`)}
          onChange={setRole}
        />
      )}
      <button type="submit" disabled={create.isPending || !ready} className={primaryButtonClass}>
        {create.isPending ? t('common.saving') : t('access.groupMappings.add')}
      </button>
    </form>
  );
}
