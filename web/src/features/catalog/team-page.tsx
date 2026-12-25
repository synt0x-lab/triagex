import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ArchivedBadge, ErrorAlert, Loading, Notice } from '@/components/feedback';
import { PageHeader } from '@/components/page-header';
import { linkClass, primaryButtonClass, sectionClass } from '@/components/styles';
import { MembersSection } from '@/features/access/role-assignments';
import { usePermissions } from '@/features/auth/permissions';
import { teamQuery, useDeleteTeam, useUpdateTeam } from '@/features/catalog/api';
import { useCatalogErrorMessage } from '@/features/catalog/errors';
import { ProductForm, TeamForm } from '@/features/catalog/forms';
import { ProductList } from '@/features/catalog/lists';
import { ObjectActions } from '@/features/catalog/object-actions';
import { TaggedDashboard } from '@/features/dashboards/tagged-dashboard';
import { LoadFailed } from '@/features/catalog/load-failed';

export function TeamPage({ teamId }: { teamId: number }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const message = useCatalogErrorMessage();
  const { can } = usePermissions();
  const team = useQuery(teamQuery(teamId));
  const update = useUpdateTeam(teamId);
  const remove = useDeleteTeam(teamId);
  const [editing, setEditing] = useState(false);
  const [creating, setCreating] = useState(false);

  if (team.isPending) {
    return <Loading />;
  }
  if (team.isError) {
    return <LoadFailed error={team.error} />;
  }
  const data = team.data;
  const failed = update.isError ? update.error : remove.isError ? remove.error : null;
  // Team owners manage the team's products but not the team itself.
  const canManageTeam = can('team.manage', { teamId });
  const canManageCatalog = can('catalog.manage', { teamId });

  return (
    <div className="space-y-6">
      <PageHeader
        title={data.name}
        breadcrumbs={[
          <Link key="teams" to="/teams" className={linkClass}>
            {t('nav.teams')}
          </Link>,
        ]}
        badges={data.archived && <ArchivedBadge />}
        actions={
          canManageTeam && (
            <ObjectActions
              archived={data.archived}
              parentArchived={false}
              editing={editing}
              busy={update.isPending || remove.isPending}
              onEdit={() => {
                setEditing(true);
              }}
              onArchive={(archived) => {
                update.mutate({ archived });
              }}
              onDelete={() => {
                remove.mutate(undefined, { onSuccess: () => void navigate({ to: '/teams' }) });
              }}
            />
          )
        }
      />
      {failed !== null && <ErrorAlert>{message(failed)}</ErrorAlert>}
      {data.archived && <Notice>{t('catalog.archivedNotice')}</Notice>}

      {editing ? (
        <section className={sectionClass}>
          <TeamForm
            team={data}
            onDone={() => {
              setEditing(false);
            }}
            onCancel={() => {
              setEditing(false);
            }}
          />
        </section>
      ) : (
        <dl className="grid max-w-2xl grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-sm">
          <dt className="text-slate-500">{t('catalog.fields.slug')}</dt>
          <dd className="font-mono">{data.slug}</dd>
          {data.description && (
            <>
              <dt className="text-slate-500">{t('catalog.fields.description')}</dt>
              <dd className="whitespace-pre-line">{data.description}</dd>
            </>
          )}
        </dl>
      )}

      {can('finding.view', { teamId }) && (
        <section aria-labelledby="team-dashboard" className="space-y-4">
          <h2 id="team-dashboard" className="text-lg font-medium">
            {t('dashboard.title')}
          </h2>
          <TaggedDashboard teamId={teamId} idPrefix="team" />
        </section>
      )}

      <section aria-labelledby="team-products" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h2 id="team-products" className="text-lg font-medium">
            {t('catalog.team.products')}
          </h2>
          {canManageCatalog && !data.archived && !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('catalog.products.new')}
            </button>
          )}
        </div>
        {creating && (
          <div className={sectionClass}>
            <ProductForm
              teamId={teamId}
              onDone={(product) =>
                void navigate({
                  to: '/products/$productId',
                  params: { productId: String(product.id) },
                })
              }
              onCancel={() => {
                setCreating(false);
              }}
            />
          </div>
        )}
        <ProductList teamId={teamId} />
      </section>

      <MembersSection scope={{ type: 'team', teamId }} archived={data.archived} />

      {can('service_account.manage', { teamId }) && (
        <p className="text-sm">
          <Link to="/service-accounts" search={{ team: teamId }} className={linkClass}>
            {t('access.serviceAccounts.ofTeam')}
          </Link>
        </p>
      )}
    </div>
  );
}
