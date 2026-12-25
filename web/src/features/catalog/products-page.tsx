import { useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { PageHeader } from '@/components/page-header';
import { primaryButtonClass, sectionClass } from '@/components/styles';
import { usePermissions } from '@/features/auth/permissions';
import { VersionArchivingSection } from '@/features/catalog/archiving';
import { ProductForm } from '@/features/catalog/forms';
import { ProductList } from '@/features/catalog/lists';

export function ProductsPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { can, canOnSomeTeam } = usePermissions();
  const [creating, setCreating] = useState(false);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('catalog.products.title')}
        actions={
          // Products are created in a team: a product-level grant is not enough.
          canOnSomeTeam('catalog.manage') &&
          !creating && (
            <button
              type="button"
              onClick={() => {
                setCreating(true);
              }}
              className={primaryButtonClass}
            >
              {t('catalog.products.new')}
            </button>
          )
        }
      >
        <p className="max-w-prose text-slate-600 dark:text-slate-400">
          {t('catalog.products.intro')}
        </p>
      </PageHeader>

      {creating && (
        <section aria-labelledby="new-product" className={sectionClass}>
          <h2 id="new-product" className="text-lg font-medium">
            {t('catalog.products.new')}
          </h2>
          <ProductForm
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
        </section>
      )}

      <ProductList />

      {can('settings.manage') && <VersionArchivingSection />}
    </div>
  );
}
