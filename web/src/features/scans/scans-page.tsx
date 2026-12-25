import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { PageHeader } from '@/components/page-header';
import { inputClass } from '@/components/styles';
import { productOptionsQuery } from '@/features/catalog/api';
import { type ScanStatus, scanStatuses } from '@/features/scans/api';
import { ScanList } from '@/features/scans/scan-list';

/** Scans of all products in the user's scope (scan.view), newest first. */
export function ScansPage() {
  const { t } = useTranslation();
  const id = useId();
  const [productId, setProductId] = useState(0);
  const [status, setStatus] = useState<ScanStatus | ''>('');
  const products = useQuery(productOptionsQuery);

  return (
    <div className="space-y-6">
      <PageHeader title={t('scans.title')}>
        <p className="max-w-prose text-slate-600 dark:text-slate-400">{t('scans.intro')}</p>
      </PageHeader>

      <div className="flex flex-wrap items-end gap-4">
        <div className="space-y-1">
          <label htmlFor={`${id}-product`} className="block text-sm font-medium">
            {t('scans.fields.product')}
          </label>
          <select
            id={`${id}-product`}
            value={productId}
            onChange={(event) => {
              setProductId(Number(event.target.value));
            }}
            className={inputClass}
          >
            <option value={0}>{t('scans.allProducts')}</option>
            {products.data?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
        <div className="space-y-1">
          <label htmlFor={`${id}-status`} className="block text-sm font-medium">
            {t('scans.fields.status')}
          </label>
          <select
            id={`${id}-status`}
            value={status}
            onChange={(event) => {
              setStatus(scanStatuses.find((s) => s === event.target.value) ?? '');
            }}
            className={inputClass}
          >
            <option value="">{t('scans.allStatuses')}</option>
            {scanStatuses.map((s) => (
              <option key={s} value={s}>
                {t(`scans.status.${s}`)}
              </option>
            ))}
          </select>
        </div>
      </div>

      <ScanList
        filter={{ productId: productId || undefined, status: status || undefined }}
        showProduct
      />
    </div>
  );
}
