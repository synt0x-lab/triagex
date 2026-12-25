import { keepPreviousData, useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { type SubmitEvent, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { ConfirmButton } from '@/components/confirm-button';
import { ErrorAlert, Notice } from '@/components/feedback';
import { SelectField, TextField } from '@/components/fields';
import {
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
  sectionClass,
  tableClass,
  tdClass,
  thClass,
} from '@/components/styles';
import {
  type AssignmentRule,
  type AssignmentRules,
  type AssignmentRun,
  type AssignmentTestResult,
  assignmentRulesQuery,
  ruleAssigneesQuery,
  useApplyRules,
  useDeleteCodeowners,
  useSaveRules,
  useTestRules,
} from '@/features/assignment/api';
import { useAssignmentErrorMessage } from '@/features/assignment/errors';
import { assetsQuery } from '@/features/catalog/api';
import { useDateFormat } from '@/features/findings/date-format';
import { useDebouncedValue } from '@/lib/use-debounced-value';

const maxRules = 500;

interface Person {
  id: number;
  label: string;
}

const personLabel = (u: { display_name: string; username: string }) =>
  `${u.display_name} (${u.username})`;

/** The first page of the product's active assets, for limiting rules and tests. */
function useAssets(productId: number) {
  const assets = useInfiniteQuery(assetsQuery({ q: '', includeArchived: false }, productId));
  return assets.data?.pages.flatMap((p) => p.items) ?? [];
}

/** Picks a person whom the product's rules may assign: a search box and a list. */
function AssigneeSelect({
  productId,
  value,
  onChange,
  label,
}: {
  productId: number;
  value: Person | null;
  onChange: (p: Person | null) => void;
  label: string;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [q, setQ] = useState('');
  const search = useDebouncedValue(q.trim());
  const people = useQuery({
    ...ruleAssigneesQuery(productId, search),
    placeholderData: keepPreviousData,
  });
  const options: Person[] = (people.data ?? []).map((u) => ({ id: u.id, label: personLabel(u) }));
  if (value && !options.some((o) => o.id === value.id)) {
    options.unshift(value);
  }
  return (
    <div className="flex flex-col gap-1">
      <input
        id={`${id}-q`}
        type="search"
        value={q}
        maxLength={128}
        aria-label={t('assignment.fields.searchAssignee')}
        placeholder={t('assignment.fields.searchAssignee')}
        onChange={(event) => {
          setQ(event.target.value);
        }}
        className={inputClass}
      />
      <select
        aria-label={label}
        value={value ? String(value.id) : ''}
        onChange={(event) => {
          const picked = options.find((o) => String(o.id) === event.target.value);
          onChange(picked ?? null);
        }}
        className={inputClass}
      >
        <option value="">{t('assignment.fields.chooseAssignee')}</option>
        {options.map((o) => (
          <option key={o.id} value={String(o.id)}>
            {o.label}
          </option>
        ))}
      </select>
    </div>
  );
}

interface Row {
  key: number;
  pattern: string;
  assetId: number;
  assignee: Person | null;
}

/** Edits the ordered rules; the list is saved as a whole. */
function RulesEditor({
  productId,
  rules,
  onDone,
}: {
  productId: number;
  rules: AssignmentRule[];
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const message = useAssignmentErrorMessage();
  const save = useSaveRules(productId);
  const assets = useAssets(productId);
  const [next, setNext] = useState(rules.length + 1);
  const [rows, setRows] = useState<Row[]>(() =>
    rules.map((r, i) => ({
      key: i + 1,
      pattern: r.pattern,
      assetId: r.asset?.id ?? 0,
      assignee: { id: r.assignee.id, label: personLabel(r.assignee) },
    })),
  );
  const assetIds = [0, ...assets.map((a) => a.id)];
  for (const r of rules) {
    if (r.asset && !assetIds.includes(r.asset.id)) {
      assetIds.push(r.asset.id);
    }
  }
  const assetName = (assetId: number) =>
    assetId === 0
      ? t('assignment.fields.allAssets')
      : (assets.find((a) => a.id === assetId)?.name ??
        rules.find((r) => r.asset?.id === assetId)?.asset?.name ??
        String(assetId));

  const update = (key: number, change: Partial<Row>) => {
    setRows((rs) => rs.map((r) => (r.key === key ? { ...r, ...change } : r)));
  };
  const move = (index: number, by: number) => {
    setRows((rs) => {
      const out = [...rs];
      const [row] = out.splice(index, 1);
      if (row) {
        out.splice(index + by, 0, row);
      }
      return out;
    });
  };
  const complete = rows.every((r) => r.pattern.trim() !== '' && r.assignee !== null);

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    save.mutate(
      rows.map((r) => ({
        pattern: r.pattern.trim(),
        assignee_id: r.assignee?.id ?? 0,
        ...(r.assetId ? { asset_id: r.assetId } : {}),
      })),
      { onSuccess: onDone },
    );
  }

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      {save.isError && <ErrorAlert>{message(save.error)}</ErrorAlert>}
      <p className="max-w-prose text-xs text-slate-500 dark:text-slate-400">
        {t('assignment.editor.syntax')}
      </p>
      <ol className="space-y-3">
        {rows.map((row, i) => (
          <li
            key={row.key}
            className="grid gap-2 rounded border border-slate-200 p-3 md:grid-cols-[2rem_1fr_1fr_1fr_auto] dark:border-slate-800"
          >
            <span className="pt-2 text-sm text-slate-500">{i + 1}.</span>
            <TextField
              label={t('assignment.fields.pattern')}
              value={row.pattern}
              onChange={(pattern) => {
                update(row.key, { pattern });
              }}
              maxLength={512}
              placeholder="/services/payments/"
              mono
            />
            <SelectField
              label={t('assignment.fields.asset')}
              value={row.assetId}
              options={assetIds}
              optionLabel={assetName}
              onChange={(assetId) => {
                update(row.key, { assetId });
              }}
            />
            <div className="space-y-1">
              <span className="block text-sm font-medium">{t('assignment.fields.assignee')}</span>
              <AssigneeSelect
                productId={productId}
                value={row.assignee}
                label={t('assignment.fields.assigneeOf', { position: i + 1 })}
                onChange={(assignee) => {
                  update(row.key, { assignee });
                }}
              />
            </div>
            <div className="flex items-end gap-1">
              <button
                type="button"
                disabled={i === 0}
                aria-label={t('assignment.editor.up', { position: i + 1 })}
                onClick={() => {
                  move(i, -1);
                }}
                className={secondaryButtonClass}
              >
                ↑
              </button>
              <button
                type="button"
                disabled={i === rows.length - 1}
                aria-label={t('assignment.editor.down', { position: i + 1 })}
                onClick={() => {
                  move(i, 1);
                }}
                className={secondaryButtonClass}
              >
                ↓
              </button>
              <button
                type="button"
                aria-label={t('assignment.editor.remove', { position: i + 1 })}
                onClick={() => {
                  setRows((rs) => rs.filter((r) => r.key !== row.key));
                }}
                className={secondaryButtonClass}
              >
                ✕
              </button>
            </div>
          </li>
        ))}
      </ol>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={rows.length >= maxRules}
          onClick={() => {
            setRows((rs) => [...rs, { key: next, pattern: '', assetId: 0, assignee: null }]);
            setNext((n) => n + 1);
          }}
          className={secondaryButtonClass}
        >
          {t('assignment.editor.add')}
        </button>
        <button type="submit" disabled={save.isPending || !complete} className={primaryButtonClass}>
          {save.isPending ? t('common.saving') : t('common.save')}
        </button>
        <button type="button" onClick={onDone} className={secondaryButtonClass}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function RulesTable({ rules }: { rules: AssignmentRule[] }) {
  const { t } = useTranslation();
  if (rules.length === 0) {
    return <p className="text-sm text-slate-600 dark:text-slate-400">{t('assignment.none')}</p>;
  }
  return (
    <table className={tableClass}>
      <thead>
        <tr>
          <th className={thClass}>#</th>
          <th className={thClass}>{t('assignment.fields.pattern')}</th>
          <th className={thClass}>{t('assignment.fields.asset')}</th>
          <th className={thClass}>{t('assignment.fields.assignee')}</th>
        </tr>
      </thead>
      <tbody>
        {rules.map((r) => (
          <tr key={r.id}>
            <td className={tdClass}>{r.position}</td>
            <td className={`${tdClass} font-mono`}>{r.pattern}</td>
            <td className={tdClass}>{r.asset?.name ?? t('assignment.fields.allAssets')}</td>
            <td className={tdClass}>
              {personLabel(r.assignee)}
              {!r.assignable && (
                <span className="ml-2 text-xs text-amber-700 dark:text-amber-400">
                  {t('assignment.notAssignable')}
                </span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function RunStatus({ run }: { run: AssignmentRun }) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const skipped = Object.values(run.skipped_owners).reduce((a, b) => a + b, 0);
  return (
    <p className="text-sm text-slate-600 dark:text-slate-400" aria-live="polite">
      {t(`assignment.run.${run.state}`, {
        examined: run.examined,
        assigned: run.assigned,
        date: date(run.finished_at ?? run.requested_at),
      })}
      {skipped > 0 && <> {t('assignment.run.skipped', { count: skipped })}</>}
      {run.unresolved_owners.length > 0 && <> ({run.unresolved_owners.join(', ')})</>}
    </p>
  );
}

/** Shows which rule or CODEOWNERS line assigns a path or package, decided like an import. */
function RuleTest({ productId, data }: { productId: number; data: AssignmentRules }) {
  const { t } = useTranslation();
  const message = useAssignmentErrorMessage();
  const test = useTestRules(productId);
  const assets = useAssets(productId);
  const [assetId, setAssetId] = useState(data.codeowners[0]?.asset.id ?? 0);
  const [path, setPath] = useState('');
  const [pkg, setPkg] = useState('');
  const assetIds = [0, ...assets.map((a) => a.id)];
  for (const c of data.codeowners) {
    if (!assetIds.includes(c.asset.id)) {
      assetIds.push(c.asset.id);
    }
  }
  const assetName = (id: number) =>
    id === 0
      ? t('assignment.test.noAsset')
      : (assets.find((a) => a.id === id)?.name ??
        data.codeowners.find((c) => c.asset.id === id)?.asset.name ??
        String(id));

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const p = pkg.trim();
    test.mutate({
      ...(assetId ? { asset_id: assetId } : {}),
      ...(path.trim() ? { path: path.trim() } : {}),
      ...(p ? (p.startsWith('pkg:') ? { package_url: p } : { package_name: p }) : {}),
    });
  }

  return (
    <form onSubmit={submit} className="max-w-xl space-y-3" noValidate>
      <h3 className="font-medium">{t('assignment.test.title')}</h3>
      {test.isError && <ErrorAlert>{message(test.error)}</ErrorAlert>}
      <SelectField
        label={t('assignment.fields.asset')}
        value={assetId}
        options={assetIds}
        optionLabel={assetName}
        onChange={setAssetId}
      />
      <TextField
        label={t('assignment.test.path')}
        value={path}
        onChange={setPath}
        maxLength={1024}
        placeholder="services/payments/charge.go"
        mono
      />
      <TextField
        label={t('assignment.test.package')}
        value={pkg}
        onChange={setPkg}
        maxLength={1024}
        placeholder="pkg:npm/lodash"
        hint={t('assignment.test.packageHint')}
        mono
      />
      <button
        type="submit"
        disabled={test.isPending || (path.trim() === '' && pkg.trim() === '')}
        className={secondaryButtonClass}
      >
        {t('assignment.test.run')}
      </button>
      {test.isSuccess && <TestResult result={test.data} />}
    </form>
  );
}

function TestResult({ result }: { result: AssignmentTestResult }) {
  const { t } = useTranslation();
  return (
    <div className="space-y-1 text-sm" aria-live="polite">
      <p>
        {result.source === 'none' || !result.assignee
          ? t('assignment.test.nobody')
          : t(`assignment.test.${result.source}`, {
              name: personLabel(result.assignee),
              position: result.position,
              pattern: result.pattern,
            })}
      </p>
      {result.skipped.length > 0 && (
        <ul className="list-disc pl-5 text-slate-600 dark:text-slate-400">
          {result.skipped.map((s, i) => (
            <li key={i}>
              {t(`assignment.test.skipped.${s.reason}`, {
                owner: s.owner ?? (s.user ? personLabel(s.user) : ''),
                position: s.position,
              })}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function CodeownersFiles({
  productId,
  data,
  manage,
}: {
  productId: number;
  data: AssignmentRules;
  manage: boolean;
}) {
  const { t } = useTranslation();
  const date = useDateFormat();
  const message = useAssignmentErrorMessage();
  const remove = useDeleteCodeowners(productId);
  if (data.codeowners.length === 0) {
    return (
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {t('assignment.codeowners.none')}
      </p>
    );
  }
  return (
    <>
      {remove.isError && <ErrorAlert>{message(remove.error)}</ErrorAlert>}
      <table className={tableClass}>
        <thead>
          <tr>
            <th className={thClass}>{t('assignment.fields.asset')}</th>
            <th className={thClass}>{t('assignment.codeowners.uploaded')}</th>
            <th className={thClass}>{t('assignment.codeowners.lines')}</th>
            {manage && <th className={thClass} />}
          </tr>
        </thead>
        <tbody>
          {data.codeowners.map((c) => (
            <tr key={c.asset.id}>
              <td className={tdClass}>{c.asset.name}</td>
              <td className={tdClass}>
                {date(c.uploaded_at)}
                {c.scan_id ? ` · ${t('assignment.codeowners.scan', { id: c.scan_id })}` : ''}
              </td>
              <td className={tdClass}>
                {c.lines}
                {c.invalid_lines > 0 && (
                  <span className="ml-2 text-xs text-amber-700 dark:text-amber-400">
                    {t('assignment.codeowners.invalid', { count: c.invalid_lines })}
                  </span>
                )}
              </td>
              {manage && (
                <td className={tdClass}>
                  <ConfirmButton
                    label={t('assignment.codeowners.remove')}
                    question={t('assignment.codeowners.confirmRemove', { asset: c.asset.name })}
                    disabled={remove.isPending}
                    onConfirm={() => {
                      remove.mutate(c.asset.id);
                    }}
                  />
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

/**
 * The assignment rules of a product: ordered path and package rules,
 * then the CODEOWNERS files uploaded with scans. Shown to everyone who sees the
 * product, edited, tested and applied by those who manage it (catalog.manage).
 */
export function ProductAssignmentSection({
  productId,
  canManage,
  readOnly,
}: {
  productId: number;
  canManage: boolean;
  readOnly: boolean;
}) {
  const { t } = useTranslation();
  const message = useAssignmentErrorMessage();
  const rules = useQuery(assignmentRulesQuery(productId));
  const apply = useApplyRules(productId);
  const [editing, setEditing] = useState(false);
  if (!rules.isSuccess) {
    return null;
  }
  const data = rules.data;
  const manage = canManage && !readOnly;
  if (!manage && data.rules.length === 0 && data.codeowners.length === 0) {
    return null;
  }
  const running = data.last_run?.state === 'queued' || data.last_run?.state === 'running';
  return (
    <section aria-labelledby="product-assignment" className={sectionClass}>
      <div className="space-y-1">
        <h2 id="product-assignment" className="text-lg font-medium">
          {t('assignment.title')}
        </h2>
        <p className="max-w-prose text-sm text-slate-600 dark:text-slate-400">
          {t('assignment.intro')}
        </p>
      </div>
      {editing ? (
        <RulesEditor
          productId={productId}
          rules={data.rules}
          onDone={() => {
            setEditing(false);
          }}
        />
      ) : (
        <>
          <RulesTable rules={data.rules} />
          {data.rules.some((r) => !r.assignable) && (
            <Notice>{t('assignment.someNotAssignable')}</Notice>
          )}
          {manage && (
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => {
                  setEditing(true);
                }}
                className={secondaryButtonClass}
              >
                {t('assignment.edit')}
              </button>
              <button
                type="button"
                disabled={apply.isPending || running}
                onClick={() => {
                  apply.mutate();
                }}
                className={secondaryButtonClass}
              >
                {t('assignment.apply')}
              </button>
            </div>
          )}
          {apply.isError && <ErrorAlert>{message(apply.error)}</ErrorAlert>}
          {data.last_run && <RunStatus run={data.last_run} />}
        </>
      )}
      <h3 className="font-medium">{t('assignment.codeowners.title')}</h3>
      <CodeownersFiles productId={productId} data={data} manage={manage} />
      {manage && !editing && <RuleTest productId={productId} data={data} />}
    </section>
  );
}
