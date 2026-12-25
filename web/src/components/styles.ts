// Shared Tailwind class names until the component library (shadcn/ui) is introduced.

export const inputClass =
  'block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm shadow-sm ' +
  'focus:border-brand-500 focus:ring-2 focus:ring-brand-500/30 focus:outline-none ' +
  'aria-invalid:border-red-500 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900';

export const primaryButtonClass =
  'rounded-md bg-brand-600 px-4 py-2 text-sm font-medium text-white shadow-sm ' +
  'hover:bg-brand-700 focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2 ' +
  'focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-60';

export const secondaryButtonClass =
  'rounded-md border border-slate-300 px-3 py-1 text-sm hover:bg-slate-100 ' +
  'focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:outline-none ' +
  'disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:hover:bg-slate-800';

export const dangerButtonClass =
  'rounded-md border border-red-300 px-3 py-1 text-sm text-red-700 hover:bg-red-50 ' +
  'focus-visible:ring-2 focus-visible:ring-red-500 focus-visible:outline-none ' +
  'disabled:cursor-not-allowed disabled:opacity-60 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950';

export const linkClass =
  'font-medium text-brand-700 hover:underline focus-visible:underline focus-visible:outline-none dark:text-brand-400';

export const sectionClass =
  'space-y-4 rounded-lg border border-slate-200 p-4 dark:border-slate-800';

export const tableClass = 'w-full border-collapse text-left text-sm';
export const thClass =
  'border-b border-slate-200 px-3 py-2 font-medium text-slate-600 dark:border-slate-800 dark:text-slate-400';
export const tdClass = 'border-b border-slate-100 px-3 py-2 align-top dark:border-slate-900';
