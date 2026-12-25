const GiB = 2 ** 30;
/** The server's bounds of a product's report quota: 1 MiB to 1 PiB. */
const minQuota = 2 ** 20;
const maxQuota = 2 ** 50;

/** Whole or decimal GiB; a decimal comma is accepted as well. */
export const gibPattern = '[0-9]+([.,][0-9]{1,3})?';

/** Formats bytes as GiB with up to three decimals, without a unit. */
export function formatGiB(bytes: number): string {
  return String(Math.round((bytes / GiB) * 1000) / 1000);
}

/**
 * Parses a quota given in GiB: 0 for an empty value (the instance default), bytes
 * for a value within the server's bounds, undefined otherwise.
 */
export function parseGiB(value: string): number | undefined {
  const v = value.trim();
  if (v === '') {
    return 0;
  }
  if (!new RegExp(`^${gibPattern}$`).test(v)) {
    return undefined;
  }
  const bytes = Math.round(Number(v.replace(',', '.')) * GiB);
  return bytes >= minQuota && bytes <= maxQuota ? bytes : undefined;
}
