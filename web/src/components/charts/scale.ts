// Helpers of the series chart (series.tsx), kept apart so that the component module
// exports components only (React fast refresh).

/** The smallest of 1, 2, 2.5, 5 × 10^n that is at least v (for the axis label). */
export function niceMax(v: number): number {
  if (v <= 0) {
    return 1;
  }
  const magnitude = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) {
    if (m * magnitude >= v) {
      return m * magnitude;
    }
  }
  return 10 * magnitude;
}

/** Runs of consecutive point pairs [k, k+1] that both have data, split by style. */
export function runs(
  n: number,
  has: (i: number) => boolean,
  reconstructed: readonly boolean[],
): { from: number; to: number; faded: boolean }[] {
  const out: { from: number; to: number; faded: boolean }[] = [];
  for (let k = 0; k < n; k++) {
    if (!has(k)) {
      continue;
    }
    if (k + 1 >= n || !has(k + 1)) {
      // A single point between gaps (or the last one alone): a run of its own.
      if (k === 0 || !has(k - 1)) {
        out.push({ from: k, to: k, faded: !!reconstructed[k] });
      }
      continue;
    }
    const faded = !!reconstructed[k] || !!reconstructed[k + 1];
    const last = out.at(-1);
    if (last?.to === k && last.faded === faded) {
      last.to = k + 1;
    } else {
      out.push({ from: k, to: k + 1, faded });
    }
  }
  return out;
}
