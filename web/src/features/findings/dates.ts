/** The date n days from today as the value of a date input (local time). */
export function dateInput(days: number): string {
  const d = new Date();
  d.setDate(d.getDate() + days);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${String(d.getFullYear())}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** The end of a day picked in a date input, as an RFC 3339 timestamp. */
export function endOfDay(date: string): string {
  return new Date(`${date}T23:59:59`).toISOString();
}
