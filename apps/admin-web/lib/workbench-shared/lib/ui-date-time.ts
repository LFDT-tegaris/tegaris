const zone = 'Asia/Kolkata';
export function formatDateTime(value: string | number | Date | null | undefined): string {
  if (value === null || value === undefined || value === '') return '—';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return '—';
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: zone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(date);
  const part = (name: string) => parts.find((p) => p.type === name)?.value;
  return `${part('day')}/${part('month')}/${part('year')} ${part('hour')}:${part('minute')} IST`;
}
export function parseIstInput(value: string): string | undefined {
  const match = /^(\d{2})\/(\d{2})\/(\d{4}) (\d{2}):(\d{2})$/.exec(value);
  if (!match) return undefined;
  const [, d, m, y, h, minute] = match;
  const date = new Date(
    Date.UTC(Number(y), Number(m) - 1, Number(d), Number(h), Number(minute)) - 330 * 60000,
  );
  if (Number(y) < 1000 || formatDateTime(date) !== value + ' IST') return undefined;
  return date.toISOString();
}
/** Only explicitly timestamp-shaped strings are formatted in generic metadata. */
export function formatMetadataValue(value: string): string {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
    ? formatDateTime(value)
    : value;
}
