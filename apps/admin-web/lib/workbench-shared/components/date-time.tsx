import { formatDateTime } from '../lib/ui-date-time';
export function DateTime({ value }: { value: string | number | Date | null | undefined }) {
  const formatted = formatDateTime(value);
  if (formatted === '—' || value === null || value === undefined) return <>—</>;
  const date = new Date(value);
  const exact =
    typeof value === 'string' && value.endsWith('Z')
      ? value.slice(0, -1) + ' UTC'
      : date.toISOString().replace('Z', ' UTC');
  return (
    <time dateTime={typeof value === 'string' ? value : date.toISOString()} title={exact}>
      {formatted}
    </time>
  );
}
