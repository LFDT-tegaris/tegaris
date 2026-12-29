import { Badge } from '@chakra-ui/react';
import { AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';

const positive = new Set([
  'ACTIVE',
  'ACTIVE_MATCHED',
  'APPROVED',
  'PUBLISHED',
  'SUCCEEDED',
  'SUCCESS',
  'ENABLED',
  'SUPPORTED',
  'QUALIFIED',
]);
const negative = new Set(['DENIED', 'REJECTED', 'FAILED', 'REVOKED', 'NACKED', 'QUARANTINED']);
const warning = new Set([
  'EXPIRED',
  'PAST VALIDITY',
  'SUSPENDED',
  'ACTIVE_MISMATCH',
  'INCOMPATIBLE',
  'UNSUPPORTED',
  'WRITE_AMBIGUITY',
]);
/** A record's color describes that record's state only; it does not establish access. */
export function StatusBadge({ label }: { label: string }) {
  const key = label.trim().toUpperCase();
  const tone = positive.has(key)
    ? 'positive'
    : negative.has(key)
      ? 'negative'
      : warning.has(key)
        ? 'warning'
        : 'neutral';
  const Icon =
    tone === 'positive'
      ? CheckCircle2
      : tone === 'negative'
        ? XCircle
        : tone === 'warning'
          ? AlertTriangle
          : undefined;
  const colors =
    tone === 'positive'
      ? 'bg-[var(--ui-success-bg)] text-[var(--ui-success)]'
      : tone === 'negative'
        ? 'bg-[var(--ui-error-bg)] text-[var(--ui-error)]'
        : tone === 'warning'
          ? 'bg-[var(--ui-warning-bg)] text-[var(--ui-warning)]'
          : 'bg-[var(--ui-subtle)] text-[var(--ui-muted)]';
  return (
    <Badge
      unstyled
      data-tone={tone}
      className={`inline-flex max-w-full items-center gap-1 rounded px-2 py-1 text-[11px] leading-4 font-semibold ${colors}`}
    >
      {Icon && <Icon size={12} aria-hidden="true" className="shrink-0" />}
      <span className="min-w-0 truncate">{label}</span>
    </Badge>
  );
}
