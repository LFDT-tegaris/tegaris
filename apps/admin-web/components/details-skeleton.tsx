import { Box, Skeleton } from '@chakra-ui/react';

/** Static labels and value-sized placeholders; never render stale owner data. */
export function DetailsSkeleton({
  labels,
  title = 'Overview',
  status = 'Loading details…',
}: {
  labels: readonly string[];
  title?: string;
  status?: string;
}) {
  return (
    <Box aria-busy="true" aria-label={status}>
      <span className="sr-only" role="status">
        {status}
      </span>
      {title && <h2 className="mb-3 text-base font-semibold">{title}</h2>}
      <dl className="m-0 max-w-[1000px]">
        {labels.map((label, index) => (
          <div
            className="grid grid-cols-[200px_minmax(0,1fr)] gap-8 py-2 leading-6 [&>dt]:flex [&>dt]:items-center [&>dt]:gap-[9px] [&>dt]:font-medium [&>dd]:m-0 [&>dd]:min-w-0 [&>dd]:[overflow-wrap:anywhere]"
            key={label}
          >
            <dt>
              <span
                className="inline-flex h-[15px] w-[15px] shrink-0 items-center justify-center rounded-[3px] border border-[var(--ui-info-border)] bg-[var(--ui-surface)] p-0 text-[10px] leading-[12px] font-semibold text-[var(--ui-muted)]"
                aria-hidden="true"
              >
                i
              </span>
              {label}
            </dt>
            <dd>
              <Skeleton
                aria-hidden="true"
                className={`inline-block h-4 max-w-full rounded ${index % 3 === 0 ? 'w-44' : index % 3 === 1 ? 'w-28' : 'w-36'}`}
              />
            </dd>
          </div>
        ))}
      </dl>
    </Box>
  );
}
/** The session must resolve before any context-specific labels can be shown. */
export function SessionSkeleton() {
  return (
    <Box aria-busy="true" aria-label="Checking session" className="grid max-w-[650px] gap-4 py-3">
      <span className="sr-only" role="status">
        Checking session…
      </span>
      <Skeleton aria-hidden="true" className="h-5 w-44 rounded" />
      <Skeleton aria-hidden="true" className="h-4 w-72 max-w-full rounded" />
      <Skeleton aria-hidden="true" className="h-4 w-56 max-w-full rounded" />
    </Box>
  );
}
