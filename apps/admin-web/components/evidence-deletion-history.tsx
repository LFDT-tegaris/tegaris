'use client';
import { Box, Button, Drawer, Flex, Portal, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
const item = z
  .object({
    deletionJobId: z.string(),
    participantId: z.string(),
    selection: z.object({ privacyDomainId: z.string() }).passthrough(),
    state: z.string(),
    deletedCount: z.string(),
    deletedBytes: z.string(),
    beforeDigest: z.string(),
    afterDigest: z.string(),
    receiptDigest: z.string(),
    operationId: z.uuidv7(),
    completedAt: z.string(),
  })
  .passthrough();
const response = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  deletionsUnavailable: z.boolean(),
  deletions: z
    .object({
      items: z.array(item).max(50),
      nextCursor: z.string().nullable(),
      completeness: z.enum(['COMPLETE', 'UNKNOWN']),
      authorizedEmpty: z.boolean(),
    })
    .nullable(),
});
export function EvidenceDeletionHistory({ actor }: { actor: SimulationActor }) {
  const client = useQueryClient(),
    [open, setOpen] = useState(false),
    [visible, setVisible] = useState(true),
    [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]),
    [selected, setSelected] = useState<string>(),
    closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const hide = () => {
        setVisible(false);
        setOpen(false);
        setSelected(undefined);
        setCursor(null);
        setHistory([]);
        void client.cancelQueries({ queryKey: ['evidence-deletion-history'] });
        client.removeQueries({ queryKey: ['evidence-deletion-history'] });
      },
      focus = () => setVisible(true),
      visibility = () => {
        if (document.visibilityState !== 'visible') hide();
      };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
      void client.cancelQueries({ queryKey: ['evidence-deletion-history'] });
      client.removeQueries({ queryKey: ['evidence-deletion-history'] });
    };
  }, [client]);
  const query = useQuery({
      queryKey: ['evidence-deletion-history', ...Object.values(actor), cursor],
      enabled: open && visible,
      retry: false,
      gcTime: 0,
      refetchOnWindowFocus: false,
      queryFn: async ({ signal }) => {
        const params = new URLSearchParams();
        if (cursor) params.set('deletionsCursor', cursor);
        const res = await fetch(`/api/v1/ui/evidence-workbench?${params}`, {
            cache: 'no-store',
            signal,
          }),
          value = response.parse(res.ok ? await res.json() : undefined);
        if (
          value.actor.participantId !== actor.participantId ||
          value.actor.privacyDomainId !== actor.privacyDomainId ||
          value.deletionsUnavailable ||
          !value.deletions ||
          value.deletions.items.some(
            (row) =>
              row.participantId !== `urn:openpc:participant:${actor.participantId}` ||
              row.selection.privacyDomainId !== actor.privacyDomainId,
          )
        )
          throw Error('History changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return value.deletions;
      },
    }),
    page = visible && !query.isError ? query.data : undefined,
    detail = page?.items.find((row) => row.deletionJobId === selected);
  return (
    <Box className="mt-8 border-t border-[var(--ui-border)] pt-5">
      <Flex className="items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold">Deletion history</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Owner receipts record local deletion separately from other copies and retention.
          </Text>
        </div>
        <Button
          className="secondary cursor-pointer"
          onClick={() => {
            setOpen((value) => !value);
            setSelected(undefined);
          }}
        >
          {open ? 'Hide history' : 'View history'}
        </Button>
      </Flex>
      {open && visible && (
        <Box className="mt-5">
          <Flex className="mb-4 items-center gap-4">
            <h3 className="text-sm font-medium">Recorded operations</h3>
            <CursorPagination
              busy={query.isFetching}
              canPrevious={history.length > 0}
              canNext={!!page?.nextCursor}
              onPrevious={() => {
                setCursor(history[history.length - 1] ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                if (page?.nextCursor) {
                  setHistory([...history, cursor]);
                  setCursor(page.nextCursor);
                }
              }}
            />
          </Flex>
          <DataTable busy={query.isFetching}>
            <thead>
              <tr>
                <th>Operation</th>
                <th>State</th>
                <th>Local objects</th>
                <th>Completed</th>
                <th>
                  <span className="sr-only">Details</span>
                </th>
              </tr>
            </thead>
            {query.isFetching ? (
              <TableSkeleton columns={5} />
            ) : (
              <tbody>
                {page?.items.map((row) => (
                  <tr key={row.deletionJobId}>
                    <td>
                      <CopyValue value={row.operationId} label="operation ID" />
                    </td>
                    <td>
                      <StatusBadge label={row.state} />
                    </td>
                    <td>{row.deletedCount}</td>
                    <td>{new Date(row.completedAt).toLocaleString()}</td>
                    <td>
                      <Button
                        className="secondary cursor-pointer"
                        onClick={() => setSelected(row.deletionJobId)}
                      >
                        View details
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {query.isError ? (
            <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
              Deletion history could not be read.
            </Text>
          ) : page && !page.items.length ? (
            <Text className="mt-4 text-sm text-[var(--ui-muted)]">
              No deletion receipts were returned.
            </Text>
          ) : null}
          {page?.completeness === 'UNKNOWN' && (
            <Text className="mt-3 text-sm text-[var(--ui-muted)]">
              The owner has not established whether this result is complete.
            </Text>
          )}
        </Box>
      )}
      <Drawer.Root
        open={!!detail}
        initialFocusEl={() => closeRef.current}
        onOpenChange={({ open }) => {
          if (!open) setSelected(undefined);
        }}
      >
        <Portal>
          <Drawer.Backdrop className="fixed inset-0 bg-black/30" />
          <Drawer.Positioner className="fixed inset-0 flex justify-end">
            <Drawer.Content className="h-full w-full max-w-[560px] overflow-auto bg-[var(--ui-surface)] p-6 shadow-xl">
              <Drawer.Header>
                <Drawer.Title className="text-lg font-semibold">Deletion receipt</Drawer.Title>
              </Drawer.Header>
              <Drawer.Body>
                {detail && (
                  <>
                    <dl className="mt-4">
                      <DetailRow label="Operation" help="The owner-recorded operation.">
                        <CopyValue value={detail.operationId} label="operation ID" />
                      </DetailRow>
                      <DetailRow label="Local bytes" help="Bytes reported deleted locally.">
                        {detail.deletedBytes}
                      </DetailRow>
                      <DetailRow label="Before digest" help="The recorded pre-deletion digest.">
                        <CopyValue value={detail.beforeDigest} label="before digest" />
                      </DetailRow>
                      <DetailRow label="After digest" help="The recorded post-deletion digest.">
                        <CopyValue value={detail.afterDigest} label="after digest" />
                      </DetailRow>
                      <DetailRow label="Receipt digest" help="The signed deletion receipt digest.">
                        <CopyValue value={detail.receiptDigest} label="receipt digest" />
                      </DetailRow>
                    </dl>
                    <details className="mt-5 text-sm">
                      <summary className="cursor-pointer text-[var(--ui-link)]">
                        View recorded selection
                      </summary>
                      <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                        {JSON.stringify(detail.selection, null, 2)}
                      </pre>
                    </details>
                  </>
                )}
              </Drawer.Body>
              <Drawer.Footer>
                <Button
                  ref={closeRef}
                  className="secondary cursor-pointer"
                  onClick={() => setSelected(undefined)}
                >
                  Close
                </Button>
              </Drawer.Footer>
            </Drawer.Content>
          </Drawer.Positioner>
        </Portal>
      </Drawer.Root>
    </Box>
  );
}
