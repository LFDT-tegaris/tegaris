'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { loadTargetPage } from '../lib/event-targets';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
export function TargetCatalogue() {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  if (!parsed.success) return <Box className="state">Target context is unavailable.</Box>;
  return <ScopedTargets key={actorKey(session.data).join(':')} actor={parsed.data} />;
}
function ScopedTargets({ actor }: { actor: SimulationActor }) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'runtime-target-page',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      cursor,
    ],
    queryFn: ({ signal }) => loadTargetPage(actor, cursor, signal),
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  const page = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <Flex className="toolbar">
        <Text className="text-[12px] text-[var(--ui-muted)]">Target owner records</Text>
        <Link href="/targets/operations" className="secondary ml-4">
          Find an operation
        </Link>
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(page?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setHistory([...history, cursor]);
            setCursor(page?.nextCursor ?? null);
          }}
        />
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Targets unavailable</h2>
          <p>The target owner did not return a readable catalogue for this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <>
          <DataTable className="table-fixed min-w-[620px]" busy={query.isLoading}>
            <thead>
              <tr>
                <th>Target</th>
                <th>Owner state</th>
              </tr>
            </thead>
            {query.isLoading ? (
              <TableSkeleton columns={2} />
            ) : (
              <tbody>
                {page?.items.map((item) => (
                  <tr key={item.targetId}>
                    <td>
                      <span className="inline-flex max-w-full min-w-0 items-center gap-2">
                        <Link
                          className="font-semibold text-[var(--blue)] min-w-0 truncate"
                          href={`/targets/${item.targetId.slice(-36)}`}
                          title={item.targetId}
                        >
                          Runtime target …{item.targetId.slice(-12)}
                        </Link>
                        <CopyValue value={item.targetId} label="target ID" showValue={false} />
                      </span>
                    </td>
                    <td>
                      <StatusBadge label={item.state} />
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {page?.items.length === 0 && (
            <Box className="state mt-2">
              <Inbox size={26} />
              <h2>No targets on this page</h2>
              <p>
                {page.nextCursor
                  ? 'Continue to the next page to see more targets.'
                  : page.completeness === 'UNKNOWN' || !page.authorizedEmpty
                    ? 'The owner could not confirm that all targets are visible.'
                    : 'No authorized runtime targets were returned.'}
              </p>
            </Box>
          )}
          {page?.items.length && page.completeness === 'UNKNOWN' ? (
            <Text className="mt-3 text-sm text-[var(--ui-muted)]">
              The owner could not confirm that all targets are visible.
            </Text>
          ) : null}
        </>
      )}
      <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
        Owner state does not establish active serving or reader access.
      </Text>
    </Box>
  );
}
