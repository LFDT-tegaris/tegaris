'use client';
import { StatusBadge } from './status-badge';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { lifecycleKinds, loadLifecyclePage, type LifecycleKind } from '../lib/lifecycle';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailTabs } from './detail-tabs';

export function LifecycleList({ kind }: { kind: LifecycleKind }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (!actor.success) return <Box className="state">Lifecycle context is unavailable.</Box>;
  return (
    <ScopedLifecycleList
      key={`${actorKey(session.data).join(':')}:${kind}`}
      actor={actor.data}
      kind={kind}
    />
  );
}
function ScopedLifecycleList({ actor, kind }: { actor: SimulationActor; kind: LifecycleKind }) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'lifecycle',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      kind,
      cursor,
    ],
    queryFn: ({ signal }) => loadLifecyclePage(actor, kind, cursor, signal),
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  const page = query.isError ? undefined : query.data;
  const definition = lifecycleKinds[kind];
  return (
    <Box className="w-full min-w-0">
      <DetailTabs
        label="Policy lifecycle collections"
        items={(Object.keys(lifecycleKinds) as LifecycleKind[]).map((tab) => ({
          href: `/lifecycle/${tab}`,
          label: lifecycleKinds[tab].label,
          selected: kind === tab,
        }))}
      />
      <Flex className="toolbar mt-6">
        <Text className="text-[12px] text-[var(--ui-muted)]">
          {definition.label} returned by the policy owner
        </Text>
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
          <h2>{definition.label} unavailable</h2>
          <p>The owner response could not be loaded or verified.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : query.isLoading ? (
        <DataTable busy>
          <thead>
            <tr>
              <th>{definition.singular}</th>
              <th>State</th>
              <th>Updated</th>
            </tr>
          </thead>
          <TableSkeleton columns={3} />
        </DataTable>
      ) : page?.items.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>No {definition.label.toLowerCase()} on this page</h2>
          <p>
            {page.completeness === 'UNKNOWN'
              ? 'The owner could not confirm that this list is complete.'
              : 'No records were returned for this workspace.'}
          </p>
        </Box>
      ) : (
        <DataTable className="table-fixed min-w-[620px]">
          <thead>
            <tr>
              <th>{definition.singular}</th>
              <th>State</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {page?.items.map((item) => (
              <tr key={item.reference}>
                <td>
                  <Link
                    className="block truncate font-semibold text-[var(--blue)]"
                    title={item.reference}
                    href={`/lifecycle/${kind}/${item.reference.slice(-36)}`}
                  >
                    {item.reference.slice(0, 27)}…{item.reference.slice(-6)}
                  </Link>
                </td>
                <td>
                  <StatusBadge label={item.state} />
                </td>
                <td>
                  <Text className="truncate" title={item.updatedAt}>
                    {new Date(item.updatedAt).toLocaleString()}
                  </Text>
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      )}
      {page?.completeness === 'UNKNOWN' && page.items.length > 0 && (
        <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          The owner could not confirm that this page is complete.
        </Text>
      )}
    </Box>
  );
}
