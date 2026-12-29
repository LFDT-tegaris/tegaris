'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { eventAuthoringBasePageSchema } from '../../../services/module-registry/src/event-authoring-context-contract';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
export function EventCompositions() {
  const s = useSession();
  return <Scoped key={actorKey(s.data).join(':')} />;
}
function Scoped() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: ['event-compositions', ...actorKey(session.data), cursor],
    enabled: actor.success,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(cursor ? { cursor } : {});
      const response = await fetch(`/api/v1/ui/event-policy-bases?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Policy sources unavailable');
      const data = eventAuthoringBasePageSchema
        .extend({ actor: simulationActor })
        .parse(await response.json());
      if (!sameSimulationActor(data.actor, actor.data)) throw Error('Context changed');
      await verifySessionActor(actor.data, session.data?.contextMode, signal);
      return data;
    },
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading policy sources.</p>
      </Box>
    );
  const page = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/events">Event policies</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Policy compositions</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Stored policy sources available when authoring an event version.
          </Text>
        </div>
      </Flex>
      <Box className="mb-6 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-subtle)] px-5 py-4 text-sm leading-6 text-[var(--ui-muted)]">
        <strong>Choose the exact composition to preserve.</strong> A composition carries the
        existing event, RPC and disclosure contributions into the next version. Choosing one does
        not select a runtime target or prove what is currently serving. An empty composition is
        intended only for an unconfigured target.
      </Box>
      {query.isError ? (
        <Box className="state">
          <h2>Policy compositions unavailable</h2>
          <p>The owner could not provide policy sources in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-[12px] text-[var(--ui-muted)]">Available stored sources</Text>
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
          {page?.items.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No stored compositions on this page</h2>
              <p>The owner returned no stored sources on this page.</p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Version</th>
                  <th>Generation</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={3} />
              ) : (
                <tbody>
                  {page?.items.map((item) => (
                    <tr key={item.generationId}>
                      <td>
                        <Link
                          className="block truncate font-semibold text-[var(--blue)]"
                          title={item.name}
                          href={`/policies/versions/${item.policyVersionId}`}
                        >
                          {item.name}
                        </Link>
                      </td>
                      <td>{item.semanticVersion}</td>
                      <td>
                        <CopyValue value={item.generationId} label="generation ID" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
          {page?.completeness === 'UNKNOWN' && (
            <Text className="mt-4 text-sm text-[var(--ui-muted)]">
              The owner could not confirm that all sources on this page are visible.
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
