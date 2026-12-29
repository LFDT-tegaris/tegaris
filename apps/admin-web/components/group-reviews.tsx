'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import { useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { groupOperationIds } from '../lib/workbench-shared/lib/group-workflow';
import { recoveryActor } from '../lib/workbench-shared/lib/recovery-workflow';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { DetailTabs } from './detail-tabs';
import { ToolbarChakraFilter } from './chakra-select';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
const groupSummaryPage = z.object({
  actor: recoveryActor,
  approvals: z.array(
    z.object({
      approvalRequestId: z.string(),
      candidateDigest: z.string(),
      state: z.string(),
      summary: z.object({
        candidateDigest: z.string(),
        catalogOperationId: z.enum(Object.values(groupOperationIds)),
      }),
    }),
  ),
  nextCursor: z.string().nullable(),
});
export function GroupReviews() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DataTable busy>
        <thead>
          <tr>
            <th>Request</th>
            <th>Change</th>
            <th>Status</th>
          </tr>
        </thead>
        <TableSkeleton columns={3} />
      </DataTable>
    );
  if (!actor.success) return <Box className="state">Group review context is unavailable.</Box>;
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: ReturnType<typeof simulationActor.parse> }) {
  const [lane, setLane] = useState('checker');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'group-reviews',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      lane,
      cursor,
    ],
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        read: 'summary',
        lane,
        limit: '10',
        ...(cursor ? { cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/group-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Review owner unavailable');
      const data = groupSummaryPage.parse(await response.json());
      if (
        !sameSimulationActor(actor, data.actor) ||
        data.approvals.some((item) => item.candidateDigest !== item.summary.candidateDigest)
      )
        throw Error('Context changed');
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
      if (!current.ok) throw Error('Session unavailable');
      const checked = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PARTICIPANT') })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(actor, checked)) throw Error('Context changed');
      return data;
    },
    refetchOnWindowFocus: false,
  });
  const page = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Group approvals</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Group change requests in the selected review lane.
          </Text>
        </Box>
      </Flex>
      <DetailTabs
        label="Group views"
        items={[
          { href: '/groups', label: 'Groups', selected: false },
          { href: '/groups/reviews', label: 'Approvals', selected: true },
        ]}
      />
      <Flex className="toolbar">
        <ToolbarChakraFilter
          label="Approval lane"
          value={lane}
          defaultValue="checker"
          options={[
            { value: 'checker', label: 'Checker lane' },
            { value: 'maker', label: 'Maker lane' },
          ]}
          onChange={(value) => {
            setLane(value);
            setCursor(null);
            setHistory([]);
          }}
        />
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
          <h2>Group approvals unavailable</h2>
          <p>The owner could not provide requests for this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <DataTable className="min-w-[550px] table-fixed" busy={query.isLoading}>
          <thead>
            <tr>
              <th>Request</th>
              <th>Change</th>
              <th>Status</th>
            </tr>
          </thead>
          {query.isLoading ? (
            <TableSkeleton columns={3} />
          ) : (
            <tbody>
              {page?.approvals.map((item) => (
                <tr key={item.approvalRequestId}>
                  <td>
                    <Link
                      className="text-[var(--ui-link)]"
                      href={`/groups/reviews/${item.approvalRequestId.slice(-36)}`}
                    >
                      {item.approvalRequestId.slice(-36, -28)}…{item.approvalRequestId.slice(-4)}
                    </Link>
                  </td>
                  <td className="truncate">
                    {item.summary.catalogOperationId
                      .replace('ID-OP-GROUP-', '')
                      .replaceAll('-', ' ')}
                  </td>
                  <td>
                    <StatusBadge label={item.state} />
                  </td>
                </tr>
              ))}
            </tbody>
          )}
        </DataTable>
      )}
      {!query.isLoading && !query.isError && page?.approvals.length === 0 && (
        <Box className="state">
          <Inbox size={26} aria-hidden="true" />
          <h2>No group approvals</h2>
          <p>No requests are available in this lane.</p>
        </Box>
      )}
    </Box>
  );
}
