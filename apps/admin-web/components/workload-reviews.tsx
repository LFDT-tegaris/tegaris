'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import { useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { ToolbarChakraFilter } from './chakra-select';
import { WorkloadTabs } from './workload-lookup';
const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  state: z.string(),
  summary: z.object({
    candidateDigest: z.string(),
    catalogOperationId: z.enum([
      'ID-OP-WORKLOAD-ISSUE',
      'ID-OP-WORKLOAD-ROTATE',
      'ID-OP-WORKLOAD-REVOKE',
    ]),
    state: z.string(),
    expiresAt: z.string().datetime(),
  }),
});
const pageSchema = z.object({
  actor: simulationActor,
  approvals: z.array(approval).max(50),
  nextCursor: z.string().nullable(),
});
const labels = {
  'ID-OP-WORKLOAD-ISSUE': 'Issue credential',
  'ID-OP-WORKLOAD-ROTATE': 'Rotate credential',
  'ID-OP-WORKLOAD-REVOKE': 'Revoke credential',
} as const;
export function WorkloadReviews() {
  const session = useSession();
  return <Scoped key={actorKey(session.data).join(':')} />;
}
function Scoped() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [lane, setLane] = useState('checker');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: ['workload-approvals', ...actorKey(session.data), lane, cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams({
        read: 'summary',
        lane,
        limit: '25',
        ...(cursor ? { cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/workload-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Workload reviews unavailable');
      const data = pageSchema.parse(await response.json());
      if (
        !sameSimulationActor(actor.data, data.actor) ||
        data.approvals.some(
          (item) =>
            item.candidateDigest !== item.summary.candidateDigest ||
            (lane === 'maker' ? item.makerSubjectRef : item.checkerSubjectRef) !==
              `urn:openpc:resource:${actor.data.principalId}`,
        )
      )
        throw Error('Review context changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Context unavailable');
      const checked = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(checked, actor.data)) throw Error('Context changed');
      return data;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading workload reviews.</p>
      </Box>
    );
  const data = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Workload credential reviews</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Requests in your selected maker or checker lane.
          </Text>
        </div>
      </Flex>
      <WorkloadTabs selected="reviews" />
      <Flex className="mb-3 items-center gap-3">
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
        <Text className="text-sm text-[var(--ui-muted)]">
          {lane === 'checker' ? 'Checker lane' : 'Maker lane'}
        </Text>
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(data?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setHistory([...history, cursor]);
            setCursor(data?.nextCursor ?? null);
          }}
        />
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Workload reviews unavailable</h2>
          <p>The owner could not provide this review lane in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : query.isLoading ? (
        <DataTable busy>
          <thead>
            <tr>
              <th>Request</th>
              <th>Approval</th>
              <th>Proposal</th>
              <th>Expires</th>
            </tr>
          </thead>
          <TableSkeleton columns={4} />
        </DataTable>
      ) : data?.approvals.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>No reviews on this page</h2>
          <p>The owner returned no requests for this lane and page.</p>
        </Box>
      ) : (
        <DataTable>
          <thead>
            <tr>
              <th>Request</th>
              <th>Approval</th>
              <th>Proposal</th>
              <th>Expires</th>
            </tr>
          </thead>
          <tbody>
            {data?.approvals.map((item) => (
              <tr key={item.approvalRequestId}>
                <td>
                  <Link
                    className="block truncate text-[var(--ui-link)]"
                    href={`/workload-reviews/${item.approvalRequestId.slice(-36)}`}
                  >
                    {labels[item.summary.catalogOperationId]}
                  </Link>
                </td>
                <td>
                  <StatusBadge label={item.state} />
                </td>
                <td>
                  <StatusBadge label={item.summary.state} />
                </td>
                <td>{new Date(item.summary.expiresAt).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      )}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        Approval is separate from credential issuance and adoption.
      </Text>
    </Box>
  );
}
