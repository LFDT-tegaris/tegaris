'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox, Plus } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { factSourceReference } from '../lib/fact-source-kind';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';
import { DetailTabs } from './detail-tabs';
import { PageActionItem, PageActionsMenu } from './page-actions';
const source = z.object({
  indexerProfileId: z.string(),
  participantId: z.string(),
  engine: z.string(),
  state: z.string(),
});
const projection = z.object({
  projectionPlanId: z.string(),
  indexerProfileId: z.string(),
  state: z.string(),
  readiness: z.string(),
});
const response = z.object({
  actor: simulationActor,
  sources: z
    .object({
      items: z.array(source),
      nextCursor: z.string().nullable(),
    })
    .optional(),
  projections: z
    .object({
      items: z.array(projection),
      nextCursor: z.string().nullable(),
    })
    .optional(),
});
function RecordLink({ value, kind }: { value: string; kind: 'source' | 'projection' }) {
  if (!factSourceReference.safeParse(value).success)
    return <CopyValue value={value} label={`${kind} ID`} />;
  return (
    <span className="inline-flex items-center gap-1">
      <Link href={`/facts/sources/${kind}/${value.slice(-36)}`} title={value}>
        {value.slice(0, 18)}…{value.slice(-6)}
      </Link>
      <CopyValue value={value} label={`${kind} ID`} showValue={false} />
    </span>
  );
}
export function FactSources({ view }: { view: 'sources' | 'projections' }) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data);
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${view}`}
      actor={parsed.success ? parsed.data : undefined}
      view={view}
    />
  );
}
function Scoped({
  actor,
  view,
}: {
  actor?: z.infer<typeof simulationActor>;
  view: 'sources' | 'projections';
}) {
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'fact-sources',
      actor?.sessionId,
      actor?.principalId,
      actor?.participantId,
      actor?.privacyDomainId,
      actor?.contextEpoch,
      view,
      cursor,
    ],
    enabled: !!actor,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('No context');
      const params = new URLSearchParams({
        view,
        ...(cursor ? { [view === 'sources' ? 'sourceCursor' : 'projectionCursor']: cursor } : {}),
      });
      const r = await fetch(`/api/v1/ui/fact-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = response.parse(r.ok ? await r.json() : undefined);
      if (
        !sameSimulationActor(actor, value.actor) ||
        !value[view] ||
        (value.sources?.items ?? []).some(
          (item) => item.participantId !== `urn:openpc:participant:${actor.participantId}`,
        )
      )
        throw Error('Fact scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  if (!actor)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading Fact sources.</p>
      </Box>
    );
  const page = query.isError ? undefined : query.data?.[view];
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/facts">Fact artifacts</BackLink>
      <Flex className="items-start justify-between gap-4">
        <h1>Fact sources and projections</h1>
        <Flex className="ml-auto items-center gap-2">
          {view === 'sources' && (
            <Link className="primary" href="/facts/sources/create">
              <Plus size={16} /> Prepare reader
            </Link>
          )}
          <PageActionsMenu>
            <PageActionItem value="admission">
              <Link href="/facts/admissions">Find admission request</Link>
            </PageActionItem>
          </PageActionsMenu>
        </Flex>
      </Flex>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Sources supply candidates. Source qualification and projection readiness do not admit a
        Fact.
      </Text>
      <DetailTabs
        label="Fact collections"
        items={[
          {
            href: '/facts/sources',
            label: 'Sources',
            selected: view === 'sources',
          },
          {
            href: '/facts/sources?view=projections',
            label: 'Projections',
            selected: view === 'projections',
          },
        ]}
      />
      <Flex className="mb-3 items-center">
        <Text className="text-[12px] text-[var(--ui-muted)]">
          {view === 'sources' ? 'Candidate sources' : 'Projection plans'}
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
          <h2>Fact records unavailable</h2>
          <p>The owner could not provide these records for this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : page?.items.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>No {view} on this page</h2>
          <p>The owner returned no authorized records for this page.</p>
        </Box>
      ) : (
        <DataTable busy={query.isLoading}>
          <thead>
            <tr>
              {(view === 'sources'
                ? ['Source', 'Reference', 'State']
                : ['Projection', 'Source', 'State', 'Readiness']
              ).map((label) => (
                <th key={label}>{label}</th>
              ))}
            </tr>
          </thead>
          {query.isLoading ? (
            <TableSkeleton columns={view === 'sources' ? 3 : 4} />
          ) : view === 'sources' ? (
            <tbody>
              {query.data?.sources?.items.map((item) => (
                <tr key={item.indexerProfileId}>
                  <td>{item.engine}</td>
                  <td>
                    <RecordLink value={item.indexerProfileId} kind="source" />
                  </td>
                  <td>
                    <StatusBadge label={item.state} />
                  </td>
                </tr>
              ))}
            </tbody>
          ) : (
            <tbody>
              {query.data?.projections?.items.map((item) => (
                <tr key={item.projectionPlanId}>
                  <td>
                    <RecordLink value={item.projectionPlanId} kind="projection" />
                  </td>
                  <td>
                    <RecordLink value={item.indexerProfileId} kind="source" />
                  </td>
                  <td>
                    <StatusBadge label={item.state} />
                  </td>
                  <td>
                    <StatusBadge label={item.readiness} />
                  </td>
                </tr>
              ))}
            </tbody>
          )}
        </DataTable>
      )}
    </Box>
  );
}
