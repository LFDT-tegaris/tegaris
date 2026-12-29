'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox, Plus } from 'lucide-react';
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { TableSearch } from './table-search';
import { DetailTabs } from './detail-tabs';
import { ToolbarChakraFilter } from './chakra-select';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';

const pageSchema = z
  .object({
    actor: simulationActor,
    items: z
      .array(
        z.object({
          effect: z.object({
            groupId: z.uuid(),
            participantId: z.uuid(),
            groupName: z.string().min(1),
            state: z.enum(['ACTIVE', 'RETIRED']),
            revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
            operationId: z.uuid().nullable(),
          }),
        }),
      )
      .max(10),
    nextCursor: z.uuid().nullable(),
    observedAt: z.string().datetime(),
    authorizedEmpty: z.boolean(),
  })
  .refine(
    (page) =>
      page.authorizedEmpty === (page.items.length === 0) &&
      (page.nextCursor === null ||
        (page.items.length === 10 && page.nextCursor === page.items.at(-1)?.effect.groupId)),
  );
export function GroupDirectory() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DataTable busy>
        <thead>
          <tr>
            <th>Group</th>
            <th>Status</th>
          </tr>
        </thead>
        <TableSkeleton columns={2} />
      </DataTable>
    );
  if (!actor.success) return <Box className="state">Group context is unavailable.</Box>;
  return <ScopedGroups key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function ScopedGroups({ actor }: { actor: ReturnType<typeof simulationActor.parse> }) {
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  const [state, setState] = useState('ACTIVE');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(input.trim());
      setCursor(null);
      setHistory([]);
    }, 250);
    return () => clearTimeout(timer);
  }, [input]);
  const query = useQuery({
    queryKey: [
      'groups',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      search,
      state,
      cursor,
    ],
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search,
        state,
        limit: '10',
        ...(cursor ? { after: cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/group-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Group owner unavailable');
      const page = pageSchema.parse(await response.json());
      if (
        !sameSimulationActor(actor, page.actor) ||
        page.items.some((item) => item.effect.participantId !== actor.participantId)
      )
        throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
    refetchOnWindowFocus: false,
  });
  const page = query.isError ? undefined : query.data;
  const loading = query.isLoading || input.trim() !== search;
  return (
    <Box className="w-full min-w-0">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Groups</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Groups in the selected Participant workspace.
          </Text>
        </Box>
        <Flex className="items-center gap-2">
          <Link className="primary" href="/groups/manage">
            <Plus size={16} aria-hidden="true" /> Create group
          </Link>
        </Flex>
      </Flex>
      <DetailTabs
        label="Group views"
        items={[
          { href: '/groups', label: 'Groups', selected: true },
          { href: '/groups/reviews', label: 'Approvals', selected: false },
        ]}
      />
      <Flex className="toolbar flex-wrap">
        <TableSearch
          label="Search groups"
          placeholder="Search group names"
          value={input}
          onChange={setInput}
        />
        <ToolbarChakraFilter
          label="Filter groups by state"
          value={state}
          defaultValue="ACTIVE"
          options={[
            { value: 'ACTIVE', label: 'Active' },
            { value: 'ALL', label: 'All states' },
            { value: 'RETIRED', label: 'Retired' },
          ]}
          onChange={(value) => {
            setState(value);
            setCursor(null);
            setHistory([]);
          }}
        />
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(page?.nextCursor)}
          busy={loading || query.isFetching}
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
          <h2>Groups unavailable</h2>
          <p>The owner could not provide groups for this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <DataTable className="min-w-[500px] table-fixed" busy={loading}>
          <thead>
            <tr>
              <th>Group</th>
              <th>Status</th>
            </tr>
          </thead>
          {loading ? (
            <TableSkeleton columns={2} />
          ) : (
            <tbody>
              {page?.items.map(({ effect }) => (
                <tr key={effect.groupId}>
                  <td>
                    <Link
                      className="block truncate text-[var(--ui-link)]"
                      href={`/groups/${effect.groupId}`}
                      title={effect.groupName}
                    >
                      {effect.groupName}
                    </Link>
                  </td>
                  <td>
                    <StatusBadge label={effect.state} />
                  </td>
                </tr>
              ))}
            </tbody>
          )}
        </DataTable>
      )}
      {!loading && !query.isError && page?.items.length === 0 && (
        <Box className="state">
          <Inbox size={26} aria-hidden="true" />
          <h2>No groups found</h2>
          <p>Try another search or status.</p>
        </Box>
      )}
    </Box>
  );
}
