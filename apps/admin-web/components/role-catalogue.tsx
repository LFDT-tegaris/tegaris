'use client';
import { TableSearch } from './table-search';
import { StatusBadge } from './status-badge';
import { Box, Button, Flex, Input, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox, Search } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { loadRoles } from '../lib/roles';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { ToolbarChakraFilter } from './chakra-select';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
export function RoleCatalogue() {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  if (!parsed.success) return <Box className="state">Role context is unavailable.</Box>;
  return <ScopedRoleCatalogue key={actorKey(session.data).join(':')} actor={parsed.data} />;
}
function ScopedRoleCatalogue({ actor }: { actor: SimulationActor }) {
  const [search, setSearch] = useState('');
  const [applied, setApplied] = useState('');
  const [state, setState] = useState('ACTIVE');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  useEffect(() => {
    const t = setTimeout(() => setApplied(search), 250);
    return () => clearTimeout(t);
  }, [search]);
  const query = useQuery({
    queryKey: [
      'roles',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      applied,
      state,
      cursor,
    ],
    enabled: search === applied,
    queryFn: ({ signal }) => loadRoles(actor, applied, state, cursor, signal),
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  const waiting = search !== applied || query.isPending;
  const page = waiting || query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <Flex className="mb-4 flex-wrap items-center gap-3">
        <TableSearch
          label="Search roles"
          placeholder="Search name or exact role ID"
          value={search}
          onChange={(value) => {
            setSearch(value);
            setCursor(null);
            setHistory([]);
          }}
        />
        <ToolbarChakraFilter
          label="Filter roles by state"
          value={state}
          defaultValue="ALL"
          options={[
            { value: 'ALL', label: 'All states' },
            { value: 'ACTIVE', label: 'Active' },
            { value: 'ARCHIVED', label: 'Archived' },
          ]}
          onChange={(value) => {
            setState(value);
            setCursor(null);
            setHistory([]);
          }}
        />
        <Text className="text-[12px] text-[var(--ui-muted)]">
          State: {state === 'ALL' ? 'All' : state === 'ACTIVE' ? 'Active' : 'Archived'}
        </Text>

        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(page?.nextCursor)}
          busy={waiting || query.isFetching}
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
          <h2>Roles unavailable</h2>
          <p>The role owner did not return a readable catalogue for this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <>
          <DataTable className="table-fixed min-w-[620px]" busy={waiting}>
            <thead>
              <tr>
                <th>Role</th>
                <th>Class</th>
                <th>State</th>
              </tr>
            </thead>
            {waiting ? (
              <TableSkeleton columns={3} />
            ) : (
              <tbody>
                {page?.items.map(({ effect }) => (
                  <tr key={effect.id}>
                    <td>
                      <Link
                        className="block truncate font-semibold text-[var(--blue)]"
                        title={effect.displayName}
                        href={`/roles/${effect.id}`}
                      >
                        {effect.displayName}
                      </Link>
                    </td>
                    <td>
                      <Text className="truncate">{effect.roleClass ?? 'Not specified'}</Text>
                    </td>
                    <td>
                      <StatusBadge label={effect.state} />
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {page?.items.length === 0 && (
            <Box className="state mt-2">
              <Inbox size={26} />
              <h2>No roles found</h2>
              <p>
                {page.nextCursor
                  ? 'No roles on this page. Continue to the next page.'
                  : 'No matching roles were returned for this workspace.'}
              </p>
            </Box>
          )}
          {page?.completeness === 'UNKNOWN' && (
            <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
              The owner could not confirm that this page is complete.
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
