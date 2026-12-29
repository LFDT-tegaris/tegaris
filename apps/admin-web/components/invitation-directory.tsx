'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { invitationListPage } from '../lib/workbench-shared/lib/invitation-catalogue';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { TableSearch } from './table-search';
import { DetailTabs } from './detail-tabs';
import { ToolbarChakraFilter } from './chakra-select';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { InvitationDraftNotice } from './invitation-draft-notice';

export function InvitationDirectory() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DataTable busy>
        <thead>
          <tr>
            <th>Recipient</th>
            <th>Status</th>
            <th>Created</th>
            <th>Expires</th>
          </tr>
        </thead>
        <TableSkeleton columns={4} />
      </DataTable>
    );
  if (!actor.success) return <Box className="state">Invitation context is unavailable.</Box>;
  return <ScopedInvitations key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function ScopedInvitations({ actor }: { actor: ReturnType<typeof simulationActor.parse> }) {
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  const [state, setState] = useState('ALL');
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
      'invitations',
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
        view: 'summary',
        ...(cursor ? { cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/invitation-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw new Error('Invitation owner unavailable');
      const result = invitationListPage.parse(await response.json());
      if (!sameSimulationActor(actor, result.actor)) throw new Error('Context changed');
      return result;
    },
    refetchOnWindowFocus: false,
  });
  const page = query.isError ? undefined : query.data;
  const loading = query.isLoading || input.trim() !== search;
  return (
    <Box className="w-full min-w-0">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Invitations</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Participant invitation records and their current state.
          </Text>
        </Box>
        <Flex className="flex-wrap items-center justify-end gap-2">
          <Link className="primary" href="/invitations/manage">
            Create invitation
          </Link>
        </Flex>
      </Flex>
      <DetailTabs
        label="Invitation views"
        items={[
          { href: '/invitations', label: 'Invitations', selected: true },
          { href: '/invitations/reviews', label: 'Approvals', selected: false },
        ]}
      />
      <InvitationDraftNotice />
      <Flex className="toolbar flex-wrap">
        <TableSearch
          label="Search invitations"
          placeholder="Name, email or invitation ID"
          value={input}
          onChange={setInput}
        />
        <ToolbarChakraFilter
          label="Filter invitations by state"
          value={state}
          defaultValue="ALL"
          options={[
            { value: 'ALL', label: 'All statuses' },
            { value: 'PENDING', label: 'Pending' },
            { value: 'ACCEPTED', label: 'Accepted' },
            { value: 'EXPIRED', label: 'Expired' },
            { value: 'REVOKED', label: 'Revoked' },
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
          <h2>Invitations unavailable</h2>
          <p>The owner could not provide invitations for this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <DataTable className="min-w-[650px] table-fixed" busy={loading}>
          <thead>
            <tr>
              <th>Recipient</th>
              <th>Status</th>
              <th>Created</th>
              <th>Expires</th>
            </tr>
          </thead>
          {loading ? (
            <TableSkeleton columns={4} />
          ) : (
            <tbody>
              {page?.items.map((item) => (
                <tr key={item.invitationId}>
                  <td>
                    <Link
                      className="block truncate text-[var(--ui-link)]"
                      title={item.displayName}
                      href={`/invitations/${item.invitationId}`}
                    >
                      {item.displayName}
                    </Link>
                  </td>
                  <td>
                    <StatusBadge label={item.state} />
                  </td>
                  <td>{new Date(item.createdAt).toLocaleString()}</td>
                  <td>{new Date(item.expiresAt).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          )}
        </DataTable>
      )}
      {!loading && !query.isError && page?.items.length === 0 && (
        <Box className="state">
          <Inbox size={26} aria-hidden="true" />
          <h2>No invitations found</h2>
          <p>Try another search or status.</p>
        </Box>
      )}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        A recorded invitation does not establish current access until it is accepted.
      </Text>
    </Box>
  );
}
