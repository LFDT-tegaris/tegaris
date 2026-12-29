'use client';
import { TableSearch } from './table-search';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, Inbox, UsersRound, Wallet } from 'lucide-react';
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { loadReaderPage, simulationActor } from '../lib/event-simulation';
import { CopyValue } from './copy-value';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { RoleLink } from './role-link';

export function ReaderDirectory() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const scope = actorKey(session.data).join(':');
  if (!actor.success) return <Box className="state">Reader context is unavailable.</Box>;
  return <ScopedReaderDirectory key={scope} actor={actor.data} />;
}

function ScopedReaderDirectory({ actor }: { actor: ReturnType<typeof simulationActor.parse> }) {
  const [search, setSearch] = useState('');
  const [queryText, setQueryText] = useState('');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  useEffect(() => {
    const timer = setTimeout(() => setQueryText(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const query = useQuery({
    queryKey: [
      'simulation-reader-directory',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      queryText,
      cursor,
    ],
    queryFn: ({ signal }) => loadReaderPage(actor, queryText, 25, signal, cursor),
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    enabled: search === queryText,
  });
  const waiting = search !== queryText || query.isPending;
  const page = !waiting && !query.isError ? query.data : undefined;
  const columns = ['Reader', 'Runtime role', 'Assignment'];
  return (
    <Box className="w-full min-w-0">
      <Flex className="mb-6 flex-wrap items-center justify-between gap-4 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] px-5 py-4">
        <Box className="min-w-0">
          <Text className="font-semibold text-[var(--ui-text)]">About this list</Text>
          <Text className="mt-1 text-sm leading-5 text-[var(--ui-muted)]">
            These current assignments are available to select for simulation in this workspace.
            Inclusion does not confirm event access or an active subscription.
          </Text>
        </Box>
        <Link className="secondary whitespace-nowrap" href="/assignments">
          Manage assignments <ArrowRight size={15} aria-hidden="true" />
        </Link>
      </Flex>
      <Flex className="toolbar flex-wrap">
        <TableSearch
          label="Search readers"
          placeholder="Search reader, role or exact ID"
          value={search}
          onChange={(value) => {
            setSearch(value);
            setCursor(null);
            setHistory([]);
          }}
        />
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
      <Box>
        <DataTable className="table-fixed min-w-[650px]" busy={waiting}>
          <thead>
            <tr>
              {columns.map((label) => (
                <th key={label}>{label}</th>
              ))}
            </tr>
          </thead>
          {waiting ? (
            <TableSkeleton columns={columns.length} />
          ) : (
            <tbody>
              {page?.items.map((item) => (
                <tr key={`${item.assignmentId}:${item.walletBindingId ?? ''}`}>
                  <td>
                    <Flex className="min-w-0 items-center gap-3">
                      <Box className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-[var(--ui-subtle)] text-[var(--ui-link)]">
                        <UsersRound size={17} aria-hidden="true" />
                      </Box>
                      <Link
                        href={`/assignments/${item.assignmentId}`}
                        title={item.displayLabel}
                        aria-label={`View assignment for ${item.displayLabel}, ${item.roleName}`}
                        className="font-semibold text-[var(--blue)] min-w-0 truncate"
                      >
                        {item.displayLabel}
                      </Link>
                      <CopyValue
                        value={item.identitySubjectId}
                        label={`Identity subject ID for ${item.displayLabel}`}
                        showValue={false}
                      />
                    </Flex>
                  </td>
                  <td>
                    <RoleLink roleId={item.roleId} label={item.roleName} />
                  </td>
                  <td className="overflow-hidden text-[var(--ui-muted)]">
                    <CopyValue value={item.assignmentId} label="assignment ID" />
                    {item.walletBindingId && (
                      <Link
                        href={`/wallet-bindings/${item.walletBindingId}`}
                        aria-label={`View wallet binding for ${item.displayLabel}`}
                        title="View wallet binding"
                        className="ml-2 inline-flex items-center align-middle text-[var(--ui-muted)] hover:text-[var(--ui-link)]"
                      >
                        <Wallet size={15} aria-hidden="true" />
                      </Link>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          )}
        </DataTable>
        {!waiting && query.isError && (
          <Flex className="state mt-2 min-h-[200px] flex-col items-center justify-center gap-3 px-6 py-8 text-center">
            <Text className="font-semibold text-[var(--ui-text)]">Readers unavailable</Text>
            <Text className="text-sm text-[var(--ui-muted)]">
              The reader catalogue could not be loaded. Try again.
            </Text>
            <Button
              onClick={() => void query.refetch()}
              className="cursor-pointer rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] px-4 py-2 text-sm text-[var(--ui-text)]"
            >
              Retry
            </Button>
          </Flex>
        )}
        {page && page.items.length === 0 && (
          <Flex className="state mt-2 min-h-[200px] flex-col items-center justify-center gap-2 px-6 py-8 text-center">
            <Inbox size={28} className="text-[var(--ui-muted)]" aria-hidden="true" />
            <Text className="font-semibold text-[var(--ui-text)]">No readers found</Text>
            <Text className="text-sm text-[var(--ui-muted)]">
              {queryText
                ? 'Try a different name, role, or exact ID.'
                : 'No current assignments are available for simulation in this workspace.'}
            </Text>
          </Flex>
        )}
      </Box>
    </Box>
  );
}
