'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox, Plus } from 'lucide-react';
import { PageActionItem, PageActionsMenu } from './page-actions';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { workItemEndpoint, workItemView } from '../lib/workbench-shared/lib/work-item-workflow';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { ToolbarChakraFilter } from './chakra-select';
import { TableSearch } from './table-search';
import { WorkItemMutation } from './work-item-mutation';

export function WorkItemPage({ id, create = false }: { id?: string; create?: boolean }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Status', 'Updated']} status="Loading workspace…" />;
  if (!actor.success) return <Box className="state">Workspace context is unavailable.</Box>;
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${id ?? ''}:${create}`}
      actor={actor.data}
      id={id}
      create={create}
    />
  );
}
function Scoped({ actor, id, create }: { actor: SimulationActor; id?: string; create: boolean }) {
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]),
    [state, setState] = useState('ALL'),
    [searchField, setSearchField] = useState('kind'),
    [input, setInput] = useState(''),
    [search, setSearch] = useState(''),
    [sort, setSort] = useState('-updatedAt');
  useEffect(() => {
    if (input.trim() === search) return;
    const timer = setTimeout(() => {
      setSearch(input.trim());
      setCursor(null);
      setHistory([]);
    }, 250);
    return () => clearTimeout(timer);
  }, [input, search]);
  const query = useQuery({
    queryKey: [
      'work-items',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
      state,
      searchField,
      search,
      sort,
      cursor,
    ],
    enabled: Boolean(id || create || input.trim() === search),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (id) {
        const ref = `urn:openpc:resource:${id}`;
        const response = await fetch(
          `${workItemEndpoint}?${new URLSearchParams({ view: 'DETAIL', workItemRef: ref })}`,
          { cache: 'no-store', signal },
        );
        const value = workItemView.parse(response.ok ? await response.json() : undefined);
        if (
          value.kind !== 'DETAIL' ||
          value.actor.participantId !== actor.participantId ||
          value.actor.privacyDomainId !== actor.privacyDomainId ||
          value.actor.principalRef !== `urn:openpc:resource:${actor.principalId}` ||
          value.workItem.workItemId !== ref ||
          value.workItem.participantId !== `urn:openpc:participant:${actor.participantId}`
        )
          throw Error('Record changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return value;
      }
      const params = new URLSearchParams({
        view: 'LIST',
        limit: '10',
        sort,
        ...(!id && search
          ? { filter: `${searchField}:eq:${search}` }
          : !id && state !== 'ALL'
            ? { filter: `state:eq:${state}` }
            : {}),
        ...(cursor ? { cursor } : {}),
      });
      const response = await fetch(`${workItemEndpoint}?${params}`, { cache: 'no-store', signal });
      const page = workItemView.parse(response.ok ? await response.json() : undefined);
      if (
        page.kind !== 'LIST' ||
        page.actor.participantId !== actor.participantId ||
        page.actor.privacyDomainId !== actor.privacyDomainId ||
        page.actor.principalRef !== `urn:openpc:resource:${actor.principalId}` ||
        page.page.items.some(
          (item) => item.participantId !== `urn:openpc:participant:${actor.participantId}`,
        )
      )
        throw Error('Workspace changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  const loading = query.isLoading || (!id && input.trim() !== search);
  const data = query.isError ? undefined : query.data,
    list = !loading && data?.kind === 'LIST' ? data.page : undefined,
    item = data?.kind === 'DETAIL' ? data.workItem : undefined;
  return (
    <Box className="w-full min-w-0">
      {(id || create) && <BackLink href="/work-items">Work items</BackLink>}
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>{create ? 'Create work item' : id ? 'Work item' : 'Work items'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Operational work recorded for this workspace.
          </Text>
        </Box>
        {!create && (
          <Flex className="items-center gap-2">
            {!id && (
              <Link href="/work-items/create" className="primary inline-flex items-center gap-2">
                <Plus size={16} aria-hidden="true" /> Create work item
              </Link>
            )}
            <PageActionsMenu>
              <PageActionItem value="operation">
                <Link href="/work-items/operations">Read operation</Link>
              </PageActionItem>
            </PageActionsMenu>
          </Flex>
        )}
      </Flex>
      {query.isError && !loading ? (
        <Box className="state">
          <h2>Work items unavailable</h2>
          <p>The owner could not provide this information in the current workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : create ? (
        query.isLoading ? (
          <DetailsSkeleton labels={['Kind', 'Resource', 'Reason']} status="Loading workspace…" />
        ) : null
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton labels={['Kind', 'Status', 'Updated']} status="Loading work item…" />
        ) : (
          item && (
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Kind" help="The work item category recorded by its owner.">
                {item.kind}
              </DetailRow>
              <DetailRow label="Status" help="The owner’s recorded work item state.">
                <StatusBadge label={item.state} />
              </DetailRow>
              <DetailRow label="Assignee" help="The principal assigned to this item.">
                {item.assigneeRef ? (
                  <CopyValue value={item.assigneeRef} label="assignee" />
                ) : (
                  'Unassigned'
                )}
              </DetailRow>
              <DetailRow label="Resource" help="The resource related to the work item.">
                <CopyValue value={item.resourceRef} label="resource" />
              </DetailRow>
              <DetailRow label="Updated" help="The last owner update.">
                {new Date(item.updatedAt).toLocaleString()}
              </DetailRow>
              <DetailRow label="Revision" help="The owner’s current revision.">
                {item.revision}
              </DetailRow>
              <DetailRow label="Reference" help="The work item identifier.">
                <CopyValue value={item.workItemId} label="work item" />
              </DetailRow>
            </dl>
          )
        )
      ) : (
        <>
          <Flex className="toolbar flex-wrap">
            <TableSearch
              label="Search work items"
              placeholder={
                searchField === 'kind'
                  ? 'Exact kind'
                  : searchField === 'assigneeRef'
                    ? 'Exact assignee reference'
                    : 'Exact resource reference'
              }
              value={input}
              onChange={(value) => {
                setInput(value.replace(/[\r\n]/g, '').slice(0, 160));
                setState('ALL');
              }}
            />
            <ToolbarChakraFilter
              label="Choose work item search field"
              buttonLabel={
                searchField === 'kind'
                  ? 'Search: Kind'
                  : searchField === 'assigneeRef'
                    ? 'Search: Assignee'
                    : 'Search: Resource'
              }
              showActiveCount={false}
              value={searchField}
              defaultValue="kind"
              options={[
                { value: 'kind', label: 'Kind' },
                { value: 'assigneeRef', label: 'Assignee reference' },
                { value: 'resourceRef', label: 'Resource reference' },
              ]}
              onChange={(value) => {
                setSearchField(value);
                setInput('');
                setSearch('');
                setState('ALL');
                setCursor(null);
                setHistory([]);
              }}
            />
            <ToolbarChakraFilter
              label="Filter work items by status"
              value={state}
              defaultValue="ALL"
              options={[
                { value: 'ALL', label: 'All statuses' },
                { value: 'OPEN', label: 'Open' },
                { value: 'CLAIMED', label: 'Claimed' },
                { value: 'COMPLETED', label: 'Completed' },
                { value: 'CANCELLED', label: 'Cancelled' },
              ]}
              onChange={(value) => {
                setInput('');
                setSearch('');
                setState(value);
                setCursor(null);
                setHistory([]);
              }}
            />
            <ToolbarChakraFilter
              label="Sort work items by update time"
              buttonLabel={sort === '-updatedAt' ? 'Newest first' : 'Oldest first'}
              icon="sort"
              showActiveCount={false}
              value={sort}
              defaultValue="-updatedAt"
              options={[
                { value: '-updatedAt', label: 'Newest first' },
                { value: 'updatedAt', label: 'Oldest first' },
              ]}
              onChange={(value) => {
                setSort(value);
                setCursor(null);
                setHistory([]);
              }}
            />
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={!!list?.nextCursor}
              busy={query.isFetching || loading}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(list?.nextCursor ?? null);
              }}
            />
          </Flex>
          <DataTable className="min-w-[650px] table-fixed" busy={loading}>
            <thead>
              <tr>
                <th>Work item</th>
                <th>Kind</th>
                <th>Status</th>
                <th>Updated</th>
              </tr>
            </thead>
            {loading ? (
              <TableSkeleton columns={4} />
            ) : (
              <tbody>
                {list?.items.map((record) => (
                  <tr key={record.workItemId}>
                    <td>
                      <Link
                        className="block truncate text-[var(--ui-link)]"
                        title={record.workItemId}
                        href={`/work-items/${record.workItemId.slice(-36)}`}
                      >
                        {record.workItemId}
                      </Link>
                    </td>
                    <td>{record.kind}</td>
                    <td>
                      <StatusBadge label={record.state} />
                    </td>
                    <td>{new Date(record.updatedAt).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {list?.completeness === 'UNKNOWN' && (
            <Text className="mt-4 text-sm text-[var(--ui-warning)]">
              The owner could not confirm that this result is complete.
            </Text>
          )}
          {list?.items.length === 0 && (
            <Box className="state">
              <Inbox size={26} aria-hidden="true" />
              <h2>No work items found</h2>
              <p>No records were returned for this selection.</p>
            </Box>
          )}
        </>
      )}
      {data && (data.kind === 'LIST' || data.kind === 'DETAIL') && (
        <WorkItemMutation
          actor={actor}
          binding={data}
          showForm={create || !!id}
          createPage={create}
          refresh={() => void query.refetch()}
        />
      )}
    </Box>
  );
}
