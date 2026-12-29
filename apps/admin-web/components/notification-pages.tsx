'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox, Plus } from 'lucide-react';
import { PageActionItem, PageActionsMenu } from './page-actions';
import { NotificationMutation } from './notification-mutation';
import { EndpointMutation } from './endpoint-mutation';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import {
  notificationEndpoint,
  notificationView,
} from '../lib/workbench-shared/lib/notification-workflow';
import {
  notificationEndpointWorkbench,
  endpointView,
} from '../lib/workbench-shared/lib/notification-endpoint-workflow';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { DataTable, CursorPagination } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { DetailTabs } from './detail-tabs';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';
import { TableSearch } from './table-search';
import { ToolbarChakraFilter } from './chakra-select';

type Kind = 'notification' | 'endpoint';
const path = (kind: Kind) =>
  kind === 'notification' ? '/notifications' : '/notification-endpoints';
const title = (kind: Kind) =>
  kind === 'notification' ? 'Notifications' : 'Notification endpoints';
const owner = (kind: Kind) =>
  kind === 'notification' ? notificationEndpoint : notificationEndpointWorkbench;
function Tabs({ kind }: { kind: Kind }) {
  return (
    <DetailTabs
      label="Notification views"
      items={[
        { href: '/notifications', label: 'Notifications', selected: kind === 'notification' },
        { href: '/notification-endpoints', label: 'Endpoints', selected: kind === 'endpoint' },
      ]}
    />
  );
}
function Notice({ kind }: { kind: Kind }) {
  return (
    <Text className="mt-6 text-sm text-[var(--ui-muted)]">
      Recorded metadata does not establish delivery
      {kind === 'endpoint' ? ' or credential currentness' : ''}.
    </Text>
  );
}
export function NotificationPage({
  kind,
  id,
  create = false,
}: {
  kind: Kind;
  id?: string;
  create?: boolean;
}) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Status', 'Updated']} status="Loading workspace…" />;
  if (!actor.success) return <Box className="state">Workspace context is unavailable.</Box>;
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${kind}:${id ?? ''}:${create}`}
      kind={kind}
      id={id}
      actor={actor.data}
      create={create}
    />
  );
}
function Scoped({
  kind,
  id,
  actor,
  create,
}: {
  kind: Kind;
  id?: string;
  actor: SimulationActor;
  create: boolean;
}) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('ALL');
  const [searchField, setSearchField] = useState(
    kind === 'notification' ? 'messageKey' : 'destinationRef',
  );
  const [sort, setSort] = useState('-updatedAt');
  const [searchMode, setSearchMode] = useState('prefix');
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
      'notifications',
      kind,
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      search,
      filter,
      searchField,
      searchMode,
      sort,
      cursor,
      id,
    ],
    queryFn: async ({ signal }) => {
      if (id) {
        const ref = `urn:openpc:resource:${id}`;
        const params = new URLSearchParams({
          view: 'DETAIL',
          [kind === 'notification' ? 'notificationRef' : 'endpointRef']: ref,
        });
        const response = await fetch(`${owner(kind)}?${params}`, { cache: 'no-store', signal });
        const detail =
          kind === 'notification'
            ? notificationView.parse(response.ok ? await response.json() : undefined)
            : endpointView.parse(response.ok ? await response.json() : undefined);
        if (
          detail.kind !== 'DETAIL' ||
          detail.actor.participantId !== actor.participantId ||
          detail.actor.privacyDomainId !== actor.privacyDomainId ||
          ('notification' in detail
            ? detail.notification.participantId
            : detail.endpoint.participantId) !== `urn:openpc:participant:${actor.participantId}` ||
          ('notification' in detail
            ? detail.notification.notificationId
            : detail.endpoint.notificationEndpointId) !== ref
        )
          throw Error('Record context changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return detail;
      }
      const params = new URLSearchParams({
        view: 'LIST',
        limit: '10',
        sort,
        ...(!id && search
          ? {
              filter: `${searchField}:${searchField === 'resourceRef' ? 'eq' : searchMode}:${search}`,
            }
          : !id && filter !== 'ALL'
            ? { filter: filter.replace(':', ':eq:') }
            : {}),
        ...(cursor ? { cursor } : {}),
      });
      const response = await fetch(`${owner(kind)}?${params}`, { cache: 'no-store', signal });
      const listing =
        kind === 'notification'
          ? notificationView.parse(response.ok ? await response.json() : undefined)
          : endpointView.parse(response.ok ? await response.json() : undefined);
      if (
        listing.kind !== 'LIST' ||
        listing.actor.participantId !== actor.participantId ||
        listing.actor.privacyDomainId !== actor.privacyDomainId ||
        listing.page.items.some(
          (item) => item.participantId !== `urn:openpc:participant:${actor.participantId}`,
        )
      )
        throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return listing;
    },
    enabled: Boolean(id || create || input.trim() === search),
    refetchOnWindowFocus: false,
  });
  const data = query.isError ? undefined : query.data;
  const notificationBinding =
    kind === 'notification' ? notificationView.safeParse(data) : undefined;
  const endpointBinding = kind === 'endpoint' ? endpointView.safeParse(data) : undefined;
  const list = data?.kind === 'LIST' ? data.page : undefined;
  const loading = query.isLoading || (!id && input.trim() !== search);
  const detail =
    data?.kind === 'DETAIL'
      ? 'notification' in data
        ? data.notification
        : data.endpoint
      : undefined;
  return (
    <Box className="w-full min-w-0">
      {(id || create) && <BackLink href={path(kind)}>{title(kind)}</BackLink>}
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            {create
              ? kind === 'notification'
                ? 'Create notification'
                : 'Create notification endpoint'
              : id
                ? kind === 'notification'
                  ? 'Notification'
                  : 'Notification endpoint'
                : title(kind)}
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {kind === 'notification'
              ? 'Notification metadata recorded for this workspace.'
              : 'Delivery endpoint records and their recorded status.'}
          </Text>
        </Box>
        {!id && !create && (
          <Flex className="items-center gap-2">
            <Link href={`${path(kind)}/create`} className="primary inline-flex items-center gap-2">
              <Plus size={16} aria-hidden="true" />{' '}
              {kind === 'notification' ? 'Create notification' : 'Create endpoint'}
            </Link>
            <PageActionsMenu>
              <PageActionItem value="operation">
                <Link href={`${path(kind)}/operations`}>Read operation</Link>
              </PageActionItem>
            </PageActionsMenu>
          </Flex>
        )}
      </Flex>
      {!id && !create && <Tabs kind={kind} />}
      {query.isError && !loading ? (
        <Box className="state">
          <h2>Records unavailable</h2>
          <p>The owner could not provide this information in the current workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : create ? (
        query.isLoading ? (
          <DetailsSkeleton labels={['Severity', 'Message', 'Reason']} status="Loading workspace…" />
        ) : null
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton labels={['Status', 'Updated']} status="Loading record…" />
        ) : (
          detail && (
            <dl className="m-0 max-w-[1000px]">
              {'messageKey' in detail ? (
                <>
                  <DetailRow label="Message" help="The owner’s registered message key.">
                    {detail.messageKey}
                  </DetailRow>
                  <DetailRow label="Severity" help="The recorded severity.">
                    <StatusBadge label={detail.severity} />
                  </DetailRow>
                  <DetailRow
                    label="Resource"
                    help="The resource associated with this notification."
                  >
                    {detail.resourceRef ? (
                      <CopyValue value={detail.resourceRef} label="resource" />
                    ) : (
                      'Not recorded'
                    )}
                  </DetailRow>
                </>
              ) : (
                <>
                  <DetailRow label="Destination" help="The recorded destination reference.">
                    <CopyValue value={detail.destinationRef} label="destination" />
                  </DetailRow>
                  <DetailRow label="Channel" help="The recorded delivery channel.">
                    {detail.channel}
                  </DetailRow>
                </>
              )}
              <DetailRow label="Status" help="Recorded state does not establish delivery.">
                <StatusBadge label={detail.state} />
              </DetailRow>
              <DetailRow label="Updated" help="The owner’s last metadata update.">
                {new Date(detail.updatedAt).toLocaleString()}
              </DetailRow>
              <DetailRow label="Revision" help="The owner’s current record revision.">
                {detail.revision}
              </DetailRow>
              <DetailRow label="Reference" help="The owner’s record identifier.">
                <CopyValue
                  value={
                    'notificationId' in detail
                      ? detail.notificationId
                      : detail.notificationEndpointId
                  }
                  label="record reference"
                />
              </DetailRow>
            </dl>
          )
        )
      ) : (
        <>
          <Flex className="toolbar flex-wrap">
            <TableSearch
              label={`Search ${title(kind).toLowerCase()}`}
              placeholder={
                searchField === 'messageKey'
                  ? searchMode === 'eq'
                    ? 'Exact message key'
                    : 'Message key prefix'
                  : searchField === 'resourceRef'
                    ? 'Exact resource reference'
                    : searchMode === 'eq'
                      ? 'Exact destination reference'
                      : 'Destination reference prefix'
              }
              value={input}
              onChange={(value) => {
                setInput(value.replace(/[\r\n]/g, '').slice(0, 160));
                setFilter('ALL');
              }}
            />
            {kind === 'notification' && (
              <ToolbarChakraFilter
                label="Choose notification search field"
                buttonLabel={searchField === 'messageKey' ? 'Search: Message' : 'Search: Resource'}
                showActiveCount={false}
                value={searchField}
                defaultValue="messageKey"
                options={[
                  { value: 'messageKey', label: 'Message key' },
                  { value: 'resourceRef', label: 'Resource reference' },
                ]}
                onChange={(value) => {
                  setSearchField(value);
                  setInput('');
                  setSearch('');
                  setFilter('ALL');
                  setCursor(null);
                  setHistory([]);
                }}
              />
            )}
            {searchField !== 'resourceRef' && (
              <ToolbarChakraFilter
                label="Choose search match"
                buttonLabel={searchMode === 'eq' ? 'Match: Exact' : 'Match: Prefix'}
                showActiveCount={false}
                value={searchMode}
                defaultValue="prefix"
                options={[
                  { value: 'prefix', label: 'Prefix' },
                  { value: 'eq', label: 'Exact' },
                ]}
                onChange={(value) => {
                  setSearchMode(value);
                  setCursor(null);
                  setHistory([]);
                }}
              />
            )}
            <ToolbarChakraFilter
              label={
                kind === 'notification'
                  ? 'Filter by status or severity'
                  : 'Filter by status or channel'
              }
              value={filter}
              defaultValue="ALL"
              options={[
                { value: 'ALL', label: 'All records' },
                ...(kind === 'notification'
                  ? [
                      { value: 'state:UNREAD', label: 'Status: Unread' },
                      { value: 'state:READ', label: 'Status: Read' },
                      { value: 'state:ACKNOWLEDGED', label: 'Status: Acknowledged' },
                      { value: 'severity:INFO', label: 'Severity: Info' },
                      { value: 'severity:WARNING', label: 'Severity: Warning' },
                      { value: 'severity:ERROR', label: 'Severity: Error' },
                      { value: 'severity:CRITICAL', label: 'Severity: Critical' },
                    ]
                  : [
                      { value: 'state:DISABLED', label: 'Status: Disabled' },
                      { value: 'state:ACTIVE', label: 'Status: Active' },
                      { value: 'state:QUARANTINED', label: 'Status: Quarantined' },
                      { value: 'state:RETIRED', label: 'Status: Retired' },
                      { value: 'channel:WEBHOOK', label: 'Channel: Webhook' },
                      { value: 'channel:EMAIL', label: 'Channel: Email' },
                      { value: 'channel:OPERATIONS_QUEUE', label: 'Channel: Operations queue' },
                    ]),
              ]}
              onChange={(value) => {
                setInput('');
                setSearch('');
                setFilter(value);
                setCursor(null);
                setHistory([]);
              }}
            />
            <ToolbarChakraFilter
              label="Sort by update time"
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
          {searchField !== 'resourceRef' && searchMode === 'prefix' && input.includes('_') && (
            <Text className="mb-3 text-sm text-[var(--ui-muted)]">
              The owner treats an underscore as a wildcard in prefix searches. Choose exact matching
              to search for a literal underscore.
            </Text>
          )}
          <DataTable className="min-w-[650px] table-fixed" busy={loading}>
            <thead>
              <tr>
                <th>{kind === 'notification' ? 'Message' : 'Destination'}</th>
                <th>{kind === 'notification' ? 'Severity' : 'Channel'}</th>
                <th>Status</th>
                <th>Updated</th>
              </tr>
            </thead>
            {loading ? (
              <TableSkeleton columns={4} />
            ) : (
              <tbody>
                {list?.items.map((item) => {
                  const ref =
                    'notificationId' in item ? item.notificationId : item.notificationEndpointId;
                  const name = 'messageKey' in item ? item.messageKey : item.destinationRef;
                  return (
                    <tr key={ref}>
                      <td>
                        <Link
                          className="block truncate text-[var(--ui-link)]"
                          title={name}
                          href={`${path(kind)}/${ref.slice(-36)}`}
                        >
                          {name}
                        </Link>
                      </td>
                      <td>
                        {'severity' in item ? <StatusBadge label={item.severity} /> : item.channel}
                      </td>
                      <td>
                        <StatusBadge label={item.state} />
                      </td>
                      <td>{new Date(item.updatedAt).toLocaleString()}</td>
                    </tr>
                  );
                })}
              </tbody>
            )}
          </DataTable>
          {!loading && list?.completeness === 'UNKNOWN' && (
            <Text className="mt-4 text-sm text-[var(--ui-warning)]">
              The owner could not confirm that this result is complete.
            </Text>
          )}
          {!loading && list && list.items.length === 0 && (
            <Box className="state">
              <Inbox size={26} aria-hidden="true" />
              <h2>No {kind === 'notification' ? 'notifications' : 'endpoints'} found</h2>
              <p>No records were returned for this selection.</p>
            </Box>
          )}
        </>
      )}
      {notificationBinding?.success &&
        (notificationBinding.data.kind === 'LIST' ||
          notificationBinding.data.kind === 'DETAIL') && (
          <NotificationMutation
            actor={actor}
            binding={notificationBinding.data}
            createPage={create}
            showForm={create || !!id}
            refresh={() => void query.refetch()}
          />
        )}
      {endpointBinding?.success &&
        (endpointBinding.data.kind === 'LIST' || endpointBinding.data.kind === 'DETAIL') && (
          <EndpointMutation
            actor={actor}
            binding={endpointBinding.data}
            createPage={create}
            showForm={create || !!id}
            refresh={() => void query.refetch()}
          />
        )}
      <Notice kind={kind} />
    </Box>
  );
}
