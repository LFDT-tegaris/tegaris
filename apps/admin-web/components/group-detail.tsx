'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { useState } from 'react';
import { z } from 'zod';
import { groupReadback } from '../lib/workbench-shared/lib/group-workflow';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { DetailTabs } from './detail-tabs';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
export function GroupDetail({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/groups">Groups</BackLink>
      {session.isLoading ? (
        <DetailsSkeleton labels={['Status', 'Created']} status="Loading group…" />
      ) : !actor.success ? (
        <Box className="state">Group context is unavailable.</Box>
      ) : (
        <ScopedGroup key={`${actorKey(session.data).join(':')}:${id}`} actor={actor.data} id={id} />
      )}
    </Box>
  );
}
function ScopedGroup({
  id,
  actor,
}: {
  id: string;
  actor: ReturnType<typeof simulationActor.parse>;
}) {
  const tab = useSearchParams().get('tab') === 'members' ? 'members' : 'overview';
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'group-detail',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
      tab === 'members' ? cursor : null,
    ],
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        groupId: id,
        ...(tab === 'members' && cursor ? { memberCursor: cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/group-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Group unavailable');
      const data = groupReadback.parse(await response.json());
      if (data.effect.groupId !== id || data.effect.participantId !== actor.participantId)
        throw Error('Group scope changed');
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
  const item = query.isError ? undefined : query.data;
  return (
    <>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>{item?.effect.groupName ?? 'Group'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Group owner record</Text>
        </Box>
        <Flex className="min-w-[300px] items-center justify-end gap-2">
          {item?.effect.state === 'ACTIVE' && (
            <Link className="primary" href={`/groups/manage?${new URLSearchParams({ group: id })}`}>
              Change group
            </Link>
          )}
        </Flex>
      </Flex>
      <DetailTabs
        label="Group views"
        items={[
          { href: `/groups/${id}`, label: 'Overview', selected: tab === 'overview' },
          { href: `/groups/${id}?tab=members`, label: 'Members', selected: tab === 'members' },
        ]}
      />
      {query.isError ? (
        <Box className="state">
          <h2>Group unavailable</h2>
          <p>The owner could not provide this group in the current workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : tab === 'overview' ? (
        query.isLoading ? (
          <DetailsSkeleton labels={['Status', 'Created']} status="Loading group…" />
        ) : (
          item && (
            <>
              <dl className="m-0 max-w-[1000px]">
                <DetailRow label="Status" help="The group owner’s recorded state.">
                  <StatusBadge label={item.effect.state} />
                </DetailRow>
                <DetailRow label="Created" help="When the group was created.">
                  {new Date(item.effect.createdAt).toLocaleString()}
                </DetailRow>
                <DetailRow label="Updated" help="When the group was last updated.">
                  {new Date(item.effect.updatedAt).toLocaleString()}
                </DetailRow>
              </dl>
              <Text className="mt-5 text-sm leading-6 text-[var(--ui-muted)]">
                Group membership does not grant permissions by itself. Removing a member or retiring
                the group cannot complete while affected group-linked assignments are active or
                suspended.
              </Text>
              <details className="mt-6 text-sm">
                <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
                  View technical details
                </summary>
                <dl className="mt-4">
                  <DetailRow label="Group ID" help="The owner identifier of this group.">
                    <CopyValue value={id} label="group ID" />
                  </DetailRow>
                  <DetailRow label="Revision" help="The group owner’s recorded revision.">
                    {item.effect.revision}
                  </DetailRow>
                  {item.effect.operationId && (
                    <DetailRow
                      label="Operation ID"
                      help="The operation associated with this group."
                    >
                      <CopyValue value={item.effect.operationId} label="operation ID" />
                    </DetailRow>
                  )}
                </dl>
              </details>
            </>
          )
        )
      ) : (
        <>
          <Flex className="toolbar">
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(item?.nextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(item?.nextCursor ?? null);
              }}
            />
          </Flex>
          <DataTable className="min-w-[550px] table-fixed" busy={query.isLoading}>
            <thead>
              <tr>
                <th>Member</th>
                <th>Recorded state</th>
                <th>Joined</th>
                <th>Valid until</th>
              </tr>
            </thead>
            {query.isLoading ? (
              <TableSkeleton columns={4} />
            ) : (
              <tbody>
                {item?.members.map((member) => (
                  <tr key={member.memberId}>
                    <td>
                      <Link
                        className="block truncate text-[var(--ui-link)]"
                        href={`/principals/${member.principalId}`}
                        title={member.displayName}
                      >
                        {member.displayName}
                      </Link>
                    </td>
                    <td>
                      <StatusBadge label={member.state} />
                      <small>{member.current ? 'Current member' : 'Inactive membership'}</small>
                      {member.revokedAt && (
                        <small>Ended {new Date(member.revokedAt).toLocaleString()}</small>
                      )}
                    </td>
                    <td>{new Date(member.joinedAt).toLocaleString()}</td>
                    <td>
                      {member.validUntil
                        ? new Date(member.validUntil).toLocaleString()
                        : 'No fixed end date'}
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {!query.isLoading && item?.members.length === 0 && (
            <Box className="state">
              <Inbox size={26} aria-hidden="true" />
              <h2>No members found</h2>
              <p>This group has no members on this page.</p>
            </Box>
          )}
        </>
      )}
    </>
  );
}
