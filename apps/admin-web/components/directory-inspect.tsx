'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { z } from 'zod';
import {
  directoryMemberReadback,
  directoryReadback,
} from '../lib/workbench-shared/lib/directory-workflow';
import { directoryGroupReadback } from '../lib/workbench-shared/lib/directory-group-workflow';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { DirectoryTabs } from './directory-reviews';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { DetailsSkeleton } from './details-skeleton';
import { CursorPagination, DataTable } from './data-table';

type Kind = 'connector' | 'member' | 'group';
type Selection = { kind: Kind; id: string; externalId?: string };
export function DirectoryInspect() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Directory record']} status="Loading workspace…" />
    );
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to inspect directory records.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const [kind, setKind] = useState<Kind>('connector'),
    [id, setId] = useState(''),
    [externalId, setExternalId] = useState(''),
    [selection, setSelection] = useState<Selection>(),
    [error, setError] = useState(''),
    [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'directory-inspect',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      selection,
      cursor,
    ],
    enabled: !!selection,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!selection) throw Error('Selection unavailable');
      const params =
        selection.kind === 'group'
          ? new URLSearchParams({ groupId: selection.id, ...(cursor ? { cursor } : {}) })
          : new URLSearchParams({
              connectorId: selection.id,
              ...(selection.kind === 'member' ? { externalId: selection.externalId! } : {}),
            });
      const response = await fetch(`/api/v1/ui/directory-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Record unavailable');
      const raw: unknown = await response.json();
      if (selection.kind === 'connector') {
        const value = directoryReadback.parse(raw);
        if (
          value.effect.connectorId !== selection.id ||
          value.effect.participantId !== actor.participantId
        )
          throw Error('Record scope changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return { kind: 'connector' as const, value };
      }
      if (selection.kind === 'member') {
        const value = directoryMemberReadback.parse(raw);
        if (
          value.binding.connectorId !== selection.id ||
          value.binding.participantId !== actor.participantId ||
          value.binding.externalId !== selection.externalId ||
          value.binding.principalId !== value.membership.principalId
        )
          throw Error('Record scope changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return { kind: 'member' as const, value };
      }
      const value = directoryGroupReadback.parse(raw);
      if (
        value.group.effect.groupId !== selection.id ||
        value.group.effect.participantId !== actor.participantId
      )
        throw Error('Record scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return { kind: 'group' as const, value };
    },
  });
  const data = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <h1>Directory records</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Find an exact connector, directory member, or mapped group in this workspace.
      </Text>
      <DirectoryTabs selected="inspect" />
      <form
        className="mt-5 max-w-[800px]"
        onSubmit={(event) => {
          event.preventDefault();
          const value = id.trim().replace(/^urn:openpc:resource:/, '');
          if (!z.uuid().safeParse(value).success || (kind === 'member' && !externalId.trim())) {
            setError('Enter a valid record ID and, for a member, its external ID.');
            return;
          }
          setError('');
          if (
            selection?.kind === kind &&
            selection.id === value &&
            selection.externalId === (kind === 'member' ? externalId.trim() : undefined) &&
            cursor === null
          ) {
            void query.refetch();
            return;
          }
          setCursor(null);
          setHistory([]);
          setSelection({
            kind,
            id: value,
            ...(kind === 'member' ? { externalId: externalId.trim() } : {}),
          });
        }}
      >
        <div className="grid gap-x-4 md:grid-cols-2">
          <div className="my-4">
            <FloatingChakraSelect
              label="Record type"
              placeholder="Choose a record type"
              value={kind}
              options={[
                { value: 'connector', label: 'Connector' },
                { value: 'member', label: 'Member' },
                { value: 'group', label: 'Group mapping' },
              ]}
              onChange={(v) => {
                if (v === 'connector' || v === 'member' || v === 'group') {
                  setKind(v);
                  setSelection(undefined);
                  setError('');
                }
              }}
            />
          </div>
          <FloatingInput
            label={kind === 'group' ? 'Group ID' : 'Connector ID'}
            required
            value={id}
            onChange={(e) => setId(e.target.value)}
          />
          {kind === 'member' && (
            <FloatingInput
              label="External member ID"
              required
              value={externalId}
              maxLength={512}
              onChange={(e) => setExternalId(e.target.value)}
            />
          )}
        </div>
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="mt-4 justify-end">
          <Button className="primary cursor-pointer" type="submit" disabled={query.isFetching}>
            Find record
          </Button>
        </Flex>
      </form>
      {query.isFetching && (
        <DetailsSkeleton
          labels={['Record', 'State', 'Revision']}
          status="Loading directory record…"
        />
      )}
      {query.isError && (
        <Box className="state mt-6">
          <h2>Directory record unavailable</h2>
          <p>The owner could not provide this record in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      )}
      {data && !query.isFetching && (
        <Box className="mt-7">
          <h2>
            {data.kind === 'connector'
              ? 'Connector'
              : data.kind === 'member'
                ? 'Directory member'
                : 'Directory group'}
          </h2>
          <dl className="mt-3 max-w-[1000px]">
            {data.kind === 'connector' && (
              <>
                <DetailRow label="Name" help="The connector display name.">
                  {data.value.effect.displayName}
                </DetailRow>
                <DetailRow label="State" help="The owner-recorded connector state.">
                  <StatusBadge label={data.value.effect.state} />
                </DetailRow>
                <DetailRow label="Profile" help="The registered directory profile.">
                  <CopyValue value={data.value.effect.profileId} label="profile ID" />
                </DetailRow>
                <DetailRow label="Revision" help="The current connector revision.">
                  {data.value.effect.revision}
                </DetailRow>
                <DetailRow label="Freshness" help="Maximum directory group observation age.">
                  {data.value.effect.externalGroupFreshnessSeconds} seconds
                </DetailRow>
                <DetailRow
                  label="Mass-change threshold"
                  help="Threshold used for reconciliation review."
                >
                  {data.value.effect.massChangeThreshold}%
                </DetailRow>
              </>
            )}
            {data.kind === 'member' && (
              <>
                <DetailRow label="Name" help="The Participant membership display name.">
                  {data.value.membership.displayLabel}
                </DetailRow>
                <DetailRow label="Binding" help="The directory binding state.">
                  <StatusBadge label={data.value.binding.state} />
                </DetailRow>
                <DetailRow label="Membership" help="The current Participant membership state.">
                  <StatusBadge label={data.value.membership.state} />
                </DetailRow>
                <DetailRow label="Principal" help="The linked Participant principal.">
                  <CopyValue value={data.value.binding.principalId} label="principal ID" />
                </DetailRow>
                <DetailRow label="Observed" help="When the directory source was observed.">
                  {new Date(data.value.binding.observedAt).toLocaleString()}
                </DetailRow>
                <DetailRow label="Revision" help="The directory binding revision.">
                  {data.value.binding.revision}
                </DetailRow>
              </>
            )}
            {data.kind === 'group' && (
              <>
                <DetailRow label="Group" help="The Participant group identifier.">
                  <CopyValue value={data.value.group.effect.groupId} label="group ID" />
                </DetailRow>
                <DetailRow label="Mapping" help="Whether an external directory group is mapped.">
                  {data.value.mapping ? 'Mapped' : 'Not mapped'}
                </DetailRow>
                {data.value.mapping && (
                  <>
                    <DetailRow label="External group" help="The provider's group identifier.">
                      {data.value.mapping.externalGroupId}
                    </DetailRow>
                    <DetailRow label="Connector" help="The source connector.">
                      <CopyValue value={data.value.mapping.connectorId} label="connector ID" />
                    </DetailRow>
                    <DetailRow
                      label="Observation"
                      help="Whether the last provider observation is still fresh."
                    >
                      <StatusBadge label={data.value.mapping.fresh ? 'FRESH' : 'STALE'} />
                    </DetailRow>
                    <DetailRow label="Fresh until" help="The expiration of this observation.">
                      {new Date(data.value.mapping.freshUntil).toLocaleString()}
                    </DetailRow>
                  </>
                )}
              </>
            )}
          </dl>
          {data.kind === 'group' && (
            <>
              <Flex className="mt-6 items-center justify-between">
                <h2>Group members</h2>
                <CursorPagination
                  canPrevious={history.length > 0}
                  canNext={!!data.value.group.nextCursor}
                  busy={query.isFetching}
                  onPrevious={() => {
                    setCursor(history.at(-1) ?? null);
                    setHistory(history.slice(0, -1));
                  }}
                  onNext={() => {
                    setHistory([...history, cursor]);
                    setCursor(data.value.group.nextCursor);
                  }}
                />
              </Flex>
              <DataTable className="mt-3 min-w-[500px] table-fixed">
                <thead>
                  <tr>
                    <th>Member</th>
                    <th>State</th>
                  </tr>
                </thead>
                <tbody>
                  {data.value.group.members.map((member) => (
                    <tr key={member.memberId}>
                      <td className="truncate">{member.displayName}</td>
                      <td>
                        <StatusBadge label={member.state} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </DataTable>
              {data.value.group.members.length === 0 && (
                <Box className="state">
                  <h2>No members found</h2>
                  <p>No members were returned on this page.</p>
                </Box>
              )}
            </>
          )}
        </Box>
      )}
    </Box>
  );
}
