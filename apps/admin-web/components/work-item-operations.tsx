'use client';
import { BackLink } from './back-link';

import { Box, Button, Flex, Heading, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { useState, type FormEvent } from 'react';
import { z } from 'zod';
import { workItemEndpoint, workItemView } from '../lib/workbench-shared/lib/work-item-workflow';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';
import { DateTime } from '../lib/workbench-shared/components/date-time';

export function WorkItemOperations() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Operation', 'Status']} status="Loading workspace…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <Heading as="h1">Participant context required</Heading>
        <Text>Select a Participant context to inspect an operation.</Text>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}

function Scoped({ actor }: { actor: SimulationActor }) {
  const [input, setInput] = useState('');
  const [selected, setSelected] = useState('');
  const [invalid, setInvalid] = useState(false);
  const query = useQuery({
    queryKey: [
      'work-item-operation',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      selected,
    ],
    enabled: !!selected,
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const listResponse = await fetch(
        `${workItemEndpoint}?${new URLSearchParams({ view: 'LIST', limit: '10', sort: '-updatedAt' })}`,
        { cache: 'no-store', signal },
      );
      const list = workItemView.parse(listResponse.ok ? await listResponse.json() : undefined);
      if (
        list.kind !== 'LIST' ||
        list.actor.participantId !== actor.participantId ||
        list.actor.privacyDomainId !== actor.privacyDomainId ||
        list.actor.principalRef !== `urn:openpc:resource:${actor.principalId}`
      )
        throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      const response = await fetch(
        `${workItemEndpoint}?${new URLSearchParams({ view: 'OPERATION', actorKey: list.actorKey, operationId: selected })}`,
        { cache: 'no-store', signal },
      );
      const operation = workItemView.parse(response.ok ? await response.json() : undefined);
      if (
        operation.kind !== 'OPERATION' ||
        operation.operation.operationId !== selected ||
        !operation.operation.resourceRef?.startsWith('urn:openpc:resource:') ||
        operation.actorKey !== list.actorKey ||
        operation.actor.participantId !== actor.participantId ||
        operation.actor.privacyDomainId !== actor.privacyDomainId ||
        operation.actor.principalRef !== `urn:openpc:resource:${actor.principalId}`
      )
        throw Error('Operation changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return operation.operation;
    },
  });
  function submit(event: FormEvent) {
    event.preventDefault();
    const parsed = z.uuidv7().safeParse(input.trim());
    if (!parsed.success) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    if (parsed.data === selected) void query.refetch();
    else setSelected(parsed.data);
  }
  const result = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/work-items">Work items</BackLink>
      <Heading as="h1" className="text-[32px] font-medium">
        Work item operation
      </Heading>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Read the original operation before taking another action. Its result and the work item’s
        current state are separate.
      </Text>
      <form className="mt-6 max-w-[760px]" onSubmit={submit}>
        <FloatingInput
          label="Operation ID"
          required
          value={input}
          onChange={(event) => {
            setInput(event.target.value);
            setSelected('');
            setInvalid(false);
          }}
          aria-invalid={invalid}
        />
        {invalid && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            Enter a valid UUIDv7 operation ID.
          </Text>
        )}
        <Flex className="justify-end">
          <Button
            type="submit"
            disabled={query.isFetching}
            className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
          >
            {query.isFetching ? 'Reading…' : 'Read operation'}
          </Button>
        </Flex>
      </form>
      {query.isFetching ? (
        <DetailsSkeleton labels={['Status', 'Truth', 'Work item']} status="Reading operation…" />
      ) : query.isError ? (
        <Box className="state mt-6">
          <Heading as="h2">Operation unavailable</Heading>
          <Text>
            The owner could not confirm this operation in the current workspace. Check the ID and
            try the same read again.
          </Text>
        </Box>
      ) : result ? (
        <Box className="mt-8">
          <Heading as="h2" className="mb-3 text-lg font-medium">
            Operation overview
          </Heading>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Status" help="The operation state recorded by its owner.">
              <StatusBadge label={result.state} />
            </DetailRow>
            <DetailRow
              label="Truth"
              help="The owner’s recorded outcome; acceptance alone does not prove completion."
            >
              <StatusBadge label={result.truthState} />
            </DetailRow>
            <DetailRow label="Action" help="The action recorded for this operation.">
              {result.actionIntentId}
            </DetailRow>
            <DetailRow label="Work item" help="The work item associated with this operation.">
              {result.resourceRef ? (
                <Link
                  className="text-[var(--ui-link)]"
                  href={`/work-items/${result.resourceRef.slice(-36)}`}
                >
                  {result.resourceRef}
                </Link>
              ) : (
                'Not recorded'
              )}
            </DetailRow>
            <DetailRow label="Updated" help="The most recent owner update.">
              <DateTime value={result.updatedAt} />
            </DetailRow>
            <DetailRow label="Operation ID" help="The original operation identifier.">
              <CopyValue value={result.operationId} label="operation ID" />
            </DetailRow>
          </dl>
          <Text className="mt-5 text-sm text-[var(--ui-muted)]">
            Open the work item to confirm its current metadata after the operation completes.
          </Text>
        </Box>
      ) : null}
    </Box>
  );
}
