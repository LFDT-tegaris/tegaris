'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useState } from 'react';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
const operation = z
  .object({
    operationId: z.uuidv7(),
    resourceRef: z.string().nullable(),
    actionIntentId: z.literal('ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1'),
    state: z.enum(['SUCCEEDED', 'FAILED']),
    truthState: z.enum(['SUCCESS', 'FAILED']),
    revision: z.string(),
    updatedAt: z.string(),
  })
  .refine((value) => (value.state === 'SUCCEEDED') === (value.truthState === 'SUCCESS'));
const response = z.object({
  actor: simulationActor,
  operation: operation.nullable(),
});
export function FactOperationLookup() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  return (
    <Scoped key={actorKey(session.data).join(':')} actor={actor.success ? actor.data : undefined} />
  );
}
function Scoped({ actor }: { actor?: z.infer<typeof simulationActor> }) {
  const [input, setInput] = useState(''),
    [selected, setSelected] = useState(''),
    [error, setError] = useState(false);
  const query = useQuery({
    queryKey: [
      'fact-operation',
      actor?.sessionId,
      actor?.principalId,
      actor?.participantId,
      actor?.privacyDomainId,
      actor?.contextEpoch,
      selected,
    ],
    enabled: !!actor && !!selected,
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      const params = new URLSearchParams({ view: 'operation', operationId: selected });
      const r = await fetch(`/api/v1/ui/fact-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const data = response.parse(r.ok ? await r.json() : undefined);
      if (!sameSimulationActor(actor, data.actor) || data.operation?.operationId !== selected)
        throw Error('Operation mismatch');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return data.operation;
    },
  });
  if (!actor)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading Fact operations.</p>
      </Box>
    );
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/facts">Fact artifacts</BackLink>
      <h1>Find a Fact admission operation</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Read the exact original operation. Its receipt does not establish current Fact freshness or
        runtime installation.
      </Text>
      <form
        className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6"
        onSubmit={(event) => {
          event.preventDefault();
          const id = input
            .trim()
            .replace(/^urn:openpc:operation:/, '')
            .toLowerCase();
          if (!z.uuidv7().safeParse(id).success) {
            setError(true);
            return;
          }
          setError(false);
          if (id === selected) void query.refetch();
          else setSelected(id);
        }}
      >
        <div className="max-w-[540px]">
          <FloatingInput
            label="Operation ID"
            required
            value={input}
            onChange={(event) => {
              setInput(event.target.value);
              setError(false);
            }}
            aria-invalid={error}
          />
        </div>
        {error ? (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            Enter the original operation UUID or operation reference.
          </Text>
        ) : null}
        <Flex className="justify-end">
          <Button type="submit" className="primary">
            Read operation
          </Button>
        </Flex>
      </form>
      {selected && query.isLoading ? (
        <DetailsSkeleton
          labels={['Operation state', 'Truth state', 'Resource']}
          status="Loading operation…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Operation unavailable</h2>
          <p>The exact operation could not be read in this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : query.data ? (
        <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2>Admission operation</h2>
          <dl className="mt-4 max-w-[900px]">
            <DetailRow label="Operation state" help="The original admission operation state.">
              <StatusBadge label={query.data.state} />
            </DetailRow>
            <DetailRow label="Truth state" help="The original admission receipt truth state.">
              <StatusBadge label={query.data.truthState} />
            </DetailRow>
            <DetailRow label="Resource" help="The resource named by this operation.">
              {query.data.resourceRef ? (
                <CopyValue value={query.data.resourceRef} label="Fact resource reference" />
              ) : (
                'Not recorded'
              )}
            </DetailRow>
            <DetailRow label="Updated" help="The operation's last owner update.">
              {new Date(query.data.updatedAt).toLocaleString()}
            </DetailRow>
          </dl>
          <details className="mt-5 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-3">
              <DetailRow label="Operation ID" help="The exact durable operation reference.">
                <CopyValue value={query.data.operationId} label="Fact operation ID" />
              </DetailRow>
              <DetailRow label="Revision" help="The operation owner revision.">
                {query.data.revision}
              </DetailRow>
            </dl>
          </details>
        </Box>
      ) : null}
    </Box>
  );
}
