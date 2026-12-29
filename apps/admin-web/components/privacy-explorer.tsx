'use client';

import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { simulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';

const context = z.object({
  actor: z.object({
    principalId: z.string(),
    participantId: z.string(),
    privacyDomainId: z.string(),
  }),
  actorKey: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  profile: z.null(),
});
const status = z.object({
  actorKey: z.string(),
  occurrence: z.object({
    occurrenceId: z.uuid(),
    state: z.enum(['OPEN', 'SUPPRESSED', 'INTERRUPTED', 'RELEASE_AUTHORIZED']),
    executionState: z.string(),
    revision: z.number().int(),
    deadlineAt: z.string(),
    clientReceipt: z.literal('UNKNOWN'),
    evidenceReference: z.string().nullable(),
  }),
});

export function PrivacyExplorer() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  return (
    <Scoped key={actorKey(session.data).join(':')} actor={actor.success ? actor.data : undefined} />
  );
}

function Scoped({ actor }: { actor?: z.infer<typeof simulationActor> }) {
  const [input, setInput] = useState('');
  const [selected, setSelected] = useState('');
  const [invalid, setInvalid] = useState(false);
  const query = useQuery({
    queryKey: [
      'privacy-explorer-occurrence',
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
    gcTime: 0,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      const baselineResponse = await fetch('/api/v1/ui/privacy-explorer', {
        cache: 'no-store',
        signal,
      });
      if (!baselineResponse.ok) throw Error('Workspace unavailable');
      const baseline = context.parse(await baselineResponse.json());
      if (
        baseline.actor.principalId !== actor.principalId ||
        baseline.actor.participantId !== actor.participantId ||
        baseline.actor.privacyDomainId !== actor.privacyDomainId
      )
        throw Error('Workspace changed');
      const params = new URLSearchParams({ occurrenceId: selected });
      const response = await fetch(`/api/v1/ui/privacy-explorer?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Occurrence unavailable');
      const value = status.parse(await response.json());
      if (value.actorKey !== baseline.actorKey || value.occurrence.occurrenceId !== selected)
        throw Error('Occurrence mismatch');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.occurrence;
    },
  });
  if (!actor)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the Participant session to inspect an occurrence.</p>
      </Box>
    );
  return (
    <Box className="max-w-[1100px]">
      <h1>Privacy Explorer</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect the durable status of a governed projection request.
      </Text>
      <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <h2 className="text-base font-semibold">Find an occurrence</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          If a request was interrupted, check its original occurrence before making a new request. A
          release authorization does not establish client receipt.
        </Text>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const value = input.trim().toLowerCase();
            if (!z.uuid().safeParse(value).success) {
              setInvalid(true);
              return;
            }
            setInvalid(false);
            if (value === selected) void query.refetch();
            else setSelected(value);
          }}
        >
          <Box className="max-w-[540px]">
            <FloatingInput
              label="Occurrence ID"
              required
              value={input}
              aria-invalid={invalid}
              onChange={(event) => {
                setInput(event.target.value);
                setSelected('');
                setInvalid(false);
              }}
            />
          </Box>
          {invalid && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Enter the original occurrence UUID.
            </Text>
          )}
          <div className="flex justify-end">
            <Button type="submit" className="primary cursor-pointer" disabled={query.isFetching}>
              Check occurrence
            </Button>
          </div>
        </form>
      </Box>
      <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <h2 className="text-base font-semibold">Request a projection</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Select a registered profile and request only the fields needed for your purpose.
        </Text>
        <div className="mt-4 flex justify-end">
          <Link
            className="secondary inline-flex cursor-pointer items-center"
            href="/privacy-explorer/request"
          >
            Open projection request
          </Link>
          <Link className="ms-4 text-[var(--ui-link)]" href="/privacy-explorer/profiles">
            Register reader or export profile
          </Link>
        </div>
      </Box>
      {query.isFetching && (
        <Box className="mt-5">
          <DetailsSkeleton
            labels={['Durable state', 'Execution state', 'Client receipt', 'Evidence reference']}
          />
        </Box>
      )}
      {query.isError && (
        <Box role="alert" className="state mt-5">
          <h2>Occurrence unavailable</h2>
          <p>
            Check the original ID and current Participant context, then try reading its status
            again.
          </p>
        </Box>
      )}
      {query.data && !query.isFetching && (
        <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2 className="mb-3 text-base font-semibold">Occurrence status</h2>
          <dl>
            <DetailRow label="Occurrence ID" help="The original governed request identifier.">
              <CopyValue label="occurrence ID" value={query.data.occurrenceId} />
            </DetailRow>
            <DetailRow label="Durable state" help="The state recorded by the occurrence owner.">
              <StatusBadge label={query.data.state} />
            </DetailRow>
            <DetailRow label="Execution state" help="The recorded execution status.">
              {query.data.executionState}
            </DetailRow>
            <DetailRow
              label="Client receipt"
              help="Release authorization does not prove receipt by a client."
            >
              {query.data.clientReceipt}
            </DetailRow>
            <DetailRow label="Evidence reference" help="Sealed evidence, when recorded.">
              {query.data.evidenceReference ? (
                <CopyValue label="evidence reference" value={query.data.evidenceReference} />
              ) : (
                'No sealed evidence'
              )}
            </DetailRow>
          </dl>
        </Box>
      )}
    </Box>
  );
}
