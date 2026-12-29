'use client';
import { Flex } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import type { SimulationActor } from '../lib/event-simulation';
import { loadInteractionBinding } from '../lib/interaction-context';
import { CopyValue } from './copy-value';

/** Show the current name when available and retain the exact candidate reference. */
export function CandidateBinding({
  actor,
  bindingId,
  label,
}: {
  actor: SimulationActor;
  bindingId: string;
  label: string;
}) {
  const scope = [
    actor.sessionId,
    'PARTICIPANT',
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const binding = useQuery({
    queryKey: ['interaction-grant-binding', ...scope, bindingId],
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => loadInteractionBinding(actor, bindingId, signal),
  });
  const name = binding.data?.displayName || binding.data?.logicalName;
  return (
    <Flex className="flex-wrap items-center gap-2">
      {name && (
        <Link
          href={`/contracts/${bindingId.slice(-36)}`}
          className="font-semibold text-[var(--ui-link)]"
        >
          {name}
        </Link>
      )}
      <CopyValue value={bindingId} label={label} showValue={!name} />
    </Flex>
  );
}
