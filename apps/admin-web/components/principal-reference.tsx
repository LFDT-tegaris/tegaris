'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { z } from 'zod';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';

/** A separately authorized, name-only read for an already visible exact principal. */
export function PrincipalReference({
  actor,
  reference,
  label,
}: {
  actor: SimulationActor;
  reference: string;
  label: string;
}) {
  const principalId = reference.startsWith('urn:openpc:resource:')
    ? reference.slice(-36)
    : reference;
  const valid = z.uuid().safeParse(principalId).success;
  const query = useQuery({
    queryKey: [
      'principal-label',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      principalId,
    ],
    enabled: valid,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    retry: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ read: 'principal-summary', principalId });
      const response = await fetch(`/api/v1/ui/principal-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = z
        .object({
          actor: simulationActor,
          principal: z.object({
            principalId: z.uuid(),
            participantId: z.uuid(),
            displayLabel: z.string(),
          }),
        })
        .parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.principal.principalId !== principalId ||
        value.principal.participantId !== actor.participantId
      )
        throw Error('Principal context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.principal.displayLabel;
    },
  });
  if (!query.data || query.isError) return <CopyValue value={reference} label={label} />;
  return (
    <span className="inline-flex items-center gap-2">
      <Link href={`/principals/${principalId}`} className="font-semibold text-[var(--ui-link)]">
        {query.data}
      </Link>
      <CopyValue value={reference} label={label} showValue={false} />
    </span>
  );
}
