'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { BoundedReferences } from './bounded-references';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
const revision = z.string().regex(/^(?:0|[1-9][0-9]*)$/);
const delegation = z.object({
  id: z.uuid(),
  participantId: z.uuid(),
  privacyDomainIds: z.array(z.uuid()).length(1),
  parentId: z.uuid(),
  grantorId: z.uuid(),
  granteeId: z.uuid(),
  state: z.enum(['PROPOSED', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED']),
  validFrom: z.string().datetime(),
  validUntil: z.string().datetime().nullable(),
  scopeDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  delegationEpoch: revision,
  actionIntentIds: z.array(z.string()),
  capabilityIds: z.array(z.string()),
  resourceIds: z.array(z.string()),
  riskClasses: z.array(z.string()),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
  onwardDelegationDepth: z.number().int(),
});
export function DelegationDetail({ id }: { id: string }) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data),
    actor = parsed.success ? parsed.data : null;
  const query = useQuery({
    queryKey: ['delegation-detail', ...actorKey(session.data), id],
    enabled: Boolean(actor),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      const params = new URLSearchParams({
        read: 'resource',
        kind: 'delegation',
        grantId: id,
      });
      const response = await fetch(`/api/v1/ui/grant-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Delegation unavailable');
      const value = z
        .object({
          actor: simulationActor,
          effect: z.object({ effect: delegation, revision }),
        })
        .parse(await response.json());
      const grant = value.effect.effect;
      if (
        !sameSimulationActor(actor, value.actor) ||
        grant.id !== id ||
        grant.participantId !== actor.participantId ||
        grant.privacyDomainIds[0] !== actor.privacyDomainId
      )
        throw Error('Delegation scope changed');
      await verifySessionActor(actor, session.data?.contextMode, signal);
      return value.effect;
    },
  });
  const record = query.isError ? undefined : query.data,
    g = record?.effect;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/assignments">Permission assignments</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Delegation details</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Exact delegation owner record</Text>
        </div>
        {g?.state === 'ACTIVE' || g?.state === 'SUSPENDED' ? (
          <Link className="secondary" href={`/assignments/manage?revoke=${id}&kind=delegation`}>
            Revoke grant
          </Link>
        ) : null}
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['State', 'Grantor', 'Grantee', 'Valid from', 'Valid until']}
          status="Loading delegation…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Delegation unavailable</h2>
          <p>The owner did not return a readable delegation in this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : g && record ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="State"
              help="The owner-recorded state. Current authority can be narrower."
            >
              <StatusBadge label={g.state} />
            </DetailRow>
            <DetailRow label="Grantor" help="The principal that delegated this authority.">
              <Link
                className="font-semibold text-[var(--blue)]"
                href={`/principals/${g.grantorId}`}
              >
                View principal
              </Link>{' '}
              <CopyValue value={g.grantorId} label="grantor ID" showValue={false} />
            </DetailRow>
            <DetailRow label="Grantee" help="The principal receiving this delegation.">
              <Link
                className="font-semibold text-[var(--blue)]"
                href={`/principals/${g.granteeId}`}
              >
                View principal
              </Link>{' '}
              <CopyValue value={g.granteeId} label="grantee ID" showValue={false} />
            </DetailRow>
            <DetailRow label="Valid from" help="The recorded starting time.">
              {new Date(g.validFrom).toLocaleString()}
            </DetailRow>
            <DetailRow label="Valid until" help="The recorded ending time, when present.">
              {g.validUntil ? new Date(g.validUntil).toLocaleString() : 'No fixed end date'}
            </DetailRow>
          </dl>
          <h2 className="mt-7 mb-3 text-base font-semibold">Recorded scope</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Runtime capabilities"
              help="The capabilities recorded on this delegation."
            >
              {g.capabilityIds.length ? (
                <BoundedReferences values={g.capabilityIds} label="runtime capabilities" />
              ) : (
                'None recorded'
              )}
            </DetailRow>
            <DetailRow
              label="Administrative actions"
              help="The administrative actions recorded on this delegation."
            >
              {g.actionIntentIds.length ? (
                <BoundedReferences values={g.actionIntentIds} label="administrative actions" />
              ) : (
                'None recorded'
              )}
            </DetailRow>
            <DetailRow label="Resources" help="The delegation's resource bounds.">
              <BoundedReferences values={g.resourceIds} label="resources" />
            </DetailRow>
            <DetailRow label="Risk classes" help="The delegation's risk bounds.">
              <BoundedReferences values={g.riskClasses} label="risk classes" />
            </DetailRow>
            <DetailRow
              label="Independent review"
              help="Whether the recorded scope requires maker/checker review."
            >
              {g.makerCheckerRequired ? 'Required' : 'Not required by this scope'}
            </DetailRow>
            <DetailRow label="Step-up" help="Whether the recorded scope requires step-up.">
              {g.stepUpRequired ? 'Required' : 'Not required by this scope'}
            </DetailRow>
            <DetailRow label="Delegation depth" help="Maximum permitted onward delegation depth.">
              {g.onwardDelegationDepth}
            </DetailRow>
          </dl>
          <Text className="mt-5 text-sm text-[var(--ui-muted)]">
            The recorded delegation and validity do not establish installed Identity or effective
            access for a runtime request.
          </Text>
          <details className="mt-6 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4 max-w-[1000px]">
              <DetailRow label="Delegation ID" help="The exact owner resource ID.">
                <CopyValue value={g.id} label="delegation ID" />
              </DetailRow>
              <DetailRow
                label="Parent grant"
                help="The owner-recorded parent grant ID; its kind is not included in this projection."
              >
                <CopyValue value={g.parentId} label="parent grant ID" />
              </DetailRow>
              <DetailRow label="Scope digest" help="The digest of the recorded scope.">
                <CopyValue value={g.scopeDigest} label="scope digest" />
              </DetailRow>
              <DetailRow label="Revision" help="The grant owner's revision.">
                {record.revision}
              </DetailRow>
              <DetailRow label="Delegation epoch" help="The owner-recorded delegation epoch.">
                {g.delegationEpoch}
              </DetailRow>
            </dl>
          </details>
        </>
      ) : null}
    </Box>
  );
}
