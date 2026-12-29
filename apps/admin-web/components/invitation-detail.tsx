'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { z } from 'zod';
import { invitationActor, invitationRecord } from '../lib/workbench-shared/lib/invitation-workflow';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';

const resultSchema = z.strictObject({ actor: invitationActor, effect: invitationRecord });
export function InvitationDetail({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/invitations">Invitations</BackLink>
      {session.isLoading ? (
        <DetailsSkeleton labels={['Status', 'Recipient', 'Expires']} status="Loading invitation…" />
      ) : !actor.success ? (
        <Box className="state">Invitation context is unavailable.</Box>
      ) : (
        <ScopedDetail
          key={`${actorKey(session.data).join(':')}:${id}`}
          id={id}
          actor={actor.data}
        />
      )}
    </Box>
  );
}
function ScopedDetail({
  id,
  actor,
}: {
  id: string;
  actor: ReturnType<typeof simulationActor.parse>;
}) {
  const query = useQuery({
    queryKey: [
      'invitation',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/invitation-workbench?${new URLSearchParams({ invitationId: id })}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw new Error('Invitation unavailable');
      const result = resultSchema.parse(await response.json());
      if (
        !sameSimulationActor(actor, result.actor) ||
        result.effect.invitationId !== id ||
        result.effect.participantId !== actor.participantId ||
        result.effect.privacyDomainId !== actor.privacyDomainId
      )
        throw new Error('Invitation scope changed');
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
      if (!current.ok) throw new Error('Session unavailable');
      const checked = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PARTICIPANT') })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(actor, checked)) throw new Error('Context changed');
      return result.effect;
    },
    refetchOnWindowFocus: false,
  });
  const item = query.isError ? undefined : query.data;
  return (
    <>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>{item?.displayName ?? 'Invitation'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Invitation owner record</Text>
        </Box>
        <Flex className="flex-wrap items-center justify-end gap-2">
          <Link className="primary" href={`/invitations/manage?invitation=${id}`}>
            Change invitation
          </Link>
        </Flex>
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton labels={['Status', 'Recipient', 'Expires']} status="Loading invitation…" />
      ) : query.isError || !item ? (
        <Box className="state">
          <h2>Invitation unavailable</h2>
          <p>The owner could not provide this invitation in the current workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Status" help="The invitation owner's recorded state.">
              <StatusBadge label={item.state} />
            </DetailRow>
            <DetailRow
              label="Recipient"
              help="Identity specified when the invitation was prepared."
            >
              {item.recipient.email ?? item.recipient.subject ?? 'Unavailable'}
            </DetailRow>
            <DetailRow label="Expires" help="The invitation's recorded expiration time.">
              {new Date(item.expiresAt).toLocaleString()}
            </DetailRow>
            <DetailRow label="Initial role" help="The role intent recorded for this invitation.">
              {item.roleIntent.roleId ? (
                <CopyValue value={item.roleIntent.roleId} label="role ID" />
              ) : (
                'No initial role'
              )}
            </DetailRow>
            <DetailRow
              label="Access at acceptance"
              help="An invitation's recorded result does not establish current access."
            >
              {item.roleIntent.authorityGranted
                ? 'Initial role granted; current access is evaluated separately.'
                : 'No initial authority granted.'}
            </DetailRow>
          </dl>
          <details className="mt-6 text-sm">
            <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4">
              <DetailRow label="Invitation ID" help="The owner identifier for this invitation.">
                <CopyValue value={item.invitationId} label="invitation ID" />
              </DetailRow>
              <DetailRow label="Revision" help="The owner revision of this record.">
                {item.revision}
              </DetailRow>
              <DetailRow label="Operation ID" help="The operation associated with the invitation.">
                <CopyValue value={item.operationId} label="operation ID" />
              </DetailRow>
            </dl>
          </details>
        </>
      )}
    </>
  );
}
