'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { groupState } from '../lib/workbench-shared/lib/group-workflow';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';
import { ParticipantApprovalDecision } from './participant-approval-decision';
const envelope = z.object({ actor: simulationActor, approval: groupState.shape.approvals.element });
export function GroupReviewDetail({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/groups/reviews">Group approvals</BackLink>
      {session.isLoading ? (
        <DetailsSkeleton labels={['Status', 'Change', 'Expires']} status="Loading approval…" />
      ) : !actor.success ? (
        <Box className="state">Approval context is unavailable.</Box>
      ) : (
        <Scoped key={`${actorKey(session.data).join(':')}:${id}`} actor={actor.data} id={id} />
      )}
    </Box>
  );
}
function Scoped({ id, actor }: { id: string; actor: ReturnType<typeof simulationActor.parse> }) {
  const query = useQuery({
    queryKey: [
      'group-review-detail',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ detailApprovalId: id });
      const response = await fetch(`/api/v1/ui/group-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Approval unavailable');
      const data = envelope.parse(await response.json());
      if (
        !sameSimulationActor(actor, data.actor) ||
        data.approval.approvalRequestId !== `urn:openpc:resource:${id}` ||
        data.approval.candidateDigest !== data.approval.proposal.candidateDigest
      )
        throw Error('Approval scope changed');
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
      if (!current.ok) throw Error('Session unavailable');
      const checked = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PARTICIPANT') })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(actor, checked)) throw Error('Context changed');
      return data.approval;
    },
    refetchOnWindowFocus: false,
  });
  const item = query.isError ? undefined : query.data;
  return (
    <>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Group approval</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Exact request and proposal from the group owner.
          </Text>
        </Box>
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton labels={['Status', 'Change', 'Expires']} status="Loading approval…" />
      ) : query.isError || !item ? (
        <Box className="state">
          <h2>Approval unavailable</h2>
          <p>The owner could not provide this approval for the current workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Status" help="The approval owner’s recorded state.">
              <StatusBadge label={item.state} />
            </DetailRow>
            <DetailRow label="Change" help="The exact operation proposed for independent review.">
              {item.proposal.catalogOperationId.replace('ID-OP-GROUP-', '').replaceAll('-', ' ')}
            </DetailRow>
            <DetailRow label="Group" help="The group selected in the immutable proposal.">
              <CopyValue value={item.proposal.candidate.groupId} label="group ID" />
            </DetailRow>
            {'groupName' in item.proposal.candidate && (
              <DetailRow label="Group name" help="The name in the proposed change.">
                {item.proposal.candidate.groupName}
              </DetailRow>
            )}
            {'principalId' in item.proposal.candidate && (
              <DetailRow
                label="Member"
                help="The principal selected by the proposed membership change."
              >
                <CopyValue value={item.proposal.candidate.principalId} label="principal ID" />
              </DetailRow>
            )}
            {item.proposal.approval?.reason && (
              <DetailRow label="Reason" help="The reason recorded with the approval request.">
                {item.proposal.approval.reason}
              </DetailRow>
            )}
            <DetailRow label="Proposal state" help="The group owner’s recorded proposal state.">
              <StatusBadge label={item.proposal.state} />
            </DetailRow>
            <DetailRow label="Expires" help="The proposal's recorded expiration.">
              {new Date(item.proposal.expiresAt).toLocaleString()}
            </DetailRow>
            <DetailRow label="Maker" help="The principal that prepared the request.">
              <CopyValue value={item.makerSubjectRef} label="maker" />
            </DetailRow>
            <DetailRow label="Checker" help="The independent reviewer, when assigned.">
              {item.checkerSubjectRef ? (
                <CopyValue value={item.checkerSubjectRef} label="checker" />
              ) : (
                'Not assigned'
              )}
            </DetailRow>
          </dl>
          {(item.proposal.candidate.mutation === 'REMOVE_MEMBER' ||
            item.proposal.candidate.mutation === 'RETIRE') && (
            <Text className="mt-5 text-sm leading-6 text-[var(--ui-muted)]">
              The owner cannot complete this change while affected group-linked assignments are
              active or suspended. Approval does not establish that the change was committed.
            </Text>
          )}
          <details className="mt-6 text-sm">
            <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4">
              <DetailRow label="Approval ID" help="The exact owner approval identifier.">
                <CopyValue value={item.approvalRequestId} label="approval ID" />
              </DetailRow>
              <DetailRow label="Candidate digest" help="The immutable reviewed candidate.">
                <CopyValue value={item.candidateDigest} label="candidate digest" />
              </DetailRow>
              <DetailRow label="Resource ID" help="The group targeted by this proposal.">
                <CopyValue value={item.proposal.resourceId} label="resource ID" />
              </DetailRow>
            </dl>
          </details>
          <ParticipantApprovalDecision
            family="group"
            actor={actor}
            selected={item}
            refresh={async () => {
              const refreshed = await query.refetch();
              return {
                data: refreshed.data ? { approval: refreshed.data } : undefined,
                isError: refreshed.isError,
              };
            }}
          />
        </>
      )}
    </>
  );
}
