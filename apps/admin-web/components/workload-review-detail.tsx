'use client';
import { BackLink } from './back-link';
import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';

import { workloadState, workloadCandidates } from '../lib/workbench-shared/lib/workload-workflow';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { ParticipantApprovalDecision } from './participant-approval-decision';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
const labels = {
  'ID-OP-WORKLOAD-ISSUE': 'Issue credential',
  'ID-OP-WORKLOAD-ROTATE': 'Rotate credential',
  'ID-OP-WORKLOAD-REVOKE': 'Revoke credential',
} as const;
async function digest(value: unknown) {
  const result = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(result))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')}`;
}
export function WorkloadReviewDetail({ id }: { id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Approval', 'Candidate']} status="Loading workspace…" />;
  if (!actor.success) return <Box className="state">Workspace context is unavailable.</Box>;
  return <Scoped key={`${actorKey(session.data).join(':')}:${id}`} actor={actor.data} id={id} />;
}
function Scoped({ actor, id }: { actor: SimulationActor; id: string }) {
  const query = useQuery({
    queryKey: [
      'workload-review',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/workload-workbench?${new URLSearchParams({ originalApprovalRequestId: id })}`,
        { cache: 'no-store', signal },
      );
      const value = workloadState.parse(response.ok ? await response.json() : undefined),
        a = value.approvals[0];
      const mutation = a?.proposal.catalogOperationId.slice('ID-OP-WORKLOAD-'.length) as
        'ISSUE' | 'ROTATE' | 'REVOKE' | undefined;
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.approvals.length !== 1 ||
        !a ||
        a.approvalRequestId !== `urn:openpc:resource:${id}` ||
        ![a.makerSubjectRef, a.checkerSubjectRef].includes(
          `urn:openpc:resource:${actor.principalId}`,
        ) ||
        a.candidateDigest !== a.proposal.candidateDigest ||
        a.candidateDigest !== (await digest(a.proposal.candidate)) ||
        !mutation ||
        !workloadCandidates[mutation].safeParse(a.proposal.candidate).success ||
        a.proposal.resourceId !==
          ('replacedCredentialId' in a.proposal.candidate
            ? a.proposal.candidate.replacedCredentialId
            : a.proposal.candidate.credentialId) ||
        ('participantId' in a.proposal.candidate &&
          a.proposal.candidate.participantId !== actor.participantId) ||
        a.proposal.approval?.approvalRequestId !== id ||
        a.makerSubjectRef !== `urn:openpc:resource:${a.proposal.makerPrincipalId}`
      )
        throw Error('Approval changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return a;
    },
  });
  const item = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/workload-reviews">Workload approvals</BackLink>
      <h1>{item ? labels[item.proposal.catalogOperationId] : 'Workload approval'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Credential proposal and independent approval.
      </Text>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Approval', 'Candidate', 'Credential']}
          status="Loading approval…"
        />
      ) : query.isError || !item ? (
        <Box className="state">
          <h2>Workload approval unavailable</h2>
          <p>The owner could not provide this exact request in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        <>
          <dl className="mt-6 max-w-[1000px]">
            <DetailRow label="Approval" help="The independent approval state.">
              <StatusBadge label={item.state} />
            </DetailRow>
            <DetailRow label="Candidate" help="The owner’s separate proposal state.">
              <StatusBadge label={item.proposal.state} />
            </DetailRow>
            <DetailRow label="Credential" help="The credential targeted by this proposal.">
              <CopyValue value={item.proposal.resourceId} label="credential ID" />
            </DetailRow>
            {'principalId' in item.proposal.candidate && (
              <DetailRow
                label="Principal"
                help="The workload principal in the proposed credential."
              >
                <CopyValue value={item.proposal.candidate.principalId} label="principal ID" />
              </DetailRow>
            )}
            {'workloadId' in item.proposal.candidate && (
              <DetailRow label="Workload" help="The workload named in the proposed credential.">
                <CopyValue value={item.proposal.candidate.workloadId} label="workload ID" />
              </DetailRow>
            )}
            {'replacedCredentialId' in item.proposal.candidate && (
              <DetailRow label="Replaces" help="The credential to be replaced by this rotation.">
                <CopyValue
                  value={item.proposal.candidate.replacedCredentialId}
                  label="replaced credential ID"
                />
              </DetailRow>
            )}
            <DetailRow label="Reason" help="The reason recorded with this request.">
              {item.proposal.approval?.reason ?? 'Not provided'}
            </DetailRow>
            <DetailRow label="Maker" help="The principal that proposed the change.">
              <CopyValue value={item.makerSubjectRef} label="maker" />
            </DetailRow>
            <DetailRow label="Checker" help="The independent checker assigned to this request.">
              {item.checkerSubjectRef ? (
                <CopyValue value={item.checkerSubjectRef} label="checker" />
              ) : (
                'Not assigned'
              )}
            </DetailRow>
            <DetailRow label="Expires" help="The proposal expiry.">
              {new Date(item.proposal.expiresAt).toLocaleString()}
            </DetailRow>
          </dl>
          <details className="mt-6 text-sm">
            <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4">
              <DetailRow label="Approval ID" help="The exact approval reference.">
                <CopyValue value={item.approvalRequestId} label="approval ID" />
              </DetailRow>
              <DetailRow label="Candidate digest" help="The immutable candidate digest.">
                <CopyValue value={item.candidateDigest} label="candidate digest" />
              </DetailRow>
              {'publicKeySpkiDer' in item.proposal.candidate && (
                <DetailRow
                  label="Public key"
                  help="The proposed public key data. This contains no private key."
                >
                  <CopyValue value={item.proposal.candidate.publicKeySpkiDer} label="public key" />
                </DetailRow>
              )}
            </dl>
          </details>
          <ParticipantApprovalDecision
            family="workload"
            actor={actor}
            selected={item}
            refresh={async () => {
              const result = await query.refetch();
              return {
                data: result.data ? { approval: result.data } : undefined,
                isError: result.isError,
              };
            }}
          />
        </>
      )}
      <Box className="mt-6 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        Renewal policy approvals have a separate review flow.{' '}
        <Link
          className="text-[var(--ui-link)]"
          href="/workload-credentials/renewal-policies/reviews"
        >
          Find a renewal policy approval
        </Link>
        . Discovery certificate recovery is handled in the Platform recovery workspace.
      </Box>
    </Box>
  );
}
