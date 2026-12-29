'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { simulationActor } from '../lib/event-simulation';
import { readWalletBindingSnapshot, walletCandidate } from '../lib/wallet-binding-review';
import {
  readerAdmissionDecisionKey,
  readerAdmissionKey,
  readerAdmissionDraftKey,
  legacyReaderAdmissionPresent,
} from '../lib/reader-admission';
import { readerSetupPresent, legacyReaderSetupPresent } from '../lib/reader-setup';
import { contractOriginalPresent, legacyContractPresent } from '../lib/contract-custody';
import { deploymentOriginalPresent, legacyDeploymentPresent } from '../lib/deployment-custody';
import {
  legacyModuleTransactionPresent,
  moduleLifecycleDraftKey,
} from '../lib/module-lifecycle-custody';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
import { walletBindingApprovalAvailable } from '../lib/wallet-maker-custody';
import { actorKey, useSession } from './session';
import { GovernedDecisionView } from './governed-decision';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';

function otherOriginalPresent() {
  try {
    return (
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      localStorage.getItem('openpc:wallet-binding-draft:v1') !== null ||
      localStorage.getItem(moduleLifecycleDraftKey) !== null ||
      localStorage.getItem('openpc:provider-change-draft:v1') !== null ||
      providerQualificationDraftPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent() ||
      contractOriginalPresent() ||
      legacyContractPresent() ||
      deploymentOriginalPresent() ||
      legacyDeploymentPresent() ||
      legacyModuleTransactionPresent()
    );
  } catch {
    return true;
  }
}
export function WalletBindingReview({ id }: { id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['wallet-binding-review', ...actorKey(session.data), id],
    enabled: actor.success && session.data?.contextMode === 'PARTICIPANT',
    queryFn: ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      return readWalletBindingSnapshot(actor.data, id, signal);
    },
    refetchOnWindowFocus: false,
  });
  if (session.isLoading)
    return (
      <DetailsSkeleton
        labels={['Approval', 'Subject', 'Wallet address', 'Chain']}
        status="Loading review…"
      />
    );
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select the Participant before reviewing a wallet binding.</p>
      </Box>
    );
  const value = query.isError ? undefined : query.data,
    body = value ? walletCandidate.parse(value.candidate.candidate) : undefined;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/wallet-bindings/reviews">Wallet binding reviews</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Review wallet binding</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Verify the Identity candidate before recording an independent decision.
          </Text>
        </Box>
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Approval', 'Subject', 'Wallet address', 'Chain']}
          status="Loading review…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Review unavailable</h2>
          <p>The owner could not confirm this exact request in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : value && body ? (
        <>
          <Text className="mb-5 text-sm text-[var(--ui-muted)]">
            A wallet binding identifies a subject's public address. Approval alone does not grant
            runtime access.
          </Text>
          <h2 className="mb-3 text-base font-semibold">Request details</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Approval" help="The current state of the independent approval.">
              <StatusBadge label={value.approval.state} />
            </DetailRow>
            <DetailRow label="Candidate" help="The state recorded by the candidate owner.">
              <StatusBadge label={value.candidate.state} />
            </DetailRow>
            <DetailRow label="Requested by" help="The principal who prepared this request.">
              <CopyValue value={value.approval.makerSubjectRef} label="maker reference" />
            </DetailRow>
            <DetailRow label="Subject" help="The Identity principal to bind to this address.">
              <span className="inline-flex flex-wrap items-center gap-2 break-all font-mono text-xs">
                {body.subjectId}
                <CopyValue value={body.subjectId} label="subject ID" showValue={false} />
              </span>
            </DetailRow>
            <DetailRow
              label="Wallet address"
              help="The public address; private keys are never entered here."
            >
              <span className="inline-flex flex-wrap items-center gap-2 break-all font-mono text-xs">
                {body.walletAddress}
                <CopyValue value={body.walletAddress} label="wallet address" showValue={false} />
              </span>
            </DetailRow>
            <DetailRow label="Chain" help="The chain recorded by Identity.">
              {body.chainId}
            </DetailRow>
          </dl>
          <Text className="mt-4 text-sm text-[var(--ui-muted)]">
            The approval owner does not provide the request reason in this view.
          </Text>
          <details className="mt-6 text-sm text-[var(--ui-muted)]">
            <summary className="cursor-pointer">Technical details</summary>
            <dl className="mt-3">
              <DetailRow label="Wallet binding ID" help="The exact reserved owner identifier.">
                <CopyValue value={body.walletBindingId} label="wallet binding ID" />
              </DetailRow>
              <DetailRow label="Approval ID" help="The exact approval being reviewed.">
                <CopyValue value={id} label="approval ID" />
              </DetailRow>
              <DetailRow
                label="Candidate digest"
                help="The digest of the exact candidate reviewed."
              >
                <CopyValue value={value.candidate.candidateDigest} label="candidate digest" />
              </DetailRow>
            </dl>
          </details>
          <Box className="mt-8">
            {!walletBindingApprovalAvailable && (
              <Text role="status" className="mb-3 text-sm text-[var(--ui-warning)]">
                Wallet binding approval is temporarily unavailable because the request reason cannot
                be verified in the approval record. An existing decision can still be checked.
              </Text>
            )}
            <GovernedDecisionView
              actor={actor.data}
              value={value}
              refresh={() => query.refetch()}
              decisionKey={readerAdmissionDecisionKey}
              readSnapshot={readWalletBindingSnapshot}
              otherOriginalPresent={otherOriginalPresent}
              successText="The original approval decision was recorded. The maker must complete the binding; runtime access remains separate."
              conflictText="Another saved request needs attention in its original workspace."
              busyText="Another governed request is open in a new-UI tab."
              allowNewDecision={walletBindingApprovalAvailable}
            />
          </Box>
        </>
      ) : null}
    </Box>
  );
}
