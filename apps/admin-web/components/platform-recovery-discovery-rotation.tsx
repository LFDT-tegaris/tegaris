'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { discoveryCertificateRecoveryReceiptView } from '../lib/platform-recovery-views';
import { workloadCertificate, workloadState } from '../lib/workbench-shared/lib/workload-workflow';
import { digestJson } from '../lib/deployment-transaction';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { PlatformRecoveryDiscoveryGovernance } from './platform-recovery-discovery-governance';
const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  contextEpoch: z.string(),
});
type Actor = z.infer<typeof actorSchema>;
type Receipt = z.infer<typeof discoveryCertificateRecoveryReceiptView>;
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextEpoch === b.contextEpoch
  );
}
export function PlatformRecoveryDiscoveryRotation({
  actor,
  enrollmentId,
  privacyDomainId,
  initial,
  lease,
  allowed,
  onBusyChange,
  onCase,
}: {
  actor: Actor;
  enrollmentId: string;
  privacyDomainId: string;
  initial: Receipt;
  lease: { state: string; isHeld: () => boolean };
  allowed: boolean;
  onBusyChange: (busy: boolean) => void;
  onCase: (value: Receipt) => void;
}) {
  const binding = initial.intent.certificateRecovery,
    admins = initial.intent.administrators,
    maker = actor.principalId === admins[0].principalId,
    checker = actor.principalId === admins[1].principalId,
    authorized = maker || checker,
    live =
      initial.state === 'ACTIVE' &&
      initial.authority === 'DISCOVERY_CERTIFICATE_REPLACEMENT_ONLY' &&
      Date.parse(initial.intent.validUntil) > Date.now();
  const query = useQuery({
    queryKey: [
      'discovery-certificate-recovery',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.contextEpoch,
      enrollmentId,
      privacyDomainId,
      initial.recoveryId,
      initial.intentDigest,
    ],
    enabled: authorized && (live || initial.state === 'COMPLETED'),
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        lane: maker ? 'maker' : 'checker',
        recoveryEnrollmentId: enrollmentId,
        recoveryId: initial.recoveryId,
        privacyDomainId,
      });
      const response = await fetch(`/api/v1/ui/workload-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const body: unknown = response.ok ? await response.json() : undefined;
      const completed = z
        .object({
          truthState: z.literal('SUCCESS'),
          operationId: z.uuidv7(),
          readback: workloadCertificate,
        })
        .safeParse(body);
      let result:
        | { completed: z.infer<typeof workloadCertificate>; operationId: string }
        | { state: z.infer<typeof workloadState> };
      if (completed.success) {
        if (
          completed.data.readback.credentialId !== binding.successorCredentialId ||
          completed.data.readback.replacedCredentialId !== binding.predecessorCredentialId ||
          completed.data.readback.participantId !== actor.participantId
        )
          throw Error('Certificate changed');
        result = { completed: completed.data.readback, operationId: completed.data.operationId };
      } else {
        const state = workloadState.parse(body),
          candidate = {
            replacedCredentialId: binding.predecessorCredentialId,
            credentialId: binding.successorCredentialId,
            publicKeySpkiDer: binding.successorPublicKeySpkiDer,
          },
          expected = await digestJson(candidate);
        const candidateDigests = await Promise.all(
          state.approvals.map((item) => digestJson(item.proposal.candidate)),
        );
        if (candidateDigests.some((value) => value !== expected)) throw Error('Candidate changed');
        if (
          state.actor.sessionId !== actor.sessionId ||
          state.actor.principalId !== actor.principalId ||
          state.actor.participantId !== actor.participantId ||
          state.actor.contextEpoch !== actor.contextEpoch ||
          state.actor.privacyDomainId !== privacyDomainId ||
          state.approvals.length > 1 ||
          state.approvals.some(
            (item) =>
              item.candidateDigest !== expected ||
              item.proposal.candidateDigest !== expected ||
              item.proposal.catalogOperationId !== 'ID-OP-WORKLOAD-ROTATE' ||
              item.proposal.resourceId !== binding.predecessorCredentialId ||
              item.proposal.expectedRevision !== binding.predecessorRevision ||
              item.makerSubjectRef !== `urn:openpc:resource:${admins[0].principalId}` ||
              item.checkerSubjectRef !== `urn:openpc:resource:${admins[1].principalId}`,
          )
        )
          throw Error('Rotation changed');
        result = { state };
      }
      const session = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
      const latest = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
        .and(actorSchema)
        .parse(session.ok ? await session.json() : undefined);
      if (!same(actor, latest)) throw Error('Context changed');
      return result;
    },
  });
  const result = query.isError ? undefined : query.data;
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <h2 className="text-base font-semibold">Enrolled certificate rotation</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        The case fixes the predecessor, successor and independent administrators. A recorded
        certificate does not establish consumer adoption.
      </Text>
      <dl className="mt-3 max-w-[1000px]">
        <DetailRow label="Target" help="The enrolled target.">
          <CopyValue value={binding.targetId} label="target ID" />
        </DetailRow>
        <DetailRow label="Predecessor" help="The credential being replaced.">
          <CopyValue value={binding.predecessorCredentialId} label="predecessor credential ID" />
        </DetailRow>
        <DetailRow label="Successor" help="The credential fixed by the enrollment.">
          <CopyValue value={binding.successorCredentialId} label="successor credential ID" />
        </DetailRow>
        <DetailRow label="Maker" help="The enrolled administrator who prepares the rotation.">
          <CopyValue value={admins[0].principalId} label="maker ID" />
        </DetailRow>
        <DetailRow label="Checker" help="The independent administrator who approves the rotation.">
          <CopyValue value={admins[1].principalId} label="checker ID" />
        </DetailRow>
      </dl>
      {!authorized ? (
        <Text className="mt-4 text-sm text-[var(--ui-muted)]">
          The enrolled administrators perform the certificate rotation after the recovery lease is
          active.
        </Text>
      ) : !live && initial.state !== 'COMPLETED' ? (
        <Text className="mt-4 text-sm text-[var(--ui-muted)]">
          A current certificate-recovery lease is required before reading or changing the rotation.
        </Text>
      ) : query.isLoading ? (
        <DetailsSkeleton labels={['Approval', 'Certificate']} status="Loading enrolled rotation…" />
      ) : query.isError ? (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
          The exact enrolled rotation could not be read.
        </Text>
      ) : result && 'completed' in result ? (
        <Text className="mt-4 text-sm">
          Owner operation: <CopyValue value={result.operationId} label="operation ID" /> ·
          Certificate <StatusBadge label={result.completed.state} />
        </Text>
      ) : result && 'state' in result ? (
        <Text className="mt-4 text-sm">
          {result.state.approvals.length ? (
            <>
              Approval: <StatusBadge label={result.state.approvals[0].state} />
            </>
          ) : result.state.preapprovalState === 'PRESENT' ? (
            'An original proposal exists; its approval is not yet available.'
          ) : (
            'No certificate proposal is recorded.'
          )}
        </Text>
      ) : null}
      {authorized && live && result && (
        <PlatformRecoveryDiscoveryGovernance
          actor={actor}
          enrollmentId={enrollmentId}
          privacyDomainId={privacyDomainId}
          initial={initial}
          lease={lease}
          allowed={allowed}
          onBusyChange={onBusyChange}
          rotationState={'state' in result ? result.state : undefined}
          onCase={onCase}
          read={async () => {
            const next = await query.refetch();
            if (next.isError || !next.data) throw Error('Rotation unavailable');
            return next.data;
          }}
        />
      )}
      {authorized && (live || initial.state === 'COMPLETED') && (
        <Flex className="mt-4 justify-end">
          <Button
            className="secondary cursor-pointer"
            disabled={query.isFetching}
            onClick={() => void query.refetch()}
          >
            Refresh original rotation
          </Button>
        </Flex>
      )}
    </Box>
  );
}
