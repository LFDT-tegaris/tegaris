'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { useParticipantApprovalLease } from '../lib/use-workflow-lease';
import {
  approvalStateConflict,
  approvalStorageKey,
  type ApprovalFamily,
  readBoundPolicyState,
  writeBoundPolicyState,
} from '../lib/participant-decision-storage';
import {
  hasRecoverableParticipantApproval,
  readOriginalParticipantApproval,
  reconcileParticipantApproval,
  validParticipantApprovalAttempt,
  type ParticipantApprovalAttempt,
} from '../lib/participant-decision-custody';
import type { SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
const binding = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  resourceId: z.string(),
  resourceDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
});
const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string(),
  revision: z.string(),
  state: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  stepUp: binding,
  proposal: z.object({
    candidateDigest: z.string(),
    expiresAt: z.string().datetime(),
  }),
});
type Approval = z.infer<typeof approval>;
export function ParticipantApprovalDecision({
  actor,
  selected,
  refresh,
  family,
}: {
  actor: SimulationActor;
  family: ApprovalFamily;
  selected: Approval;
  refresh(): Promise<{ data?: unknown; isError: boolean }>;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useParticipantApprovalLease(family),
    storageKey = approvalStorageKey(family),
    [revision, setRevision] = useState(0),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState('');
  const running = useRef(false),
    active = useRef(true),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  const conflict = approvalStateConflict(actor, validParticipantApprovalAttempt, storageKey),
    pending = readBoundPolicyState(storageKey, actor, validParticipantApprovalAttempt),
    recoverable = hasRecoverableParticipantApproval(actor, family);
  const allowed =
    selected.state === 'REQUESTED' &&
    selected.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` &&
    (selected.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}` ||
      ((family === 'group' || family === 'principal') && selected.checkerSubjectRef === null)) &&
    Date.parse(selected.proposal.expiresAt) > Date.now();
  async function checkOriginal() {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      const result = await reconcileParticipantApproval(actor, lease.isHeld, family);
      if (result.kind === 'UNKNOWN')
        setStatus('The original decision is not yet confirmed. Check it again later.');
      else if (result.kind === 'OTHER_CHECKER')
        setStatus('Another checker is recorded. The original saved request remains unchanged.');
      else {
        setStatus(
          `The original approval is recorded as ${result.state}. The maker's commit and runtime adoption remain separate.`,
        );
        setRevision((v) => v + 1);
        await refresh();
      }
    } catch {
      setStatus('The original decision could not be verified. Its saved record remains unchanged.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function approve() {
    if (running.current || !allowed || !lease.isHeld() || conflict || pending) return;
    running.current = true;
    setBusy(true);
    setStatus('Confirm the exact approval with your authenticator…');
    const abort = new AbortController();
    controller.current = abort;
    const original: ParticipantApprovalAttempt = {
      approvalId: selected.approvalRequestId.slice(-36),
      candidateDigest: selected.candidateDigest,
      revision: selected.revision,
    };
    let persisted = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', abort.signal);
      if (!lease.isHeld()) throw Error('Review context changed');
      const expectedDigest = `sha256:${Array.from(
        new Uint8Array(
          await crypto.subtle.digest(
            'SHA-256',
            new TextEncoder().encode(
              canonicalJson({
                actionIntentId: onboardingActions.approveRequest,
                approvalRequestId: selected.approvalRequestId,
                candidateDigest: selected.candidateDigest,
                expectedRevision: selected.revision,
                decision: 'APPROVE',
              }),
            ),
          ),
        ),
      )
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join('')}`;
      if (
        selected.stepUp.actionIntentId !== onboardingActions.approveRequest ||
        selected.stepUp.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        selected.stepUp.resourceId !== original.approvalId ||
        selected.stepUp.resourceDigest !== expectedDigest
      )
        throw Error('Decision binding changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: original.approvalId,
        candidateDigest: original.candidateDigest,
        step: selected.stepUp,
        signal: abort.signal,
        isCurrent: () => active.current && lease.isHeld() && !abort.signal.aborted,
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', abort.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', abort.signal);
      const fresh = await refresh();
      const value = z.object({ approval }).parse(fresh.isError ? undefined : fresh.data).approval;
      if (
        value.approvalRequestId !== selected.approvalRequestId ||
        value.candidateDigest !== selected.candidateDigest ||
        value.proposal.candidateDigest !== selected.candidateDigest ||
        value.revision !== selected.revision ||
        value.state !== 'REQUESTED' ||
        value.makerSubjectRef === `urn:openpc:resource:${actor.principalId}` ||
        (value.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` &&
          ((family !== 'group' && family !== 'principal') || value.checkerSubjectRef !== null)) ||
        Date.parse(value.proposal.expiresAt) <= Date.now() ||
        JSON.stringify(value.stepUp) !== JSON.stringify(selected.stepUp) ||
        !active.current ||
        !lease.isHeld() ||
        approvalStateConflict(actor, validParticipantApprovalAttempt, storageKey) ||
        readBoundPolicyState(storageKey, actor, validParticipantApprovalAttempt)
      )
        throw Error('Approval changed');
      const originalState = await readOriginalParticipantApproval(actor, original, family);
      if (
        originalState.kind !== 'UNKNOWN' ||
        originalState.revision !== original.revision ||
        !lease.isHeld()
      )
        throw Error('Original changed');
      if (!writeBoundPolicyState(storageKey, actor, original, validParticipantApprovalAttempt))
        throw Error('Could not save original');
      persisted = true;
      setRevision((v) => v + 1);
      const response = await fetch(`/api/v1/ui/${family}-workbench`, {
        method: 'POST',
        cache: 'no-store',
        credentials: 'same-origin',
        signal: abort.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'APPROVE',
          approvalRequestId: original.approvalId,
          candidateDigest: original.candidateDigest,
          ...(family === 'principal' ? {} : { expectedRevision: original.revision }),
        }),
      });
      if (!response.ok) throw Error('Decision result unknown');
      const result = await reconcileParticipantApproval(actor, lease.isHeld, family);
      if (result.kind !== 'TERMINAL') throw Error('Decision not confirmed');
      setRevision((v) => v + 1);
      setStatus(
        `The original approval is recorded as ${result.state}. The maker's commit and runtime adoption remain separate.`,
      );
      await refresh();
    } catch {
      if (active.current)
        setStatus(
          persisted
            ? 'The original decision is not yet confirmed. Check its owner record before trying again.'
            : 'The approval or verification could not be confirmed. No decision was sent.',
        );
    } finally {
      running.current = false;
      controller.current = undefined;
      if (active.current) setBusy(false);
    }
  }
  if (lease.state === 'checking')
    return (
      <Box aria-busy="true" className="mt-5 h-20 animate-pulse rounded bg-[var(--ui-subtle)]" />
    );
  return (
    <Box
      key={revision}
      className="mt-6 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5"
    >
      <h2 className="text-base font-semibold">Independent decision</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Approval records the checker decision. The maker must separately commit the {family} change.
      </Text>
      {lease.state !== 'held' ? (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          {lease.state === 'unavailable'
            ? 'This browser cannot safely coordinate approval. Use a supported browser and check the original request.'
            : `Close another new-UI ${family} approval tab before reviewing. Older Workbench tabs do not share this coordination.`}
        </Text>
      ) : conflict || pending ? (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          A saved decision needs confirmation. It has not been resubmitted.
        </Text>
      ) : selected.state !== 'REQUESTED' && !status ? (
        <Text className="mt-3 text-sm text-[var(--ui-muted)]">
          The approval is recorded as {selected.state}.
        </Text>
      ) : !allowed && selected.state === 'REQUESTED' ? (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          This approval is not available for an independent decision in the current context.
        </Text>
      ) : null}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {status ? (
        <Text role="status" className="mt-3 text-sm">
          {status}
        </Text>
      ) : null}
      <Flex className="mt-4 justify-end gap-2">
        {lease.state !== 'held' ? (
          <Button className="secondary" onClick={lease.retry}>
            Check again
          </Button>
        ) : recoverable ? (
          <Button className="secondary" disabled={busy} onClick={() => void checkOriginal()}>
            Check original approval
          </Button>
        ) : !conflict && !pending && allowed ? (
          <Button
            className="primary"
            disabled={busy || verificationBlocked}
            onClick={() => void approve()}
          >
            Approve {family} change
          </Button>
        ) : null}
      </Flex>
    </Box>
  );
}
