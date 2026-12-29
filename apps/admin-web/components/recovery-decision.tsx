'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { recoveryApproval, recoveryApprovalPage, recoveryHash } from '../lib/recovery-approval';
import { sameSimulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useRecoveryDecisionLease } from '../lib/use-workflow-lease';
import {
  archiveRecoveryDecision,
  readRecoveryDecision,
  saveRecoveryDecision,
} from '../lib/recovery-decision-custody';
type Approval = z.infer<typeof recoveryApproval>;
export function RecoveryDecision({
  actor,
  item,
  onUpdated,
}: {
  actor: SimulationActor;
  item: Approval;
  onUpdated: () => void;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useRecoveryDecisionLease(),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [, setRevision] = useState(0);
  const active = useRef(true),
    running = useRef(false),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  const saved = lease.state === 'held' ? readRecoveryDecision(actor) : { state: 'empty' as const };
  async function exact(id: string, digest: string, signal: AbortSignal) {
    const params = new URLSearchParams({ lane: 'checker', approvalRequestId: id }),
      response = await fetch(`/api/v1/ui/recovery-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
    if (!response.ok) throw Error('Owner unavailable');
    const value = recoveryApprovalPage.parse(await response.json()),
      a = value.approvals[0];
    if (
      !sameSimulationActor(actor, value.actor) ||
      value.approvalListAccess !== 'NOT_REQUESTED' ||
      value.approvals.length !== 1 ||
      !a ||
      a.approvalRequestId !== `urn:openpc:resource:${id}` ||
      a.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      a.makerSubjectRef === a.checkerSubjectRef ||
      a.candidateDigest !== digest ||
      (await recoveryHash(a.proposal.candidate)) !== digest
    )
      throw Error('Approval changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return a;
  }
  async function check() {
    if (saved.state !== 'saved' || !lease.isHeld() || running.current) return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      const current = await exact(saved.value.approvalId, saved.value.candidateDigest, run.signal);
      if (BigInt(current.revision) < BigInt(saved.value.revision)) throw Error('Revision changed');
      if (['APPROVED', 'REJECTED', 'CANCELLED', 'EXPIRED'].includes(current.state)) {
        if (!lease.isHeld()) throw Error('Lease lost');
        archiveRecoveryDecision(saved.value.approvalId, saved.raw);
        setRevision((v) => v + 1);
        setStatus(
          `The owner records the original decision as ${current.state}. Its original is retained in history.`,
        );
        onUpdated();
      } else
        setStatus(
          'The original decision remains unresolved. Check the owner again before another decision.',
        );
    } catch {
      if (active.current)
        setStatus('The original decision could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function approve() {
    if (saved.state !== 'empty' || !lease.isHeld() || running.current) return;
    const id = item.approvalRequestId.slice(-36);
    if (!z.uuid().safeParse(id).success) return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      const current = await exact(id, item.candidateDigest, run.signal);
      if (
        current.state !== 'REQUESTED' ||
        current.revision !== item.revision ||
        Date.parse(current.proposal.expiresAt) <= Date.now()
      )
        throw Error('Request unavailable');
      const digest = await recoveryHash({
        actionIntentId: onboardingActions.approveRequest,
        approvalRequestId: current.approvalRequestId,
        candidateDigest: current.candidateDigest,
        expectedRevision: current.revision,
        decision: 'APPROVE',
      });
      if (
        current.stepUp.actionIntentId !== onboardingActions.approveRequest ||
        current.stepUp.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        current.stepUp.resourceId !== id ||
        current.stepUp.resourceDigest !== digest
      )
        throw Error('Verification changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: id,
        candidateDigest: current.candidateDigest,
        step: current.stepUp,
        signal: run.signal,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          !run.signal.aborted &&
          readRecoveryDecision(actor).state === 'empty',
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', run.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const fresh = await exact(id, item.candidateDigest, run.signal);
      if (
        fresh.state !== 'REQUESTED' ||
        fresh.revision !== current.revision ||
        Date.parse(fresh.proposal.expiresAt) <= Date.now() ||
        fresh.stepUp.resourceDigest !== current.stepUp.resourceDigest ||
        !lease.isHeld()
      )
        throw Error('Approval changed');
      saveRecoveryDecision(actor, {
        actor,
        approvalId: id,
        candidateDigest: fresh.candidateDigest,
        revision: fresh.revision,
      });
      dispatched = true;
      const response = await fetch('/api/v1/ui/recovery-workbench', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'APPROVE',
          approvalRequestId: id,
          candidateDigest: fresh.candidateDigest,
          expectedRevision: fresh.revision,
        }),
        signal: run.signal,
      });
      if (!response.ok) throw Error('Decision unavailable');
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus('Decision sent. Check the original owner record to confirm its outcome.');
      }
    } catch {
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The original decision may have continued. Check the same owner record before another action.'
            : 'The review or identity verification could not be confirmed. No decision was sent.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  if (lease.state !== 'held')
    return (
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        Close another recovery decision tab before continuing.
      </Text>
    );
  if (saved.state === 'conflict')
    return (
      <Box className="state mt-5">
        <h2>Saved recovery decision needs attention</h2>
        <p>
          Existing work belongs to another workspace or cannot be read. It has not been changed.
        </p>
      </Box>
    );
  return (
    <Box className="mt-5">
      {saved.state === 'saved' ? (
        <>
          <Text className="text-sm text-[var(--ui-muted)]">
            A recovery decision is saved for this workspace. Confirm the exact original before
            another decision.
          </Text>
          <Flex className="mt-4 justify-end">
            <Button
              className="secondary cursor-pointer"
              disabled={busy}
              onClick={() => void check()}
            >
              Check original decision
            </Button>
          </Flex>
        </>
      ) : item.state === 'REQUESTED' &&
        item.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
        item.makerSubjectRef !== item.checkerSubjectRef ? (
        <Flex className="justify-end">
          <Button
            className="primary cursor-pointer"
            disabled={busy || verificationBlocked}
            onClick={() => void approve()}
          >
            Verify and approve
          </Button>
        </Flex>
      ) : null}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {status && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </Box>
  );
}
