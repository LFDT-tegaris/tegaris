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
import { useRoleApprovalLease } from '../lib/use-workflow-lease';
import {
  roleApprovalStateConflict,
  roleApprovalStorageKey,
  readBoundPolicyState,
  writeBoundPolicyState,
} from '../lib/role-decision-storage';
import {
  hasRecoverableRoleApproval,
  readOriginalRoleApproval,
  reconcileRoleApproval,
  validRoleApprovalAttempt,
  type RoleApprovalAttempt,
} from '../lib/role-decision-custody';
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
export function RoleApprovalDecision({
  actor,
  selected,
  refresh,
}: {
  actor: SimulationActor;
  selected: Approval;
  refresh(): Promise<{ data?: unknown; isError: boolean }>;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useRoleApprovalLease(),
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
  const conflict = roleApprovalStateConflict(actor, validRoleApprovalAttempt),
    pending = readBoundPolicyState(roleApprovalStorageKey, actor, validRoleApprovalAttempt),
    recoverable = hasRecoverableRoleApproval(actor);
  const allowed =
    selected.state === 'REQUESTED' &&
    selected.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` &&
    (selected.checkerSubjectRef === null ||
      selected.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}`) &&
    Date.parse(selected.proposal.expiresAt) > Date.now();
  async function checkOriginal() {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      const result = await reconcileRoleApproval(actor, lease.isHeld);
      if (result.kind === 'UNKNOWN')
        setStatus('The original decision is not yet confirmed. Check it again later.');
      else if (result.kind === 'OTHER_CHECKER')
        setStatus('Another checker is recorded. The original saved request remains unchanged.');
      else {
        setStatus(
          `The original approval is recorded as ${result.state}. Role commit and runtime adoption remain separate.`,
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
    const original: RoleApprovalAttempt = {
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
        (value.checkerSubjectRef !== null &&
          value.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}`) ||
        Date.parse(value.proposal.expiresAt) <= Date.now() ||
        JSON.stringify(value.stepUp) !== JSON.stringify(selected.stepUp) ||
        !active.current ||
        !lease.isHeld() ||
        roleApprovalStateConflict(actor, validRoleApprovalAttempt) ||
        readBoundPolicyState(roleApprovalStorageKey, actor, validRoleApprovalAttempt)
      )
        throw Error('Approval changed');
      const originalState = await readOriginalRoleApproval(actor, original);
      if (
        originalState.kind !== 'UNKNOWN' ||
        originalState.revision !== original.revision ||
        !lease.isHeld()
      )
        throw Error('Original changed');
      if (!writeBoundPolicyState(roleApprovalStorageKey, actor, original, validRoleApprovalAttempt))
        throw Error('Could not save original');
      persisted = true;
      setRevision((v) => v + 1);
      const response = await fetch('/api/v1/ui/role-workbench', {
        method: 'POST',
        cache: 'no-store',
        credentials: 'same-origin',
        signal: abort.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'APPROVE',
          approvalRequestId: original.approvalId,
          candidateDigest: original.candidateDigest,
        }),
      });
      if (!response.ok) throw Error('Decision result unknown');
      const result = await reconcileRoleApproval(actor, lease.isHeld);
      if (result.kind !== 'TERMINAL') throw Error('Decision not confirmed');
      setRevision((v) => v + 1);
      setStatus(
        `The original approval is recorded as ${result.state}. Role commit and runtime adoption remain separate.`,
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
        Approval records the checker decision. The maker must separately commit the role change.
      </Text>
      {lease.state !== 'held' ? (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          Close another new-UI role approval tab before reviewing. Older Workbench tabs do not share
          this coordination.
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
            Approve role change
          </Button>
        ) : null}
      </Flex>
    </Box>
  );
}
