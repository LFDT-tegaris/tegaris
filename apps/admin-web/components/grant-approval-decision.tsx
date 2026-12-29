'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performWebAuthnStepUp } from '../../../packages/ui-shell/src/bff-client';
import {
  governedMakerVerificationPresent,
  notifyGovernedVerificationChange,
  performGovernedMakerStepUp,
  sessionChangePending,
  withGovernedVerificationLease,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { useGrantWorkflowLease, usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import {
  otherPlatformBootstrapOriginalPresent,
  platformHandoffAssignmentKey,
} from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import {
  originalCustodyKey,
  readOriginalCustody,
  retainGrantOriginal,
  reconcileGrantOriginal,
  type GrantOriginalSelector,
} from '../lib/grant-original-custody';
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
    resourceId: z.uuid(),
    kind: z.enum(['assignment', 'delegation']),
    mutation: z.enum(['CREATE', 'REVOKE', 'NARROW_SCOPE']),
    expectedRevision: z.string(),
    expiresAt: z.string().datetime(),
  }),
});
type Approval = z.infer<typeof approval>;
export function GrantApprovalDecision({
  actor,
  selected,
  refresh,
  platformSession,
}: {
  actor: SimulationActor;
  selected: Approval;
  refresh(): Promise<{ data?: unknown; isError: boolean }>;
  platformSession?: readonly (string | null | undefined)[];
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useGrantWorkflowLease(),
    platformLease = usePlatformBootstrapMakerLease(!!platformSession),
    [revision, setRevision] = useState(0),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState('');
  const running = useRef(false),
    active = useRef(true),
    controller = useRef<AbortController | undefined>(undefined);
  const held = () => lease.isHeld() && platformLease.isHeld();
  async function current(signal: AbortSignal) {
    if (platformSession) {
      if (
        platformSession[0] !== actor.sessionId ||
        platformSession[2] !== actor.principalId ||
        platformSession[3] !== actor.participantId ||
        (platformSession[4] && platformSession[4] !== actor.privacyDomainId) ||
        platformSession[5] !== actor.contextEpoch
      )
        throw Error('Platform grant actor changed');
      await verifyPlatformSession(platformSession, signal);
    } else await verifySessionActor(actor, 'PARTICIPANT', signal);
  }
  function finishPlatformOriginal(original: GrantOriginalSelector) {
    if (!platformSession) return;
    const expected = JSON.stringify({ actor, original });
    if (localStorage.getItem(platformHandoffAssignmentKey) !== expected)
      throw Error('Platform original changed');
    localStorage.removeItem(platformHandoffAssignmentKey);
    if (localStorage.getItem(platformHandoffAssignmentKey) !== null)
      throw Error('Platform original could not be cleared');
    notifyGovernedVerificationChange();
  }
  function checkPlatformOriginal(original: GrantOriginalSelector) {
    if (
      platformSession &&
      localStorage.getItem(platformHandoffAssignmentKey) !== JSON.stringify({ actor, original })
    )
      throw Error('Platform original changed');
  }
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  let pending: GrantOriginalSelector | undefined,
    unreadable = false;
  try {
    pending = readOriginalCustody(actor);
  } catch {
    unreadable = true;
  }
  const allowed =
    selected.state === 'REQUESTED' &&
    selected.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` &&
    (selected.checkerSubjectRef === null ||
      selected.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}`) &&
    Date.parse(selected.proposal.expiresAt) > Date.now();
  async function checkOriginal() {
    if (running.current || !held() || pending?.phase !== 'APPROVE') return;
    running.current = true;
    setBusy(true);
    try {
      checkPlatformOriginal(pending);
      const result = await reconcileGrantOriginal(actor, held, platformSession);
      if (result.outcome === 'UNRESOLVED')
        setStatus('The original grant request is not yet confirmed. Check it again later.');
      else {
        finishPlatformOriginal(pending);
        setStatus(
          `The original grant request is recorded as ${result.outcome}. Commit and runtime adoption remain separate.`,
        );
        setRevision((v) => v + 1);
        await refresh();
      }
    } catch {
      setStatus(
        'The original grant request could not be verified. Its saved record remains unchanged.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function approve() {
    if (running.current || !allowed || !held() || pending || unreadable) return;
    running.current = true;
    setBusy(true);
    setStatus('Confirm the exact approval with your authenticator…');
    const abort = new AbortController();
    controller.current = abort;
    const original: GrantOriginalSelector = {
      principalId: actor.principalId,
      participantId: actor.participantId,
      privacyDomainId: actor.privacyDomainId,
      phase: 'APPROVE',
      kind: selected.proposal.kind,
      mutation: selected.proposal.mutation,
      grantId: selected.proposal.resourceId,
      candidateDigest: selected.candidateDigest,
      expectedRevision: selected.proposal.expectedRevision,
      approvalRequestId: selected.approvalRequestId.slice(-36),
    };
    let persisted = false;
    let dispatched = false;
    try {
      await current(abort.signal);
      if (!held()) throw Error('Review context changed');
      if (!platformSession && localStorage.getItem(platformHandoffAssignmentKey) !== null)
        throw Error('Platform assignment work is retained');
      if (
        platformSession &&
        (otherPlatformBootstrapOriginalPresent(platformHandoffAssignmentKey) ||
          platformEnvelopeWorkPresent() ||
          localStorage.getItem(platformHandoffAssignmentKey) !== null)
      )
        throw Error('Other Platform work is retained');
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
        selected.stepUp.resourceId !== original.approvalRequestId ||
        selected.stepUp.resourceDigest !== expectedDigest
      )
        throw Error('Decision binding changed');
      let verificationMarker: string | undefined;
      if (platformSession) {
        await withGovernedVerificationLease(async () => {
          if (governedMakerVerificationPresent() || sessionChangePending())
            throw Error('Original verification exists');
          await performWebAuthnStepUp(
            { ...selected.stepUp, stepUp: 'FRESH_WEBAUTHN_MAX_5M' },
            selected.stepUp,
            {
              signal: abort.signal,
              isCurrent: () => active.current && held(),
              ...(platformSession
                ? {
                    beforeVerification: async (challenge: string) => {
                      if (
                        governedMakerVerificationPresent() ||
                        sessionChangePending() ||
                        !active.current ||
                        !held()
                      )
                        throw Error('Original verification exists');
                      const digest = await crypto.subtle.digest(
                        'SHA-256',
                        new TextEncoder().encode(challenge),
                      );
                      verificationMarker = JSON.stringify({
                        actor,
                        binding: selected.stepUp,
                        challengeDigest: `sha256:${Array.from(new Uint8Array(digest))
                          .map((byte) => byte.toString(16).padStart(2, '0'))
                          .join('')}`,
                      });
                      if (
                        governedMakerVerificationPresent() ||
                        sessionChangePending() ||
                        !active.current ||
                        !held()
                      )
                        throw Error('Platform original exists');
                      localStorage.setItem(platformHandoffAssignmentKey, verificationMarker);
                      if (localStorage.getItem(platformHandoffAssignmentKey) !== verificationMarker)
                        throw Error('Platform verification not retained');
                      notifyGovernedVerificationChange();
                      persisted = true;
                    },
                  }
                : {}),
            },
          );
          await current(abort.signal);
          if (
            !verificationMarker ||
            localStorage.getItem(platformHandoffAssignmentKey) !== verificationMarker
          )
            throw Error('Platform verification changed');
          localStorage.removeItem(platformHandoffAssignmentKey);
          if (localStorage.getItem(platformHandoffAssignmentKey) !== null)
            throw Error('Platform verification could not be cleared');
          notifyGovernedVerificationChange();
          persisted = false;
        });
      } else {
        await performGovernedMakerStepUp({
          actor,
          originalRef: original.approvalRequestId!,
          candidateDigest: original.candidateDigest,
          step: selected.stepUp,
          signal: abort.signal,
          isCurrent: () =>
            active.current &&
            held() &&
            !abort.signal.aborted &&
            !readOriginalCustody(actor) &&
            localStorage.getItem(platformHandoffAssignmentKey) === null,
          verifyCurrent: () => current(abort.signal),
        });
        await current(abort.signal);
      }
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
        value.proposal.kind !== selected.proposal.kind ||
        value.proposal.mutation !== selected.proposal.mutation ||
        value.proposal.resourceId !== selected.proposal.resourceId ||
        value.proposal.expectedRevision !== selected.proposal.expectedRevision ||
        value.proposal.expiresAt !== selected.proposal.expiresAt ||
        !active.current ||
        !held() ||
        (!platformSession && localStorage.getItem(platformHandoffAssignmentKey) !== null) ||
        (platformSession &&
          (otherPlatformBootstrapOriginalPresent(platformHandoffAssignmentKey) ||
            platformEnvelopeWorkPresent() ||
            localStorage.getItem(platformHandoffAssignmentKey) !== null)) ||
        localStorage.getItem(originalCustodyKey(actor)) !== null
      )
        throw Error('Approval changed');
      if (platformSession) {
        const marker = JSON.stringify({ actor, original });
        localStorage.setItem(platformHandoffAssignmentKey, marker);
        if (localStorage.getItem(platformHandoffAssignmentKey) !== marker)
          throw Error('Could not retain Platform original');
        notifyGovernedVerificationChange();
        persisted = true;
      }
      if (!retainGrantOriginal(actor, original)) throw Error('Could not save original');
      persisted = true;
      setRevision((v) => v + 1);
      dispatched = true;
      const response = await fetch(
        `/api/v1/ui/grant-workbench${platformSession ? '?mode=platform-handoff' : ''}`,
        {
          method: 'POST',
          cache: 'no-store',
          credentials: 'same-origin',
          signal: abort.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            command: 'APPROVE',
            approvalRequestId: original.approvalRequestId,
            candidateDigest: original.candidateDigest,
          }),
        },
      );
      if (!response.ok) throw Error('Decision result unknown');
      checkPlatformOriginal(original);
      const result = await reconcileGrantOriginal(actor, held, platformSession);
      if (result.outcome === 'UNRESOLVED') throw Error('Original not confirmed');
      finishPlatformOriginal(original);
      setRevision((v) => v + 1);
      setStatus(
        `The original grant request is recorded as ${result.outcome}. Commit and runtime adoption remain separate.`,
      );
      await refresh();
    } catch {
      if (active.current)
        setStatus(
          dispatched && persisted
            ? 'The original decision is not yet confirmed. Check its owner record before trying again.'
            : 'The approval or verification could not be confirmed. No decision was sent.',
        );
    } finally {
      running.current = false;
      controller.current = undefined;
      if (active.current) setBusy(false);
    }
  }
  if (lease.state === 'checking' || platformLease.state === 'checking')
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
        Approval records the checker decision. The maker must separately commit the assignment or
        delegation.
      </Text>
      {lease.state !== 'held' || platformLease.state !== 'held' ? (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          Close another new-UI grant workflow tab before reviewing. Older Workbench tabs do not
          share this coordination.
        </Text>
      ) : pending || unreadable ? (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          A saved grant request needs confirmation. It has not been resubmitted.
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
        {lease.state !== 'held' || platformLease.state !== 'held' ? (
          <Button
            className="secondary"
            onClick={() => {
              lease.retry();
              platformLease.retry();
            }}
          >
            Check again
          </Button>
        ) : pending?.phase === 'APPROVE' ? (
          <Button className="secondary" disabled={busy} onClick={() => void checkOriginal()}>
            Check original grant request
          </Button>
        ) : !unreadable && allowed ? (
          <Button
            className="primary"
            disabled={busy || verificationBlocked}
            onClick={() => void approve()}
          >
            Approve grant change
          </Button>
        ) : null}
      </Flex>
    </Box>
  );
}
