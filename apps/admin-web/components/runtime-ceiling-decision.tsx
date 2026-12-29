'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { actorKey, useSession } from './session';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { usePlatformCustodyBlocked } from '../lib/use-platform-custody-block';
import {
  otherPlatformBootstrapOriginalPresent,
  notifyPlatformCustodyChange,
  runtimeCeilingDecisionKey as key,
} from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { digestJson } from '../lib/deployment-transaction';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { validateCeilingSnapshot, type CeilingSnapshot } from '../lib/runtime-ceiling-review';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';

const endpoint = '/api/v1/ui/runtime-ceiling-workbench';
const originalSchema = z.object({
  actor: simulationActor,
  approvalId: z.uuid(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  revision: z.string().regex(/^(0|[1-9][0-9]*)$/u),
});
export function RuntimeCeilingDecision({
  actor,
  participantId,
  isHeld,
}: {
  actor: SimulationActor;
  participantId: string;
  isHeld: () => boolean;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const custodyBlocked = usePlatformCustodyBlocked(key);
  const session = useSession();
  const [originalRaw, setOriginalRaw] = useState<string | null | undefined>(undefined);
  const [storageUnavailable, setStorageUnavailable] = useState(false);
  useEffect(() => {
    try {
      setOriginalRaw(localStorage.getItem(key));
      setStorageUnavailable(false);
    } catch {
      setOriginalRaw(undefined);
      setStorageUnavailable(true);
    }
  }, [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  const original = (() => {
    try {
      return originalRaw ? originalSchema.safeParse(JSON.parse(originalRaw)) : undefined;
    } catch {
      return undefined;
    }
  })();
  const ownOriginal = !!original?.success && sameSimulationActor(original.data.actor, actor);
  async function verifyCurrent() {
    const expected = actorKey(session.data);
    if (
      expected[0] !== actor.sessionId ||
      expected[1] !== 'PLATFORM' ||
      expected[2] !== actor.principalId ||
      expected[3] !== actor.participantId ||
      (expected[4] && expected[4] !== actor.privacyDomainId) ||
      expected[5] !== actor.contextEpoch
    )
      throw Error('Platform context changed');
    await verifyPlatformSession(expected, AbortSignal.timeout(15000));
  }
  async function checkOriginal() {
    if (
      busy ||
      !isHeld() ||
      !ownOriginal ||
      !original?.success ||
      !originalRaw ||
      governedMakerVerificationPresent()
    )
      return;
    setBusy(true);
    setMessage('');
    try {
      await verifyCurrent();
      const response = await fetch(
        `${endpoint}?${new URLSearchParams({ approvalId: original.data.approvalId })}`,
        { cache: 'no-store' },
      );
      const value = await validateCeilingSnapshot(
        response.ok ? await response.json() : undefined,
        actor,
        original.data.approvalId,
      );
      await verifyCurrent();
      if (
        !isHeld() ||
        localStorage.getItem(key) !== originalRaw ||
        value.candidate.candidate.targetParticipantId !== participantId ||
        value.candidate.candidateDigest !== original.data.candidateDigest ||
        value.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        value.approval.makerSubjectRef === value.approval.checkerSubjectRef
      )
        throw Error('Original changed');
      if (
        value.approval.state !== 'APPROVED' ||
        BigInt(value.approval.revision) <= BigInt(original.data.revision)
      ) {
        setMessage(
          'The original decision is not yet confirmed. Its saved record remains unchanged.',
        );
        return;
      }
      const history = `openpc:runtime-ceiling-decision-history:v1:${original.data.approvalId}:${original.data.revision}`;
      const existing = localStorage.getItem(history);
      if (existing !== null && existing !== originalRaw) throw Error('History conflict');
      localStorage.setItem(history, originalRaw);
      if (
        localStorage.getItem(history) !== originalRaw ||
        localStorage.getItem(key) !== originalRaw
      )
        throw Error('History unavailable');
      localStorage.removeItem(key);
      notifyPlatformCustodyChange();
      if (localStorage.getItem(key) !== null) throw Error('Original retained');
      setOriginalRaw(null);
      setReview(value);
      setMessage(
        'The original approval was recorded. Maker execution and runtime adoption are separate.',
      );
    } catch {
      setMessage(
        'The original decision could not be confirmed. Its saved record remains unchanged.',
      );
    } finally {
      setBusy(false);
    }
  }
  const [id, setId] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [review, setReview] = useState<CeilingSnapshot>();
  async function loadReview() {
    if (busy || !isHeld()) return;
    setBusy(true);
    setMessage('');
    setReview(undefined);
    try {
      const approvalId = z.uuidv7().parse(id.trim());
      const response = await fetch(`${endpoint}?${new URLSearchParams({ approvalId })}`, {
        cache: 'no-store',
      });
      const value = await validateCeilingSnapshot(
        response.ok ? await response.json() : undefined,
        actor,
        approvalId,
      );
      if (
        value.candidate.candidate.targetParticipantId !== participantId ||
        value.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        value.approval.makerSubjectRef === value.approval.checkerSubjectRef
      )
        throw Error('Approval outside checker context');
      setReview(value);
    } catch {
      setMessage('The exact approval could not be loaded for this checker.');
    } finally {
      setBusy(false);
    }
  }
  async function approve() {
    if (busy || !isHeld() || !review || originalRaw !== null || governedMakerVerificationPresent())
      return;
    if (otherPlatformBootstrapOriginalPresent(key) || platformEnvelopeWorkPresent()) {
      setMessage('Another Platform request remains saved. Reconcile it before approving.');
      return;
    }
    let savedMarker: string | undefined;
    let dispatched = false;
    setBusy(true);
    setMessage('');
    try {
      const approvalId = z.uuidv7().parse(id.trim());
      if (localStorage.getItem(key) !== null) throw Error('Original decision exists');
      const read = async () => {
        const response = await fetch(`${endpoint}?${new URLSearchParams({ approvalId })}`, {
          cache: 'no-store',
        });
        return validateCeilingSnapshot(
          response.ok ? await response.json() : undefined,
          actor,
          approvalId,
        );
      };
      const before = await read(),
        step = before.stepUp;
      if (
        before.approval.revision !== review.approval.revision ||
        before.candidate.candidateDigest !== review.candidate.candidateDigest
      )
        throw Error('Review changed');
      if (
        before.candidate.candidate.targetParticipantId !== participantId ||
        before.approval.state !== 'REQUESTED' ||
        before.candidate.state !== 'APPROVAL_REQUESTED' ||
        before.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        before.approval.makerSubjectRef === before.approval.checkerSubjectRef ||
        Date.parse(before.candidate.expiresAt) <= Date.now() ||
        !step ||
        step.actionIntentId !== onboardingActions.approveRequest ||
        step.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        step.resourceId !== approvalId ||
        step.resourceDigest !==
          (await digestJson({
            actionIntentId: onboardingActions.approveRequest,
            approvalRequestId: before.approval.approvalRequestId,
            candidateDigest: before.approval.candidateDigest,
            expectedRevision: before.approval.revision,
            decision: 'APPROVE',
          }))
      )
        throw Error('Approval changed');
      const marker = JSON.stringify({
        actor,
        approvalId,
        candidateDigest: before.candidate.candidateDigest,
        revision: before.approval.revision,
      });
      await verifyCurrent();
      if (
        !isHeld() ||
        localStorage.getItem(key) !== null ||
        governedMakerVerificationPresent() ||
        otherPlatformBootstrapOriginalPresent(key) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Original decision changed');
      localStorage.setItem(key, marker);
      notifyPlatformCustodyChange();
      if (localStorage.getItem(key) !== marker) throw Error('Original not saved');
      savedMarker = marker;
      setOriginalRaw(marker);
      await performGovernedMakerStepUp({
        actor,
        originalRef: approvalId,
        candidateDigest: before.candidate.candidateDigest,
        step,
        isCurrent: () => isHeld() && localStorage.getItem(key) === marker,
        verifyCurrent,
      });
      const after = await read();
      if (
        !isHeld() ||
        localStorage.getItem(key) !== marker ||
        after.approval.state !== 'REQUESTED' ||
        after.approval.revision !== before.approval.revision ||
        after.candidate.candidateDigest !== before.candidate.candidateDigest ||
        JSON.stringify(after.stepUp) !== JSON.stringify(step)
      )
        throw Error('Approval changed');
      dispatched = true;
      const response = await fetch(endpoint, {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'APPROVE', approvalId }),
      });
      if (!response.ok) throw Error('Decision unconfirmed');
      const confirmed = await read();
      if (
        confirmed.approval.state !== 'APPROVED' ||
        BigInt(confirmed.approval.revision) <= BigInt(before.approval.revision) ||
        localStorage.getItem(key) !== marker
      )
        throw Error('Decision unconfirmed');
      localStorage.removeItem(key);
      notifyPlatformCustodyChange();
      if (localStorage.getItem(key) !== null) throw Error('Original retained');
      setOriginalRaw(null);
      setReview(confirmed);
      setMessage('The independent approval was recorded. The maker must execute the ceiling.');
    } catch {
      if (
        savedMarker &&
        !dispatched &&
        !governedMakerVerificationPresent() &&
        localStorage.getItem(key) === savedMarker
      ) {
        localStorage.removeItem(key);
        notifyPlatformCustodyChange();
        if (localStorage.getItem(key) === null) {
          setOriginalRaw(null);
          setMessage('The decision was not sent. Refresh the request before continuing.');
        } else setMessage('The saved decision could not be cleared safely.');
      } else
        setMessage(
          'The original decision could not be confirmed. Its saved record remains unchanged.',
        );
    } finally {
      setBusy(false);
    }
  }
  return (
    <Box className="mt-8 max-w-[650px] border-t border-[var(--ui-border)] pt-5">
      <h2>Independent approval</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Load and review the exact request before approving.
      </Text>
      <FloatingInput
        label="Approval ID"
        value={id}
        onChange={(event) => {
          setId(event.target.value);
          setReview(undefined);
        }}
      />
      <Flex className="justify-end">
        <Button disabled={busy || !isHeld() || !id} onClick={() => void loadReview()}>
          Load review
        </Button>
      </Flex>
      {storageUnavailable ? (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Saved ceiling decision custody is unavailable. Restore browser storage before continuing.
        </Text>
      ) : originalRaw === undefined ? (
        <Text aria-busy="true" className="mt-4 text-sm text-[var(--ui-muted)]">
          Checking saved decision…
        </Text>
      ) : originalRaw !== null && !ownOriginal ? (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Saved ceiling decision needs attention in its original Platform context.
        </Text>
      ) : ownOriginal && original?.success ? (
        <Box className="mt-4">
          <dl>
            <DetailRow
              label="Saved approval"
              help="The exact approval retained for owner reconciliation."
            >
              <CopyValue value={original.data.approvalId} label="saved approval ID" />
            </DetailRow>
          </dl>
          <Flex className="justify-end">
            <Button
              variant="outline"
              disabled={busy || !isHeld() || verificationBlocked}
              onClick={() => void checkOriginal()}
            >
              Check original decision
            </Button>
          </Flex>
        </Box>
      ) : null}
      {custodyBlocked && !verificationBlocked && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another Platform request remains saved. Reconcile it before approving; you can still check
          a saved decision.
        </Text>
      )}
      {review && (
        <Box className="mt-5">
          <dl>
            <DetailRow
              label="Platform context"
              help="The Platform authority that bounds this request."
            >
              <CopyValue
                value={review.candidate.candidate.platformContextId}
                label="Platform context ID"
              />
            </DetailRow>
            <DetailRow
              label="Platform epoch"
              help="The source authority epoch reviewed by the maker."
            >
              {review.candidate.candidate.expectedPlatformEpoch}
            </DetailRow>
            <DetailRow label="Target Participant" help="The Participant receiving this bound.">
              <CopyValue
                value={review.candidate.candidate.targetParticipantId}
                label="Participant ID"
              />
            </DetailRow>
            <DetailRow label="Target privacy domain" help="The domain receiving this bound.">
              <CopyValue
                value={review.candidate.candidate.targetPrivacyDomainId}
                label="privacy domain ID"
              />
            </DetailRow>
            {review.candidate.candidate.addition && (
              <DetailRow label="Added contract bindings" help="Bindings added to the active scope.">
                {review.candidate.candidate.addition.allocations
                  .map(({ binding }) => binding)
                  .join(', ')}
              </DetailRow>
            )}
            {review.candidate.candidate.addition &&
              'kind' in review.candidate.candidate.addition && (
                <>
                  <DetailRow
                    label="Added capabilities"
                    help="Capabilities limited to the named bindings."
                  >
                    {review.candidate.candidate.addition.capabilityIds.join(', ')}
                  </DetailRow>
                  <DetailRow
                    label="Added risk classes"
                    help="Risk classes limited to the named bindings."
                  >
                    {review.candidate.candidate.addition.riskClasses.join(', ')}
                  </DetailRow>
                </>
              )}
            <DetailRow label="Runtime resources" help="The resources covered by this bound.">
              {review.candidate.candidate.resourceIds.join(', ')}
            </DetailRow>
            <DetailRow label="Fact publication targets" help="The permitted Fact targets.">
              {review.candidate.candidate.factPublicationTargetResourceIds?.join(', ') || 'None'}
            </DetailRow>
            <DetailRow label="Capabilities" help="The permitted runtime capabilities.">
              {review.candidate.candidate.capabilityIds.join(', ')}
            </DetailRow>
            <DetailRow label="Risk classes" help="The permitted risk classes.">
              {review.candidate.candidate.riskClasses.join(', ')}
            </DetailRow>
            <DetailRow label="Valid until" help="The ceiling deadline.">
              {review.candidate.candidate.validUntil}
            </DetailRow>
            <DetailRow label="Reason" help="The original request reason.">
              {review.candidate.candidate.reason}
            </DetailRow>
            <DetailRow label="Candidate digest" help="The digest bound to this approval.">
              <CopyValue value={review.candidate.candidateDigest} label="candidate digest" />
            </DetailRow>
          </dl>
          <Flex className="mt-5 justify-end">
            <Button
              disabled={
                busy ||
                !isHeld() ||
                originalRaw !== null ||
                verificationBlocked ||
                custodyBlocked ||
                review.approval.state !== 'REQUESTED' ||
                review.candidate.state !== 'APPROVAL_REQUESTED'
              }
              onClick={() => void approve()}
            >
              Verify and approve
            </Button>
          </Flex>
        </Box>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && (
        <Text role="status" className="mt-4">
          {message}
        </Text>
      )}
    </Box>
  );
}
