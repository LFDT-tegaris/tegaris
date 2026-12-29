'use client';
import { Button, Flex, Text } from '@chakra-ui/react';
import { z } from 'zod';
import { useEffect, useRef, useState } from 'react';
import {
  performWebAuthnStepUp,
  reconcileWebAuthnApproval,
} from '../../../packages/ui-shell/src/bff-client';
import {
  onboardingActionDigests,
  onboardingActions,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { digestJson } from '../lib/deployment-transaction';
import { governedDecision, type GovernedDecisionRecord } from '../lib/governed-decision';
import { type ReaderAdmissionSnapshot } from '../lib/reader-admission';
import { useReaderAdmissionLease } from '../lib/use-workflow-lease';
import {
  governedDecisionVerificationKey,
  onGovernedMakerVerificationChange,
  otherGovernedVerificationPresent,
  sessionChangePending,
  withGovernedVerificationLease,
} from '../lib/governed-step-up';
type DecisionSnapshot = Omit<ReaderAdmissionSnapshot, 'kind'>;
const retainedAssertion = z.strictObject({
  actor: simulationActor,
  approvalId: z.uuid(),
  candidateDigest: z.string(),
  challengeDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/u),
});
async function validDecision(value: DecisionSnapshot, actor: SimulationActor, id: string) {
  const approval = value.approval,
    candidate = value.candidate,
    step = value.stepUp;
  return (
    approval.state === 'REQUESTED' &&
    candidate.state === 'APPROVAL_REQUESTED' &&
    approval.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
    approval.makerSubjectRef !== approval.checkerSubjectRef &&
    (!candidate.reviewStatus || candidate.reviewStatus.state === 'CURRENT') &&
    Date.parse(candidate.expiresAt) > Date.now() &&
    !!step &&
    step.actionIntentId === onboardingActions.approveRequest &&
    step.actionIntentDigest === onboardingActionDigests.approveRequest &&
    step.resourceId === id &&
    step.resourceDigest ===
      (await digestJson({
        actionIntentId: onboardingActions.approveRequest,
        approvalRequestId: approval.approvalRequestId,
        candidateDigest: approval.candidateDigest,
        expectedRevision: approval.revision,
        decision: 'APPROVE',
      }))
  );
}

export function GovernedDecisionView({
  actor,
  value,
  refresh,
  decisionKey,
  readSnapshot,
  otherOriginalPresent,
  successText,
  conflictText,
  busyText,
  allowNewDecision = true,
  onBusyChange,
  verificationKey = governedDecisionVerificationKey,
}: {
  actor: SimulationActor;
  value: DecisionSnapshot;
  refresh: () => Promise<unknown>;
  decisionKey: string;
  readSnapshot: (
    actor: SimulationActor,
    id: string,
    signal: AbortSignal,
  ) => Promise<DecisionSnapshot>;
  otherOriginalPresent: () => boolean;
  successText: string;
  conflictText: string;
  busyText: string;
  allowNewDecision?: boolean;
  onBusyChange?: (busy: boolean) => void;
  verificationKey?: string;
}) {
  function readDecision() {
    const raw = localStorage.getItem(decisionKey);
    return raw === null ? null : governedDecision.parse(JSON.parse(raw));
  }
  function verificationPresent() {
    if (!verificationKey) return false;
    try {
      return (
        localStorage.getItem(verificationKey) !== null ||
        otherGovernedVerificationPresent(verificationKey)
      );
    } catch {
      return true;
    }
  }
  const id = value.approval.approvalRequestId.slice(-36),
    lease = useReaderAdmissionLease();
  const active = useRef(false),
    running = useRef(false);
  const [saved, setSaved] = useState<GovernedDecisionRecord | null | undefined>(undefined);
  const [loaded, setLoaded] = useState(false),
    [busy, setBusyState] = useState(false),
    [verificationBlocked, setVerificationBlocked] = useState(false),
    [originalBlocked, setOriginalBlocked] = useState(false),
    [message, setMessage] = useState('');
  function setBusy(value: boolean) {
    setBusyState(value);
    onBusyChange?.(value);
  }
  useEffect(() => {
    active.current = true;
    try {
      const original = readDecision(),
        parsed = governedDecision.safeParse(original);
      setSaved(original === null ? null : parsed.success ? parsed.data : undefined);
      setVerificationBlocked(verificationPresent());
    } catch {
      setSaved(undefined);
      setVerificationBlocked(!!verificationKey);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    const refresh = () => setVerificationBlocked(verificationPresent());
    refresh();
    return onGovernedMakerVerificationChange(refresh);
  }, [verificationKey]);
  useEffect(() => {
    const refresh = () => {
      try {
        setOriginalBlocked(otherOriginalPresent());
      } catch {
        setOriginalBlocked(true);
      }
    };
    refresh();
    window.addEventListener('focus', refresh);
    window.addEventListener('storage', refresh);
    return () => {
      window.removeEventListener('focus', refresh);
      window.removeEventListener('storage', refresh);
    };
  }, [otherOriginalPresent]);
  const own = !!saved && sameSimulationActor(saved.actor, actor) && saved.approvalId === id;
  const recordedDecision = loaded && saved === null && value.approval.state !== 'REQUESTED';
  function matches(original: GovernedDecisionRecord) {
    try {
      return JSON.stringify(readDecision()) === JSON.stringify(original);
    } catch {
      return false;
    }
  }
  function save(original: GovernedDecisionRecord) {
    localStorage.setItem(decisionKey, JSON.stringify(original));
    if (!matches(original)) throw Error('Original not saved');
    if (active.current) setSaved(original);
  }
  async function read() {
    return readSnapshot(actor, id, new AbortController().signal);
  }
  async function reconcile(original: GovernedDecisionRecord) {
    if (!lease.isHeld() || !sameSimulationActor(actor, original.actor) || !matches(original))
      throw Error('Original changed');
    if (verificationPresent()) throw Error('Original verification remains unconfirmed');
    const current = await read();
    if (
      !lease.isHeld() ||
      !matches(original) ||
      current.candidate.candidateDigest !== original.candidateDigest ||
      current.approval.makerSubjectRef !== original.makerSubjectRef ||
      current.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      BigInt(current.approval.revision) < BigInt(original.revision)
    )
      throw Error('Approval changed');
    if (current.approval.state !== 'APPROVED') {
      if (active.current)
        setMessage('The original decision is not yet confirmed. Check it again later.');
      return;
    }
    if (BigInt(current.approval.revision) <= BigInt(original.revision))
      throw Error('Revision unchanged');
    localStorage.removeItem(decisionKey);
    if (localStorage.getItem(decisionKey) !== null) throw Error('Original not cleared');
    if (active.current) {
      setSaved(null);
      setMessage(successText);
    }
    await refresh();
  }
  async function checkVerification() {
    if (!verificationKey || !loaded || running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      await withGovernedVerificationLease(async () => {
        const raw = localStorage.getItem(verificationKey);
        const original = readDecision();
        const retained = retainedAssertion.parse(JSON.parse(raw ?? 'null'));
        const current = await read();
        if (
          !sameSimulationActor(retained.actor, actor) ||
          retained.approvalId !== id ||
          retained.candidateDigest !== current.candidate.candidateDigest ||
          (original &&
            (!own || !matches(original) || original.revision !== current.approval.revision)) ||
          !(await validDecision(current, actor, id)) ||
          !active.current ||
          !lease.isHeld() ||
          otherGovernedVerificationPresent(verificationKey) ||
          sessionChangePending()
        )
          throw Error('Original changed');
        await reconcileWebAuthnApproval(current.stepUp!, retained.challengeDigest);
        const after = await read();
        if (
          !active.current ||
          !lease.isHeld() ||
          sessionChangePending() ||
          localStorage.getItem(verificationKey) !== raw ||
          (original ? !matches(original) : readDecision() !== null) ||
          after.approval.revision !== current.approval.revision ||
          after.candidate.candidateDigest !== retained.candidateDigest ||
          !(await validDecision(after, actor, id))
        )
          throw Error('Original changed');
        if (original) localStorage.removeItem(decisionKey);
        localStorage.removeItem(verificationKey);
        setSaved(null);
        setVerificationBlocked(false);
        setMessage(
          'Identity confirmed the original verification was unused. Authenticate again to approve this request.',
        );
      });
    } catch {
      if (active.current)
        setMessage(
          'The original verification could not be reconciled. Its verification record remains saved.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function check() {
    if (!saved || !own || running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      await reconcile(saved);
    } catch {
      if (active.current)
        setMessage(
          'The original decision could not be confirmed. Its saved record remains unchanged.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function approve() {
    if (!allowNewDecision || !loaded || saved !== null || running.current || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original: GovernedDecisionRecord | undefined;
    let dispatched = false;
    try {
      if (readDecision() || otherOriginalPresent() || verificationPresent())
        throw Error('Original exists');
      const before = await read();
      if (
        !(await validDecision(before, actor, id)) ||
        before.approval.revision !== value.approval.revision ||
        before.candidate.candidateDigest !== value.candidate.candidateDigest ||
        !active.current ||
        !lease.isHeld() ||
        readDecision() ||
        otherOriginalPresent()
      )
        throw Error('Approval changed');
      const step = before.stepUp!;
      original = {
        actor,
        phase: 'APPROVING',
        approvalId: id,
        candidateDigest: before.candidate.candidateDigest,
        revision: before.approval.revision,
        makerSubjectRef: before.approval.makerSubjectRef,
      };
      save(original);
      await withGovernedVerificationLease(async () => {
        if (verificationPresent() || sessionChangePending())
          throw Error('Original verification exists');
        let verification: string | undefined;
        await performWebAuthnStepUp({ ...step, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, step, {
          isCurrent: () => active.current && lease.isHeld(),
          ...(verificationKey
            ? {
                beforeVerification: async (challenge: string) => {
                  if (!matches(original!) || verificationPresent() || sessionChangePending())
                    throw Error('Original verification exists');
                  const bytes = await crypto.subtle.digest(
                    'SHA-256',
                    new TextEncoder().encode(challenge),
                  );
                  verification = JSON.stringify({
                    actor,
                    approvalId: id,
                    candidateDigest: original!.candidateDigest,
                    challengeDigest: `sha256:${Array.from(new Uint8Array(bytes))
                      .map((x) => x.toString(16).padStart(2, '0'))
                      .join('')}`,
                  });
                  if (
                    !active.current ||
                    !lease.isHeld() ||
                    !matches(original!) ||
                    sessionChangePending() ||
                    otherGovernedVerificationPresent(verificationKey) ||
                    localStorage.getItem(verificationKey) !== null
                  )
                    throw Error('Original changed');
                  localStorage.setItem(verificationKey, verification);
                  if (localStorage.getItem(verificationKey) !== verification)
                    throw Error('Verification not retained');
                },
              }
            : {}),
        });
        if (verificationKey) {
          if (
            !active.current ||
            !lease.isHeld() ||
            sessionChangePending() ||
            !verification ||
            localStorage.getItem(verificationKey) !== verification
          )
            throw Error('Original verification changed');
          localStorage.removeItem(verificationKey);
          if (localStorage.getItem(verificationKey) !== null)
            throw Error('Original verification retained');
        }
      });
      const after = await read();
      if (
        !active.current ||
        !lease.isHeld() ||
        !matches(original) ||
        sessionChangePending() ||
        otherOriginalPresent() ||
        !(await validDecision(after, actor, id)) ||
        after.approval.revision !== original.revision ||
        after.candidate.candidateDigest !== original.candidateDigest ||
        JSON.stringify(after.stepUp) !== JSON.stringify(step)
      )
        throw Error('Approval changed');
      dispatched = true;
      const response = await fetch('/api/v1/ui/transaction-workbench', {
        method: 'POST',
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'APPROVE', approvalId: id }),
      });
      if (!response.ok) throw Error('Decision unconfirmed');
      await reconcile(original);
    } catch {
      if (
        original &&
        !dispatched &&
        lease.isHeld() &&
        matches(original) &&
        !verificationPresent()
      ) {
        try {
          localStorage.removeItem(decisionKey);
          if (localStorage.getItem(decisionKey) !== null) throw Error('Original retained');
          if (active.current) {
            setSaved(null);
            setMessage('The decision was not sent. Refresh the request before trying again.');
          }
        } catch {
          if (active.current) setMessage('The saved decision could not be cleared safely.');
        }
      } else if (original) {
        try {
          await reconcile(original);
        } catch {
          if (active.current)
            setMessage('The original decision is unconfirmed. Check it before another attempt.');
        }
      } else if (active.current) setMessage('The approval could not be prepared in this context.');
    } finally {
      running.current = false;
      if (active.current) {
        setBusy(false);
        try {
          setVerificationBlocked(verificationPresent());
        } catch {
          setVerificationBlocked(!!verificationKey);
        }
      }
    }
  }
  return (
    <section
      className="mt-6 max-w-[1000px] border-t border-[var(--ui-border)] pt-5"
      aria-label="Independent decision"
    >
      <h2 className="text-base font-medium">Independent decision</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        {recordedDecision
          ? `The approval is recorded as ${value.approval.state}.`
          : 'Review the complete request before approving. Approval does not apply the configuration.'}
      </Text>
      {message && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {verificationBlocked && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          The original authenticator verification is unconfirmed and remains saved. Reconcile it
          with the Identity owner before another verification.
        </Text>
      )}
      {loaded && originalBlocked && !own && !recordedDecision && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          Another saved request needs attention in its original workspace before approving.
        </Text>
      )}
      {loaded && (saved === undefined || (saved && !own)) && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          {conflictText}
        </Text>
      )}
      {lease.state === 'unavailable' && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate this decision.
        </Text>
      )}
      {lease.state === 'busy' && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          {busyText}
        </Text>
      )}
      <Flex className="mt-4 justify-end gap-2">
        {verificationBlocked && (own || saved === null) && (
          <Button
            variant="outline"
            disabled={busy || lease.state !== 'held'}
            onClick={() => void checkVerification()}
          >
            Check original verification
          </Button>
        )}
        {own ? (
          <Button
            variant="outline"
            disabled={busy || lease.state !== 'held'}
            onClick={() => void check()}
          >
            Check original decision
          </Button>
        ) : !recordedDecision ? (
          <Button
            className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
            disabled={
              !loaded ||
              verificationBlocked ||
              originalBlocked ||
              !allowNewDecision ||
              saved !== null ||
              busy ||
              lease.state !== 'held' ||
              value.approval.state !== 'REQUESTED' ||
              value.candidate.state !== 'APPROVAL_REQUESTED' ||
              value.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
              value.approval.makerSubjectRef === value.approval.checkerSubjectRef ||
              !value.stepUp ||
              (value.candidate.reviewStatus !== undefined &&
                value.candidate.reviewStatus.state !== 'CURRENT') ||
              Date.parse(value.candidate.expiresAt) <= Date.now()
            }
            onClick={() => void approve()}
          >
            Authenticate and approve
          </Button>
        ) : null}
      </Flex>
    </section>
  );
}
