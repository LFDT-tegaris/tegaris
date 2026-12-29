'use client';
import { Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import {
  performGovernedMakerStepUp,
  governedMakerVerificationPresent,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActionDigests,
  onboardingActions,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { sameSimulationActor, type SimulationActor } from '../lib/event-simulation';
import { digestJson } from '../lib/deployment-transaction';
import { readContractSnapshot, type ContractSnapshot } from '../lib/contract-transaction';
import {
  contractCheckerOriginal,
  contractCustodyKey,
  legacyContractPresent,
  readContractOriginal,
  type ContractCheckerOriginal,
} from '../lib/contract-custody';
import { useContractRegistrationLease } from '../lib/use-workflow-lease';
import { ptvCandidateReviewState } from '../lib/workbench-shared/lib/ptv-method-draft';

async function validDecision(value: ContractSnapshot, actor: SimulationActor, id: string) {
  const approval = value.approval,
    candidate = value.candidate,
    step = value.stepUp;
  return (
    (value.kind !== 'contract-method' ||
      ptvCandidateReviewState(candidate.candidate) === 'ready') &&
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

export function ContractDecision({
  actor,
  value,
  refresh,
  allowNewDecision = true,
}: {
  allowNewDecision?: boolean;
  actor: SimulationActor;
  value: ContractSnapshot;
  refresh: () => Promise<unknown>;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const id = value.approval.approvalRequestId.slice(-36),
    lease = useContractRegistrationLease();
  const active = useRef(false),
    running = useRef(false);
  const [saved, setSaved] = useState<ContractCheckerOriginal | null | undefined>(undefined);
  const [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    active.current = true;
    try {
      const original = readContractOriginal(),
        parsed = contractCheckerOriginal.safeParse(original);
      setSaved(original === null ? null : parsed.success ? parsed.data : undefined);
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  const own = !!saved && sameSimulationActor(saved.actor, actor) && saved.approvalId === id;
  function matches(original: ContractCheckerOriginal) {
    try {
      return JSON.stringify(readContractOriginal()) === JSON.stringify(original);
    } catch {
      return false;
    }
  }
  function save(original: ContractCheckerOriginal) {
    localStorage.setItem(contractCustodyKey, JSON.stringify(original));
    if (!matches(original)) throw Error('Original not saved');
    if (active.current) setSaved(original);
  }
  async function read() {
    return readContractSnapshot(actor, id, new AbortController().signal);
  }
  async function reconcile(original: ContractCheckerOriginal) {
    if (!lease.isHeld() || !sameSimulationActor(actor, original.actor) || !matches(original))
      throw Error('Original changed');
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
    localStorage.removeItem(contractCustodyKey);
    if (localStorage.getItem(contractCustodyKey) !== null) throw Error('Original not cleared');
    if (active.current) {
      setSaved(null);
      setMessage('The original approval decision was recorded. Registration remains separate.');
    }
    await refresh();
  }
  async function check() {
    if (!saved || !own || running.current || !lease.isHeld() || governedMakerVerificationPresent())
      return;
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
    if (!allowNewDecision) return;
    if (
      value.kind === 'contract-method' &&
      ptvCandidateReviewState(value.candidate.candidate) !== 'ready'
    )
      return;
    if (!loaded || saved !== null || running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original: ContractCheckerOriginal | undefined;
    let dispatched = false;
    try {
      if (readContractOriginal() || legacyContractPresent()) throw Error('Original exists');
      const before = await read();
      if (
        !(await validDecision(before, actor, id)) ||
        before.approval.revision !== value.approval.revision ||
        before.candidate.candidateDigest !== value.candidate.candidateDigest ||
        !active.current ||
        !lease.isHeld() ||
        readContractOriginal() ||
        legacyContractPresent()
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
      const savedOriginal = original;
      await performGovernedMakerStepUp({
        actor,
        originalRef: id,
        candidateDigest: savedOriginal.candidateDigest,
        step,
        isCurrent: () => active.current && lease.isHeld() && matches(savedOriginal),
        verifyCurrent: async () => {
          await read();
        },
      });
      const after = await read();
      if (
        !active.current ||
        !lease.isHeld() ||
        !matches(original) ||
        legacyContractPresent() ||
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
        !governedMakerVerificationPresent()
      ) {
        try {
          localStorage.removeItem(contractCustodyKey);
          if (localStorage.getItem(contractCustodyKey) !== null) throw Error('Original retained');
          if (active.current) {
            setSaved(null);
            setMessage('The decision was not sent. Refresh the request before trying again.');
          }
        } catch {
          if (active.current) setMessage('The saved decision could not be cleared safely.');
        }
      } else if (original && governedMakerVerificationPresent()) {
        if (active.current)
          setMessage('The decision was not sent; its authenticator verification is unconfirmed.');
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
      if (active.current) setBusy(false);
    }
  }
  const recordedDecision = loaded && saved === null && value.approval.state !== 'REQUESTED';
  return (
    <section
      className="mt-6 max-w-[1000px] border-t border-[var(--ui-border)] pt-5"
      aria-label="Independent decision"
    >
      <h2 className="text-base font-medium">Independent decision</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        {recordedDecision
          ? `The approval is recorded as ${value.approval.state}.`
          : allowNewDecision
            ? 'Review the complete request before approving. Approval does not apply the configuration.'
            : 'An existing saved decision can still be checked against the owner.'}
      </Text>
      {value.kind === 'contract-method' &&
        ptvCandidateReviewState(value.candidate.candidate) !== 'ready' && (
          <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
            {ptvCandidateReviewState(value.candidate.candidate) === 'named-set'
              ? 'This original contains a Named Set restriction that private transaction simulation and submission do not yet support. Preserve it and check any saved decision; a new approval is unavailable.'
              : 'The private transaction settings in this original could not be verified. Preserve it and check any saved decision; a new approval is unavailable.'}
          </Text>
        )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {loaded && (saved === undefined || (saved && !own)) && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          Another saved contract request needs attention in its original workspace.
        </Text>
      )}
      {lease.state === 'unavailable' && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate this decision.
        </Text>
      )}
      {lease.state === 'busy' && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          Contract work is open in another new-UI tab.
        </Text>
      )}
      <Flex className="mt-4 justify-end gap-2">
        {own ? (
          <Button
            variant="outline"
            disabled={busy || verificationBlocked || lease.state !== 'held'}
            onClick={() => void check()}
          >
            Check original decision
          </Button>
        ) : allowNewDecision && !recordedDecision ? (
          <Button
            className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
            disabled={
              !loaded ||
              (value.kind === 'contract-method' &&
                ptvCandidateReviewState(value.candidate.candidate) !== 'ready') ||
              verificationBlocked ||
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
