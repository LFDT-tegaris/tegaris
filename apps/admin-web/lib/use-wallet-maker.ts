'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { governedMakerVerificationPresent, performGovernedMakerStepUp } from './governed-step-up';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { contractOriginalPresent, legacyContractPresent } from './contract-custody';
import { deploymentOriginalPresent, legacyDeploymentPresent } from './deployment-custody';
import { digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import {
  legacyModuleTransactionPresent,
  moduleLifecycleDraftKey,
} from './module-lifecycle-custody';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
} from './reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from './reader-setup';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { verifySessionActor } from './verify-session-actor';
import { walletCandidate, readWalletBindingSnapshot } from './wallet-binding-review';
import {
  walletMakerDraftKey,
  walletMakerHistoryPrefix,
  walletMakerOriginal,
  walletMakerOriginalKey,
  walletBindingApprovalAvailable,
  readWalletMakerDraft,
  readWalletMakerOriginal,
  type WalletMakerDraft,
  type WalletMakerOriginal,
} from './wallet-maker-custody';
const preview = z.object({
  reviewToken: z.string().min(80).max(1000000),
  preview: z.object({
    kind: z.literal('wallet-binding'),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    candidate: walletCandidate,
    redactedFields: z.array(z.unknown()).length(0),
    authority: z.literal('NONE'),
  }),
});
export function useWalletMaker(actor: SimulationActor) {
  const lease = useReaderAdmissionLease(),
    mounted = useRef(false),
    running = useRef(false);
  const [saved, setSaved] = useState<WalletMakerOriginal | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readWalletMakerOriginal());
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      mounted.current = false;
    };
  }, []);
  const own = !!saved && sameSimulationActor(saved.actor, actor);
  function matches(value: WalletMakerOriginal) {
    try {
      return (
        JSON.stringify(readWalletMakerOriginal()) ===
        JSON.stringify(walletMakerOriginal.parse(value))
      );
    } catch {
      return false;
    }
  }
  function save(value: WalletMakerOriginal) {
    const checked = walletMakerOriginal.parse(value);
    localStorage.setItem(walletMakerOriginalKey, JSON.stringify(checked));
    if (!matches(checked)) throw Error('Original not retained');
    if (mounted.current) setSaved(checked);
  }
  function conflict() {
    try {
      return (
        governedMakerVerificationPresent() ||
        localStorage.getItem(readerAdmissionDecisionKey) !== null ||
        localStorage.getItem(readerAdmissionDraftKey) !== null ||
        localStorage.getItem(moduleLifecycleDraftKey) !== null ||
        localStorage.getItem('openpc:provider-qualification-draft:v1') !== null ||
        localStorage.getItem('openpc:provider-change-draft:v1') !== null ||
        contractOriginalPresent() ||
        legacyContractPresent() ||
        deploymentOriginalPresent() ||
        legacyDeploymentPresent() ||
        legacyModuleTransactionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      );
    } catch {
      return true;
    }
  }
  async function current() {
    if (!mounted.current || !lease.isHeld()) throw Error('Context changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!mounted.current || !lease.isHeld()) throw Error('Context changed');
  }
  async function post(body: unknown) {
    const r = await fetch('/api/v1/ui/transaction-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw Error('Owner response unconfirmed');
    return r.json();
  }
  async function run(fn: () => Promise<void>) {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await fn();
    } catch {
      if (mounted.current)
        setMessage(
          'The request could not be confirmed. Any original remains saved; check it before another attempt.',
        );
    } finally {
      running.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  async function snapshot(original: WalletMakerOriginal) {
    if (!original.approvalId || !matches(original)) throw Error('Original unavailable');
    const value = await readWalletBindingSnapshot(
      actor,
      original.approvalId,
      AbortSignal.timeout(15000),
    );
    if (
      !lease.isHeld() ||
      !matches(original) ||
      value.candidate.candidateDigest !== original.candidateDigest ||
      value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      value.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}` ||
      (await digestJson(original.candidate)) !== value.candidate.candidateDigest
    )
      throw Error('Original changed');
    return value;
  }
  async function reconcile(original: WalletMakerOriginal) {
    const value = await snapshot(original);
    if (
      original.phase === 'APPROVAL' &&
      ['REJECTED', 'EXPIRED', 'CANCELLED'].includes(value.approval.state) &&
      ['EXPIRED', 'CANCELLED'].includes(value.candidate.state)
    ) {
      save({ ...original, phase: 'CLOSED' });
      setMessage(
        'The owner reports this request is closed. Retain the original before starting another.',
      );
    } else if (
      original.phase === 'EXECUTING' &&
      value.candidate.state === 'CONSUMED' &&
      value.result
    ) {
      const result = z
        .object({ operationId: z.uuidv7(), state: z.literal('ACTIVE') })
        .parse(value.result);
      save({ ...original, phase: 'COMPLETE', operationId: result.operationId });
      setMessage(
        'Identity confirmed the original binding. Runtime authority and leases remain separate.',
      );
    }
    return value;
  }
  async function prepare(draft: WalletMakerDraft) {
    if (!walletBindingApprovalAvailable) {
      setMessage('Wallet binding approval is temporarily unavailable. The draft remains saved.');
      return;
    }
    await run(async () => {
      if (!loaded || saved !== null || readWalletMakerOriginal() || conflict())
        throw Error('Original exists');
      const stored = readWalletMakerDraft();
      if (
        !stored ||
        JSON.stringify(stored) !== JSON.stringify(draft) ||
        !sameSimulationActor(draft.actor, actor)
      )
        throw Error('Draft changed');
      await current();
      const key = crypto.randomUUID(),
        body = walletCandidate.parse({
          walletBindingId: draft.walletBindingId,
          subjectId: draft.subjectId,
          chainId: draft.chainId.trim(),
          walletAddress: draft.walletAddress.trim().toLowerCase(),
          participantId: actor.participantId,
        }),
        reason = z.string().min(1).max(1024).parse(draft.reason.trim()),
        { participantId, ...fields } = body;
      await current();
      if (
        readWalletMakerOriginal() ||
        conflict() ||
        JSON.stringify(readWalletMakerDraft()) !== JSON.stringify(draft)
      )
        throw Error('Draft changed');
      const answer = preview.parse(
        await post({ command: 'PREVIEW', kind: 'wallet-binding', fields, reason, requestKey: key }),
      );
      await current();
      if (
        readWalletMakerOriginal() ||
        conflict() ||
        JSON.stringify(readWalletMakerDraft()) !== JSON.stringify(draft) ||
        (await digestJson(body)) !== answer.preview.candidateDigest ||
        (await digestJson(answer.preview.candidate)) !== answer.preview.candidateDigest
      )
        throw Error('Preview changed');
      save({
        actor,
        phase: 'PREPARED',
        requestKey: key,
        reviewToken: answer.reviewToken,
        candidateDigest: answer.preview.candidateDigest,
        candidate: body,
        reason,
      });
      localStorage.removeItem(walletMakerDraftKey);
      setMessage('Review prepared. Select an independent checker.');
    });
  }
  async function request(checkerId: string) {
    if (!walletBindingApprovalAvailable) {
      setMessage('Wallet binding approval is temporarily unavailable. The original remains saved.');
      return;
    }
    await run(async () => {
      if (
        !saved ||
        !own ||
        saved.phase !== 'PREPARED' ||
        !matches(saved) ||
        conflict() ||
        !z.uuidv7().safeParse(checkerId).success ||
        checkerId === actor.principalId
      )
        throw Error('Original changed');
      await current();
      if (!matches(saved) || conflict()) throw Error('Original changed');
      const original = { ...saved, phase: 'REQUESTING' as const, checkerId };
      save(original);
      const answer = z
        .object({ approvalId: z.uuidv7() })
        .parse(
          await post({ command: 'REQUEST_APPROVAL', reviewToken: original.reviewToken, checkerId }),
        );
      if (!matches(original) || !lease.isHeld()) throw Error('Original changed');
      const next = { ...original, phase: 'APPROVAL' as const, approvalId: answer.approvalId };
      save(next);
      await reconcile(next);
      setMessage('Approval requested. An independent checker must review it.');
    });
  }
  async function check() {
    await run(async () => {
      if (!saved || !own || !saved.approvalId) throw Error('Original unavailable');
      const value = await reconcile(saved);
      if (saved.phase !== 'EXECUTING')
        setMessage(`Approval: ${value.approval.state}. Candidate: ${value.candidate.state}.`);
      else if (value.candidate.state !== 'CONSUMED' || !value.result)
        setMessage(
          'The original operation is not yet confirmed. Check it again before another attempt.',
        );
    });
  }
  async function execute() {
    if (!walletBindingApprovalAvailable) {
      setMessage(
        'Wallet binding submission is temporarily unavailable. The original remains saved.',
      );
      return;
    }
    await run(async () => {
      if (
        !saved ||
        !own ||
        saved.phase !== 'APPROVAL' ||
        !saved.approvalId ||
        !matches(saved) ||
        conflict()
      )
        throw Error('Original unavailable');
      await current();
      const value = await snapshot(saved),
        step = value.stepUp,
        resourceId = value.candidate.resourceRef.slice(-36);
      if (
        value.approval.state !== 'APPROVED' ||
        value.candidate.state !== 'APPROVED' ||
        value.candidate.approvalUsable === false ||
        value.candidate.makerSessionMatches === false ||
        Date.parse(value.candidate.expiresAt) <= Date.now() ||
        !step ||
        !value.reviewToken ||
        !value.candidate.attemptId ||
        !value.candidate.businessIdempotencyKey ||
        step.actionIntentId !== onboardingActions.updateParticipant ||
        step.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
        step.resourceId !== resourceId ||
        step.resourceDigest !== saved.candidateDigest
      )
        throw Error('Approval unavailable');
      await performGovernedMakerStepUp({
        actor,
        originalRef: saved.approvalId,
        candidateDigest: saved.candidateDigest,
        step,
        isCurrent: () => mounted.current && lease.isHeld() && matches(saved),
        verifyCurrent: current,
      });
      await current();
      if (!matches(saved) || conflict()) throw Error('Original changed');
      const latest = await snapshot(saved);
      if (
        latest.approval.state !== 'APPROVED' ||
        latest.candidate.state !== 'APPROVED' ||
        latest.candidate.approvalUsable === false ||
        latest.candidate.makerSessionMatches === false ||
        Date.parse(latest.candidate.expiresAt) <= Date.now() ||
        !latest.stepUp ||
        JSON.stringify(latest.stepUp) !== JSON.stringify(step) ||
        !latest.reviewToken ||
        latest.candidate.attemptId !== value.candidate.attemptId ||
        latest.candidate.businessIdempotencyKey !== value.candidate.businessIdempotencyKey ||
        !lease.isHeld() ||
        !matches(saved) ||
        conflict()
      )
        throw Error('Approval changed');
      const original = {
        ...saved,
        phase: 'EXECUTING' as const,
        executionReviewToken: latest.reviewToken,
        executionAttemptId: latest.candidate.attemptId,
        executionBusinessKey: latest.candidate.businessIdempotencyKey!,
      };
      save(original);
      try {
        await post({
          command: 'EXECUTE',
          approvalId: original.approvalId,
          reviewToken: original.executionReviewToken,
        });
      } catch {
        /* The original may still be running. */
      }
      const result = await reconcile(original);
      if (result.candidate.state !== 'CONSUMED' || !result.result)
        setMessage(
          'The original operation is not yet confirmed. Check it again before another attempt.',
        );
    });
  }
  async function archive() {
    await run(async () => {
      if (
        !saved ||
        !own ||
        !matches(saved) ||
        !['PREPARED', 'COMPLETE', 'CLOSED'].includes(saved.phase)
      )
        throw Error('Original unavailable');
      const key = walletMakerHistoryPrefix + saved.requestKey,
        raw = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== raw) throw Error('History changed');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || !matches(saved)) throw Error('History not retained');
      localStorage.removeItem(walletMakerOriginalKey);
      if (localStorage.getItem(walletMakerOriginalKey) !== null) throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return { lease, saved, own, loaded, busy, message, prepare, request, check, execute, archive };
}
