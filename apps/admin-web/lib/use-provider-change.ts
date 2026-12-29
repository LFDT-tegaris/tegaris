'use client';
import {
  originalApprovalMessage,
  readOriginalApprovalRequest,
  type OriginalApprovalDisposition,
} from './original-approval-request';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performGovernedMakerStepUp } from './governed-step-up';
import {
  createProviderProfileSchema,
  updateProviderProfileSchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { providerReviewAction } from './provider-review';
import {
  readProviderDecisionSnapshot,
  legacyProviderTransactionPresent,
} from './provider-qualification';
import { readProviderSource } from './use-provider-qualification';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
} from './reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from './reader-setup';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { verifySessionActor } from './verify-session-actor';
import {
  providerChangeDraftKey,
  providerChangeHistoryPrefix,
  providerChangeOriginal,
  providerChangeOriginalKey,
  readProviderChangeDraft,
  readProviderChangeOriginal,
  type ProviderChangeDraft,
  type ProviderChangeOriginal,
} from './provider-change';

const preview = z.object({
  reviewToken: z.string().min(80).max(1000000),
  preview: z.object({
    kind: z.enum(['provider-profile', 'provider-observation-renewal']),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    candidate: z.record(z.string(), z.unknown()),
    redactedFields: z.array(z.unknown()).length(0),
    authority: z.literal('NONE'),
  }),
});
export function useProviderChange(
  actor: SimulationActor,
  kind: ProviderChangeDraft['kind'],
  targetId?: string,
) {
  const lease = useReaderAdmissionLease(),
    mounted = useRef(false),
    running = useRef(false);
  const [saved, setSaved] = useState<ProviderChangeOriginal | null | undefined>();
  const [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readProviderChangeOriginal());
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      mounted.current = false;
    };
  }, []);
  const [recovery, setRecovery] = useState<{ key: string; result: OriginalApprovalDisposition }>();
  const own =
    !!saved &&
    sameSimulationActor(saved.actor, actor) &&
    saved.kind === kind &&
    saved.targetId === targetId;
  const sameScope =
    !!saved &&
    saved.actor.principalId === actor.principalId &&
    saved.actor.participantId === actor.participantId &&
    saved.actor.privacyDomainId === actor.privacyDomainId &&
    saved.kind === kind &&
    saved.targetId === targetId;
  function matches(value: ProviderChangeOriginal) {
    try {
      return (
        JSON.stringify(readProviderChangeOriginal()) ===
        JSON.stringify(providerChangeOriginal.parse(value))
      );
    } catch {
      return false;
    }
  }
  function save(value: ProviderChangeOriginal) {
    const checked = providerChangeOriginal.parse(value);
    localStorage.setItem(providerChangeOriginalKey, JSON.stringify(checked));
    if (!matches(checked)) throw Error('Original not retained');
    if (mounted.current) setSaved(checked);
  }
  function conflicting() {
    try {
      return (
        localStorage.getItem(readerAdmissionDecisionKey) !== null ||
        localStorage.getItem(readerAdmissionDraftKey) !== null ||
        localStorage.getItem('openpc:module-lifecycle-draft:v1') !== null ||
        localStorage.getItem('openpc:module-registration-draft:v1') !== null ||
        localStorage.getItem('openpc:module-upgrade-draft:v1') !== null ||
        localStorage.getItem('openpc:provider-qualification-draft:v1') !== null ||
        legacyReaderAdmissionPresent() ||
        legacyProviderTransactionPresent() ||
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
  async function sourceUnchanged(original: ProviderChangeOriginal) {
    if (original.kind === 'provider-profile') return;
    const source = await readProviderSource(actor, original.targetId!);
    if (
      source.state === 'RETIRED' ||
      source.revision !== original.sourceRevision ||
      source.behaviorFingerprint !== original.sourceFingerprint
    )
      throw Error('Provider changed');
  }
  async function snapshot(original: ProviderChangeOriginal, approvalId = original.approvalId) {
    if (!original.approvalId || !matches(original)) throw Error('Original unavailable');
    const value = await readProviderDecisionSnapshot(
      actor,
      approvalId!,
      original.kind,
      AbortSignal.timeout(15000),
    );
    if (
      !lease.isHeld() ||
      !matches(original) ||
      value.candidate.candidateDigest !== original.candidateDigest ||
      value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      value.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}` ||
      (await digestJson(original.candidate)) !== value.candidate.candidateDigest ||
      (original.targetId &&
        value.candidate.resourceRef !== `urn:openpc:resource:${original.targetId}`)
    )
      throw Error('Original changed');
    return value;
  }
  async function reconcile(original: ProviderChangeOriginal) {
    const value = await snapshot(original);
    if (
      original.phase === 'APPROVAL' &&
      !value.candidate.canRequestResume &&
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
      value.operation &&
      ((value.operation.state === 'SUCCEEDED' && value.operation.truthState === 'SUCCESS') ||
        (value.operation.state === 'FAILED' && value.operation.truthState === 'FAILED'))
    ) {
      save({ ...original, phase: 'COMPLETE', operationId: value.operation.operationId });
      setMessage(
        'The original operation has a terminal owner result. Read the provider separately for its current state and routing.',
      );
    }
    return value;
  }
  async function prepare(draft: ProviderChangeDraft) {
    await run(async () => {
      if (!loaded || saved !== null || readProviderChangeOriginal() || conflicting())
        throw Error('Original exists');
      const stored = readProviderChangeDraft();
      if (
        !stored ||
        JSON.stringify(stored) !== JSON.stringify(draft) ||
        !sameSimulationActor(draft.actor, actor) ||
        draft.kind !== kind ||
        draft.targetId !== targetId
      )
        throw Error('Draft changed');
      await current();
      const action = await providerReviewAction(kind),
        key = crypto.randomUUID();
      let fields: Record<string, unknown>,
        body: Record<string, unknown>,
        sourceRevision: string | undefined,
        sourceFingerprint: string | undefined;
      if (kind === 'provider-profile') {
        fields = {
          chainId: draft.chainId.trim(),
          endpointSecretRef: draft.endpointSecretRef.trim(),
          behaviorFingerprint: draft.fingerprint.trim(),
        };
        body = createProviderProfileSchema.parse({
          ...fields,
          participantId: `urn:openpc:participant:${actor.participantId}`,
          reason: draft.reason.trim(),
          actionIntentId: action.id,
          actionIntentDigest: action.digest,
        });
      } else {
        if (!targetId) throw Error('Provider missing');
        const source = await readProviderSource(actor, targetId);
        if (source.state === 'RETIRED') throw Error('Provider retired');
        sourceRevision = source.revision;
        sourceFingerprint = source.behaviorFingerprint;
        let renewalAuthorization;
        if (draft.renewalValidUntil) {
          if (
            !source.renewalAnchor ||
            !['ACTIVE', 'QUALIFIED'].includes(source.state) ||
            (draft.fingerprint.trim() && draft.fingerprint.trim() !== source.behaviorFingerprint)
          )
            throw Error('A matching completed qualification is required');
          const until = new Date(draft.renewalValidUntil + 'Z');
          if (!Number.isFinite(until.getTime()) || until.getTime() <= Date.now())
            throw Error('Choose a future UTC date');
          renewalAuthorization = {
            ...source.renewalAnchor,
            validUntil: until.toISOString().replace(/\.(\d{3})Z$/, '.$1000Z'),
          };
        }
        fields = {
          targetRef: source.providerProfileId,
          expectedRevision: source.revision,
          ...(renewalAuthorization && { renewalAuthorization }),
          ...(draft.fingerprint.trim() ? { replacementDigest: draft.fingerprint.trim() } : {}),
        };
        body = updateProviderProfileSchema.parse({
          expectedRevision: source.revision,
          replacementDigest: draft.fingerprint.trim() || source.behaviorFingerprint,
          ...(renewalAuthorization && { renewalAuthorization }),
          reason: draft.reason.trim(),
          actionIntentId: action.id,
          actionIntentDigest: action.digest,
        });
      }
      if (!draft.reason.trim()) throw Error('Reason missing');
      await current();
      if (
        readProviderChangeOriginal() ||
        conflicting() ||
        JSON.stringify(readProviderChangeDraft()) !== JSON.stringify(draft)
      )
        throw Error('Draft changed');
      const answer = preview.parse(
        await post({
          command: 'PREVIEW',
          kind,
          fields,
          reason: draft.reason.trim(),
          requestKey: key,
        }),
      );
      await current();
      if (
        answer.preview.kind !== kind ||
        readProviderChangeOriginal() ||
        conflicting() ||
        JSON.stringify(readProviderChangeDraft()) !== JSON.stringify(draft) ||
        (await digestJson(body)) !== answer.preview.candidateDigest ||
        (await digestJson(answer.preview.candidate)) !== answer.preview.candidateDigest
      )
        throw Error('Preview changed');
      save({
        actor,
        kind,
        phase: 'PREPARED',
        requestKey: key,
        reviewToken: answer.reviewToken,
        candidateDigest: answer.preview.candidateDigest,
        candidate: body,
        ...(targetId ? { targetId, sourceRevision, sourceFingerprint } : {}),
      });
      localStorage.removeItem(providerChangeDraftKey);
      setMessage('Review prepared. Select an independent checker.');
    });
  }
  async function request(checkerId: string) {
    await run(async () => {
      if (
        !saved ||
        !own ||
        saved.phase !== 'PREPARED' ||
        !matches(saved) ||
        conflicting() ||
        !z.uuidv7().safeParse(checkerId).success ||
        checkerId === actor.principalId
      )
        throw Error('Original changed');
      await current();
      await sourceUnchanged(saved);
      if (!lease.isHeld() || !matches(saved) || conflicting()) throw Error('Original changed');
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
  async function check(continueOriginal = false) {
    await run(async () => {
      if (!saved || !sameScope) throw Error('Original unavailable');
      if (saved.phase === 'REQUESTING') {
        if (!own || !matches(saved)) throw Error('Original changed');
        const result = await readOriginalApprovalRequest(post, saved);
        if (!lease.isHeld() || !matches(saved)) throw Error('Original changed');
        setRecovery({ key: saved.requestKey, result });
        if (result.state !== 'FOUND' && (!continueOriginal || !result.canContinue)) {
          setMessage(originalApprovalMessage[result.state]);
          return;
        }
        const approvalId =
          result.state === 'FOUND'
            ? result.approvalId
            : z.object({ approvalId: z.uuidv7() }).parse(
                await post({
                  command: 'REQUEST_APPROVAL',
                  continueOriginal: true,
                  reviewToken: saved.reviewToken,
                  checkerId: saved.checkerId,
                }),
              ).approvalId;
        if (!lease.isHeld() || !matches(saved)) throw Error('Original changed');
        const next = { ...saved, approvalId, phase: 'APPROVAL' as const };
        save(next);
        await reconcile(next);
        setMessage('Original approval recovered. Review its status before continuing.');
        return;
      }
      if (!saved.approvalId) throw Error('Original unavailable');
      if (saved.phase === 'RESUMING') {
        await reconcileResume(saved);
        return;
      }
      const value = await reconcile(saved);
      if (saved.phase !== 'EXECUTING')
        setMessage(`Approval: ${value.approval.state}. Candidate: ${value.candidate.state}.`);
      else if (value.candidate.state !== 'CONSUMED' || !value.operation)
        setMessage(
          'The original operation is not yet confirmed. Check it again before another attempt.',
        );
    });
  }
  async function reconcileResume(original: ProviderChangeOriginal) {
    const marker = original.resume;
    if (
      !marker ||
      original.phase !== 'RESUMING' ||
      !sameSimulationActor(marker.actor, actor) ||
      !sameScope ||
      !matches(original)
    )
      throw Error('Resume changed');
    const prior = await snapshot(original, marker.predecessorApprovalId);
    if (
      prior.candidate.attemptId !== marker.predecessorAttemptId ||
      prior.candidate.attempt !== marker.predecessorAttempt ||
      BigInt(prior.approval.revision) < BigInt(marker.approvalRevision)
    )
      throw Error('Original changed');
    const ref = prior.candidate.successorApprovalRef;
    if (!ref) {
      setMessage('The original continuation is not yet confirmed. Check it again.');
      return;
    }
    const id = ref.slice(-36);
    if (!z.uuidv7().safeParse(id).success || ref !== `urn:openpc:resource:${id}`)
      throw Error('Successor invalid');
    const next = await snapshot(original, id);
    if (
      next.candidate.predecessorApprovalRef !==
        `urn:openpc:resource:${marker.predecessorApprovalId}` ||
      next.candidate.resourceRef !== prior.candidate.resourceRef ||
      next.candidate.expectedRevision !== prior.candidate.expectedRevision ||
      !next.candidate.attemptId ||
      next.candidate.attemptId === marker.predecessorAttemptId ||
      !next.candidate.attempt ||
      BigInt(next.candidate.attempt) !== BigInt(marker.predecessorAttempt) + 1n ||
      next.candidate.makerSessionMatches !== true ||
      next.candidate.successorApprovalRef ||
      !['APPROVAL_REQUESTED', 'APPROVED'].includes(next.candidate.state) ||
      !['REQUESTED', 'APPROVED'].includes(next.approval.state) ||
      !next.reviewToken
    )
      throw Error('Successor cannot be confirmed');
    await current();
    const key = `${providerChangeHistoryPrefix}${original.requestKey}-${marker.predecessorAttemptId}`;
    const raw = JSON.stringify(original);
    const priorHistory = localStorage.getItem(key);
    if (priorHistory !== null && priorHistory !== raw) throw Error('History changed');
    localStorage.setItem(key, raw);
    if (localStorage.getItem(key) !== raw || !matches(original))
      throw Error('History not retained');
    const retained = { ...original };
    delete retained.executionReviewToken;
    delete retained.executionAttemptId;
    delete retained.executionBusinessKey;
    delete retained.resume;
    save({
      ...retained,
      actor,
      phase: 'APPROVAL',
      requestKey: next.candidate.attemptId,
      approvalId: id,
      reviewToken: next.reviewToken,
    });
    setMessage('A new approval is ready. The earlier request remains in history.');
  }
  async function resume() {
    await run(async () => {
      if (
        !saved ||
        !sameScope ||
        !saved.approvalId ||
        !['APPROVAL', 'EXECUTING'].includes(saved.phase) ||
        !matches(saved)
      )
        throw Error('Original unavailable');
      await current();
      const value = await snapshot(saved);
      if (
        value.candidate.providerExecutionOutcome !== 'NO_EFFECT' ||
        !value.candidate.canRequestResume ||
        value.candidate.successorApprovalRef ||
        !value.candidate.attemptId ||
        !value.candidate.attempt
      )
        throw Error('Resume unavailable');
      const marker = {
        actor,
        predecessorApprovalId: saved.approvalId,
        predecessorAttemptId: value.candidate.attemptId,
        predecessorAttempt: value.candidate.attempt,
        approvalRevision: value.approval.revision,
        reason: 'Continue the unchanged provider request with a fresh approval.',
      };
      const original = { ...saved, phase: 'RESUMING' as const, resume: marker };
      save(original);
      try {
        await post({
          command: 'RESUME',
          approvalId: marker.predecessorApprovalId,
          predecessorCandidateId: marker.predecessorAttemptId,
          expectedAttempt: marker.predecessorAttempt,
          expectedRevision: marker.approvalRevision,
          reason: marker.reason,
        });
      } catch {
        /* Read the same original below. */
      }
      await reconcileResume(original);
    });
  }
  async function execute() {
    await run(async () => {
      if (
        !saved ||
        !own ||
        (saved.phase !== 'APPROVAL' && saved.phase !== 'EXECUTING') ||
        !saved.approvalId ||
        !matches(saved) ||
        conflicting()
      )
        throw Error('Original unavailable');
      await current();
      const value = await snapshot(saved),
        step = value.stepUp,
        resourceId = value.candidate.resourceRef.slice(-36);
      if (
        (saved.phase === 'EXECUTING' &&
          (saved.kind !== 'provider-profile' ||
            value.operation ||
            value.candidate.makerSessionMatches !== true ||
            value.candidate.approvalUsable !== true ||
            value.candidate.attemptId !== saved.executionAttemptId ||
            value.candidate.businessIdempotencyKey !== saved.executionBusinessKey)) ||
        value.approval.state !== 'APPROVED' ||
        value.candidate.state !== 'APPROVED' ||
        value.candidate.approvalUsable === false ||
        value.candidate.makerSessionMatches === false ||
        Date.parse(value.candidate.expiresAt) <= Date.now() ||
        !step ||
        !value.reviewToken ||
        !value.candidate.attemptId ||
        !value.candidate.businessIdempotencyKey ||
        step.actionIntentId !== saved.candidate.actionIntentId ||
        step.actionIntentDigest !== saved.candidate.actionIntentDigest ||
        step.resourceId !== resourceId ||
        step.resourceDigest !== saved.candidateDigest
      )
        throw Error('Approval unavailable');
      await sourceUnchanged(saved);
      await performGovernedMakerStepUp({
        actor,
        originalRef: saved.approvalId!,
        candidateDigest: saved.candidateDigest,
        step,
        isCurrent: () => mounted.current && lease.isHeld() && matches(saved),
        verifyCurrent: current,
      });
      await current();
      if (!matches(saved) || conflicting()) throw Error('Original changed');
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
        latest.candidate.businessIdempotencyKey !== value.candidate.businessIdempotencyKey
      )
        throw Error('Approval changed');
      await sourceUnchanged(saved);
      await current();
      const final = await snapshot(saved);
      if (
        !matches(saved) ||
        conflicting() ||
        final.approval.state !== 'APPROVED' ||
        final.candidate.state !== 'APPROVED' ||
        final.candidate.approvalUsable === false ||
        final.candidate.makerSessionMatches === false ||
        Date.parse(final.candidate.expiresAt) <= Date.now() ||
        !final.stepUp ||
        JSON.stringify(final.stepUp) !== JSON.stringify(step) ||
        !final.reviewToken ||
        final.candidate.attemptId !== value.candidate.attemptId ||
        final.candidate.businessIdempotencyKey !== value.candidate.businessIdempotencyKey
      )
        throw Error('Original changed');
      const original = {
        ...saved,
        phase: 'EXECUTING' as const,
        executionReviewToken: final.reviewToken,
        executionAttemptId: final.candidate.attemptId,
        executionBusinessKey: final.candidate.businessIdempotencyKey!,
      };
      save(original);
      try {
        await post({
          command: 'EXECUTE',
          approvalId: original.approvalId,
          reviewToken: original.executionReviewToken,
        });
      } catch {
        /* Original may still be running. */
      }
      const result = await reconcile(original);
      if (result.candidate.state !== 'CONSUMED' || !result.operation)
        setMessage(
          'The original operation is not yet confirmed. Check it again before another attempt.',
        );
    });
  }
  async function continueOriginal() {
    await run(async () => {
      if (!saved || !own || saved.phase !== 'EXECUTING' || !matches(saved))
        throw Error('Original unavailable');
      await current();
      const value = await snapshot(saved);
      if (
        value.candidate.providerExecutionOutcome !== 'NO_EFFECT' ||
        value.candidate.state !== 'APPROVED' ||
        value.approval.state !== 'APPROVED' ||
        value.candidate.approvalUsable !== true ||
        value.candidate.makerSessionMatches !== true ||
        value.candidate.attemptId !== saved.executionAttemptId ||
        value.candidate.businessIdempotencyKey !== saved.executionBusinessKey
      )
        throw Error('Original cannot continue');
      await sourceUnchanged(saved);
      const key = `${providerChangeHistoryPrefix}${saved.requestKey}-${crypto.randomUUID()}`;
      const raw = JSON.stringify(saved);
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || !matches(saved)) throw Error('History not retained');
      const original = { ...saved };
      delete original.executionReviewToken;
      delete original.executionAttemptId;
      delete original.executionBusinessKey;
      save({ ...original, phase: 'APPROVAL' });
      setMessage(
        'The owner confirmed no effect. Authenticate to submit the same approved request.',
      );
    });
  }
  async function archive() {
    await run(async () => {
      if (
        !saved ||
        !own ||
        !matches(saved) ||
        !['PREPARED', 'REQUESTING', 'COMPLETE', 'CLOSED'].includes(saved.phase)
      )
        throw Error('Original unavailable');
      if (saved.phase === 'REQUESTING') {
        const result = await readOriginalApprovalRequest(post, saved);
        if (result.state !== 'EXPIRED_UNUSED' || !lease.isHeld() || !matches(saved))
          throw Error('The owner has not confirmed an expired unused original');
      }
      const key = providerChangeHistoryPrefix + saved.requestKey,
        raw = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== raw) throw Error('History changed');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || !matches(saved)) throw Error('History not retained');
      localStorage.removeItem(providerChangeOriginalKey);
      if (localStorage.getItem(providerChangeOriginalKey) !== null)
        throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return {
    lease,
    saved,
    own,
    sameScope,
    loaded,
    busy,
    message,
    prepare,
    request,
    check,
    approvalRecovery: saved && recovery?.key === saved.requestKey ? recovery.result : undefined,
    execute,
    continueOriginal,
    resume,
    archive,
  };
}
