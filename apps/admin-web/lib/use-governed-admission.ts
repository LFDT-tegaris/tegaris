'use client';
import {
  originalApprovalMessage,
  readOriginalApprovalRequest,
  type OriginalApprovalDisposition,
} from './original-approval-request';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performGovernedMakerStepUp } from './governed-step-up';
import { digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { legacyReaderSetupPresent, readerSetupPresent } from './reader-setup';
import {
  legacyReaderAdmissionPresent,
  type ReaderAdmissionOriginal,
  type ReaderAdmissionSnapshot,
} from './reader-admission';
// These completion field names predate the shared hook and are retained to preserve saved reader originals.
type AdmissionOriginal = Omit<ReaderAdmissionOriginal, 'candidate'> & {
  candidate: Omit<ReaderAdmissionOriginal['candidate'], 'actionIntentId'> & {
    actionIntentId: string;
  };
};
type AdmissionSnapshot = Omit<ReaderAdmissionSnapshot, 'kind'>;
type Source = { ref: string; revision: string; digest: string; state: string };
export type AdmissionAdapter<T extends AdmissionOriginal> = {
  originalKey: string;
  draftKey: string;
  historyPrefix: string;
  kind: string;
  actionId: string;
  readOriginal: () => T | null;
  parseOriginal: (value: unknown) => T;
  readDraft: () => { actor: SimulationActor; sourceId: string; reason: string } | null;
  conflictPresent: () => boolean;
  conflictForAdoption?: (approvalId: string) => boolean;
  archiveExternal?: (original: T) => void;
  actionDigest: () => Promise<string>;
  readSource: (actor: SimulationActor, id: string) => Promise<Source>;
  acceptSource: (value: Source) => boolean;
  previewFields?: (candidate: AdmissionOriginal['candidate']) => Record<string, unknown>;
  parsePreview: (value: unknown) => {
    reviewToken: string;
    preview: { candidateDigest: string; candidate: unknown };
  };
  readSnapshot: (
    actor: SimulationActor,
    id: string,
    signal: AbortSignal,
  ) => Promise<AdmissionSnapshot>;
  readResult: (
    value: unknown,
    actor: SimulationActor,
    candidate: AdmissionOriginal['candidate'],
  ) => { state: string; revision: string } | null;
  terminalMessage: string;
};
function terminal(operation: { state: string; truthState: string } | null | undefined) {
  return (
    (operation?.state === 'SUCCEEDED' && operation.truthState === 'SUCCESS') ||
    (operation?.state === 'FAILED' && operation.truthState === 'FAILED')
  );
}
function closed(value: { approval: { state: string }; candidate: { state: string } }) {
  return (
    ['REJECTED', 'EXPIRED', 'CANCELLED'].includes(value.approval.state) &&
    ['EXPIRED', 'CANCELLED'].includes(value.candidate.state)
  );
}

export function useGovernedAdmission<T extends AdmissionOriginal>(
  actor: SimulationActor,
  id: string,
  adapter: AdmissionAdapter<T>,
) {
  const lease = useReaderAdmissionLease(),
    running = useRef(false),
    mounted = useRef(false);
  const [saved, setSaved] = useState<T | null | undefined>();
  const [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(adapter.readOriginal());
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
    saved.candidate.targetRef === `urn:openpc:resource:${id}`;
  function matches(original: T) {
    try {
      return JSON.stringify(adapter.readOriginal()) === JSON.stringify(original);
    } catch {
      return false;
    }
  }
  function save(input: AdmissionOriginal) {
    const original = adapter.parseOriginal(input);
    localStorage.setItem(adapter.originalKey, JSON.stringify(original));
    if (!matches(original)) throw Error('Original not retained');
    if (mounted.current) setSaved(original);
  }
  async function post(value: unknown) {
    const r = await fetch('/api/v1/ui/transaction-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(value),
    });
    if (!r.ok) throw Error('Owner response unconfirmed');
    return r.json();
  }
  async function run(action: () => Promise<void>) {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await action();
    } catch {
      if (mounted.current)
        setMessage(
          'The request could not be confirmed. Any saved original is preserved; check it before another attempt.',
        );
    } finally {
      running.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  async function prepare(reason: string) {
    await run(async () => {
      if (
        !loaded ||
        saved !== null ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent() ||
        !reason.trim()
      )
        throw Error('Original present');
      const draft = adapter.readDraft();
      if (
        !draft ||
        !sameSimulationActor(draft.actor, actor) ||
        draft.sourceId !== id ||
        draft.reason !== reason
      )
        throw Error('Draft changed');
      const source = await adapter.readSource(actor, id),
        key = crypto.randomUUID(),
        actionDigest = await adapter.actionDigest();
      if (!adapter.acceptSource(source)) throw Error('Source state changed');
      const candidate = {
        actionIntentId: adapter.actionId,
        actionIntentDigest: actionDigest,
        reason: reason.trim(),
        targetRef: source.ref,
        expectedRevision: source.revision,
        inputDigest: source.digest,
      };
      if (
        !lease.isHeld() ||
        adapter.readOriginal() !== null ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      )
        throw Error('Context changed');
      const preview = adapter.parsePreview(
        await post({
          command: 'PREVIEW',
          kind: adapter.kind,
          requestKey: key,
          fields: adapter.previewFields
            ? adapter.previewFields(candidate)
            : {
                targetRef: candidate.targetRef,
                expectedRevision: candidate.expectedRevision,
                inputDigest: candidate.inputDigest,
              },
          reason: candidate.reason,
        }),
      );
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !lease.isHeld() ||
        adapter.readOriginal() !== null ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent() ||
        (await digestJson(candidate)) !== preview.preview.candidateDigest ||
        (await digestJson(preview.preview.candidate)) !== preview.preview.candidateDigest
      )
        throw Error('Review changed');
      save({
        actor,
        phase: 'PREPARED',
        requestKey: key,
        reviewToken: preview.reviewToken,
        candidateDigest: preview.preview.candidateDigest,
        candidate,
      });
      const retainedDraft = adapter.readDraft();
      if (
        retainedDraft &&
        sameSimulationActor(retainedDraft.actor, actor) &&
        retainedDraft.sourceId === id &&
        retainedDraft.reason === reason
      )
        localStorage.removeItem(adapter.draftKey);
      setMessage('Review prepared. Select an independent checker.');
    });
  }
  function otherAdmissionPresent() {
    try {
      return adapter.conflictPresent();
    } catch {
      return true;
    }
  }
  async function adopt(approvalId: string) {
    await run(async () => {
      if (
        !adapter.conflictForAdoption ||
        !loaded ||
        saved !== null ||
        !z.uuidv7().safeParse(approvalId).success ||
        adapter.conflictForAdoption(approvalId) ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent() ||
        adapter.readDraft()
      )
        throw Error('Saved work must be reconciled first');
      const value = await adapter.readSnapshot(actor, approvalId, AbortSignal.timeout(15_000));
      const candidate = value.candidate.candidate;
      const checker = value.approval.checkerSubjectRef?.slice(-36);
      const source = await adapter.readSource(actor, id);
      if (
        value.approval.state !== 'APPROVED' ||
        value.candidate.state !== 'APPROVED' ||
        value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        value.candidate.makerSessionMatches !== true ||
        value.candidate.approvalUsable !== true ||
        !z.uuidv7().safeParse(checker).success ||
        !value.reviewToken ||
        !value.candidate.attemptId ||
        !value.candidate.businessIdempotencyKey ||
        value.operation ||
        Date.parse(value.candidate.expiresAt) <= Date.now() ||
        !adapter.acceptSource(source) ||
        source.ref !== `urn:openpc:resource:${id}` ||
        source.revision !== value.candidate.expectedRevision ||
        (await digestJson(candidate)) !== value.candidate.candidateDigest ||
        !lease.isHeld() ||
        adapter.readOriginal() !== null ||
        adapter.conflictForAdoption(approvalId)
      )
        throw Error('Original approval cannot be continued');
      const original = adapter.parseOriginal({
        actor,
        phase: 'APPROVAL',
        custodyOrigin: 'OWNER_APPROVAL',
        requestKey: value.candidate.attemptId,
        reviewToken: value.reviewToken,
        candidateDigest: value.candidate.candidateDigest,
        candidate,
        checkerId: checker,
        approvalId,
      });
      if (
        original.candidate.targetRef !== source.ref ||
        original.candidate.inputDigest !== source.digest ||
        original.candidate.expectedRevision !== source.revision ||
        original.candidate.actionIntentId !== adapter.actionId ||
        original.candidate.actionIntentDigest !== (await adapter.actionDigest())
      )
        throw Error('Original candidate changed');
      await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15_000));
      if (
        !lease.isHeld() ||
        adapter.readOriginal() !== null ||
        adapter.conflictForAdoption(approvalId)
      )
        throw Error('Original changed');
      save(original);
      setMessage('Original approval retained. Check it before execution.');
    });
  }
  async function request(checkerId: string) {
    await run(async () => {
      if (
        !saved ||
        !own ||
        saved.phase !== 'PREPARED' ||
        !matches(saved) ||
        !z.uuidv7().safeParse(checkerId).success ||
        checkerId === actor.principalId ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      )
        throw Error('Original changed');
      const source = await adapter.readSource(actor, id);
      if (
        !adapter.acceptSource(source) ||
        source.revision !== saved.candidate.expectedRevision ||
        source.digest !== saved.candidate.inputDigest ||
        !lease.isHeld() ||
        !matches(saved) ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      )
        throw Error('Source changed');
      const original = { ...saved, phase: 'REQUESTING' as const, checkerId };
      save(original);
      const answer = z
        .object({ approvalId: z.uuidv7() })
        .parse(
          await post({ command: 'REQUEST_APPROVAL', reviewToken: original.reviewToken, checkerId }),
        );
      if (!lease.isHeld() || !matches(original)) throw Error('Original changed');
      const next = { ...original, phase: 'APPROVAL' as const, approvalId: answer.approvalId };
      save(next);
      const result = await reconcile(next);
      if (mounted.current && !closed(result))
        setMessage('Approval request recorded. An independent checker must review it.');
    });
  }
  async function reconcile(original: T) {
    if (!original.approvalId || !lease.isHeld() || !matches(original))
      throw Error('Original unavailable');
    const value = await adapter.readSnapshot(
      actor,
      original.approvalId,
      new AbortController().signal,
    );
    if (
      !lease.isHeld() ||
      !matches(original) ||
      value.candidate.candidateDigest !== original.candidateDigest ||
      value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      value.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}`
    )
      throw Error('Owner request changed');
    if (original.phase === 'APPROVAL' && closed(value)) {
      save({
        ...original,
        phase: 'CLOSED',
        closure: {
          approvalState: value.approval.state,
          candidateState: value.candidate.state,
          revision: value.approval.revision,
        },
      });
      if (mounted.current)
        setMessage(
          'The owner reports this request is closed. Retain the original before starting another.',
        );
    }
    if (
      original.phase === 'EXECUTING' &&
      value.candidate.state === 'CONSUMED' &&
      value.operation &&
      terminal(value.operation)
    ) {
      const result = adapter.readResult(value.result, actor, original.candidate);
      if (!result) throw Error('Owner result changed');
      save({
        ...original,
        phase: 'COMPLETE',
        completion: {
          operationId: value.operation.operationId,
          state: value.operation.state,
          truthState: value.operation.truthState,
          readerState: result.state,
          readerRevision: result.revision,
        },
      });
      if (mounted.current) setMessage(adapter.terminalMessage);
    }
    return value;
  }
  async function check(continueOriginal = false) {
    await run(async () => {
      if (!saved || !own) throw Error('Original unavailable');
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
      const value = await reconcile(saved);
      if (
        mounted.current &&
        !closed(value) &&
        !(
          saved.phase === 'EXECUTING' &&
          value.candidate.state === 'CONSUMED' &&
          terminal(value.operation)
        )
      )
        setMessage(`Approval: ${value.approval.state}. Candidate: ${value.candidate.state}.`);
    });
  }
  async function execute() {
    await run(async () => {
      if (
        !saved ||
        !own ||
        saved.phase !== 'APPROVAL' ||
        !saved.approvalId ||
        !matches(saved) ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      )
        throw Error('Original unavailable');
      const value = await reconcile(saved),
        step = value.stepUp;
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
        step.actionIntentId !== saved.candidate.actionIntentId ||
        step.actionIntentDigest !== saved.candidate.actionIntentDigest ||
        step.resourceId !== id ||
        step.resourceDigest !== saved.candidateDigest
      )
        throw Error('Approval unavailable');
      const sourceBefore = await adapter.readSource(actor, id);
      if (
        !adapter.acceptSource(sourceBefore) ||
        sourceBefore.revision !== saved.candidate.expectedRevision ||
        sourceBefore.digest !== saved.candidate.inputDigest ||
        !lease.isHeld() ||
        !matches(saved)
      )
        throw Error('Source changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: saved.approvalId!,
        candidateDigest: saved.candidateDigest,
        step,
        isCurrent: () => mounted.current && lease.isHeld() && matches(saved),
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000)),
      });
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !lease.isHeld() ||
        !matches(saved) ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      )
        throw Error('Original changed');
      const latest = await reconcile(saved);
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
      const sourceAfter = await adapter.readSource(actor, id);
      if (
        !adapter.acceptSource(sourceAfter) ||
        sourceAfter.revision !== saved.candidate.expectedRevision ||
        sourceAfter.digest !== saved.candidate.inputDigest ||
        Date.parse(latest.candidate.expiresAt) <= Date.now() ||
        !lease.isHeld() ||
        !matches(saved) ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      )
        throw Error('Source changed');
      const final = await reconcile(saved);
      if (
        final.approval.state !== 'APPROVED' ||
        final.candidate.state !== 'APPROVED' ||
        final.candidate.approvalUsable === false ||
        final.candidate.makerSessionMatches === false ||
        Date.parse(final.candidate.expiresAt) <= Date.now() ||
        !final.stepUp ||
        JSON.stringify(final.stepUp) !== JSON.stringify(step) ||
        !final.reviewToken ||
        final.candidate.attemptId !== value.candidate.attemptId ||
        final.candidate.businessIdempotencyKey !== value.candidate.businessIdempotencyKey ||
        !lease.isHeld() ||
        !matches(saved) ||
        otherAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        readerSetupPresent() ||
        legacyReaderSetupPresent()
      )
        throw Error('Approval changed');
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
        /* The original may still be running. */
      }
      const result = await reconcile(original);
      if (mounted.current && !(result.candidate.state === 'CONSUMED' && terminal(result.operation)))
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
        !['PREPARED', 'REQUESTING', 'COMPLETE', 'CLOSED'].includes(saved.phase)
      )
        throw Error('Original cannot be archived');
      if (saved.phase === 'REQUESTING') {
        const result = await readOriginalApprovalRequest(post, saved);
        if (result.state !== 'EXPIRED_UNUSED' || !lease.isHeld() || !matches(saved))
          throw Error('The owner has not confirmed an expired unused original');
      }
      const key = adapter.historyPrefix + saved.requestKey,
        text = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== text) throw Error('History exists');
      localStorage.setItem(key, text);
      if (localStorage.getItem(key) !== text || !matches(saved))
        throw Error('History not retained');
      adapter.archiveExternal?.(saved);
      if (!matches(saved)) throw Error('Original changed while retaining history');
      localStorage.removeItem(adapter.originalKey);
      if (localStorage.getItem(adapter.originalKey) !== null) throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return {
    lease,
    saved,
    loaded,
    own,
    busy,
    message,
    prepare,
    request,
    check,
    approvalRecovery: saved && recovery?.key === saved.requestKey ? recovery.result : undefined,
    execute,
    archive,
    adopt,
  };
}
