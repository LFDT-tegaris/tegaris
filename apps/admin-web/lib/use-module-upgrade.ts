'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performWebAuthnStepUp } from '../../../packages/ui-shell/src/bff-client';
import { contractOriginalPresent, legacyContractPresent } from './contract-custody';
import { deploymentOriginalPresent, legacyDeploymentPresent } from './deployment-custody';
import { digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import {
  legacyModuleTransactionPresent,
  moduleLifecycleDraftKey,
} from './module-lifecycle-custody';
import {
  moduleUpgradeAction,
  moduleUpgradeCandidate,
  moduleUpgradeDraftKey,
  moduleUpgradeHistoryPrefix,
  moduleUpgradeOriginal,
  moduleUpgradeOriginalKey,
  moduleUpgradeVerificationKey,
  readModuleUpgradeDraft,
  readModuleUpgradeOriginal,
  readModuleUpgradeSnapshot,
  type ModuleUpgradeDraft,
  type ModuleUpgradeOriginal,
} from './module-upgrade';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionDecisionKey,
  readerAdmissionDraftKey,
} from './reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from './reader-setup';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { verifySessionActor } from './verify-session-actor';
import {
  otherGovernedVerificationPresent,
  sessionChangePending,
  withGovernedVerificationLease,
} from './governed-step-up';
import { readModuleLifecycleSource } from './use-module-lifecycle';
const preview = z.object({
  reviewToken: z.string().min(80).max(1000000),
  preview: z.object({
    kind: z.literal('module-upgrade'),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    candidate: moduleUpgradeCandidate,
    redactedFields: z.array(z.unknown()).length(0),
    authority: z.literal('NONE'),
  }),
});
export function useModuleUpgrade(actor: SimulationActor) {
  const lease = useReaderAdmissionLease(),
    mounted = useRef(false),
    running = useRef(false);
  const [saved, setSaved] = useState<ModuleUpgradeOriginal | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [verificationBlocked, setVerificationBlocked] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readModuleUpgradeOriginal());
      setVerificationBlocked(localStorage.getItem(moduleUpgradeVerificationKey) !== null);
    } catch {
      setSaved(undefined);
      setVerificationBlocked(true);
    }
    setLoaded(true);
    return () => {
      mounted.current = false;
    };
  }, []);
  const own = !!saved && sameSimulationActor(saved.actor, actor);
  function matches(value: ModuleUpgradeOriginal) {
    try {
      return (
        JSON.stringify(readModuleUpgradeOriginal()) ===
        JSON.stringify(moduleUpgradeOriginal.parse(value))
      );
    } catch {
      return false;
    }
  }
  function save(value: ModuleUpgradeOriginal) {
    const checked = moduleUpgradeOriginal.parse(value);
    localStorage.setItem(moduleUpgradeOriginalKey, JSON.stringify(checked));
    if (!matches(checked)) throw Error('Original not retained');
    if (mounted.current) setSaved(checked);
  }
  function conflicting() {
    try {
      return (
        localStorage.getItem(readerAdmissionDecisionKey) !== null ||
        localStorage.getItem(readerAdmissionDraftKey) !== null ||
        localStorage.getItem(moduleLifecycleDraftKey) !== null ||
        localStorage.getItem('openpc:provider-qualification-draft:v1') !== null ||
        localStorage.getItem('openpc:provider-change-draft:v1') !== null ||
        localStorage.getItem('openpc:module-registration-draft:v1') !== null ||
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
      if (mounted.current) {
        setBusy(false);
        try {
          setVerificationBlocked(localStorage.getItem(moduleUpgradeVerificationKey) !== null);
        } catch {
          setVerificationBlocked(true);
        }
      }
    }
  }
  async function snapshot(original: ModuleUpgradeOriginal) {
    if (!original.approvalId || !matches(original)) throw Error('Original unavailable');
    const value = await readModuleUpgradeSnapshot(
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
  async function reconcile(original: ModuleUpgradeOriginal) {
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
      value.operation &&
      ((value.operation.state === 'SUCCEEDED' &&
        value.operation.truthState === 'SUCCESS' &&
        value.result) ||
        (value.operation.state === 'FAILED' && value.operation.truthState === 'FAILED'))
    ) {
      save({ ...original, phase: 'COMPLETE', operationId: value.operation.operationId });
      setMessage(
        'The original operation has a terminal owner result. Read the module separately for current installation and activation.',
      );
    }
    return value;
  }
  async function prepare(draft: ModuleUpgradeDraft) {
    await run(async () => {
      if (!loaded || saved !== null || readModuleUpgradeOriginal() || conflicting())
        throw Error('Original exists');
      const stored = readModuleUpgradeDraft();
      if (
        !stored ||
        JSON.stringify(stored) !== JSON.stringify(draft) ||
        !sameSimulationActor(draft.actor, actor)
      )
        throw Error('Draft changed');
      await current();
      const action = await moduleUpgradeAction();
      const source = await readModuleLifecycleSource(actor, draft.sourceId);
      if (source.state !== 'ACTIVE') throw Error('The anchor is not active');
      const key = crypto.randomUUID();
      const fields = {
        targetRef: source.moduleId,
        expectedRevision: source.revision,
        comparisonDigest: draft.comparisonDigest.trim(),
      };
      if (
        !/^sha256:[0-9a-f]{64}$/u.test(fields.comparisonDigest) ||
        draft.reason.trim().length < 10
      )
        throw Error('Review fields invalid');
      await current();
      if (
        readModuleUpgradeOriginal() ||
        conflicting() ||
        JSON.stringify(readModuleUpgradeDraft()) !== JSON.stringify(draft)
      )
        throw Error('Draft changed');
      const answer = preview.parse(
        await post({
          command: 'PREVIEW',
          kind: 'module-upgrade',
          fields,
          reason: draft.reason.trim(),
          requestKey: key,
        }),
      );
      await current();
      const latestSource = await readModuleLifecycleSource(actor, draft.sourceId);
      const anchor = answer.preview.candidate.members.find(
        (member) => member.targetRef === fields.targetRef,
      );
      if (
        readModuleUpgradeOriginal() ||
        conflicting() ||
        JSON.stringify(readModuleUpgradeDraft()) !== JSON.stringify(draft) ||
        latestSource.state !== 'ACTIVE' ||
        latestSource.revision !== fields.expectedRevision ||
        latestSource.semanticVersion !== source.semanticVersion ||
        latestSource.manifestDigest !== source.manifestDigest ||
        !anchor ||
        anchor.currentVersion !== source.semanticVersion ||
        anchor.currentManifestDigest !== source.manifestDigest ||
        answer.preview.candidate.targetRef !== fields.targetRef ||
        answer.preview.candidate.expectedRevision !== fields.expectedRevision ||
        answer.preview.candidate.evidence.comparisonDigest !== fields.comparisonDigest ||
        answer.preview.candidate.reason !== draft.reason.trim() ||
        answer.preview.candidate.actionIntentId !== action.id ||
        answer.preview.candidate.actionIntentDigest !== action.digest ||
        (await digestJson(answer.preview.candidate)) !== answer.preview.candidateDigest
      )
        throw Error('Preview changed');
      save({
        actor,
        phase: 'PREPARED',
        requestKey: key,
        reviewToken: answer.reviewToken,
        candidateDigest: answer.preview.candidateDigest,
        candidate: answer.preview.candidate,
      });
      localStorage.removeItem(moduleUpgradeDraftKey);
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
      if (!matches(saved) || conflicting()) throw Error('Original changed');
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
      else if (value.candidate.state !== 'CONSUMED' || !value.operation)
        setMessage(
          'The original operation is not yet confirmed. Check it again before another attempt.',
        );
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
        conflicting() ||
        localStorage.getItem(moduleUpgradeVerificationKey) !== null ||
        otherGovernedVerificationPresent(moduleUpgradeVerificationKey)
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
        value.candidate.makerSessionMatches !== true ||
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
      await withGovernedVerificationLease(async () => {
        if (
          otherGovernedVerificationPresent(moduleUpgradeVerificationKey) ||
          sessionChangePending()
        )
          throw Error('Original verification exists');
        let verification: string | undefined;
        await performWebAuthnStepUp({ ...step, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, step, {
          isCurrent: () => mounted.current && lease.isHeld(),
          beforeVerification: async (challenge) => {
            if (
              localStorage.getItem(moduleUpgradeVerificationKey) !== null ||
              otherGovernedVerificationPresent(moduleUpgradeVerificationKey) ||
              sessionChangePending() ||
              !matches(saved)
            )
              throw Error('Original verification exists');
            const bytes = await crypto.subtle.digest(
              'SHA-256',
              new TextEncoder().encode(challenge),
            );
            verification = JSON.stringify({
              actor,
              approvalId: saved.approvalId,
              candidateDigest: saved.candidateDigest,
              challengeDigest: `sha256:${Array.from(new Uint8Array(bytes))
                .map((x) => x.toString(16).padStart(2, '0'))
                .join('')}`,
            });
            if (
              !lease.isHeld() ||
              !matches(saved) ||
              sessionChangePending() ||
              otherGovernedVerificationPresent(moduleUpgradeVerificationKey) ||
              localStorage.getItem(moduleUpgradeVerificationKey) !== null
            )
              throw Error('Original changed');
            localStorage.setItem(moduleUpgradeVerificationKey, verification);
            if (localStorage.getItem(moduleUpgradeVerificationKey) !== verification)
              throw Error('Verification not retained');
          },
        });
        await current();
        if (
          sessionChangePending() ||
          !verification ||
          localStorage.getItem(moduleUpgradeVerificationKey) !== verification
        )
          throw Error('Original verification changed');
        localStorage.removeItem(moduleUpgradeVerificationKey);
        if (localStorage.getItem(moduleUpgradeVerificationKey) !== null)
          throw Error('Original verification retained');
      });
      if (!matches(saved) || conflicting()) throw Error('Original changed');
      const latest = await snapshot(saved);
      if (
        latest.approval.state !== 'APPROVED' ||
        latest.candidate.state !== 'APPROVED' ||
        latest.candidate.approvalUsable === false ||
        latest.candidate.makerSessionMatches !== true ||
        Date.parse(latest.candidate.expiresAt) <= Date.now() ||
        !latest.stepUp ||
        JSON.stringify(latest.stepUp) !== JSON.stringify(step) ||
        !latest.reviewToken ||
        latest.candidate.attemptId !== value.candidate.attemptId ||
        latest.candidate.businessIdempotencyKey !== value.candidate.businessIdempotencyKey ||
        !lease.isHeld() ||
        !matches(saved) ||
        conflicting()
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
        /* Original may still be running. */
      }
      const result = await reconcile(original);
      if (result.candidate.state !== 'CONSUMED' || !result.operation)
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
      const key = moduleUpgradeHistoryPrefix + saved.requestKey,
        raw = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== raw) throw Error('History changed');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || !matches(saved)) throw Error('History not retained');
      localStorage.removeItem(moduleUpgradeOriginalKey);
      if (localStorage.getItem(moduleUpgradeOriginalKey) !== null) throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return {
    lease,
    saved,
    own,
    loaded,
    busy,
    message,
    verificationBlocked,
    prepare,
    request,
    check,
    execute,
    archive,
  };
}
