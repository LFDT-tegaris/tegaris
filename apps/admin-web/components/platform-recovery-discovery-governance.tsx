'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import {
  savedWorkloadReview,
  workloadCertificate,
  workloadState,
} from '../lib/workbench-shared/lib/workload-workflow';
import { discoveryCertificateRecoveryReceiptView } from '../lib/platform-recovery-views';
import { digestJson } from '../lib/deployment-transaction';
import { FloatingTextarea } from './floating-field';
const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  contextEpoch: z.string(),
});
type Actor = z.infer<typeof actorSchema>;
type Receipt = z.infer<typeof discoveryCertificateRecoveryReceiptView>;
type WorkloadState = z.infer<typeof workloadState>;
type Review = z.infer<typeof savedWorkloadReview>;
type Readback =
  | { completed: z.infer<typeof workloadCertificate>; operationId: string }
  | { state: WorkloadState };
const prefix = 'openpc:discovery-certificate-governance:v2:';
const recordSchema = z.object({
  actor: actorSchema,
  enrollmentId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  recoveryId: z.uuidv7(),
  intentDigest: z.string(),
  review: savedWorkloadReview.optional(),
  pending: z
    .object({
      phase: z.enum(['SUBMIT', 'COMMIT', 'APPROVE', 'RESUME']),
      approvalId: z.uuid().optional(),
      candidateDigest: z.string(),
      revision: z.string(),
    })
    .optional(),
  predecessor: z
    .object({ key: z.string().min(1).max(4096), raw: z.string().min(1).max(131072) })
    .optional(),
});
type RecordValue = z.infer<typeof recordSchema>;
export function discoveryRotationOriginalPresent() {
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (!key?.startsWith(prefix) || key.startsWith(`${prefix}history:`)) continue;
      const value = recordSchema.safeParse(JSON.parse(localStorage.getItem(key) ?? 'null'));
      if (!value.success || value.data.pending) return true;
    }
    return false;
  } catch {
    return true;
  }
}
function otherDiscoveryOriginalPresent(actor: Actor, privacyDomainId: string, recoveryId: string) {
  try {
    const legacyPrefix = 'openpc:discovery-certificate-review:';
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (!key) continue;
      if (key.startsWith(prefix) && !key.startsWith(`${prefix}history:`)) {
        const saved = recordSchema.safeParse(JSON.parse(localStorage.getItem(key) ?? 'null'));
        if (!saved.success) return true;
        if (
          saved.data.privacyDomainId === privacyDomainId &&
          saved.data.actor.principalId === actor.principalId &&
          saved.data.actor.participantId === actor.participantId &&
          saved.data.recoveryId !== recoveryId
        )
          return true;
        continue;
      }
      if (!key.startsWith(legacyPrefix)) continue;
      const scope = JSON.parse(key.slice(legacyPrefix.length));
      if (
        !Array.isArray(scope) ||
        scope.length !== 4 ||
        typeof scope[3] !== 'object' ||
        scope[3] === null
      )
        return true;
      if (
        scope[1] === privacyDomainId &&
        scope[3].principalId === actor.principalId &&
        scope[3].participantId === actor.participantId
      )
        return true;
    }
    return false;
  } catch {
    return true;
  }
}
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextEpoch === b.contextEpoch
  );
}
export function PlatformRecoveryDiscoveryGovernance({
  actor,
  enrollmentId,
  privacyDomainId,
  initial,
  lease,
  allowed,
  read,
  onBusyChange,
  rotationState,
  onCase,
}: {
  actor: Actor;
  enrollmentId: string;
  privacyDomainId: string;
  initial: Receipt;
  lease: { state: string; isHeld: () => boolean };
  allowed: boolean;
  read: () => Promise<Readback>;
  onBusyChange: (busy: boolean) => void;
  rotationState?: WorkloadState;
  onCase: (value: Receipt) => void;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const [reason, setReason] = useState(''),
    [status, setStatus] = useState(''),
    [busy, setBusy] = useState(false),
    [, revision] = useState(0),
    active = useRef(true),
    running = useRef(false),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  const key = `${prefix}${actor.participantId}:${actor.principalId}:${initial.recoveryId}`,
    binding = initial.intent.certificateRecovery,
    admins = initial.intent.administrators,
    maker = actor.principalId === admins[0].principalId,
    checker = actor.principalId === admins[1].principalId;
  const candidate = {
    replacedCredentialId: binding.predecessorCredentialId,
    credentialId: binding.successorCredentialId,
    publicKeySpkiDer: binding.successorPublicKeySpkiDer,
  };
  function retainedOriginal() {
    try {
      const found: { key: string; raw: string; review: Review }[] = [];
      const legacyPrefix = 'openpc:discovery-certificate-review:';
      for (let index = 0; index < localStorage.length; index++) {
        const sourceKey = localStorage.key(index);
        if (!sourceKey || sourceKey === key) continue;
        let review: Review | undefined;
        let sourceRecovery: unknown;
        let raw: string | null = null;
        if (sourceKey.startsWith(legacyPrefix)) {
          const scope: unknown = JSON.parse(sourceKey.slice(legacyPrefix.length));
          if (
            !Array.isArray(scope) ||
            scope.length !== 4 ||
            !scope[3] ||
            typeof scope[3] !== 'object'
          )
            return { state: 'conflict' as const };
          if (
            scope[1] !== privacyDomainId ||
            scope[3].principalId !== actor.principalId ||
            scope[3].participantId !== actor.participantId
          )
            continue;
          if (scope[0] !== enrollmentId) return { state: 'conflict' as const };
          sourceRecovery = scope[2];
          raw = localStorage.getItem(sourceKey);
          const parsed = savedWorkloadReview.safeParse(JSON.parse(raw ?? 'null'));
          if (!parsed.success) return { state: 'conflict' as const };
          review = parsed.data;
        } else if (sourceKey.startsWith(prefix) && !sourceKey.startsWith(`${prefix}history:`)) {
          raw = localStorage.getItem(sourceKey);
          const parsed = recordSchema.safeParse(JSON.parse(raw ?? 'null'));
          if (!parsed.success) return { state: 'conflict' as const };
          if (
            parsed.data.privacyDomainId !== privacyDomainId ||
            parsed.data.actor.principalId !== actor.principalId ||
            parsed.data.actor.participantId !== actor.participantId
          )
            continue;
          if (
            parsed.data.enrollmentId !== enrollmentId ||
            parsed.data.pending ||
            parsed.data.predecessor ||
            !parsed.data.review
          )
            return { state: 'conflict' as const };
          sourceRecovery = parsed.data.recoveryId;
          review = parsed.data.review;
        } else continue;
        if (
          !raw ||
          !z.uuid().safeParse(sourceRecovery).success ||
          sourceRecovery === initial.recoveryId ||
          !review ||
          review.resumeSent ||
          review.review.resumeDraft ||
          review.review.mutation !== 'ROTATE' ||
          review.review.resourceId !== binding.predecessorCredentialId ||
          review.review.expectedRevision !== binding.predecessorRevision ||
          review.review.checkerPrincipalId !== admins[1].principalId ||
          (review.approvalRequestId && initial.intent.schemaVersion !== 2) ||
          JSON.stringify(review.review.candidate) !== JSON.stringify(candidate)
        )
          return { state: 'conflict' as const };
        found.push({ key: sourceKey, raw, review });
      }
      return found.length === 1
        ? { state: 'found' as const, value: found[0]! }
        : found.length
          ? { state: 'conflict' as const }
          : { state: 'empty' as const };
    } catch {
      return { state: 'conflict' as const };
    }
  }
  function stored() {
    try {
      const raw = localStorage.getItem(key);
      if (raw === null) return { state: 'empty' as const };
      const parsed = recordSchema.safeParse(JSON.parse(raw));
      if (
        !parsed.success ||
        !same(actor, parsed.data.actor) ||
        parsed.data.enrollmentId !== enrollmentId ||
        parsed.data.privacyDomainId !== privacyDomainId ||
        parsed.data.recoveryId !== initial.recoveryId ||
        parsed.data.intentDigest !== initial.intentDigest
      )
        return { state: 'invalid' as const };
      return { state: 'saved' as const, raw, value: parsed.data };
    } catch {
      return { state: 'invalid' as const };
    }
  }
  function predecessorReview(value: RecordValue) {
    if (!value.predecessor || localStorage.getItem(value.predecessor.key) !== value.predecessor.raw)
      throw Error('Predecessor unavailable');
    const parsed = JSON.parse(value.predecessor.raw);
    let previous: Review | undefined;
    if (value.predecessor.key.startsWith('openpc:discovery-certificate-review:')) {
      const scope: unknown = JSON.parse(
        value.predecessor.key.slice('openpc:discovery-certificate-review:'.length),
      );
      if (
        !Array.isArray(scope) ||
        scope.length !== 4 ||
        scope[0] !== enrollmentId ||
        scope[1] !== privacyDomainId ||
        !z.uuid().safeParse(scope[2]).success ||
        scope[2] === initial.recoveryId ||
        scope[3]?.principalId !== actor.principalId ||
        scope[3]?.participantId !== actor.participantId
      )
        throw Error('Predecessor scope changed');
      previous = savedWorkloadReview.parse(parsed);
    } else {
      const record = recordSchema.parse(parsed);
      if (
        !value.predecessor.key.startsWith(prefix) ||
        value.predecessor.key.startsWith(`${prefix}history:`) ||
        record.enrollmentId !== enrollmentId ||
        record.privacyDomainId !== privacyDomainId ||
        record.recoveryId === initial.recoveryId ||
        record.actor.principalId !== actor.principalId ||
        record.actor.participantId !== actor.participantId ||
        record.pending ||
        record.predecessor
      )
        throw Error('Predecessor scope changed');
      previous = record.review;
    }
    if (
      !previous ||
      previous.resumeSent ||
      previous.review.resumeDraft ||
      previous.review.mutation !== 'ROTATE' ||
      previous.review.resourceId !== binding.predecessorCredentialId ||
      previous.review.expectedRevision !== binding.predecessorRevision ||
      previous.review.checkerPrincipalId !== admins[1].principalId ||
      JSON.stringify(previous.review.candidate) !== JSON.stringify(candidate)
    )
      throw Error('Predecessor changed');
    return previous;
  }
  const saved = lease.state === 'held' ? stored() : { state: 'invalid' as const };
  function save(value: RecordValue, expected: string | null) {
    if (
      !lease.isHeld() ||
      localStorage.getItem(key) !== expected ||
      !recordSchema.safeParse(value).success
    )
      throw Error('Original changed');
    const raw = JSON.stringify(value);
    localStorage.setItem(key, raw);
    if (localStorage.getItem(key) !== raw) throw Error('Original unavailable');
    revision((v) => v + 1);
    return raw;
  }
  function archive(raw: string, operationId: string) {
    if (!lease.isHeld() || localStorage.getItem(key) !== raw) throw Error('Original changed');
    const value = recordSchema.parse(JSON.parse(raw));
    const history = `${prefix}history:${operationId}`,
      prior = localStorage.getItem(history);
    if (prior !== null && prior !== raw) throw Error('History differs');
    if (value.predecessor) {
      if (
        value.predecessor.key === key ||
        (!value.predecessor.key.startsWith('openpc:discovery-certificate-review:') &&
          (!value.predecessor.key.startsWith(prefix) ||
            value.predecessor.key.startsWith(`${prefix}history:`)))
      )
        throw Error('Predecessor scope changed');
      const predecessorHistory = `${history}:predecessor`,
        original = localStorage.getItem(value.predecessor.key),
        archived = localStorage.getItem(predecessorHistory);
      if (
        (original !== value.predecessor.raw && original !== null) ||
        (archived !== null && archived !== value.predecessor.raw) ||
        (original === null && archived === null)
      )
        throw Error('Predecessor changed');
      if (archived === null) localStorage.setItem(predecessorHistory, value.predecessor.raw);
      if (localStorage.getItem(predecessorHistory) !== value.predecessor.raw)
        throw Error('Predecessor history unavailable');
    }
    if (prior === null) localStorage.setItem(history, raw);
    if (localStorage.getItem(history) !== raw) throw Error('History unavailable');
    if (value.predecessor && localStorage.getItem(value.predecessor.key) === value.predecessor.raw)
      localStorage.removeItem(value.predecessor.key);
    localStorage.removeItem(key);
    revision((v) => v + 1);
  }
  async function current(signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
    const value = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(actorSchema)
      .parse(response.ok ? await response.json() : undefined);
    if (!same(actor, value) || !active.current || !lease.isHeld()) throw Error('Context changed');
    const recovery = await fetch('/api/v1/ui/platform-recovery-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enrollmentId,
        privacyDomainId,
        purpose: 'DISCOVERY_CERTIFICATE_REPLACEMENT',
        command: { kind: 'READ', recoveryId: initial.recoveryId },
      }),
      signal,
    });
    const body = z
        .object({ actor: actorSchema, view: discoveryCertificateRecoveryReceiptView })
        .parse(recovery.ok ? await recovery.json() : undefined),
      now = Date.now();
    if (
      !same(actor, body.actor) ||
      body.view.intentDigest !== initial.intentDigest ||
      body.view.enrollmentId !== enrollmentId ||
      body.view.recoveryId !== initial.recoveryId ||
      body.view.state !== 'ACTIVE' ||
      body.view.authority !== 'DISCOVERY_CERTIFICATE_REPLACEMENT_ONLY' ||
      Date.parse(body.view.intent.validFrom) > now ||
      Date.parse(body.view.intent.validUntil) <= now
    )
      throw Error('Recovery lease unavailable');
    return body.view;
  }
  async function post(value: unknown, signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/workload-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...(value as object),
        discoveryRecovery: { enrollmentId, privacyDomainId, recoveryId: initial.recoveryId },
      }),
      signal,
    });
    if (!response.ok) throw Error('Owner unavailable');
    return response.json() as Promise<unknown>;
  }
  async function readResume(originalApprovalRequestId: string, signal: AbortSignal) {
    await current(signal);
    const query = new URLSearchParams({
      lane: 'maker',
      recoveryEnrollmentId: enrollmentId,
      privacyDomainId,
      recoveryId: initial.recoveryId,
      originalApprovalRequestId,
    });
    const response = await fetch(`/api/v1/ui/workload-workbench?${query}`, {
      cache: 'no-store',
      signal,
    });
    const state = workloadState.parse(response.ok ? await response.json() : undefined);
    if (
      !same(actor, state.actor) ||
      state.actor.privacyDomainId !== privacyDomainId ||
      state.approvals.length > 1
    )
      throw Error('Original changed');
    if (state.restoredReview) {
      await verifyReview(state.restoredReview);
      const item = state.approvals[0];
      if (
        state.restoredReview.review.reason !==
          'Resume the retained Discovery certificate rotation with fresh custody and independent approval.' ||
        !item ||
        !matches(item, state.restoredReview) ||
        item.approvalRequestId !==
          `urn:openpc:resource:${state.restoredReview.approvalRequestId}` ||
        !['REQUESTED', 'APPROVED'].includes(item.state)
      )
        throw Error('Successor changed');
    } else if (state.approvals.length) throw Error('Successor unavailable');
    await current(signal);
    return state;
  }
  async function verifyReview(review: Review, expectedResumeId?: string) {
    const r = review.review;
    const resume = !!r.resumeDraft;
    const resumeDigest =
      r.resumeDraft?.expectedRevision && r.resumeDraft.predecessorCandidateId
        ? await digestJson({
            command: 'RESUME',
            actionIntentId: onboardingActions.updateApproval,
            actionIntentDigest: onboardingActionDigests.updateApproval,
            expectedRevision: r.resumeDraft.expectedRevision,
            predecessorCandidateId: r.resumeDraft.predecessorCandidateId,
            expectedAttempt: r.resumeDraft.expectedAttempt,
            candidateDigest: r.candidateDigest,
            reason:
              'Resume the retained Discovery certificate rotation with fresh custody and independent approval.',
            approvalRequestId: `urn:openpc:resource:${r.resumeDraft.approvalRequestId}`,
          })
        : undefined;
    if (
      r.mutation !== 'ROTATE' ||
      r.resourceId !== binding.predecessorCredentialId ||
      r.expectedRevision !== binding.predecessorRevision ||
      r.checkerPrincipalId !== admins[1].principalId ||
      review.resumeSent ||
      (resume
        ? !expectedResumeId ||
          r.resumeDraft?.approvalRequestId !== expectedResumeId ||
          !!review.approvalRequestId ||
          r.stepUp.actionIntentId !== onboardingActions.updateApproval ||
          r.stepUp.actionIntentDigest !== onboardingActionDigests.updateApproval ||
          r.stepUp.resourceId !== expectedResumeId ||
          !resumeDigest ||
          r.stepUp.resourceDigest !== resumeDigest
        : r.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
          r.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
          r.stepUp.resourceId !== r.resourceId ||
          r.stepUp.resourceDigest !== r.candidateDigest) ||
      (await digestJson(r.candidate)) !== r.candidateDigest ||
      (await digestJson(r.candidate)) !== (await digestJson(candidate)) ||
      Date.parse(r.expiresAt) <= Date.now()
    )
      throw Error('Review changed');
  }
  function matches(item: WorkloadState['approvals'][number], review?: Review) {
    return (
      item.proposal.resourceId === binding.predecessorCredentialId &&
      item.proposal.expectedRevision === binding.predecessorRevision &&
      item.proposal.catalogOperationId === 'ID-OP-WORKLOAD-ROTATE' &&
      item.makerSubjectRef === `urn:openpc:resource:${admins[0].principalId}` &&
      item.checkerSubjectRef === `urn:openpc:resource:${admins[1].principalId}` &&
      (!review ||
        (item.candidateDigest === review.review.candidateDigest &&
          item.proposal.candidateDigest === review.review.candidateDigest &&
          item.proposal.approval?.reason === review.review.reason))
    );
  }
  function runStart() {
    if (running.current || !allowed || !lease.isHeld()) throw Error('Coordination unavailable');
    running.current = true;
    setBusy(true);
    onBusyChange(true);
    const run = new AbortController();
    controller.current = run;
    return run;
  }
  function runEnd(run: AbortController) {
    running.current = false;
    onBusyChange(false);
    if (active.current) setBusy(false);
    if (controller.current === run) controller.current = undefined;
  }
  async function prepare() {
    if (governedMakerVerificationPresent()) return;
    let run: AbortController;
    try {
      run = runStart();
    } catch {
      return;
    }
    try {
      if (
        !maker ||
        otherDiscoveryOriginalPresent(actor, privacyDomainId, initial.recoveryId) ||
        stored().state !== 'empty' ||
        reason.trim().length < 10 ||
        reason.trim().length > 1024
      )
        throw Error('Review unavailable');
      await current(run.signal);
      const existing = await read();
      if (!('state' in existing) || existing.state.preapprovalState !== 'ABSENT')
        throw Error('Original exists');
      await current(run.signal);
      const result = savedWorkloadReview.parse(
        await post(
          {
            command: 'PREPARE',
            input: { mutation: 'ROTATE', ...candidate },
            reason: reason.trim(),
            checkerPrincipalId: admins[1].principalId,
            expectedSessionId: actor.sessionId,
          },
          run.signal,
        ),
      );
      if (result.review.reason !== reason.trim() || result.approvalRequestId)
        throw Error('Review changed');
      await verifyReview(result);
      await current(run.signal);
      if (!allowed || stored().state !== 'empty') throw Error('Context changed');
      save(
        {
          actor,
          enrollmentId,
          privacyDomainId,
          recoveryId: initial.recoveryId,
          intentDigest: initial.intentDigest,
          review: result,
        },
        null,
      );
      setStatus('The exact enrolled certificate candidate is ready for review.');
    } catch {
      if (active.current)
        setStatus(
          'The certificate review could not be confirmed. Existing originals were preserved.',
        );
    } finally {
      runEnd(run);
    }
  }
  async function prepareRetained() {
    if (governedMakerVerificationPresent()) return;
    let run: AbortController;
    try {
      run = runStart();
    } catch {
      return;
    }
    try {
      const original = retainedOriginal();
      if (!maker || original.state !== 'found' || stored().state !== 'empty')
        throw Error('Original unavailable');
      if (
        (await digestJson(original.value.review.review.candidate)) !==
          original.value.review.review.candidateDigest ||
        (await digestJson(candidate)) !== original.value.review.review.candidateDigest
      )
        throw Error('Original changed');
      await current(run.signal);
      const result = savedWorkloadReview.parse(
        await post(
          {
            command: 'PREPARE',
            originalReviewToken: original.value.review.reviewToken,
            ...(original.value.review.approvalRequestId
              ? { originalApprovalRequestId: original.value.review.approvalRequestId }
              : {}),
            expectedSessionId: actor.sessionId,
            reason: original.value.review.review.reason,
            checkerPrincipalId: admins[1].principalId,
            input: { mutation: 'ROTATE', ...candidate },
          },
          run.signal,
        ),
      );
      if (
        result.review.reason !== original.value.review.review.reason ||
        result.approvalRequestId ||
        !!result.review.resumeDraft !== !!original.value.review.approvalRequestId
      )
        throw Error('Review changed');
      await verifyReview(result, original.value.review.approvalRequestId);
      await current(run.signal);
      if (
        !allowed ||
        stored().state !== 'empty' ||
        localStorage.getItem(original.value.key) !== original.value.raw
      )
        throw Error('Original changed');
      save(
        {
          actor,
          enrollmentId,
          privacyDomainId,
          recoveryId: initial.recoveryId,
          intentDigest: initial.intentDigest,
          review: result,
          predecessor: { key: original.value.key, raw: original.value.raw },
        },
        null,
      );
      setStatus(
        'The original rotation is retained. Fresh authentication and independent approval are required.',
      );
    } catch {
      if (active.current)
        setStatus('The retained rotation could not be confirmed. Its original remains unchanged.');
    } finally {
      runEnd(run);
    }
  }
  async function reconcileInternal(value: RecordValue, raw: string) {
    const p = value.pending;
    if (!p) throw Error('No original');
    if (p.phase === 'RESUME') {
      if (!p.approvalId || !controller.current) throw Error('Original unavailable');
      if (predecessorReview(value).approvalRequestId !== p.approvalId)
        throw Error('Predecessor changed');
      const state = await readResume(p.approvalId, controller.current.signal);
      if (!state.restoredReview)
        return 'The original resume is not yet confirmed. Keep it and check again.';
      if (state.restoredReview.review.candidateDigest !== p.candidateDigest)
        throw Error('Successor changed');
      save({ ...value, review: state.restoredReview, pending: undefined }, raw);
      return 'The original resume was confirmed. The independent checker must approve the successor.';
    }
    const result = await read();
    if ('completed' in result) {
      if (
        p.phase === 'APPROVE' ||
        (value.review &&
          result.completed.credentialId === value.review.review.candidate.credentialId)
      ) {
        const response = await fetch('/api/v1/ui/platform-recovery-workbench', {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            enrollmentId,
            privacyDomainId,
            purpose: 'DISCOVERY_CERTIFICATE_REPLACEMENT',
            command: { kind: 'READ', recoveryId: initial.recoveryId },
          }),
          signal: controller.current?.signal,
        });
        const caseResult = z
          .object({ actor: actorSchema, view: discoveryCertificateRecoveryReceiptView })
          .parse(response.ok ? await response.json() : undefined);
        if (
          !same(actor, caseResult.actor) ||
          caseResult.view.recoveryId !== initial.recoveryId ||
          caseResult.view.enrollmentId !== enrollmentId ||
          caseResult.view.intentDigest !== initial.intentDigest ||
          caseResult.view.state !== 'COMPLETED' ||
          caseResult.view.authority !== 'NONE' ||
          caseResult.view.completion?.operationId !== result.operationId ||
          caseResult.view.completion.predecessorCredentialId !== binding.predecessorCredentialId ||
          caseResult.view.completion.successorCredentialId !== binding.successorCredentialId
        )
          throw Error('Completed case changed');
        const session = await fetch('/api/v1/ui/local-session', {
          cache: 'no-store',
          signal: controller.current?.signal,
        });
        const latest = z
          .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
          .and(actorSchema)
          .parse(session.ok ? await session.json() : undefined);
        if (!same(actor, latest) || !active.current || !lease.isHeld())
          throw Error('Context changed');
        archive(raw, result.operationId);
        onCase(caseResult.view);
        return 'The owner confirmed the certificate operation; consumer adoption is separate.';
      }
      throw Error('Certificate changed');
    }
    const item = result.state.approvals[0];
    if (!item || item.candidateDigest !== p.candidateDigest || !matches(item, value.review))
      return 'The original action is not yet confirmed. Keep it and check again.';
    const id = item.approvalRequestId.slice(-36);
    if (
      item.approvalRequestId !== `urn:openpc:resource:${id}` ||
      !z.uuid().safeParse(id).success ||
      (p.approvalId && p.approvalId !== id)
    )
      throw Error('Approval changed');
    if (p.phase === 'SUBMIT' && value.review) {
      save(
        { ...value, review: { ...value.review, approvalRequestId: id }, pending: undefined },
        raw,
      );
      return 'The original approval request was confirmed.';
    }
    if (p.phase === 'APPROVE' && item.state === 'APPROVED') {
      archive(raw, id);
      return 'The independent approval was confirmed; the maker must commit.';
    }
    return 'The original action is not yet confirmed. Keep it and check again.';
  }
  async function reconcile() {
    let run: AbortController;
    try {
      run = runStart();
    } catch {
      return;
    }
    try {
      const original = stored();
      if (original.state !== 'saved' || !original.value.pending)
        throw Error('Original unavailable');
      const result = await reconcileInternal(original.value, original.raw);
      if (active.current) setStatus(result);
    } catch {
      if (active.current)
        setStatus('The original action could not be confirmed. It remains saved.');
    } finally {
      runEnd(run);
    }
  }
  async function submitOrCommit(phase: 'SUBMIT' | 'RESUME' | 'COMMIT') {
    if (governedMakerVerificationPresent()) return;
    let run: AbortController;
    try {
      run = runStart();
    } catch {
      return;
    }
    let dispatched = false;
    try {
      const original = stored();
      if (!maker || original.state !== 'saved' || !original.value.review || original.value.pending)
        throw Error('Original unavailable');
      if (
        original.value.predecessor &&
        localStorage.getItem(original.value.predecessor.key) !== original.value.predecessor.raw
      )
        throw Error('Predecessor changed');
      const review = original.value.review;
      if (
        phase === 'RESUME' &&
        predecessorReview(original.value).approvalRequestId !==
          review.review.resumeDraft?.approvalRequestId
      )
        throw Error('Predecessor changed');
      await verifyReview(review, review.review.resumeDraft?.approvalRequestId);
      if (
        (phase === 'SUBMIT' && (review.approvalRequestId || review.review.resumeDraft)) ||
        (phase === 'RESUME' && (!review.review.resumeDraft || review.approvalRequestId)) ||
        (phase === 'COMMIT' && !review.approvalRequestId)
      )
        throw Error('Wrong phase');
      await current(run.signal);
      if (phase === 'RESUME') {
        const state = await readResume(review.review.resumeDraft!.approvalRequestId, run.signal);
        if (state.restoredReview) {
          save({ ...original.value, review: state.restoredReview }, original.raw);
          setStatus(
            'The original resume was already confirmed. The independent checker must approve the successor.',
          );
          return;
        }
      }
      if (phase === 'COMMIT') {
        const state = await read();
        if (
          !('state' in state) ||
          state.state.approvals.length !== 1 ||
          !matches(state.state.approvals[0], review) ||
          state.state.approvals[0].state !== 'APPROVED' ||
          state.state.approvals[0].approvalRequestId !==
            `urn:openpc:resource:${review.approvalRequestId}`
        )
          throw Error('Approval changed');
      }
      const step = review.review.stepUp;
      await performGovernedMakerStepUp({
        actor,
        scope: {
          enrollmentId,
          privacyDomainId,
          recoveryId: initial.recoveryId,
          intentDigest: initial.intentDigest,
        },
        originalRef:
          review.approvalRequestId ??
          review.review.resumeDraft?.approvalRequestId ??
          review.review.resourceId,
        candidateDigest: review.review.candidateDigest,
        step,
        signal: run.signal,
        isCurrent: () => {
          const fresh = stored();
          return (
            active.current &&
            lease.isHeld() &&
            allowed &&
            !run.signal.aborted &&
            fresh.state === 'saved' &&
            fresh.raw === original.raw &&
            (!original.value.predecessor ||
              localStorage.getItem(original.value.predecessor.key) ===
                original.value.predecessor.raw)
          );
        },
        verifyCurrent: async () => {
          await current(run.signal);
        },
      });
      await current(run.signal);
      await verifyReview(review, review.review.resumeDraft?.approvalRequestId);
      if (!allowed || stored().state !== 'saved') throw Error('Original changed');
      if (
        original.value.predecessor &&
        localStorage.getItem(original.value.predecessor.key) !== original.value.predecessor.raw
      )
        throw Error('Predecessor changed');
      if (phase === 'RESUME') {
        const state = await readResume(review.review.resumeDraft!.approvalRequestId, run.signal);
        if (state.restoredReview) {
          save({ ...original.value, review: state.restoredReview }, original.raw);
          setStatus(
            'The original resume was already confirmed. The independent checker must approve the successor.',
          );
          return;
        }
      }
      if (phase === 'COMMIT') {
        const fresh = await read();
        if (
          !('state' in fresh) ||
          fresh.state.approvals.length !== 1 ||
          !matches(fresh.state.approvals[0], review) ||
          fresh.state.approvals[0].state !== 'APPROVED' ||
          fresh.state.approvals[0].approvalRequestId !==
            `urn:openpc:resource:${review.approvalRequestId}`
        )
          throw Error('Approval changed');
      }
      const next = {
          ...original.value,
          pending: {
            phase,
            candidateDigest: review.review.candidateDigest,
            revision: review.review.expectedRevision,
            ...(phase === 'RESUME'
              ? { approvalId: review.review.resumeDraft!.approvalRequestId }
              : review.approvalRequestId
                ? { approvalId: review.approvalRequestId }
                : {}),
          },
        },
        raw = save(next, original.raw);
      dispatched = true;
      await post(
        {
          command: phase,
          reviewToken: review.reviewToken,
          ...(phase === 'COMMIT' ? { approvalRequestId: review.approvalRequestId } : {}),
        },
        run.signal,
      );
      await current(run.signal);
      const message = await reconcileInternal(next, raw);
      if (active.current) setStatus(message);
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original operation may have continued. Check it before another action.'
            : 'The review or authentication could not be confirmed. No operation was sent.',
        );
    } finally {
      runEnd(run);
    }
  }
  async function approve() {
    if (governedMakerVerificationPresent()) return;
    let run: AbortController;
    try {
      run = runStart();
    } catch {
      return;
    }
    let dispatched = false;
    try {
      if (!checker || stored().state !== 'empty') throw Error('Original exists');
      await current(run.signal);
      const value = await read();
      if (!('state' in value) || value.state.approvals.length !== 1)
        throw Error('Approval unavailable');
      const item = value.state.approvals[0],
        id = item.approvalRequestId.slice(-36),
        step = item.stepUp,
        expected = await digestJson({
          actionIntentId: onboardingActions.approveRequest,
          approvalRequestId: item.approvalRequestId,
          candidateDigest: item.candidateDigest,
          expectedRevision: item.revision,
          decision: 'APPROVE',
        });
      if (
        !matches(item) ||
        item.state !== 'REQUESTED' ||
        item.approvalRequestId !== `urn:openpc:resource:${id}` ||
        !z.uuid().safeParse(id).success ||
        step.actionIntentId !== onboardingActions.approveRequest ||
        step.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        step.resourceId !== id ||
        step.resourceDigest !== expected ||
        Date.parse(item.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval changed');
      await performGovernedMakerStepUp({
        actor,
        scope: {
          enrollmentId,
          privacyDomainId,
          recoveryId: initial.recoveryId,
          intentDigest: initial.intentDigest,
        },
        originalRef: id,
        candidateDigest: item.candidateDigest,
        step,
        signal: run.signal,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          allowed &&
          !run.signal.aborted &&
          stored().state === 'empty',
        verifyCurrent: async () => {
          await current(run.signal);
        },
      });
      await current(run.signal);
      const fresh = await read();
      if (
        !('state' in fresh) ||
        fresh.state.approvals.length !== 1 ||
        !matches(fresh.state.approvals[0]) ||
        fresh.state.approvals[0].state !== 'REQUESTED' ||
        fresh.state.approvals[0].approvalRequestId !== item.approvalRequestId ||
        fresh.state.approvals[0].revision !== item.revision ||
        Date.parse(item.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval changed');
      const next: RecordValue = {
          actor,
          enrollmentId,
          privacyDomainId,
          recoveryId: initial.recoveryId,
          intentDigest: initial.intentDigest,
          pending: {
            phase: 'APPROVE',
            approvalId: id,
            candidateDigest: item.candidateDigest,
            revision: item.revision,
          },
        },
        raw = save(next, null);
      dispatched = true;
      await post(
        {
          command: 'APPROVE',
          approvalRequestId: id,
          candidateDigest: item.candidateDigest,
          expectedRevision: item.revision,
        },
        run.signal,
      );
      await current(run.signal);
      const message = await reconcileInternal(next, raw);
      if (active.current) setStatus(message);
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The approval may have continued. Check the original before another decision.'
            : 'The independent approval could not be verified. No decision was sent.',
        );
    } finally {
      runEnd(run);
    }
  }
  const review = saved.state === 'saved' ? saved.value.review : undefined,
    pending = saved.state === 'saved' ? saved.value.pending : undefined,
    retained = maker && saved.state === 'empty' ? retainedOriginal() : { state: 'empty' as const };
  return (
    <Box className="mt-5">
      {saved.state === 'invalid' && (
        <Text className="text-sm text-[var(--ui-error)]">
          Saved rotation custody belongs to another session or is unreadable. It has not been
          changed.
        </Text>
      )}
      {maker &&
        saved.state === 'empty' &&
        otherDiscoveryOriginalPresent(actor, privacyDomainId, initial.recoveryId) && (
          <Text className="text-sm text-[var(--ui-muted)]">
            {retained.state === 'found'
              ? 'A retained certificate rotation can be continued in this recovery case.'
              : 'Saved certificate rotation custody needs original reconciliation before a new review can be prepared.'}
          </Text>
        )}
      {maker && saved.state === 'empty' && retained.state === 'empty' && (
        <div className="max-w-[700px]">
          <FloatingTextarea
            label="Rotation reason"
            required
            rows={3}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
        </div>
      )}
      {review && (
        <Text className="text-sm text-[var(--ui-muted)]">
          Candidate digest: {review.review.candidateDigest}.{' '}
          {review.approvalRequestId
            ? 'The independent checker must approve before commit.'
            : 'Review the enrolled certificate binding before requesting approval.'}
        </Text>
      )}
      <Flex className="mt-4 flex-wrap justify-end gap-2">
        {pending ? (
          <Button
            className="secondary cursor-pointer"
            disabled={busy || !allowed || lease.state !== 'held'}
            onClick={() => void reconcile()}
          >
            Check original rotation action
          </Button>
        ) : maker && saved.state === 'empty' && retained.state === 'found' ? (
          <Button
            className="primary cursor-pointer"
            disabled={busy || verificationBlocked || !allowed || lease.state !== 'held'}
            onClick={() => void prepareRetained()}
          >
            Continue retained rotation
          </Button>
        ) : maker && saved.state === 'empty' ? (
          <Button
            className="primary cursor-pointer"
            disabled={
              busy ||
              verificationBlocked ||
              !allowed ||
              lease.state !== 'held' ||
              retained.state !== 'empty' ||
              otherDiscoveryOriginalPresent(actor, privacyDomainId, initial.recoveryId) ||
              rotationState?.preapprovalState !== 'ABSENT' ||
              reason.trim().length < 10
            }
            onClick={() => void prepare()}
          >
            Prepare certificate rotation
          </Button>
        ) : maker && review ? (
          <Button
            className="primary cursor-pointer"
            disabled={
              busy ||
              verificationBlocked ||
              !allowed ||
              lease.state !== 'held' ||
              (!!review.approvalRequestId && rotationState?.approvals[0]?.state !== 'APPROVED')
            }
            onClick={() =>
              void submitOrCommit(
                review.approvalRequestId
                  ? 'COMMIT'
                  : review.review.resumeDraft
                    ? 'RESUME'
                    : 'SUBMIT',
              )
            }
          >
            {review.approvalRequestId
              ? 'Verify and commit rotation'
              : review.review.resumeDraft
                ? 'Verify and resume original approval'
                : 'Verify and request approval'}
          </Button>
        ) : checker && saved.state === 'empty' ? (
          <Button
            className="primary cursor-pointer"
            disabled={
              busy ||
              verificationBlocked ||
              !allowed ||
              lease.state !== 'held' ||
              rotationState?.approvals[0]?.state !== 'REQUESTED'
            }
            onClick={() => void approve()}
          >
            Verify and approve rotation
          </Button>
        ) : null}
      </Flex>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {status && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </Box>
  );
}
