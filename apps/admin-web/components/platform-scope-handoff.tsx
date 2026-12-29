'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { performWebAuthnStepUp } from '../../../packages/ui-shell/src/bff-client';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  governedMakerVerificationPresent,
  notifyGovernedVerificationChange,
  sessionChangePending,
  withGovernedVerificationLease,
} from '../lib/governed-step-up';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { useSession, actorKey } from './session';
import { SessionSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { BackLink } from './back-link';
import { BoundedReferences } from './bounded-references';
import { StatusBadge } from './status-badge';
import { FloatingInput, FloatingTextarea } from './floating-field';
import {
  actorSchema,
  canonical,
  scopeBody,
  reviewSchema,
  validatedReview,
} from '../lib/platform-scope-handoff-review';
import {
  readScopeHandoffOriginal,
  saveScopeHandoffOriginal,
  type ScopeHandoffOriginal,
} from '../lib/platform-scope-handoff-custody';
import { usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import {
  hasPlatformBootstrapOriginal,
  platformScopeHandoffDecisionKey,
  platformScopeHandoffKey,
  platformHandoffVerificationKey,
  otherPlatformBootstrapOriginalPresent,
} from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';

const id = z.uuidv7();
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const metadata = z.object({
  actor: actorSchema,
  administratorLifetime: z.object({
    minimumSeconds: z.number(),
    maximumSeconds: z.number(),
    defaultSeconds: z.number(),
  }),
  suggestedIds: z.object({
    replacementId: id,
    makerEnvelopeId: id,
    makerAssignmentId: id,
    checkerEnvelopeId: id,
    checkerAssignmentId: id,
  }),
});
const sourceSchema = z.object({
  root: z.object({
    platformContextId: id,
    ownerParticipantId: id,
    installationPrivacyDomainId: id,
    platformAuthorityDigest: digest,
  }),
  revision: z.string(),
  epoch: z.string(),
  state: z.string(),
  pending: id.nullable(),
  pendingIntent: z
    .object({ replacementId: id, expectedRevision: z.literal('1'), successorDigest: digest })
    .nullable()
    .optional(),
  affectedTargets: z
    .array(
      z.object({
        participantId: id,
        privacyDomainId: id,
        targetId: id,
        expectedRevision: z.string(),
        capsuleDigest: digest,
        originalWorkId: id,
        originalAttemptId: id,
        activationReceiptDigest: digest,
      }),
    )
    .max(256),
});
const readinessSchema = z
  .object({
    platformContextId: id,
    replacementId: id,
    state: z.string(),
    unacknowledgedTargets: z.number().int().nonnegative(),
    unpreparedAdministrators: z.number().int().nonnegative(),
    readinessDigest: digest,
    rootRevision: z.string(),
    replacementRevision: z.string(),
    predecessorEpoch: z.string(),
    predecessorDigest: digest,
    successorDigest: digest,
    sourceExpiresAtNs: z.string().regex(/^[0-9]+$/u),
    nowNs: z.string().regex(/^[0-9]+$/u),
    targets: z.array(z.object({ targetId: id, ready: z.boolean() })).max(256),
    administrators: z
      .array(z.object({ principalId: id, envelopeId: id, assignmentId: id, ready: z.boolean() }))
      .min(2)
      .max(16),
  })
  .refine(
    (value) =>
      value.targets.filter((target) => !target.ready).length === value.unacknowledgedTargets &&
      value.administrators.filter((admin) => !admin.ready).length ===
        value.unpreparedAdministrators,
  );
const approvalSchema = z.object({
  actor: actorSchema,
  approval: z.object({
    approvalRequestId: z.string(),
    state: z.string(),
    candidateDigest: digest,
    makerSubjectRef: z.string(),
    checkerSubjectRef: z.string().nullable(),
    actionIntentId: z.string(),
    revision: z.string(),
  }),
  candidate: z.object({
    candidateDigest: digest,
    state: z.string(),
    businessIdempotencyKey: z.string().nullable(),
    operationRef: z
      .string()
      .regex(/^urn:openpc:operation:[0-9a-f-]{36}$/u)
      .nullable()
      .optional(),
    canRequestResume: z.boolean().optional(),
    successorApprovalRef: z.string().nullable().optional(),
    predecessorApprovalRef: z.string().nullable().optional(),
    attemptId: z.uuid().optional(),
    attempt: z.string().optional(),
  }),
  body: scopeBody,
  stepUp: z
    .object({
      actionIntentId: z.string(),
      actionIntentDigest: digest,
      resourceId: id,
      resourceDigest: digest,
    })
    .nullable(),
  resumeStepUp: z
    .object({
      actionIntentId: z.string(),
      actionIntentDigest: digest,
      resourceId: id,
      resourceDigest: digest,
    })
    .nullable()
    .optional(),
  resumableReview: reviewSchema.optional(),
  resumePurpose: z
    .object({
      command: z.literal('RESUME'),
      actionIntentId: z.string(),
      actionIntentDigest: digest,
      expectedRevision: z.string(),
      predecessorCandidateId: z.uuid(),
      expectedAttempt: z.string(),
      candidateDigest: digest,
      reason: z.string().min(10).max(1024),
      approvalRequestId: z.string(),
    })
    .strict()
    .optional(),
  custodyCorrespondence: z
    .object({
      retainedReviewTokenDigest: digest,
      approvalRequestId: id,
      candidateDigest: digest,
      businessIdempotencyKey: z.string(),
      checkerPrincipalId: id,
    })
    .optional(),
});
const endpoint = '/api/v1/ui/platform-ceiling-workbench';
const decisionOriginal = z.object({
  actor: actorSchema,
  approvalId: id,
  candidateDigest: digest,
  revision: z.string(),
  makerSubjectRef: z.string(),
});
const list = (value: FormDataEntryValue | null) =>
  String(value ?? '')
    .split(/[\s,]+/u)
    .filter(Boolean);
async function get(query: Record<string, string> = {}) {
  const response = await fetch(`${endpoint}?${new URLSearchParams(query)}`, { cache: 'no-store' });
  if (!response.ok) throw Error('Owner unavailable');
  return response.json() as Promise<unknown>;
}
async function post(body: object) {
  const response = await fetch(endpoint, {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Owner unavailable');
  return response.json() as Promise<unknown>;
}
export function PlatformScopeHandoff() {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  if (session.isError || !session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <Link href="/session">Open session settings</Link>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actorKey(session.data)} />;
}
function Scoped({ actor }: { actor: (string | null | undefined)[] }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = usePlatformBootstrapMakerLease();
  const [source, setSource] = useState<z.infer<typeof sourceSchema>>();
  const [readiness, setReadiness] = useState<z.infer<typeof readinessSchema>>();
  const [saved, setSaved] = useState<ScopeHandoffOriginal | null>();
  const [root, setRoot] = useState('');
  const [replacement, setReplacement] = useState('');
  const [checker, setChecker] = useState('');
  const [reason, setReason] = useState('');
  const [reservation, setReservation] = useState('');
  const [busy, setBusy] = useState(false);
  const [approvalState, setApprovalState] = useState('');
  const [resumeAvailable, setResumeAvailable] = useState(false);
  const [approvalIdInput, setApprovalIdInput] = useState('');
  const [originalApprovalInput, setOriginalApprovalInput] = useState('');
  const [checkerReview, setCheckerReview] = useState<z.infer<typeof approvalSchema>>();
  const [preparationId, setPreparationId] = useState('');
  const [prepared, setPrepared] = useState<z.infer<typeof approvalSchema>>();
  const [decisionPending, setDecisionPending] = useState<boolean>();
  const [message, setMessage] = useState('');
  const running = useRef(false);
  const metadataQuery = useQuery({
    queryKey: ['platform-scope-handoff', ...actor],
    enabled: lease.state === 'held',
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: Infinity,
    queryFn: async () => {
      await current();
      const value = metadata.parse(await get());
      bind(value.actor);
      await current();
      return value;
    },
  });
  const meta = metadataQuery.data;
  async function current() {
    if (!lease.isHeld() || localStorage.getItem('openpc:session-change-attempt:v1') !== null)
      throw Error('Workspace changed');
    await verifyPlatformSession(actor, AbortSignal.timeout(15000));
    if (!lease.isHeld()) throw Error('Workspace changed');
  }
  async function verifyStep(binding: {
    actionIntentId: string;
    actionIntentDigest: string;
    resourceId: string;
    resourceDigest: string;
  }) {
    return withGovernedVerificationLease(async () => {
      if (governedMakerVerificationPresent() || sessionChangePending())
        throw Error('Original verification exists');
      if (localStorage.getItem(platformHandoffVerificationKey) !== null)
        throw Error('Original verification is unresolved');
      let marker: string | undefined;
      await performWebAuthnStepUp({ ...binding, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, binding, {
        isCurrent: lease.isHeld,
        beforeVerification: async (challenge) => {
          if (governedMakerVerificationPresent() || sessionChangePending() || !lease.isHeld())
            throw Error('Original verification exists');
          const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(challenge));
          marker = JSON.stringify({
            actor,
            binding,
            challengeDigest: `sha256:${Array.from(new Uint8Array(bytes))
              .map((byte) => byte.toString(16).padStart(2, '0'))
              .join('')}`,
          });
          if (governedMakerVerificationPresent() || sessionChangePending() || !lease.isHeld())
            throw Error('Original verification is unresolved');
          localStorage.setItem(platformHandoffVerificationKey, marker);
          if (localStorage.getItem(platformHandoffVerificationKey) !== marker)
            throw Error('Original verification not retained');
          notifyGovernedVerificationChange();
        },
      });
      await current();
      if (!marker || localStorage.getItem(platformHandoffVerificationKey) !== marker)
        throw Error('Original verification changed');
      localStorage.removeItem(platformHandoffVerificationKey);
      if (localStorage.getItem(platformHandoffVerificationKey) !== null)
        throw Error('Original verification not cleared');
      notifyGovernedVerificationChange();
    });
  }
  function bind(value: z.infer<typeof actorSchema>) {
    if (
      value.sessionId !== actor[0] ||
      value.principalId !== actor[2] ||
      value.participantId !== actor[3] ||
      value.contextEpoch !== actor[5] ||
      (actor[4] && value.privacyDomainId !== actor[4])
    )
      throw Error('Actor changed');
  }
  async function run(work: () => Promise<void>) {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await current();
      await work();
    } catch {
      setMessage('The owner response could not be confirmed. Saved work remains available.');
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  useEffect(() => {
    if (lease.state !== 'held') return;
    let restored: ScopeHandoffOriginal | null | undefined;
    try {
      restored = readScopeHandoffOriginal();
      setDecisionPending(localStorage.getItem(platformScopeHandoffDecisionKey) !== null);
      setSaved(restored);
      if (restored) {
        setRoot(restored.review.review.body.platformContextId);
        setReplacement(restored.review.review.body.replacementId);
      }
    } catch {
      setSaved(undefined);
      setDecisionPending(true);
      setMessage('The saved handoff cannot be read. It has been preserved.');
    }
  }, [lease.state, actor.join(':')]);
  useEffect(() => {
    if (saved === null && meta) setReplacement((value) => value || meta.suggestedIds.replacementId);
  }, [saved, meta]);
  async function loadSource() {
    await run(async () => {
      const value = z
        .object({ actor: actorSchema, source: sourceSchema })
        .parse(await get({ platformContextId: id.parse(root) }));
      bind(value.actor);
      await current();
      if (
        value.source.root.platformContextId !== root ||
        value.source.root.ownerParticipantId !== value.actor.participantId ||
        value.source.root.installationPrivacyDomainId !== value.actor.privacyDomainId
      )
        throw Error('Source changed');
      setSource(value.source);
      setReadiness(undefined);
    });
  }
  async function loadReadiness() {
    await run(async () => {
      const value = z
        .object({ actor: actorSchema, readiness: readinessSchema })
        .parse(
          await get({ platformContextId: id.parse(root), replacementId: id.parse(replacement) }),
        );
      bind(value.actor);
      await current();
      if (
        value.readiness.platformContextId !== root ||
        value.readiness.replacementId !== replacement
      )
        throw Error('Readiness changed');
      setReadiness(value.readiness);
    });
  }
  async function previewCommit() {
    if (!meta || !readiness || saved !== null) return;
    await run(async () => {
      if (
        hasPlatformBootstrapOriginal() ||
        platformEnvelopeWorkPresent() ||
        readiness.state !== 'WITHDRAWING' ||
        readiness.unacknowledgedTargets !== 0 ||
        readiness.unpreparedAdministrators !== 0 ||
        BigInt(readiness.sourceExpiresAtNs) <= BigInt(Date.now()) * 1000000n ||
        !id.safeParse(checker).success ||
        checker === meta.actor.principalId ||
        reason.trim().length < 10 ||
        (reservation && !id.safeParse(reservation).success)
      )
        throw Error('Readiness unavailable');
      const fresh = z.object({ actor: actorSchema, readiness: readinessSchema }).parse(
        await get({
          platformContextId: readiness.platformContextId,
          replacementId: readiness.replacementId,
        }),
      );
      bind(fresh.actor);
      await current();
      const { nowNs: _freshNow, ...freshSnapshot } = fresh.readiness;
      const { nowNs: _previousNow, ...previousSnapshot } = readiness;
      if (
        canonical(freshSnapshot) !== canonical(previousSnapshot) ||
        BigInt(fresh.readiness.sourceExpiresAtNs) <= BigInt(Date.now()) * 1000000n
      )
        throw Error('Readiness changed');
      const reviewed = await validatedReview(
        await post({
          command: 'PREVIEW_COMMIT',
          platformContextId: readiness.platformContextId,
          replacementId: readiness.replacementId,
          checkerPrincipalId: checker,
          reason: reason.trim(),
          ...(reservation ? { resourceReservationId: reservation } : {}),
        }),
      );
      const body = reviewed.review.body;
      if (
        body.schema !== 'pc.identity.platform-scope-replacement-commit' ||
        body.platformContextId !== readiness.platformContextId ||
        body.replacementId !== readiness.replacementId ||
        body.expectedRootRevision !== readiness.rootRevision ||
        body.expectedReplacementRevision !== readiness.replacementRevision ||
        body.predecessorEpoch !== readiness.predecessorEpoch ||
        body.predecessorDigest !== readiness.predecessorDigest ||
        body.successorDigest !== readiness.successorDigest ||
        body.readinessDigest !== readiness.readinessDigest ||
        body.reason !== reason.trim() ||
        reviewed.review.checkerPrincipalId !== checker
      )
        throw Error('Review changed');
      await current();
      if (hasPlatformBootstrapOriginal() || platformEnvelopeWorkPresent())
        throw Error('Original exists');
      const value: ScopeHandoffOriginal = {
        actor: meta.actor,
        review: reviewed,
        phase: 'REVIEWED',
        ...(reservation ? { resourceReservationId: reservation } : {}),
      };
      saveScopeHandoffOriginal(value, null);
      setSaved(value);
      setApprovalState('');
      setResumeAvailable(false);
    });
  }
  async function preview(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    await run(async () => {
      if (
        !meta ||
        !source ||
        saved !== null ||
        hasPlatformBootstrapOriginal() ||
        platformEnvelopeWorkPresent() ||
        source.state !== 'ACTIVE' ||
        (reservation && !id.safeParse(reservation).success)
      )
        throw Error('Original exists');
      const admins = ['maker', 'checker'].map((prefix) => ({
        principalId: prefix === 'maker' ? meta.actor.principalId : id.parse(checker),
        roleId: id.parse(data.get(`${prefix}RoleId`)),
        envelopeId: id.parse(data.get(`${prefix}EnvelopeId`)),
        assignmentId: id.parse(data.get(`${prefix}AssignmentId`)),
        actionIntentIds: list(data.get(`${prefix}Actions`)),
        resourceIds: list(data.get(`${prefix}Resources`)),
      }));
      if (admins[0]!.principalId === admins[1]!.principalId)
        throw Error('Independent checker required');
      const terminalActionIntentIds = list(data.get('terminalActions'));
      const selection = {
        platformContextId: id.parse(root),
        replacementId: id.parse(replacement),
        administrators: admins,
        ...(terminalActionIntentIds.length ? { terminalActionIntentIds } : {}),
        lifetimeSeconds: Number(data.get('lifetimeSeconds')),
        ...(source.pendingIntent ? { supersedes: source.pendingIntent } : {}),
        reason: reason.trim(),
      };
      const reviewed = await validatedReview(
        await post({
          command: 'PREVIEW_PREPARATION',
          selection,
          ...(reservation ? { resourceReservationId: reservation } : {}),
        }),
      );
      const body = reviewed.review.body;
      const plannedIds = [
        meta.actor.participantId,
        root,
        replacement,
        ...admins.flatMap((item) => [
          item.principalId,
          item.roleId,
          item.envelopeId,
          item.assignmentId,
        ]),
      ];
      const sameSet = (left: string[], right: string[]) =>
        canonical([...new Set(left)].sort()) === canonical([...new Set(right)].sort());
      if (
        body.schema !== 'pc.identity.platform-scope-replacement' ||
        body.platformContextId !== root ||
        body.replacementId !== replacement ||
        body.expectedRootRevision !== source.revision ||
        body.predecessorEpoch !== source.epoch ||
        body.predecessorDigest !== source.root.platformAuthorityDigest ||
        canonical(body.supersedes ?? null) !== canonical(source.pendingIntent ?? null) ||
        reviewed.review.checkerPrincipalId !== checker ||
        body.reason !== selection.reason ||
        body.administrators.length !== 2 ||
        !sameSet(body.successorScope.administration.actionIntentIds, [
          ...admins.flatMap((item) => item.actionIntentIds),
          ...terminalActionIntentIds,
        ]) ||
        body.administrators.some(
          (entry, index) =>
            entry.principalId !== admins[index]!.principalId ||
            entry.roleId !== admins[index]!.roleId ||
            entry.envelopeId !== admins[index]!.envelopeId ||
            entry.assignmentId !== admins[index]!.assignmentId ||
            !sameSet(entry.usable.administration.actionIntentIds, admins[index]!.actionIntentIds) ||
            !sameSet(entry.usable.administration.resourceIds, [
              ...admins[index]!.resourceIds,
              ...plannedIds,
            ]) ||
            canonical(entry.usable) !== canonical(entry.grantable),
        ) ||
        body.affectedTargets.length !== source.affectedTargets.length ||
        source.affectedTargets.some(
          (target) => !body.affectedTargets.some((entry) => canonical(entry) === canonical(target)),
        )
      )
        throw Error('Review changed');
      await current();
      if (hasPlatformBootstrapOriginal() || platformEnvelopeWorkPresent())
        throw Error('Original exists');
      const value: ScopeHandoffOriginal = {
        actor: meta.actor,
        review: reviewed,
        phase: 'REVIEWED',
        ...(reservation ? { resourceReservationId: reservation } : {}),
      };
      saveScopeHandoffOriginal(value, null);
      setSaved(value);
      setApprovalState('');
      setResumeAvailable(false);
    });
  }
  async function validateOriginal(value: ScopeHandoffOriginal) {
    if (
      !meta ||
      JSON.stringify(value.actor) !== JSON.stringify(meta.actor) ||
      JSON.stringify(readScopeHandoffOriginal()) !== JSON.stringify(value)
    )
      throw Error('Original changed');
    const verified = await validatedReview(value.review);
    if (verified.review.checkerPrincipalId === value.actor.principalId)
      throw Error('Checker changed');
  }
  async function readApproval(value: ScopeHandoffOriginal) {
    if (!value.approvalId) throw Error('Approval unavailable');
    const result = approvalSchema.parse(await get({ approvalRequestId: value.approvalId }));
    bind(result.actor);
    await current();
    const candidateHash = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(canonical(result.body)),
    );
    const actual = `sha256:${Array.from(new Uint8Array(candidateHash))
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('')}`;
    if (
      result.approval.approvalRequestId !== `urn:openpc:resource:${value.approvalId}` ||
      result.approval.candidateDigest !== value.review.review.candidateDigest ||
      result.candidate.candidateDigest !== value.review.review.candidateDigest ||
      actual !== value.review.review.candidateDigest ||
      result.candidate.businessIdempotencyKey !== value.review.review.businessIdempotencyKey ||
      result.approval.makerSubjectRef !== `urn:openpc:resource:${value.actor.principalId}` ||
      result.approval.checkerSubjectRef !==
        `urn:openpc:resource:${value.review.review.checkerPrincipalId}`
    )
      throw Error('Approval changed');
    return result;
  }
  async function resumable(value: ScopeHandoffOriginal, observed: z.infer<typeof approvalSchema>) {
    const candidate = observed.candidate,
      step = observed.resumeStepUp,
      purpose = observed.resumePurpose;
    if (
      !value.approvalId ||
      candidate.canRequestResume !== true ||
      candidate.successorApprovalRef !== null ||
      !candidate.attemptId ||
      !candidate.attempt ||
      !/^[1-9][0-9]*$/u.test(candidate.attempt) ||
      !observed.resumableReview ||
      !step ||
      !purpose
    )
      throw Error('Continuation unavailable');
    const review = await validatedReview(observed.resumableReview);
    const bytes = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(canonical(purpose)),
    );
    const purposeDigest = `sha256:${Array.from(new Uint8Array(bytes))
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('')}`;
    if (
      review.approvalRequestId !== value.approvalId ||
      review.review.phase !== value.review.review.phase ||
      !review.review.reviewExpiresAt ||
      review.review.reviewExpiresAt <= Date.now() ||
      review.review.businessIdempotencyKey !== value.review.review.businessIdempotencyKey ||
      review.review.candidateDigest !== value.review.review.candidateDigest ||
      review.review.checkerPrincipalId !== value.review.review.checkerPrincipalId ||
      canonical(review.review.body) !== canonical(value.review.review.body) ||
      purpose.actionIntentId !== onboardingActions.updateApproval ||
      purpose.actionIntentDigest !== onboardingActionDigests.updateApproval ||
      purpose.expectedRevision !== observed.approval.revision ||
      purpose.predecessorCandidateId !== candidate.attemptId ||
      purpose.expectedAttempt !== candidate.attempt ||
      purpose.candidateDigest !== candidate.candidateDigest ||
      purpose.approvalRequestId !== observed.approval.approvalRequestId ||
      step.actionIntentId !== onboardingActions.updateApproval ||
      step.actionIntentDigest !== onboardingActionDigests.updateApproval ||
      step.resourceId !== value.approvalId ||
      step.resourceDigest !== purposeDigest
    )
      throw Error('Continuation binding changed');
    return { review, step };
  }
  function successorMatches(
    predecessor: z.infer<typeof approvalSchema>,
    successor: z.infer<typeof approvalSchema>,
    predecessorId: string,
  ) {
    const previous = predecessor.candidate,
      next = successor.candidate;
    return (
      next.predecessorApprovalRef === `urn:openpc:resource:${predecessorId}` &&
      !!previous.attemptId &&
      !!next.attemptId &&
      previous.attemptId !== next.attemptId &&
      !!previous.attempt &&
      !!next.attempt &&
      /^[1-9][0-9]*$/u.test(previous.attempt) &&
      /^[1-9][0-9]*$/u.test(next.attempt) &&
      BigInt(next.attempt) === BigInt(previous.attempt) + 1n
    );
  }
  async function fetchCheckerReview(approvalId: string) {
    const result = approvalSchema.parse(await get({ approvalRequestId: id.parse(approvalId) }));
    bind(result.actor);
    await current();
    const bytes = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(canonical(result.body)),
    );
    const candidateDigest = `sha256:${Array.from(new Uint8Array(bytes))
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('')}`;
    if (
      result.approval.approvalRequestId !== `urn:openpc:resource:${approvalId}` ||
      result.approval.actionIntentId !== onboardingActions.updateParticipant ||
      result.approval.candidateDigest !== candidateDigest ||
      result.candidate.candidateDigest !== candidateDigest ||
      result.approval.checkerSubjectRef !== `urn:openpc:resource:${result.actor.principalId}` ||
      result.approval.makerSubjectRef === result.approval.checkerSubjectRef
    )
      throw Error('Review changed');
    return result;
  }
  async function loadPreparation() {
    await run(async () => {
      const selected = approvalSchema.parse(
        await get({ approvalRequestId: id.parse(preparationId) }),
      );
      bind(selected.actor);
      await current();
      const bytes = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(canonical(selected.body)),
      );
      const actual = `sha256:${Array.from(new Uint8Array(bytes))
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join('')}`;
      if (
        selected.body.schema !== 'pc.identity.platform-scope-replacement' ||
        selected.approval.approvalRequestId !== `urn:openpc:resource:${preparationId}` ||
        selected.approval.actionIntentId !== onboardingActions.updateParticipant ||
        selected.approval.candidateDigest !== actual ||
        selected.candidate.candidateDigest !== actual ||
        selected.candidate.state !== 'CONSUMED'
      )
        throw Error('Preparation unavailable');
      setPrepared(selected);
      setRoot(selected.body.platformContextId);
      setReplacement(selected.body.replacementId);
      setReadiness(undefined);
    });
  }
  async function lookupChecker() {
    await run(async () => {
      const value = await fetchCheckerReview(approvalIdInput);
      setCheckerReview(value);
      setMessage('Owner approval review loaded.');
    });
  }
  async function checkDecision() {
    await run(async () => {
      const raw = localStorage.getItem(platformScopeHandoffDecisionKey);
      if (!raw) throw Error('Decision unavailable');
      const original = decisionOriginal.parse(JSON.parse(raw));
      if (!meta || JSON.stringify(original.actor) !== JSON.stringify(meta.actor))
        throw Error('Actor changed');
      const checked = await fetchCheckerReview(original.approvalId);
      if (
        checked.approval.state !== 'APPROVED' ||
        checked.approval.candidateDigest !== original.candidateDigest ||
        checked.approval.makerSubjectRef !== original.makerSubjectRef ||
        checked.approval.revision === original.revision ||
        localStorage.getItem(platformScopeHandoffDecisionKey) !== raw
      )
        throw Error('Decision unavailable');
      const history = `openpc:platform-scope-handoff-decision-history:v1:${original.approvalId}`;
      if (localStorage.getItem(history) && localStorage.getItem(history) !== raw)
        throw Error('History differs');
      localStorage.setItem(history, raw);
      if (
        localStorage.getItem(history) !== raw ||
        localStorage.getItem(platformScopeHandoffDecisionKey) !== raw
      )
        throw Error('History unavailable');
      localStorage.removeItem(platformScopeHandoffDecisionKey);
      if (localStorage.getItem(platformScopeHandoffDecisionKey) !== null)
        throw Error('Original not cleared');
      setDecisionPending(false);
      setCheckerReview(checked);
      setMessage('Independent approval recorded.');
    });
  }
  async function approveChecker() {
    if (!checkerReview || !meta) return;
    await run(async () => {
      if (hasPlatformBootstrapOriginal() || platformEnvelopeWorkPresent())
        throw Error('Another original exists');
      const before = await fetchCheckerReview(approvalIdInput),
        binding = before.stepUp;
      const bindingDigest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(
          canonical({
            actionIntentId: onboardingActions.approveRequest,
            approvalRequestId: before.approval.approvalRequestId,
            candidateDigest: before.approval.candidateDigest,
            expectedRevision: before.approval.revision,
            decision: 'APPROVE',
          }),
        ),
      );
      const expected = `sha256:${Array.from(new Uint8Array(bindingDigest))
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join('')}`;
      if (
        before.approval.state !== 'REQUESTED' ||
        before.candidate.state !== 'APPROVAL_REQUESTED' ||
        !binding ||
        binding.actionIntentId !== onboardingActions.approveRequest ||
        binding.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        binding.resourceId !== approvalIdInput ||
        binding.resourceDigest !== expected ||
        before.approval.candidateDigest !== checkerReview.approval.candidateDigest
      )
        throw Error('Review changed');
      await verifyStep(binding);
      const fresh = await fetchCheckerReview(approvalIdInput);
      if (
        fresh.approval.state !== 'REQUESTED' ||
        fresh.approval.revision !== before.approval.revision ||
        fresh.approval.candidateDigest !== before.approval.candidateDigest ||
        hasPlatformBootstrapOriginal()
      )
        throw Error('Approval changed');
      const raw = JSON.stringify(
        decisionOriginal.parse({
          actor: meta.actor,
          approvalId: approvalIdInput,
          candidateDigest: before.approval.candidateDigest,
          revision: before.approval.revision,
          makerSubjectRef: before.approval.makerSubjectRef,
        }),
      );
      localStorage.setItem(platformScopeHandoffDecisionKey, raw);
      if (localStorage.getItem(platformScopeHandoffDecisionKey) !== raw)
        throw Error('Original not retained');
      setDecisionPending(true);
      await post({ command: 'APPROVE', approvalRequestId: approvalIdInput });
      await current();
      const checked = await fetchCheckerReview(approvalIdInput);
      if (
        checked.approval.state !== 'APPROVED' ||
        checked.approval.candidateDigest !== before.approval.candidateDigest ||
        checked.approval.revision === before.approval.revision ||
        localStorage.getItem(platformScopeHandoffDecisionKey) !== raw
      )
        throw Error('Decision unresolved');
      const history = `openpc:platform-scope-handoff-decision-history:v1:${approvalIdInput}`;
      if (localStorage.getItem(history) && localStorage.getItem(history) !== raw)
        throw Error('History differs');
      localStorage.setItem(history, raw);
      if (
        localStorage.getItem(history) !== raw ||
        localStorage.getItem(platformScopeHandoffDecisionKey) !== raw
      )
        throw Error('History unavailable');
      localStorage.removeItem(platformScopeHandoffDecisionKey);
      if (localStorage.getItem(platformScopeHandoffDecisionKey) !== null)
        throw Error('Original not cleared');
      setDecisionPending(false);
      setCheckerReview(checked);
      setMessage('Independent approval recorded.');
    });
  }
  async function submit() {
    if (!saved || saved.phase !== 'REVIEWED') return;
    await run(async () => {
      await validateOriginal(saved);
      if (
        !saved.review.review.reviewExpiresAt ||
        saved.review.review.reviewExpiresAt <= Date.now() ||
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      await verifyStep(saved.review.review.stepUp);
      await validateOriginal(saved);
      if (
        !saved.review.review.reviewExpiresAt ||
        saved.review.review.reviewExpiresAt <= Date.now() ||
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      const pending: ScopeHandoffOriginal = { ...saved, phase: 'SUBMITTING' };
      saveScopeHandoffOriginal(pending, saved);
      setSaved(pending);
      const result = await validatedReview(
        await post({ command: 'SUBMIT', reviewToken: saved.review.reviewToken }),
      );
      if (
        !result.approvalRequestId ||
        result.review.reviewExpiresAt !== saved.review.review.reviewExpiresAt ||
        result.review.candidateDigest !== saved.review.review.candidateDigest ||
        result.review.businessIdempotencyKey !== saved.review.review.businessIdempotencyKey ||
        result.review.checkerPrincipalId !== saved.review.review.checkerPrincipalId
      )
        throw Error('Approval differs');
      const next: ScopeHandoffOriginal = {
        ...pending,
        review: result,
        phase: 'REQUESTED',
        approvalId: result.approvalRequestId,
      };
      saveScopeHandoffOriginal(next, pending);
      setSaved(next);
      await current();
      setMessage('Sent for independent approval.');
    });
  }
  async function checkApproval() {
    if (!saved) return;
    await run(async () => {
      setResumeAvailable(false);
      await validateOriginal(saved);
      const result = await readApproval(saved);
      setApprovalState(result.approval.state);
      try {
        await resumable(saved, result);
        setResumeAvailable(true);
      } catch {
        setResumeAvailable(false);
      }
      setMessage(`Owner approval status: ${result.approval.state}.`);
    });
  }
  async function resumeApproval() {
    if (!saved || saved.phase !== 'REQUESTED' || !saved.approvalId) return;
    await run(async () => {
      await validateOriginal(saved);
      if (
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      const before = await readApproval(saved),
        bound = await resumable(saved, before);
      await verifyStep(bound.step);
      await validateOriginal(saved);
      const refreshed = await readApproval(saved),
        fresh = await resumable(saved, refreshed);
      if (
        canonical(fresh) !== canonical(bound) ||
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Continuation changed');
      await current();
      const pending: ScopeHandoffOriginal = {
        ...saved,
        phase: 'RESUMING',
        resumeReview: fresh.review,
      };
      saveScopeHandoffOriginal(pending, saved);
      setSaved(pending);
      const result = await validatedReview(
        await post({
          command: 'RESUME',
          reviewToken: fresh.review.reviewToken,
          approvalRequestId: saved.approvalId,
        }),
      );
      if (
        !result.approvalRequestId ||
        result.approvalRequestId === saved.approvalId ||
        result.review.reviewExpiresAt !== fresh.review.review.reviewExpiresAt ||
        result.review.candidateDigest !== saved.review.review.candidateDigest ||
        result.review.businessIdempotencyKey !== saved.review.review.businessIdempotencyKey ||
        result.review.checkerPrincipalId !== saved.review.review.checkerPrincipalId ||
        canonical(result.review.body) !== canonical(saved.review.review.body)
      )
        throw Error('Successor changed');
      const successor = await readApproval({ ...pending, approvalId: result.approvalRequestId });
      if (!successorMatches(refreshed, successor, id.parse(saved.approvalId)))
        throw Error('Successor predecessor changed');
      const { resumeReview: _resumeReview, ...rest } = pending;
      const next: ScopeHandoffOriginal = {
        ...rest,
        phase: 'REQUESTED',
        approvalId: result.approvalRequestId,
        review: result,
      };
      saveScopeHandoffOriginal(next, pending);
      setSaved(next);
      setResumeAvailable(false);
      setApprovalState('');
      setMessage('A successor approval was requested for the same handoff.');
    });
  }
  async function reconcilePriorSession() {
    if (!saved || saved.phase !== 'REQUESTED' || !saved.approvalId || !meta) return;
    await run(async () => {
      if (
        saved.actor.principalId !== meta.actor.principalId ||
        saved.actor.participantId !== meta.actor.participantId ||
        saved.actor.privacyDomainId !== meta.actor.privacyDomainId ||
        canonical(saved.actor) === canonical(meta.actor) ||
        canonical(readScopeHandoffOriginal()) !== canonical(saved) ||
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Prior session cannot be reconciled');
      const observed = approvalSchema.parse(
        await post({
          command: 'RECONCILE_APPROVAL_REVIEW',
          approvalRequestId: saved.approvalId,
          retainedReviewToken: saved.review.reviewToken,
        }),
      );
      bind(observed.actor);
      await current();
      const proof = observed.custodyCorrespondence;
      const bytes = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(canonical(saved.review.reviewToken)),
      );
      const tokenDigest = `sha256:${Array.from(new Uint8Array(bytes))
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join('')}`;
      if (
        !proof ||
        proof.retainedReviewTokenDigest !== tokenDigest ||
        proof.approvalRequestId !== saved.approvalId ||
        proof.candidateDigest !== saved.review.review.candidateDigest ||
        proof.businessIdempotencyKey !== saved.review.review.businessIdempotencyKey ||
        proof.checkerPrincipalId !== saved.review.review.checkerPrincipalId ||
        observed.approval.makerSubjectRef !== `urn:openpc:resource:${meta.actor.principalId}` ||
        observed.approval.checkerSubjectRef !==
          `urn:openpc:resource:${saved.review.review.checkerPrincipalId}` ||
        observed.approval.approvalRequestId !== `urn:openpc:resource:${saved.approvalId}` ||
        observed.approval.actionIntentId !== onboardingActions.updateParticipant ||
        observed.approval.candidateDigest !== saved.review.review.candidateDigest ||
        observed.candidate.candidateDigest !== saved.review.review.candidateDigest ||
        observed.candidate.businessIdempotencyKey !== saved.review.review.businessIdempotencyKey ||
        canonical(observed.body) !== canonical(saved.review.review.body)
      )
        throw Error('Prior custody does not correspond');
      const bound = await resumable(saved, observed);
      await current();
      const raw = JSON.stringify(saved),
        history = `openpc:platform-scope-handoff-session-history:v1:${tokenDigest}`;
      if (localStorage.getItem(history) !== null && localStorage.getItem(history) !== raw)
        throw Error('Prior custody history differs');
      localStorage.setItem(history, raw);
      if (
        localStorage.getItem(history) !== raw ||
        canonical(readScopeHandoffOriginal()) !== canonical(saved) ||
        governedMakerVerificationPresent()
      )
        throw Error('Prior custody not retained');
      const next: ScopeHandoffOriginal = { ...saved, actor: meta.actor, review: bound.review };
      saveScopeHandoffOriginal(next, saved);
      setSaved(next);
      setApprovalState(observed.approval.state);
      setResumeAvailable(true);
      setMessage('The owner matched the prior session to this unchanged handoff.');
    });
  }
  async function checkResume() {
    if (!saved || saved.phase !== 'RESUMING' || !saved.approvalId || !saved.resumeReview) return;
    await run(async () => {
      await validateOriginal(saved);
      const predecessor = await readApproval(saved),
        ref = predecessor.candidate.successorApprovalRef;
      if (!ref || !/^urn:openpc:resource:[0-9a-f-]{36}$/u.test(ref))
        throw Error('Original continuation is unresolved');
      const approvalId = id.parse(ref.slice(-36));
      const successor = await readApproval({ ...saved, approvalId });
      if (!successorMatches(predecessor, successor, id.parse(saved.approvalId)))
        throw Error('Successor predecessor changed');
      const resumeReview = await validatedReview(saved.resumeReview);
      if (
        resumeReview.approvalRequestId !== saved.approvalId ||
        resumeReview.review.phase !== saved.review.review.phase ||
        resumeReview.review.checkerPrincipalId !== saved.review.review.checkerPrincipalId ||
        resumeReview.review.candidateDigest !== saved.review.review.candidateDigest ||
        resumeReview.review.businessIdempotencyKey !== saved.review.review.businessIdempotencyKey ||
        canonical(resumeReview.review.body) !== canonical(saved.review.review.body)
      )
        throw Error('Original continuation changed');
      await current();
      const { resumeReview: _resumeReview, ...rest } = saved;
      const next: ScopeHandoffOriginal = {
        ...rest,
        phase: 'REQUESTED',
        approvalId,
        review: { ...resumeReview, approvalRequestId: approvalId },
      };
      saveScopeHandoffOriginal(next, saved);
      setSaved(next);
      setResumeAvailable(false);
      setApprovalState(successor.approval.state);
      setMessage('The original continuation was found.');
    });
  }
  async function recoverApproval() {
    if (!saved || saved.phase !== 'SUBMITTING') return;
    await run(async () => {
      await validateOriginal(saved);
      const approvalId = id.parse(originalApprovalInput);
      const result = await readApproval({ ...saved, approvalId });
      if (!['REQUESTED', 'APPROVED'].includes(result.approval.state))
        throw Error('Approval unavailable');
      const next: ScopeHandoffOriginal = { ...saved, approvalId, phase: 'REQUESTED' };
      saveScopeHandoffOriginal(next, saved);
      setSaved(next);
      setApprovalState(result.approval.state);
      setMessage('The original approval was found.');
    });
  }
  async function execute() {
    if (!saved || saved.phase !== 'REQUESTED' || !saved.approvalId) return;
    await run(async () => {
      await validateOriginal(saved);
      if (
        !saved.review.review.reviewExpiresAt ||
        saved.review.review.reviewExpiresAt <= Date.now() ||
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      let selected = await readApproval(saved);
      if (selected.approval.state !== 'APPROVED' || selected.candidate.state !== 'APPROVED')
        throw Error('Approval unavailable');
      await verifyStep(saved.review.review.stepUp);
      await validateOriginal(saved);
      if (
        !saved.review.review.reviewExpiresAt ||
        saved.review.review.reviewExpiresAt <= Date.now() ||
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      selected = await readApproval(saved);
      if (selected.approval.state !== 'APPROVED' || selected.candidate.state !== 'APPROVED')
        throw Error('Approval changed');
      const pending: ScopeHandoffOriginal = { ...saved, phase: 'EXECUTING' };
      saveScopeHandoffOriginal(pending, saved);
      setSaved(pending);
      const result = z
        .object({
          actor: actorSchema,
          result: z.object({
            replacementId: id,
            successorDigest: digest,
            state: z.enum(['WITHDRAWING', 'COMMITTED']),
            revision: z.string(),
            operationId: id,
            platformAuthorityEpoch: z.string().optional(),
          }),
        })
        .parse(
          await post({
            command: 'EXECUTE',
            reviewToken: saved.review.reviewToken,
            approvalRequestId: saved.approvalId,
          }),
        );
      bind(result.actor);
      if (
        result.result.replacementId !== saved.review.review.body.replacementId ||
        result.result.state !==
          (saved.review.review.phase === 'PREPARE' ? 'WITHDRAWING' : 'COMMITTED') ||
        result.result.revision !== (saved.review.review.phase === 'PREPARE' ? '1' : '2') ||
        (saved.review.review.body.schema === 'pc.identity.platform-scope-replacement-commit' &&
          (result.result.successorDigest !== saved.review.review.body.successorDigest ||
            result.result.platformAuthorityEpoch !==
              (BigInt(saved.review.review.body.predecessorEpoch) + 1n).toString()))
      )
        throw Error('Outcome changed');
      const next: ScopeHandoffOriginal = {
        ...pending,
        phase: 'COMPLETE',
        result: {
          replacementId: result.result.replacementId,
          successorDigest: result.result.successorDigest,
          state: result.result.state,
          revision: result.result.revision,
          operationId: result.result.operationId,
        },
      };
      saveScopeHandoffOriginal(next, pending);
      setSaved(next);
      await current();
      setMessage(
        result.result.state === 'WITHDRAWING'
          ? 'Withdrawal started. Check target and administrator readiness.'
          : 'Successor authority committed.',
      );
    });
  }
  async function reconcileExecution() {
    if (!saved || saved.phase !== 'EXECUTING') return;
    await run(async () => {
      await validateOriginal(saved);
      const original = await readApproval(saved);
      const operation = original.candidate.operationRef;
      if (original.candidate.state !== 'CONSUMED' || !operation)
        throw Error('Original execution is unresolved');
      const operationId = id.parse(operation.slice(-36));
      const body = saved.review.review.body;
      const observed = z.object({ actor: actorSchema, readiness: readinessSchema }).parse(
        await get({
          platformContextId: body.platformContextId,
          replacementId: body.replacementId,
        }),
      );
      bind(observed.actor);
      const readiness = observed.readiness;
      const expectedState = saved.review.review.phase === 'PREPARE' ? 'WITHDRAWING' : 'COMMITTED';
      if (
        readiness.platformContextId !== body.platformContextId ||
        readiness.replacementId !== body.replacementId ||
        readiness.predecessorEpoch !== body.predecessorEpoch ||
        readiness.predecessorDigest !== body.predecessorDigest ||
        readiness.state !== expectedState ||
        (body.schema === 'pc.identity.platform-scope-replacement-commit' &&
          readiness.successorDigest !== body.successorDigest)
      )
        throw Error('Original execution is unresolved');
      await current();
      const next: ScopeHandoffOriginal = {
        ...saved,
        phase: 'COMPLETE',
        result: {
          replacementId: body.replacementId,
          successorDigest: readiness.successorDigest,
          state: expectedState,
          revision: expectedState === 'WITHDRAWING' ? '1' : '2',
          operationId,
        },
      };
      saveScopeHandoffOriginal(next, saved);
      setSaved(next);
      setMessage('The exact original execution was confirmed by its owner records.');
    });
  }
  async function retainCompleted() {
    if (!saved?.result || saved.phase !== 'COMPLETE') return;
    await run(async () => {
      await validateOriginal(saved);
      const original = await readApproval(saved);
      if (
        original.candidate.state !== 'CONSUMED' ||
        original.candidate.operationRef !== `urn:openpc:operation:${saved.result!.operationId}`
      )
        throw Error('Original operation is not confirmed');
      const checked = z.object({ actor: actorSchema, readiness: readinessSchema }).parse(
        await get({
          platformContextId: saved.review.review.body.platformContextId,
          replacementId: saved.result!.replacementId,
        }),
      );
      bind(checked.actor);
      await current();
      if (
        checked.readiness.replacementId !== saved.result!.replacementId ||
        checked.readiness.platformContextId !== saved.review.review.body.platformContextId ||
        checked.readiness.successorDigest !== saved.result!.successorDigest ||
        checked.readiness.predecessorDigest !== saved.review.review.body.predecessorDigest ||
        checked.readiness.predecessorEpoch !== saved.review.review.body.predecessorEpoch ||
        checked.readiness.state !== saved.result!.state
      )
        throw Error('Owner state changed');
      const raw = JSON.stringify(saved),
        key = `openpc:platform-scope-handoff-history:v1:${saved.result!.operationId}`;
      const existing = localStorage.getItem(key);
      if (existing !== null && existing !== raw) throw Error('History differs');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || JSON.stringify(readScopeHandoffOriginal()) !== raw)
        throw Error('History unavailable');
      localStorage.removeItem('openpc:platform-scope-handoff-original:v1');
      if (readScopeHandoffOriginal() !== null) throw Error('Original not cleared');
      setRoot(checked.readiness.platformContextId);
      setReplacement(checked.readiness.replacementId);
      if (saved.review.review.phase === 'PREPARE' && saved.approvalId)
        setPreparationId(saved.approvalId);
      setReadiness(checked.readiness);
      setSaved(null);
      setApprovalState('');
      setResumeAvailable(false);
      setMessage('The completed original was retained.');
    });
  }
  async function retainUnsubmitted() {
    if (!saved || saved.phase !== 'REVIEWED') return;
    await run(async () => {
      await validateOriginal(saved);
      if (
        otherPlatformBootstrapOriginalPresent(platformScopeHandoffKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      const bytes = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(canonical(saved.review.reviewToken)),
      );
      const tokenDigest = `sha256:${Array.from(new Uint8Array(bytes))
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join('')}`;
      await current();
      const raw = JSON.stringify(saved),
        history = `openpc:platform-scope-handoff-draft:v1:${tokenDigest}`;
      if (localStorage.getItem(history) !== null && localStorage.getItem(history) !== raw)
        throw Error('Draft history differs');
      localStorage.setItem(history, raw);
      if (
        localStorage.getItem(history) !== raw ||
        canonical(readScopeHandoffOriginal()) !== canonical(saved)
      )
        throw Error('Draft not retained');
      localStorage.removeItem(platformScopeHandoffKey);
      if (readScopeHandoffOriginal() !== null) throw Error('Draft not cleared');
      setSaved(null);
      setApprovalState('');
      setResumeAvailable(false);
      setMessage('The unsubmitted review was retained.');
    });
  }
  const ownOriginal = !!saved && !!meta && canonical(saved.actor) === canonical(meta.actor);
  const priorSession =
    !!saved &&
    !!meta &&
    !ownOriginal &&
    saved.actor.principalId === meta.actor.principalId &&
    saved.actor.participantId === meta.actor.participantId &&
    saved.actor.privacyDomainId === meta.actor.privacyDomainId;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/platform">Platform administration</BackLink>
      <h1>Platform authority handoff</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review a successor ceiling and its administrators. Runtime withdrawal, preparation and final
        activation are separate stages.
      </Text>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {metadataQuery.isError && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          Platform handoff information is unavailable.{' '}
          <Button onClick={() => void metadataQuery.refetch()}>Try again</Button>
        </Text>
      )}
      {lease.state !== 'held' && (
        <Box role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {lease.state === 'busy'
            ? 'Another Platform workflow is open in this browser.'
            : lease.state === 'unavailable'
              ? 'Platform workflow coordination is unavailable.'
              : 'Checking Platform workflow coordination…'}{' '}
          {lease.state !== 'checking' && <Button onClick={lease.retry}>Check again</Button>}
        </Box>
      )}
      <Box className="mt-7 border-b border-[var(--ui-border)] pb-6">
        <h2>Independent approval</h2>
        <FloatingInput
          label="Approval ID"
          value={approvalIdInput}
          onChange={(event) => {
            setApprovalIdInput(event.target.value);
            setCheckerReview(undefined);
          }}
        />
        <Flex className="gap-2">
          <Button
            disabled={busy || lease.state !== 'held' || !id.safeParse(approvalIdInput).success}
            onClick={() => void lookupChecker()}
          >
            Read approval
          </Button>
          {decisionPending && (
            <Button disabled={busy || lease.state !== 'held'} onClick={() => void checkDecision()}>
              Check original decision
            </Button>
          )}
        </Flex>
        {checkerReview && (
          <Box className="mt-4">
            <DetailRow label="Approval" help="The owner-recorded decision status.">
              <StatusBadge label={checkerReview.approval.state} />
            </DetailRow>
            <DetailRow label="Candidate digest" help="The exact owner candidate being reviewed.">
              <CopyValue label="candidate digest" value={checkerReview.approval.candidateDigest} />
            </DetailRow>
            <DetailRow
              label="Replacement"
              help="The Platform replacement covered by this decision."
            >
              <CopyValue label="replacement ID" value={checkerReview.body.replacementId} />
            </DetailRow>
            <DetailRow label="Reason" help="The reason bound to this request.">
              {checkerReview.body.reason}
            </DetailRow>
            <details className="mt-4">
              <summary className="cursor-pointer text-sm font-semibold">
                View exact candidate
              </summary>
              <pre className="mt-3 max-h-96 overflow-auto rounded border border-[var(--ui-border)] p-3 text-xs">
                {JSON.stringify(checkerReview.body, null, 2)}
              </pre>
            </details>
            {checkerReview.body.schema === 'pc.identity.platform-scope-replacement' &&
              checkerReview.body.administrators.map((admin, index) => (
                <Box key={admin.principalId} className="mt-4">
                  <h3>Successor administrator {index + 1}</h3>
                  <DetailRow label="Principal" help="The nominated principal.">
                    <CopyValue label="principal ID" value={admin.principalId} />
                  </DetailRow>
                  <DetailRow label="Role" help="The nominated role.">
                    <CopyValue label="role ID" value={admin.roleId} />
                  </DetailRow>
                  <DetailRow label="Actions" help="The reviewed administration actions.">
                    <BoundedReferences
                      values={admin.usable.administration.actionIntentIds}
                      label="administrative actions"
                    />
                  </DetailRow>
                  <DetailRow label="Resources" help="The reviewed finite resources.">
                    <details>
                      <summary className="cursor-pointer text-[var(--ui-link)]">
                        View {admin.usable.administration.resourceIds.length} resources
                      </summary>
                      <BoundedReferences
                        values={admin.usable.administration.resourceIds}
                        label="resources"
                      />
                    </details>
                  </DetailRow>
                </Box>
              ))}
            {checkerReview.approval.state === 'REQUESTED' && (
              <Flex className="mt-4 justify-end">
                <Button
                  disabled={
                    busy ||
                    verificationBlocked ||
                    lease.state !== 'held' ||
                    decisionPending !== false
                  }
                  onClick={() => void approveChecker()}
                >
                  Approve with authenticator
                </Button>
              </Flex>
            )}
          </Box>
        )}
      </Box>
      <Box className="mt-7 border-b border-[var(--ui-border)] pb-6">
        <h2>Successor administrators</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Load the consumed preparation to work with its exact nominated administrators.
        </Text>
        <FloatingInput
          label="Preparation approval ID"
          value={preparationId}
          onChange={(event) => {
            setPreparationId(event.target.value);
            setPrepared(undefined);
          }}
        />
        <Button
          disabled={busy || lease.state !== 'held' || !id.safeParse(preparationId).success}
          onClick={() => void loadPreparation()}
        >
          Load preparation
        </Button>
        {prepared?.body.schema === 'pc.identity.platform-scope-replacement' &&
          prepared.body.administrators.map((admin, index) => (
            <Box key={admin.principalId} className="mt-4">
              <h3>Successor administrator {index + 1}</h3>
              <DetailRow label="Principal" help="The administrator from the consumed preparation.">
                <CopyValue label="principal ID" value={admin.principalId} />
              </DetailRow>
              <DetailRow label="Envelope" help="The exact declared envelope.">
                <CopyValue label="envelope ID" value={admin.envelopeId} />
              </DetailRow>
              <Link
                className="secondary mt-3 inline-flex"
                href={`/platform/participants/${prepared.actor.participantId}/authority/create?${new URLSearchParams({ preparation: preparationId, principal: admin.principalId })}`}
              >
                Prepare declared envelope
              </Link>
              <Link
                className="secondary mt-3 ml-2 inline-flex"
                href={`/platform/handoff/assignments/create?${new URLSearchParams({ preparation: preparationId, principal: admin.principalId })}`}
              >
                Prepare declared assignment
              </Link>
            </Box>
          ))}
      </Box>
      <div className="mt-6 grid gap-3 md:grid-cols-2">
        <FloatingInput
          label="Platform context ID"
          value={root}
          onChange={(event) => {
            setRoot(event.target.value);
            setSource(undefined);
            setReadiness(undefined);
          }}
        />
        <FloatingInput
          label="Replacement ID"
          value={replacement}
          onChange={(event) => {
            setReplacement(event.target.value);
            setReadiness(undefined);
          }}
        />
      </div>
      <Flex className="gap-2">
        <Button
          disabled={busy || lease.state !== 'held' || !id.safeParse(root).success}
          onClick={() => void loadSource()}
        >
          Load current ceiling
        </Button>
        <Button
          disabled={
            busy ||
            lease.state !== 'held' ||
            !id.safeParse(root).success ||
            !id.safeParse(replacement).success
          }
          onClick={() => void loadReadiness()}
        >
          Check readiness
        </Button>
      </Flex>
      {source && (
        <Box className="mt-6">
          <DetailRow label="Current state" help="The owner-recorded Platform authority state.">
            <StatusBadge label={source.state} />
          </DetailRow>
          <DetailRow label="Authority epoch" help="The current Platform authority epoch.">
            {source.epoch}
          </DetailRow>
          <DetailRow label="Affected targets" help="The complete owner-selected runtime cohort.">
            {source.affectedTargets.length}
          </DetailRow>
        </Box>
      )}
      {readiness && (
        <Box className="mt-6">
          <DetailRow label="Replacement status" help="The owner-recorded replacement state.">
            <StatusBadge label={readiness.state} />
          </DetailRow>
          <DetailRow
            label="Targets awaiting withdrawal"
            help="Runtime targets still awaiting an acknowledgement."
          >
            {readiness.unacknowledgedTargets}
          </DetailRow>
          <DetailRow
            label="Administrators not ready"
            help="Successor administrators awaiting their declared authority."
          >
            {readiness.unpreparedAdministrators}
          </DetailRow>
          <DetailRow label="Readiness digest" help="The exact owner readiness observation.">
            <CopyValue label="readiness digest" value={readiness.readinessDigest} />
          </DetailRow>
        </Box>
      )}
      {readiness &&
        readiness.state === 'WITHDRAWING' &&
        readiness.unacknowledgedTargets === 0 &&
        readiness.unpreparedAdministrators === 0 &&
        saved === null && (
          <Box className="mt-6">
            <h2>Review final confirmation</h2>
            <FloatingInput
              label="Reserved approval operation ID, optional"
              value={reservation}
              onChange={(event) => setReservation(event.target.value)}
            />
            <FloatingInput
              label="Independent checker principal ID"
              value={checker}
              onChange={(event) => setChecker(event.target.value)}
              required
            />
            <FloatingTextarea
              label="Reason"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              required
              maxLength={1024}
            />
            <Flex className="justify-end">
              <Button
                disabled={
                  busy ||
                  !lease.isHeld() ||
                  !id.safeParse(checker).success ||
                  reason.trim().length < 10
                }
                onClick={() => void previewCommit()}
              >
                Review final confirmation
              </Button>
            </Flex>
          </Box>
        )}
      {source && meta && saved === null && (
        <form className="mt-8" onSubmit={(event) => void preview(event)}>
          <h2>Prepare successor authority</h2>
          <FloatingInput
            label="Independent checker principal ID"
            value={checker}
            required
            onChange={(event) => setChecker(event.target.value)}
          />
          <FloatingInput
            label="Administrator lifetime in seconds"
            name="lifetimeSeconds"
            type="number"
            min={meta.administratorLifetime.minimumSeconds}
            max={meta.administratorLifetime.maximumSeconds}
            defaultValue={meta.administratorLifetime.defaultSeconds}
            required
          />
          <FloatingTextarea label="Additional terminal action IDs" name="terminalActions" />
          <FloatingInput
            label="Reserved approval operation ID, optional"
            value={reservation}
            onChange={(event) => setReservation(event.target.value)}
          />
          <div className="grid gap-4 lg:grid-cols-2">
            {(['maker', 'checker'] as const).map((prefix) => (
              <fieldset key={prefix}>
                <legend>{prefix === 'maker' ? 'Maker' : 'Checker'} successor administration</legend>
                {(['RoleId', 'EnvelopeId', 'AssignmentId'] as const).map((field) => (
                  <FloatingInput
                    key={field}
                    label={`${prefix === 'maker' ? 'Maker' : 'Checker'} ${field === 'RoleId' ? 'role' : field === 'EnvelopeId' ? 'envelope' : 'assignment'} ID`}
                    name={`${prefix}${field}`}
                    defaultValue={
                      field === 'EnvelopeId'
                        ? meta.suggestedIds[`${prefix}EnvelopeId`]
                        : field === 'AssignmentId'
                          ? meta.suggestedIds[`${prefix}AssignmentId`]
                          : ''
                    }
                    required
                  />
                ))}
                <FloatingTextarea
                  label={`${prefix === 'maker' ? 'Maker' : 'Checker'} action IDs`}
                  name={`${prefix}Actions`}
                  required
                />
                <FloatingTextarea
                  label={`${prefix === 'maker' ? 'Maker' : 'Checker'} resource IDs`}
                  name={`${prefix}Resources`}
                  required
                />
              </fieldset>
            ))}
          </div>
          <FloatingTextarea
            label="Reason"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            required
            maxLength={1024}
          />
          <Flex className="justify-end">
            <Button type="submit" disabled={busy || !lease.isHeld()}>
              Review successor
            </Button>
          </Flex>
        </form>
      )}
      {saved && (
        <Box className="mt-8">
          <h2>Saved handoff</h2>
          {!ownOriginal && (
            <Text role="status" className="mt-2 text-sm text-[var(--ui-warning)]">
              {priorSession
                ? 'This handoff was retained in an earlier session. Match it with the owner before continuing.'
                : 'This handoff belongs to another Platform context and remains unchanged.'}
            </Text>
          )}
          {priorSession && saved.phase === 'REQUESTED' && (
            <Button
              disabled={busy || lease.state !== 'held'}
              onClick={() => void reconcilePriorSession()}
            >
              Match prior session
            </Button>
          )}
          <DetailRow label="Phase" help="The locally retained operation phase.">
            {saved.phase}
          </DetailRow>
          {['REVIEWED', 'REQUESTED'].includes(saved.phase) &&
            (!saved.review.review.reviewExpiresAt ||
              saved.review.review.reviewExpiresAt <= Date.now()) && (
              <Text role="status" className="mt-2 text-sm text-[var(--ui-warning)]">
                The sealed review has expired.{' '}
                {saved.phase === 'REVIEWED'
                  ? 'Retain the unsubmitted review before preparing another.'
                  : 'Check the owner approval for a supported continuation.'}
              </Text>
            )}
          <DetailRow label="Candidate digest" help="The owner-derived successor candidate.">
            <CopyValue label="candidate digest" value={saved.review.review.candidateDigest} />
          </DetailRow>
          {saved.resourceReservationId && (
            <DetailRow label="Reservation" help="The optional finite approval reservation.">
              <CopyValue label="reservation ID" value={saved.resourceReservationId} />
            </DetailRow>
          )}
          <details className="mt-4">
            <summary className="cursor-pointer text-sm font-semibold">View exact candidate</summary>
            <pre className="mt-3 max-h-96 overflow-auto rounded border border-[var(--ui-border)] p-3 text-xs">
              {JSON.stringify(saved.review.review.body, null, 2)}
            </pre>
          </details>
          <DetailRow label="Independent checker" help="The checker for this review.">
            <CopyValue label="checker ID" value={saved.review.review.checkerPrincipalId} />
          </DetailRow>
          {saved.approvalId && (
            <DetailRow label="Approval ID" help="The independent approval record.">
              <CopyValue label="approval ID" value={saved.approvalId} />
            </DetailRow>
          )}
          {saved.review.review.body.schema === 'pc.identity.platform-scope-replacement' &&
            saved.review.review.body.administrators.map((admin, index) => (
              <Box key={admin.principalId} className="mt-5">
                <h3>Successor administrator {index + 1}</h3>
                <DetailRow label="Principal" help="The exact nominated principal.">
                  <CopyValue label="principal ID" value={admin.principalId} />
                </DetailRow>
                <DetailRow label="Role" help="The owner-bound role.">
                  <CopyValue label="role ID" value={admin.roleId} />
                </DetailRow>
                <DetailRow label="Envelope" help="The declared envelope.">
                  <CopyValue label="envelope ID" value={admin.envelopeId} />
                </DetailRow>
                <DetailRow label="Assignment" help="The declared assignment.">
                  <CopyValue label="assignment ID" value={admin.assignmentId} />
                </DetailRow>
                <DetailRow label="Actions" help="The nominated administration actions.">
                  <BoundedReferences
                    values={admin.usable.administration.actionIntentIds}
                    label="administrative actions"
                  />
                </DetailRow>
                <DetailRow label="Resources" help="The nominated finite resources.">
                  <details>
                    <summary className="cursor-pointer text-[var(--ui-link)]">
                      View {admin.usable.administration.resourceIds.length} resources
                    </summary>
                    <BoundedReferences
                      values={admin.usable.administration.resourceIds}
                      label="resources"
                    />
                  </details>
                </DetailRow>
              </Box>
            ))}
          {saved.phase === 'SUBMITTING' && (
            <>
              <FloatingInput
                label="Original approval ID"
                value={originalApprovalInput}
                onChange={(event) => setOriginalApprovalInput(event.target.value)}
              />
              <Button
                disabled={
                  busy ||
                  !ownOriginal ||
                  lease.state !== 'held' ||
                  !id.safeParse(originalApprovalInput).success
                }
                onClick={() => void recoverApproval()}
              >
                Find original approval
              </Button>
            </>
          )}
          <Flex className="mt-4 flex-wrap justify-end gap-2">
            {saved.phase === 'REVIEWED' && (
              <>
                <Button
                  className="secondary"
                  disabled={busy || verificationBlocked || !ownOriginal || lease.state !== 'held'}
                  onClick={() => void retainUnsubmitted()}
                >
                  Retain unsubmitted review
                </Button>
                <Button
                  disabled={
                    busy ||
                    verificationBlocked ||
                    !ownOriginal ||
                    lease.state !== 'held' ||
                    !saved.review.review.reviewExpiresAt ||
                    saved.review.review.reviewExpiresAt <= Date.now()
                  }
                  onClick={() => void submit()}
                >
                  Request approval
                </Button>
              </>
            )}
            {saved.phase === 'REQUESTED' && (
              <>
                <Button
                  disabled={busy || !ownOriginal || lease.state !== 'held'}
                  onClick={() => void checkApproval()}
                >
                  Check approval
                </Button>
                <Button
                  disabled={
                    busy ||
                    verificationBlocked ||
                    !ownOriginal ||
                    lease.state !== 'held' ||
                    approvalState !== 'APPROVED' ||
                    !saved.review.review.reviewExpiresAt ||
                    saved.review.review.reviewExpiresAt <= Date.now()
                  }
                  onClick={() => void execute()}
                >
                  Execute approved handoff
                </Button>
                {resumeAvailable && (
                  <Button
                    disabled={busy || verificationBlocked || !ownOriginal || lease.state !== 'held'}
                    onClick={() => void resumeApproval()}
                  >
                    Request fresh approval
                  </Button>
                )}
              </>
            )}
            {saved.phase === 'RESUMING' && (
              <Button
                disabled={busy || !ownOriginal || lease.state !== 'held'}
                onClick={() => void checkResume()}
              >
                Check original continuation
              </Button>
            )}
            {saved.phase === 'COMPLETE' && (
              <Button
                disabled={busy || !ownOriginal || lease.state !== 'held'}
                onClick={() => void retainCompleted()}
              >
                Retain completed phase
              </Button>
            )}
            {saved.phase === 'EXECUTING' && (
              <Button
                disabled={busy || !ownOriginal || lease.state !== 'held'}
                onClick={() => void reconcileExecution()}
              >
                Check original execution
              </Button>
            )}
          </Flex>
          {['SUBMITTING', 'RESUMING', 'EXECUTING'].includes(saved.phase) && (
            <Text role="status">
              The original outcome is unresolved and remains saved. Check the exact owner operation
              before another request.
            </Text>
          )}
        </Box>
      )}
      {message && (
        <Text role="status" className="mt-4 text-sm">
          {message}
        </Text>
      )}
    </Box>
  );
}
