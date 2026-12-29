'use client';
import { BackLink } from './back-link';
import { Box, Button, Checkbox, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { uuidV7 } from '../lib/workbench-shared/lib/uuid-v7';
import { authoredRuntimeEnvelopeScope } from '../lib/workbench-shared/app/api/v1/ui/runtime-envelope-authoring';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { runtimeInvocationCapabilities } from '../../../packages/security-kernel/src/runtime-invocation-capabilities';
import { performWebAuthnStepUp } from '../../../packages/ui-shell/src/bff-client';
import {
  governedMakerVerificationKey,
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
import { usePlatformEnvelopeMakerLease } from '../lib/use-workflow-lease';
import {
  hasPlatformBootstrapOriginal,
  platformHandoffVerificationKey,
} from '../lib/platform-bootstrap-custody';
import { scope, scopeBody } from '../lib/platform-scope-handoff-review';
import {
  platformMakerActor,
  platformMakerReview,
  platformMakerStep,
  platformSavedMaker,
  platformMakerOriginal,
  platformMakerOriginalKey,
  platformMakerReviewKey,
  platformMakerHistoryKey,
  platformMakerLegacyKey,
  samePlatformMakerActor,
  type PlatformMakerActor,
  type PlatformMakerOriginal,
  type PlatformSavedMaker,
} from '../lib/platform-envelope-maker';
import { actorKey, useSession } from './session';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';

const ownerActor = platformMakerActor.extend({
  contextMode: z.literal('PLATFORM'),
  privacyDomainId: z.uuid(),
});
const owner = z.object({
  actor: ownerActor,
  requiresStepUp: platformMakerStep.optional(),
  checkers: z
    .array(z.object({ principalId: z.uuid(), displayName: z.string() }))
    .max(50)
    .optional(),
  items: z
    .array(
      z.object({ participant: z.object({ participantId: z.uuid(), displayName: z.string() }) }),
    )
    .optional(),
  approvals: z
    .array(
      z.object({
        approvalRequestId: z.string(),
        actionIntentId: z.string(),
        candidateDigest: z.string(),
        state: z.string(),
        makerSubjectRef: z.string(),
        checkerSubjectRef: z.string().nullable(),
      }),
    )
    .optional(),
  approvalNextCursor: z.string().nullable().optional(),
});
const approval = z.object({
  actor: ownerActor,
  approvals: z
    .array(
      z.object({
        approvalRequestId: z.string(),
        actionIntentId: z.string(),
        candidateDigest: z.string(),
        state: z.string(),
        makerSubjectRef: z.string(),
        checkerSubjectRef: z.string().nullable(),
      }),
    )
    .length(1),
  approvalsLoaded: z.literal(true),
});
const effect = z.object({
  effect: z.object({
    effect: z.object({
      id: z.uuid(),
      participantId: z.uuid(),
      state: z.literal('DRAFT'),
      capabilityIds: z.array(z.string()).optional(),
      resourceIds: z.array(z.string()),
      privacyDomainIds: z.array(z.uuid()),
      validFrom: z.iso.datetime(),
      validUntil: z.iso.datetime().nullable(),
      makerCheckerRequired: z.boolean(),
      stepUpRequired: z.boolean(),
    }),
    operationId: z.null(),
  }),
});
const riskValues = ['LOW', 'STANDARD', 'HIGH', 'BREAK_GLASS'] as const;
const handoffSelection = z.object({ preparationApprovalId: z.uuidv7(), principalId: z.uuidv7() });
const handoffOwner = z.object({
  actor: ownerActor,
  requiresStepUp: platformMakerStep.optional(),
  handoff: z
    .object({
      replacementId: z.uuidv7(),
      administrator: z.object({
        principalId: z.uuidv7(),
        roleId: z.uuidv7(),
        envelopeId: z.uuidv7(),
        assignmentId: z.uuidv7(),
        usable: scope,
        grantable: scope,
      }),
    })
    .optional(),
});
const handoffApproval = z.object({
  actor: z.object({
    sessionId: z.uuid(),
    principalId: z.uuid(),
    participantId: z.uuid(),
    privacyDomainId: z.uuid(),
    contextEpoch: z.string(),
  }),
  approval: z.object({
    approvalRequestId: z.string(),
    candidateDigest: z.string(),
    actionIntentId: z.string(),
    checkerSubjectRef: z.string().nullable(),
  }),
  candidate: z.object({ state: z.string(), candidateDigest: z.string() }),
  body: scopeBody,
});
async function sha(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function post(input: unknown) {
  const response = await fetch('/api/v1/ui/rpc-access-workbench', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(input),
  });
  if (!response.ok) throw Error('Owner response unavailable');
  return response.json() as Promise<unknown>;
}
function normalizedResources(text: string) {
  return [
    ...new Set(
      text
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean)
        .map((x) => (x.startsWith('urn:') ? x : `urn:openpc:resource:${x}`)),
    ),
  ].sort();
}
function sameSet(a: string[], b: string[]) {
  return JSON.stringify([...new Set(a)].sort()) === JSON.stringify([...new Set(b)].sort());
}
export function PlatformEnvelopeMaker({
  participantId,
  handoff,
}: {
  participantId: string;
  handoff?: z.infer<typeof handoffSelection>;
}) {
  const session = useSession();
  const parsed = platformMakerActor.safeParse(session.data);
  if (!parsed.success || session.data?.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context unavailable</h2>
        <p>Select an authorized Platform session.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${participantId}:${handoff?.preparationApprovalId ?? ''}:${handoff?.principalId ?? ''}`}
      actor={parsed.data}
      participantId={participantId}
      handoff={handoff}
    />
  );
}
function Scoped({
  actor,
  participantId,
  handoff,
}: {
  actor: PlatformMakerActor;
  participantId: string;
  handoff?: z.infer<typeof handoffSelection>;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = usePlatformEnvelopeMakerLease(),
    active = useRef(true),
    running = useRef(false),
    [loaded, setLoaded] = useState(false),
    [review, setReview] = useState<PlatformSavedMaker | null | undefined>(),
    [pending, setPending] = useState<PlatformMakerOriginal | null | undefined>(),
    [legacy, setLegacy] = useState(true),
    [busy, setBusy] = useState(false),
    [createdEnvelope, setCreatedEnvelope] = useState(''),
    [message, setMessage] = useState('');
  const [targetDomain, setTargetDomain] = useState(''),
    [checker, setChecker] = useState(''),
    [scopeKind, setScopeKind] = useState<'RUNTIME' | 'FACT_PRODUCER'>('RUNTIME'),
    [resources, setResources] = useState(''),
    [caps, setCaps] = useState<(typeof runtimeInvocationCapabilities)[number][]>([]),
    [risks, setRisks] = useState<(typeof riskValues)[number][]>(['LOW']),
    [validUntil, setValidUntil] = useState(''),
    [reason, setReason] = useState(''),
    [makerChecker, setMakerChecker] = useState(true),
    [stepUpRequired, setStepUpRequired] = useState(true);
  const query = useQuery({
    queryKey: [
      'platform-envelope-maker-owner',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      participantId,
    ],
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ mode: 'platform', participantId });
      const r = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!r.ok) throw Error('Owner unavailable');
      const data = owner.parse(await r.json());
      if (
        !samePlatformMakerActor(actor, { ...data.actor, privacyDomainId: actor.privacyDomainId }) ||
        (actor.privacyDomainId && actor.privacyDomainId !== data.actor.privacyDomainId) ||
        (!data.requiresStepUp &&
          (data.items?.length !== 1 || data.items[0]!.participant.participantId !== participantId))
      )
        throw Error('Context changed');
      await current();
      return data;
    },
  });
  useEffect(() => {
    active.current = true;
    try {
      const a = localStorage.getItem(platformMakerReviewKey),
        b = localStorage.getItem(platformMakerOriginalKey);
      setReview(a !== null ? platformSavedMaker.parse(JSON.parse(a)) : null);
      setPending(b !== null ? platformMakerOriginal.parse(JSON.parse(b)) : null);
      setLegacy(localStorage.getItem(platformMakerLegacyKey) !== null);
    } catch {
      setReview(undefined);
      setPending(undefined);
      setLegacy(true);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  async function current() {
    const r = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
    if (!r.ok) throw Error('Session unavailable');
    const data = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(platformMakerActor)
      .parse(await r.json());
    if (!samePlatformMakerActor(actor, data)) throw Error('Session changed');
  }
  function readReview() {
    const raw = localStorage.getItem(platformMakerReviewKey);
    return raw !== null ? platformSavedMaker.parse(JSON.parse(raw)) : null;
  }
  function readPending() {
    const raw = localStorage.getItem(platformMakerOriginalKey);
    return raw !== null ? platformMakerOriginal.parse(JSON.parse(raw)) : null;
  }
  function equalOriginal(a: PlatformMakerOriginal, b: PlatformMakerOriginal) {
    return (
      samePlatformMakerActor(a.actor, b.actor) &&
      a.ownerPrivacyDomainId === b.ownerPrivacyDomainId &&
      a.phase === b.phase &&
      a.envelopeId === b.envelopeId &&
      a.targetParticipantId === b.targetParticipantId &&
      a.candidateDigest === b.candidateDigest &&
      a.approvalRequestId === b.approvalRequestId
    );
  }
  function ensureOriginal(value: PlatformMakerOriginal) {
    const stored = readPending();
    if (!lease.isHeld() || !stored || !equalOriginal(stored, value))
      throw Error('Original changed');
  }
  function saveOriginal(value: PlatformMakerOriginal) {
    if (readPending()) throw Error('Original exists');
    localStorage.setItem(platformMakerOriginalKey, JSON.stringify(value));
    ensureOriginal(value);
    setPending(value);
  }
  function ensureReview(value: PlatformSavedMaker) {
    const saved = readReview();
    if (
      !lease.isHeld() ||
      !saved ||
      !samePlatformMakerActor(saved.actor, value.actor) ||
      saved.ownerPrivacyDomainId !== value.ownerPrivacyDomainId ||
      canonicalJson(saved.handoff ?? null) !== canonicalJson(value.handoff ?? null) ||
      canonicalJson(saved.value) !== canonicalJson(value.value)
    )
      throw Error('Review changed');
  }
  function conflicts() {
    return (
      hasPlatformBootstrapOriginal() ||
      [
        platformMakerLegacyKey,
        'openpc:platform-envelope-submission-review:v1',
        'openpc:platform-envelope-submission-original:v1',
        'openpc:platform-bootstrap-decision-original:v1',
        'openpc:platform-bootstrap-maker-original:v1',
        'openpc:platform-authority-proof-original:v1',
        'openpc:platform-envelope-decision-original:v1',
      ].some((k) => localStorage.getItem(k) !== null)
    );
  }
  async function readHandoff(selection: z.infer<typeof handoffSelection>) {
    const params = new URLSearchParams({
      mode: 'platform-handoff',
      preparationApprovalId: selection.preparationApprovalId,
      principalId: selection.principalId,
    });
    const response = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
      cache: 'no-store',
    });
    let selected = handoffOwner.parse(response.ok ? await response.json() : undefined);
    if (
      !samePlatformMakerActor(actor, {
        ...selected.actor,
        privacyDomainId: actor.privacyDomainId,
      }) ||
      selected.actor.participantId !== participantId
    )
      throw Error('Handoff unavailable');
    const approvalResponse = await fetch(
      `/api/v1/ui/platform-ceiling-workbench?${new URLSearchParams({ approvalRequestId: selection.preparationApprovalId })}`,
      { cache: 'no-store' },
    );
    const prepared = handoffApproval.parse(
      approvalResponse.ok ? await approvalResponse.json() : undefined,
    );
    if (
      prepared.actor.sessionId !== actor.sessionId ||
      prepared.actor.principalId !== actor.principalId ||
      prepared.actor.participantId !== actor.participantId ||
      prepared.actor.contextEpoch !== actor.contextEpoch ||
      prepared.actor.privacyDomainId !== selected.actor.privacyDomainId ||
      prepared.approval.approvalRequestId !==
        `urn:openpc:resource:${selection.preparationApprovalId}` ||
      prepared.approval.actionIntentId !== onboardingActions.updateParticipant ||
      prepared.candidate.state !== 'CONSUMED' ||
      prepared.approval.candidateDigest !== prepared.candidate.candidateDigest ||
      prepared.approval.candidateDigest !== (await sha(prepared.body)) ||
      prepared.body.schema !== 'pc.identity.platform-scope-replacement' ||
      !prepared.approval.checkerSubjectRef
    )
      throw Error('Handoff changed');
    if (selected.requiresStepUp) {
      const step = selected.requiresStepUp;
      if (
        step.actionIntentId !== onboardingActions.readParticipant ||
        step.actionIntentDigest !== onboardingActionDigests.readParticipant ||
        step.resourceId !== prepared.body.replacementId ||
        step.resourceDigest !==
          (await sha({
            purpose: 'platform-administrator-handoff-read',
            preparationApprovalId: selection.preparationApprovalId,
            principalId: selection.principalId,
            preparation: prepared.body,
          }))
      )
        throw Error('Handoff verification changed');
      if (localStorage.getItem(platformHandoffVerificationKey) !== null)
        throw Error('Original verification is unresolved');
      await withGovernedVerificationLease(async () => {
        if (governedMakerVerificationPresent() || sessionChangePending())
          throw Error('Original verification exists');
        let verificationMarker: string | undefined;
        await performWebAuthnStepUp({ ...step, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, step, {
          isCurrent: () => active.current && lease.isHeld(),
          beforeVerification: async (challenge) => {
            if (
              governedMakerVerificationPresent() ||
              sessionChangePending() ||
              !active.current ||
              !lease.isHeld()
            )
              throw Error('Original verification exists');
            verificationMarker = JSON.stringify({
              actor,
              step,
              challengeDigest: await sha(challenge),
            });
            if (
              governedMakerVerificationPresent() ||
              sessionChangePending() ||
              !active.current ||
              !lease.isHeld()
            )
              throw Error('Original verification is unresolved');
            localStorage.setItem(platformHandoffVerificationKey, verificationMarker);
            if (localStorage.getItem(platformHandoffVerificationKey) !== verificationMarker)
              throw Error('Original verification not retained');
            notifyGovernedVerificationChange();
          },
        });
        await current();
        if (
          !verificationMarker ||
          localStorage.getItem(platformHandoffVerificationKey) !== verificationMarker
        )
          throw Error('Original verification changed');
        localStorage.removeItem(platformHandoffVerificationKey);
        if (localStorage.getItem(platformHandoffVerificationKey) !== null)
          throw Error('Original verification not cleared');
        notifyGovernedVerificationChange();
      });
      const refreshed = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
        cache: 'no-store',
      });
      selected = handoffOwner.parse(refreshed.ok ? await refreshed.json() : undefined);
    }
    if (
      selected.requiresStepUp ||
      !selected.handoff ||
      !samePlatformMakerActor(actor, {
        ...selected.actor,
        privacyDomainId: actor.privacyDomainId,
      }) ||
      selected.actor.privacyDomainId !== prepared.actor.privacyDomainId ||
      prepared.body.replacementId !== selected.handoff.replacementId ||
      selected.handoff.administrator.principalId !== selection.principalId ||
      !prepared.body.administrators.some(
        (admin) =>
          admin.principalId === selection.principalId &&
          canonicalJson(admin.usable) === canonicalJson(selected.handoff!.administrator.usable) &&
          canonicalJson(admin.grantable) ===
            canonicalJson(selected.handoff!.administrator.grantable) &&
          admin.envelopeId === selected.handoff!.administrator.envelopeId &&
          admin.assignmentId === selected.handoff!.administrator.assignmentId &&
          admin.roleId === selected.handoff!.administrator.roleId,
      )
    )
      throw Error('Handoff changed');
    await current();
    return {
      selected: selected.handoff,
      actor: selected.actor,
      checkerPrincipalId: prepared.approval.checkerSubjectRef.slice(-36),
    };
  }
  async function valid(value: PlatformSavedMaker) {
    const r = value.value.review;
    if (
      !samePlatformMakerActor(value.actor, actor) ||
      value.ownerPrivacyDomainId !== query.data?.actor.privacyDomainId ||
      r.targetParticipantId !== participantId ||
      r.checkerPrincipalId === actor.principalId ||
      r.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
      r.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
      r.stepUp.resourceId !== r.resourceId ||
      r.stepUp.resourceDigest !== r.candidateDigest ||
      Date.parse(r.validUntil) <= Date.now() + 5 * 60_000
    )
      throw Error('Review unavailable');
    if (value.handoff) {
      const selected = await readHandoff(value.handoff),
        admin = selected.selected.administrator;
      const body = {
        schema: 'pc.identity.authority-envelope-proposal',
        schemaVersion: 1,
        envelopeId: admin.envelopeId,
        issuance: 'PLATFORM_ROOT',
        platformScopeReplacementId: selected.selected.replacementId,
        usable: admin.usable,
        grantable: admin.grantable,
      };
      if (
        r.platformScopeReplacementId !== selected.selected.replacementId ||
        r.resourceId !== admin.envelopeId ||
        r.targetParticipantId !== selected.actor.participantId ||
        r.targetPrivacyDomainId !== selected.actor.privacyDomainId ||
        r.checkerPrincipalId !== selected.checkerPrincipalId ||
        r.capabilityIds.length !== 0 ||
        !sameSet(r.scopedResourceIds, admin.usable.administration.resourceIds) ||
        !sameSet(r.riskClasses, admin.usable.administration.riskClasses) ||
        !sameSet(r.administrationActionIntentIds, admin.usable.administration.actionIntentIds) ||
        !sameSet(r.administrationResourceIds, admin.usable.administration.resourceIds) ||
        r.makerCheckerRequired !== admin.usable.makerCheckerRequired ||
        r.stepUpRequired !== admin.usable.stepUpRequired ||
        BigInt(Date.parse(r.validFrom)) * 1000000n !== BigInt(admin.usable.validFromNs) ||
        BigInt(Date.parse(r.validUntil)) * 1000000n !== BigInt(admin.usable.validUntilNs) ||
        r.candidateDigest !==
          (await sha({
            ...body,
            id: admin.envelopeId,
            participantId: selected.actor.participantId,
            state: 'DRAFT',
          }))
      )
        throw Error('Handoff review changed');
      return;
    }
    if (!r.scopeKind || r.platformScopeReplacementId) throw Error('Review scope unavailable');
    const scope = authoredRuntimeEnvelopeScope(
      {
        scopeKind: r.scopeKind,
        capabilityIds: r.capabilityIds,
        resourceIds: r.scopedResourceIds,
        targetProfileIds: [],
        riskClasses: r.riskClasses as ('LOW' | 'STANDARD' | 'HIGH' | 'BREAK_GLASS')[],
        targetParticipantId: r.targetParticipantId,
        targetPrivacyDomainId: r.targetPrivacyDomainId,
        makerCheckerRequired: r.makerCheckerRequired,
        stepUpRequired: r.stepUpRequired,
      },
      (BigInt(Date.parse(r.validFrom)) * 1000000n).toString(),
      (BigInt(Date.parse(r.validUntil)) * 1000000n).toString(),
    );
    if (
      !scope ||
      !sameSet(r.administrationActionIntentIds, scope.administration.actionIntentIds) ||
      !sameSet(r.administrationResourceIds, scope.administration.resourceIds)
    )
      throw Error('Scope unavailable');
    const body = {
      schema: 'pc.identity.authority-envelope-proposal',
      schemaVersion: 1,
      envelopeId: r.resourceId,
      issuance: 'PLATFORM_ROOT',
      usable: scope,
      grantable: scope,
    };
    if (
      (await sha({
        ...body,
        id: r.resourceId,
        participantId: r.targetParticipantId,
        state: 'DRAFT',
      })) !== r.candidateDigest
    )
      throw Error('Candidate mismatch');
  }
  async function readApproval(id: string, value: PlatformSavedMaker) {
    const params = new URLSearchParams({ mode: 'platform-handoff', approvalRequestId: id });
    const r = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, { cache: 'no-store' });
    if (!r.ok) throw Error('Approval unavailable');
    const result = approval.parse(await r.json());
    if (
      !samePlatformMakerActor(actor, { ...result.actor, privacyDomainId: actor.privacyDomainId }) ||
      result.actor.privacyDomainId !== value.ownerPrivacyDomainId
    )
      throw Error('Owner changed');
    const a = result.approvals[0]!;
    if (
      a.approvalRequestId !== `urn:openpc:resource:${id}` ||
      a.candidateDigest !== value.value.review.candidateDigest ||
      a.actionIntentId !== onboardingActions.updateParticipant ||
      a.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      a.checkerSubjectRef !== `urn:openpc:resource:${value.value.review.checkerPrincipalId}`
    )
      throw Error('Approval mismatch');
    await current();
    return a;
  }
  async function findOriginal(value: PlatformSavedMaker) {
    let cursor: string | undefined;
    const matches: string[] = [];
    for (let i = 0; i < 20; i++) {
      const params = new URLSearchParams({
        mode: 'platform',
        participantId,
        ...(cursor ? { approvalCursor: cursor } : {}),
      });
      const r = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, { cache: 'no-store' });
      if (!r.ok) throw Error('Approval unavailable');
      const page = owner.parse(await r.json());
      if (
        page.requiresStepUp ||
        !samePlatformMakerActor(actor, { ...page.actor, privacyDomainId: actor.privacyDomainId }) ||
        page.actor.privacyDomainId !== value.ownerPrivacyDomainId ||
        page.items?.length !== 1 ||
        page.items[0]!.participant.participantId !== participantId ||
        !page.approvals
      )
        throw Error('Owner changed');
      for (const a of page.approvals)
        if (
          a.candidateDigest === value.value.review.candidateDigest &&
          a.actionIntentId === onboardingActions.updateParticipant &&
          a.makerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
          a.checkerSubjectRef === `urn:openpc:resource:${value.value.review.checkerPrincipalId}`
        )
          matches.push(a.approvalRequestId.slice(-36));
      if (!page.approvalNextCursor) {
        if (matches.length !== 1 || !z.uuid().safeParse(matches[0]).success)
          throw Error('Original not uniquely found');
        return matches[0]!;
      }
      cursor = page.approvalNextCursor;
    }
    throw Error('Approval pagination incomplete');
  }
  async function prepare() {
    if (running.current || !lease.isHeld() || review !== null || pending !== null) return;
    running.current = true;
    setBusy(true);
    let original: PlatformMakerOriginal | undefined;
    try {
      if (
        conflicts() ||
        readReview() ||
        readPending() ||
        actor.role !== 'operator' ||
        !query.data ||
        query.data.requiresStepUp
      )
        throw Error('Workspace unavailable');
      const data = query.data;
      await current();
      const target = targetDomain.trim(),
        until = new Date(validUntil).toISOString(),
        items = normalizedResources(resources);
      if (
        !z.uuid().safeParse(target).success ||
        !data.checkers?.some((x) => x.principalId === checker && checker !== actor.principalId) ||
        reason.trim().length < 10 ||
        Date.parse(until) <= Date.now() + 5 * 60_000 ||
        Date.parse(until) > Date.now() + 366 * 86400_000 ||
        items.length < 1 ||
        items.length > 16 ||
        items.some(
          (x) =>
            !/^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
              x,
            ),
        )
      )
        throw Error('Invalid form');
      const input = {
        command: 'PREVIEW_ENVELOPE',
        envelopeId: uuidV7(),
        checkerPrincipalId: checker,
        scopeKind,
        targetParticipantId: participantId,
        targetPrivacyDomainId: target,
        capabilityIds: scopeKind === 'RUNTIME' ? caps : [],
        resourceIds: items,
        targetProfileIds: [],
        riskClasses: scopeKind === 'RUNTIME' ? risks : ['STANDARD' as const],
        validUntil: until,
        makerCheckerRequired: scopeKind === 'RUNTIME' ? makerChecker : false,
        stepUpRequired: scopeKind === 'RUNTIME' ? stepUpRequired : false,
        reason: reason.trim(),
      };
      if (!authoredRuntimeEnvelopeScope(input, '1', '2')) throw Error('Invalid scope');
      await current();
      if (!active.current || !lease.isHeld() || conflicts() || readReview() || readPending())
        throw Error('Context changed');
      original = {
        actor,
        ownerPrivacyDomainId: data.actor.privacyDomainId,
        phase: 'PREVIEW',
        envelopeId: input.envelopeId,
        targetParticipantId: participantId,
      };
      saveOriginal(original);
      const result = platformMakerReview.parse(await post(input));
      const r = result.review;
      if (
        result.approvalRequestId ||
        r.resourceId !== input.envelopeId ||
        r.targetParticipantId !== participantId ||
        r.targetPrivacyDomainId !== target ||
        r.checkerPrincipalId !== checker ||
        r.reason !== input.reason ||
        r.validUntil !== until ||
        r.scopeKind !== input.scopeKind ||
        !sameSet(r.scopedResourceIds, items) ||
        !sameSet(r.capabilityIds, input.capabilityIds) ||
        !sameSet(r.riskClasses, input.riskClasses) ||
        r.makerCheckerRequired !== input.makerCheckerRequired ||
        r.stepUpRequired !== input.stepUpRequired
      )
        throw Error('Review mismatch');
      const next = { actor, ownerPrivacyDomainId: data.actor.privacyDomainId, value: result };
      await valid(next);
      await current();
      ensureOriginal(original);
      if (readReview() || conflicts()) throw Error('Review changed');
      localStorage.setItem(platformMakerReviewKey, JSON.stringify(next));
      ensureReview(next);
      localStorage.removeItem(platformMakerOriginalKey);
      setReview(next);
      setPending(null);
      setMessage('Review the exact envelope before requesting independent approval.');
    } catch {
      setMessage(
        original
          ? 'The original preparation is unconfirmed. It remains saved; do not prepare another.'
          : 'The envelope could not be prepared. Check the form and Platform context.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function prepareHandoff() {
    if (!handoff || running.current || !lease.isHeld() || review !== null || pending !== null)
      return;
    running.current = true;
    setBusy(true);
    let original: PlatformMakerOriginal | undefined;
    try {
      if (
        conflicts() ||
        readReview() ||
        readPending() ||
        actor.role !== 'operator' ||
        !query.data ||
        query.data.requiresStepUp
      )
        throw Error('Workspace unavailable');
      const selected = await readHandoff(handoff);
      if (
        selected.actor.privacyDomainId !== query.data.actor.privacyDomainId ||
        selected.selected.administrator.envelopeId === undefined ||
        reason.trim().length < 10
      )
        throw Error('Selection unavailable');
      await current();
      if (!active.current || !lease.isHeld() || conflicts() || readReview() || readPending())
        throw Error('Workspace changed');
      original = {
        actor,
        ownerPrivacyDomainId: selected.actor.privacyDomainId,
        phase: 'PREVIEW',
        envelopeId: selected.selected.administrator.envelopeId,
        targetParticipantId: participantId,
      };
      saveOriginal(original);
      const result = platformMakerReview.parse(
        await post({
          command: 'PREVIEW_PENDING_ADMINISTRATOR',
          approvalRequestId: handoff.preparationApprovalId,
          principalId: handoff.principalId,
          reason: reason.trim(),
        }),
      );
      const next: PlatformSavedMaker = {
        actor,
        ownerPrivacyDomainId: selected.actor.privacyDomainId,
        value: result,
        handoff,
      };
      if (result.approvalRequestId || result.review.reason !== reason.trim())
        throw Error('Review changed');
      await valid(next);
      await current();
      ensureOriginal(original);
      if (readReview() || conflicts()) throw Error('Review changed');
      localStorage.setItem(platformMakerReviewKey, JSON.stringify(next));
      ensureReview(next);
      localStorage.removeItem(platformMakerOriginalKey);
      setReview(next);
      setPending(null);
      setMessage('Review the declared administration envelope before requesting approval.');
    } catch {
      setMessage(
        original
          ? 'The original preparation is unconfirmed. It remains saved; do not prepare another.'
          : 'The declared envelope could not be prepared. Check the handoff and Platform context.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function submit() {
    if (running.current || !review || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    let original: PlatformMakerOriginal | undefined;
    try {
      ensureReview(review);
      if (conflicts() || readPending() || review.value.approvalRequestId)
        throw Error('Original exists');
      await valid(review);
      await current();
      original = {
        actor,
        ownerPrivacyDomainId: review.ownerPrivacyDomainId,
        phase: 'SUBMIT',
        envelopeId: review.value.review.resourceId,
        targetParticipantId: participantId,
        candidateDigest: review.value.review.candidateDigest,
      };
      saveOriginal(original);
      const step = review.value.review.stepUp;
      await performGovernedMakerStepUp({
        actor: [
          actor.sessionId,
          actor.principalId,
          actor.participantId,
          actor.privacyDomainId ?? null,
          actor.contextEpoch,
          actor.role,
        ],
        originalRef: original.envelopeId,
        candidateDigest: review.value.review.candidateDigest,
        scope: {
          participantId,
          ownerPrivacyDomainId: original.ownerPrivacyDomainId,
          phase: original.phase,
        },
        step,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          !!original &&
          !!readPending() &&
          equalOriginal(readPending()!, original),
        verifyCurrent: async () => {
          await current();
          ensureOriginal(original!);
          ensureReview(review);
        },
      });
      await valid(review);
      await current();
      ensureOriginal(original);
      ensureReview(review);
      const result = platformMakerReview.parse(
        await post({ command: 'SUBMIT', reviewToken: review.value.reviewToken }),
      );
      if (
        !result.approvalRequestId ||
        canonicalJson(result.review) !== canonicalJson(review.value.review)
      )
        throw Error('Approval mismatch');
      await readApproval(result.approvalRequestId, review);
      await current();
      ensureOriginal(original);
      ensureReview(review);
      const next = {
        ...review,
        value: { ...review.value, approvalRequestId: result.approvalRequestId },
      };
      localStorage.setItem(platformMakerReviewKey, JSON.stringify(next));
      ensureReview(next);
      localStorage.removeItem(platformMakerOriginalKey);
      setReview(next);
      setPending(null);
      setMessage('The approval request was found. An independent checker must decide it.');
    } catch {
      setMessage(
        original
          ? 'The original submission is unconfirmed. Check it before another attempt.'
          : 'The approval request could not be prepared.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function check() {
    if (running.current || !review || !pending || pending.phase !== 'SUBMIT' || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    try {
      ensureReview(review);
      ensureOriginal(pending);
      if (
        !samePlatformMakerActor(pending.actor, actor) ||
        pending.ownerPrivacyDomainId !== review.ownerPrivacyDomainId ||
        pending.candidateDigest !== review.value.review.candidateDigest
      )
        throw Error('Original mismatch');
      const id = await findOriginal(review);
      await readApproval(id, review);
      await current();
      ensureOriginal(pending);
      ensureReview(review);
      const next = { ...review, value: { ...review.value, approvalRequestId: id } };
      localStorage.setItem(platformMakerReviewKey, JSON.stringify(next));
      ensureReview(next);
      localStorage.removeItem(platformMakerOriginalKey);
      setReview(next);
      setPending(null);
      setMessage('The original approval request was found.');
    } catch {
      setMessage('The original submission could not be uniquely confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  function archive(value: PlatformSavedMaker) {
    const raw = localStorage.getItem(platformMakerHistoryKey);
    const history =
      raw !== null ? z.array(platformSavedMaker).max(1000).parse(JSON.parse(raw)) : [];
    if (!history.some((item) => canonicalJson(item) === canonicalJson(value))) {
      localStorage.setItem(platformMakerHistoryKey, JSON.stringify([...history, value]));
    }
    const saved = z
      .array(platformSavedMaker)
      .max(1001)
      .parse(JSON.parse(localStorage.getItem(platformMakerHistoryKey) ?? 'null'));
    if (!saved.some((item) => canonicalJson(item) === canonicalJson(value)))
      throw Error('Review history unavailable');
  }
  async function closeReview() {
    if (running.current || !review || review.value.approvalRequestId || pending || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    try {
      await current();
      ensureReview(review);
      if (readPending() || conflicts()) throw Error('Original pending');
      archive(review);
      localStorage.removeItem(platformMakerReviewKey);
      setReview(null);
      setMessage('The review was archived. The owner may retain the staged proposal.');
    } catch {
      setMessage('The review could not be archived. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function commit() {
    if (running.current || !review?.value.approvalRequestId || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    let original: PlatformMakerOriginal | undefined;
    try {
      ensureReview(review);
      if (conflicts() || readPending()) throw Error('Original exists');
      await valid(review);
      const a = await readApproval(review.value.approvalRequestId, review);
      if (a.state !== 'APPROVED') throw Error('Approval not approved');
      await current();
      original = {
        actor,
        ownerPrivacyDomainId: review.ownerPrivacyDomainId,
        phase: 'COMMIT',
        envelopeId: review.value.review.resourceId,
        targetParticipantId: participantId,
        candidateDigest: review.value.review.candidateDigest,
        approvalRequestId: review.value.approvalRequestId,
      };
      saveOriginal(original);
      const step = review.value.review.stepUp;
      await performGovernedMakerStepUp({
        actor: [
          actor.sessionId,
          actor.principalId,
          actor.participantId,
          actor.privacyDomainId ?? null,
          actor.contextEpoch,
          actor.role,
        ],
        originalRef: original.envelopeId,
        candidateDigest: review.value.review.candidateDigest,
        scope: {
          participantId,
          ownerPrivacyDomainId: original.ownerPrivacyDomainId,
          phase: original.phase,
        },
        step,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          !!original &&
          !!readPending() &&
          equalOriginal(readPending()!, original),
        verifyCurrent: async () => {
          await current();
          ensureOriginal(original!);
          ensureReview(review);
        },
      });
      await valid(review);
      const currentApproval = await readApproval(review.value.approvalRequestId, review);
      if (currentApproval.state !== 'APPROVED') throw Error('Approval changed');
      ensureOriginal(original);
      ensureReview(review);
      const result = effect.parse(
        await post({
          command: 'COMMIT',
          reviewToken: review.value.reviewToken,
          approvalRequestId: review.value.approvalRequestId,
        }),
      );
      const row = result.effect.effect,
        r = review.value.review;
      if (
        row.id !== r.resourceId ||
        row.participantId !== participantId ||
        row.privacyDomainIds.length !== 1 ||
        row.privacyDomainIds[0] !== r.targetPrivacyDomainId ||
        !sameSet(row.capabilityIds ?? [], r.capabilityIds) ||
        !sameSet(row.resourceIds, r.scopedResourceIds) ||
        row.makerCheckerRequired !== r.makerCheckerRequired ||
        row.stepUpRequired !== r.stepUpRequired ||
        Date.parse(row.validFrom) !== Date.parse(r.validFrom) ||
        row.validUntil === null ||
        Date.parse(row.validUntil) !== Date.parse(r.validUntil)
      )
        throw Error('Owner effect mismatch');
      await current();
      ensureOriginal(original);
      ensureReview(review);
      archive(review);
      localStorage.removeItem(platformMakerReviewKey);
      localStorage.removeItem(platformMakerOriginalKey);
      setReview(null);
      setPending(null);
      setCreatedEnvelope(row.id);
      setMessage(
        'The owner returned the created draft envelope. Approval, activation and runtime adoption remain separate.',
      );
    } catch {
      setMessage(
        original
          ? 'The original commit is unconfirmed. A matching envelope alone cannot identify this operation; it remains saved.'
          : 'The approved request could not be confirmed.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  const data = query.data,
    unavailable =
      !loaded ||
      review === undefined ||
      pending === undefined ||
      legacy ||
      (!!review && !samePlatformMakerActor(review.actor, actor)) ||
      (!!review &&
        !review.handoff &&
        (!review.value.review.scopeKind || !!review.value.review.platformScopeReplacementId)) ||
      (!!review?.handoff && !review.value.review.platformScopeReplacementId) ||
      (!!review && !!handoff && canonicalJson(review.handoff ?? null) !== canonicalJson(handoff)) ||
      (!!pending && !samePlatformMakerActor(pending.actor, actor));
  let pendingVerification = false;
  if (verificationBlocked && pending) {
    try {
      const marker = JSON.parse(localStorage.getItem(governedMakerVerificationKey) ?? 'null');
      pendingVerification =
        marker?.originalRef === pending.envelopeId &&
        marker?.candidateDigest === pending.candidateDigest &&
        marker?.scope?.phase === pending.phase &&
        marker?.scope?.participantId === participantId &&
        JSON.stringify(marker?.actor) ===
          JSON.stringify([
            actor.sessionId,
            actor.principalId,
            actor.participantId,
            actor.privacyDomainId ?? null,
            actor.contextEpoch,
            actor.role,
          ]);
    } catch {
      // Keep the original warning if the verification record cannot be inspected.
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink
        href={handoff ? '/platform/handoff' : `/platform/participants/${participantId}/authority`}
      >
        {handoff ? 'Platform authority handoff' : 'Permission envelopes'}
      </BackLink>
      <Flex className="justify-between gap-4">
        <div>
          <h1>Create permission envelope</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Prepare Participant bounds for independent approval. A recorded envelope does not grant
            runtime access.
          </Text>
        </div>
      </Flex>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {query.isError && (
        <Box role="alert" className="state mt-5">
          Platform authority metadata is unavailable.
        </Box>
      )}
      {data?.requiresStepUp && (
        <Box className="state mt-5">
          Verify Platform identity in{' '}
          <Link href={`/platform/participants/${participantId}/authority`}>
            permission envelopes
          </Link>{' '}
          before continuing.
        </Box>
      )}
      {unavailable && (
        <Box role="alert" className="state mt-5">
          Saved envelope work or its context is unavailable here. Preserve it and continue from its
          original workspace.
        </Box>
      )}
      {lease.state !== 'held' && (
        <Text className="mt-4 text-sm text-[var(--ui-warning)]">
          {lease.state === 'busy'
            ? 'This envelope workflow is open in another new-UI tab.'
            : lease.state === 'unavailable'
              ? 'This browser cannot safely coordinate the workflow.'
              : 'Checking workflow coordination.'}
        </Text>
      )}
      {pending && (
        <Box
          role="alert"
          className="mt-5 rounded-lg border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-5"
        >
          <h2 className="font-semibold">
            {pendingVerification
              ? 'Authenticator verification is unconfirmed'
              : `Original ${pending.phase.toLowerCase()} is unconfirmed`}
          </h2>
          <Text className="mt-2 text-sm">
            {pendingVerification ? (
              'The approval or commit request was not sent. The saved review and verification remain preserved.'
            ) : (
              <>
                Preserve the original and do not retry it.{' '}
                {pending.phase === 'PREVIEW'
                  ? 'The current interface cannot recover a lost sealed preview.'
                  : pending.phase === 'COMMIT'
                    ? 'A matching envelope alone cannot establish the original operation.'
                    : 'Check the original approval request.'}
              </>
            )}
          </Text>
          <CopyValue label="envelope ID" value={pending.envelopeId} />
          {pending.phase === 'SUBMIT' && (
            <Button
              type="button"
              className="secondary mt-4 cursor-pointer"
              disabled={busy || unavailable || lease.state !== 'held'}
              onClick={() => void check()}
            >
              Check original submission
            </Button>
          )}
        </Box>
      )}
      {review && !unavailable && (
        <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2 className="text-base font-semibold">Review envelope</h2>
          <dl>
            <DetailRow label="Envelope" help="The original candidate identifier.">
              <CopyValue label="envelope ID" value={review.value.review.resourceId} />
            </DetailRow>
            {review.handoff && (
              <DetailRow
                label="Administrator"
                help="The principal declared in the consumed preparation."
              >
                <CopyValue label="administrator ID" value={review.handoff.principalId} />
              </DetailRow>
            )}
            <DetailRow
              label="Target domain"
              help="The Participant privacy domain bound into this candidate."
            >
              <CopyValue label="target domain" value={review.value.review.targetPrivacyDomainId} />
            </DetailRow>
            <DetailRow
              label="Independent checker"
              help="The principal assigned to review this request."
            >
              <CopyValue label="checker ID" value={review.value.review.checkerPrincipalId} />
            </DetailRow>
            <DetailRow label="Scope" help="The selected authority facet.">
              {review.handoff ? 'Successor administration' : review.value.review.scopeKind}
            </DetailRow>
            <DetailRow label="Resources" help="Only these resources are bound into the candidate.">
              {review.value.review.scopedResourceIds.join(', ')}
            </DetailRow>
            <DetailRow
              label="Capabilities"
              help="Recorded bounds do not themselves grant runtime access."
            >
              {review.value.review.capabilityIds.join(', ') || 'None'}
            </DetailRow>
            {review.value.review.administrationActionIntentIds.length > 0 && (
              <DetailRow
                label="Service actions"
                help="The service actions in the bound administration facet."
              >
                {review.value.review.administrationActionIntentIds.join(', ')}
              </DetailRow>
            )}
            <DetailRow label="Risk classes" help="The bound risk classes.">
              {review.value.review.riskClasses.join(', ')}
            </DetailRow>
            <DetailRow
              label="Independent approval"
              help="Whether the scope requires maker-checker approval."
            >
              {review.value.review.makerCheckerRequired ? 'Required' : 'Not required'}
            </DetailRow>
            <DetailRow label="Step-up" help="Whether the scope requires step-up verification.">
              {review.value.review.stepUpRequired ? 'Required' : 'Not required'}
            </DetailRow>
            <DetailRow label="Valid from" help="The owner-bound start.">
              {review.value.review.validFrom}
            </DetailRow>
            <DetailRow label="Valid until" help="The owner-bound expiry.">
              {review.value.review.validUntil}
            </DetailRow>
            <DetailRow label="Reason" help="The reason bound into the review.">
              {review.value.review.reason}
            </DetailRow>
            <DetailRow label="Candidate digest" help="The exact reviewed candidate.">
              <CopyValue label="candidate digest" value={review.value.review.candidateDigest} />
            </DetailRow>
            {review.value.approvalRequestId && (
              <DetailRow label="Approval ID" help="The independent approval request.">
                <CopyValue label="approval ID" value={review.value.approvalRequestId} />
              </DetailRow>
            )}
          </dl>
          {review.value.approvalRequestId && (
            <Link
              className="mt-3 inline-flex text-sm text-[var(--ui-link)]"
              href={`/platform/participants/${participantId}/authority/reviews`}
            >
              Open envelope approvals
            </Link>
          )}
          <Flex className="mt-5 justify-end gap-2">
            {!review.value.approvalRequestId && (
              <Button
                type="button"
                className="secondary cursor-pointer"
                disabled={busy || !!pending || lease.state !== 'held'}
                onClick={() => void closeReview()}
              >
                Close review
              </Button>
            )}
            {review.value.approvalRequestId ? (
              <Button
                className="primary cursor-pointer"
                disabled={busy || !!pending || lease.state !== 'held'}
                onClick={() => void commit()}
              >
                Verify and commit
              </Button>
            ) : (
              <Button
                className="primary cursor-pointer"
                disabled={busy || !!pending || lease.state !== 'held'}
                onClick={() => void submit()}
              >
                Request approval
              </Button>
            )}
          </Flex>
        </Box>
      )}
      {!review && !pending && !unavailable && data && !data.requiresStepUp && handoff && (
        <Box className="mt-5">
          <h2>Declared successor envelope</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            The owner selects the exact administration scope from the consumed preparation. The
            envelope requires a separate independent approval.
          </Text>
          <DetailRow label="Preparation approval" help="The original consumed preparation.">
            <CopyValue label="preparation approval ID" value={handoff.preparationApprovalId} />
          </DetailRow>
          <DetailRow label="Administrator" help="The exact nominated principal.">
            <CopyValue label="administrator ID" value={handoff.principalId} />
          </DetailRow>
          <FloatingTextarea
            label="Reason"
            required
            value={reason}
            maxLength={1024}
            onChange={(event) => setReason(event.target.value)}
          />
          <Flex className="justify-end">
            <Button
              disabled={busy || !lease.isHeld() || reason.trim().length < 10}
              onClick={() => void prepareHandoff()}
            >
              Review declared envelope
            </Button>
          </Flex>
        </Box>
      )}
      {!review && !pending && !unavailable && data && !data.requiresStepUp && !handoff && (
        <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2 className="text-base font-semibold">Envelope scope</h2>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void prepare();
            }}
          >
            <FloatingInput
              label="Participant privacy domain ID"
              required
              value={targetDomain}
              onChange={(event) => setTargetDomain(event.target.value)}
            />
            <FloatingChakraSelect
              label="Independent checker"
              required
              placeholder="Choose a checker"
              value={checker}
              options={(data.checkers ?? [])
                .filter((x) => x.principalId !== actor.principalId)
                .map((x) => ({ value: x.principalId, label: x.displayName }))}
              onChange={setChecker}
            />
            <div className="mt-4">
              <FloatingChakraSelect
                label="Scope"
                required
                placeholder="Choose a scope"
                value={scopeKind}
                options={[
                  { value: 'RUNTIME', label: 'Runtime' },
                  { value: 'FACT_PRODUCER', label: 'Fact producer' },
                ]}
                onChange={(value) => setScopeKind(value as 'RUNTIME' | 'FACT_PRODUCER')}
              />
            </div>
            <FloatingTextarea
              label="Resource IDs, separated by commas"
              required
              value={resources}
              onChange={(event) => setResources(event.target.value)}
            />
            {scopeKind === 'RUNTIME' && (
              <>
                <fieldset className="mt-4">
                  <legend className="font-medium">Capabilities</legend>
                  <div className="mt-3 grid grid-cols-2 gap-3">
                    {runtimeInvocationCapabilities.map((cap) => (
                      <Checkbox.Root
                        key={cap}
                        checked={caps.includes(cap)}
                        onCheckedChange={({ checked }) =>
                          setCaps((current) =>
                            checked === true ? [...current, cap] : current.filter((x) => x !== cap),
                          )
                        }
                      >
                        <Checkbox.HiddenInput />
                        <Checkbox.Control>
                          <Checkbox.Indicator />
                        </Checkbox.Control>
                        <Checkbox.Label>{cap}</Checkbox.Label>
                      </Checkbox.Root>
                    ))}
                  </div>
                </fieldset>
                <fieldset className="mt-5">
                  <legend className="font-medium">Risk classes *</legend>
                  <div className="mt-3 flex flex-wrap gap-4">
                    {riskValues.map((risk) => (
                      <Checkbox.Root
                        key={risk}
                        checked={risks.includes(risk)}
                        onCheckedChange={({ checked }) =>
                          setRisks((current) =>
                            checked === true
                              ? [...current, risk]
                              : current.filter((x) => x !== risk),
                          )
                        }
                      >
                        <Checkbox.HiddenInput />
                        <Checkbox.Control>
                          <Checkbox.Indicator />
                        </Checkbox.Control>
                        <Checkbox.Label>{risk}</Checkbox.Label>
                      </Checkbox.Root>
                    ))}
                  </div>
                </fieldset>
                <div className="mt-5 flex flex-wrap gap-4">
                  <Checkbox.Root
                    checked={makerChecker}
                    onCheckedChange={({ checked }) => setMakerChecker(checked === true)}
                  >
                    <Checkbox.HiddenInput />
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <Checkbox.Label>Require independent approval</Checkbox.Label>
                  </Checkbox.Root>
                  <Checkbox.Root
                    checked={stepUpRequired}
                    onCheckedChange={({ checked }) => setStepUpRequired(checked === true)}
                  >
                    <Checkbox.HiddenInput />
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <Checkbox.Label>Require step-up</Checkbox.Label>
                  </Checkbox.Root>
                </div>
              </>
            )}
            <FloatingInput
              label="Valid until"
              required
              type="datetime-local"
              value={validUntil}
              onChange={(event) => setValidUntil(event.target.value)}
            />
            <FloatingTextarea
              label="Reason"
              required
              minLength={10}
              maxLength={1024}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
            <Flex className="justify-end">
              <Button
                type="submit"
                className="primary cursor-pointer"
                disabled={busy || lease.state !== 'held'}
              >
                Review envelope
              </Button>
            </Flex>
          </form>
        </Box>
      )}
      {message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {createdEnvelope && !review && (
        <Link
          className="mt-3 inline-flex text-sm text-[var(--ui-link)]"
          href={`/platform/participants/${participantId}/authority/envelopes/${createdEnvelope}/submit`}
        >
          Continue to envelope submission
        </Link>
      )}
    </Box>
  );
}
