'use client';
import { BackLink } from './back-link';

import { Box, Button, Checkbox, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import Link from 'next/link';

import {
  performGovernedMakerStepUp,
  governedMakerVerificationPresent,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { runtimeInvocationCapabilities } from '../../../packages/security-kernel/src/runtime-invocation-capabilities';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { uuidV7 } from '../lib/workbench-shared/lib/uuid-v7';
import { authoredRuntimeEnvelopeScope } from '../lib/workbench-shared/app/api/v1/ui/runtime-envelope-authoring';
import { useParticipantEnvelopeLease } from '../lib/use-workflow-lease';
import {
  participantEnvelopeSnapshotSchema,
  participantEnvelopeRecordSchema,
  participantEnvelopeReviewSchema,
  readParticipantEnvelopeState,
  saveParticipantEnvelopeAttempt,
  clearParticipantEnvelopeAttempt,
  saveParticipantEnvelopeReview,
  archiveParticipantEnvelopeReview,
  validateParticipantEnvelopeReview,
  type ParticipantEnvelopeReview,
  type ParticipantEnvelopeAttempt,
} from '../lib/participant-runtime-envelope';
import { actorKey, useSession } from './session';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';

const endpoint = '/api/v1/ui/rpc-access-workbench';
const previewRecoveryKey = 'openpc:participant-envelope-preview-response:v1';
const risks = ['LOW', 'STANDARD', 'HIGH', 'BREAK_GLASS'] as const;
const principalPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuid(),
          participantId: z.uuid(),
          displayLabel: z.string(),
          kind: z.string(),
          state: z.string(),
        }),
      }),
    )
    .max(10),
  authorizedEmpty: z.boolean(),
});
const sameList = (a: string[] | undefined, b: string[]) =>
  JSON.stringify([...(a ?? [])].sort()) === JSON.stringify([...b].sort());

export function ParticipantEnvelopeMaker({
  envelopeId,
  action,
}: {
  envelopeId?: string;
  action?: 'submit' | 'activate';
}) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <Box aria-busy="true" className="h-40 animate-pulse rounded bg-[var(--ui-subtle)]" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return <Box className="state">Participant context is unavailable.</Box>;
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${envelopeId ?? 'new'}:${action ?? 'create'}`}
      actor={actor.data}
      envelopeId={envelopeId}
      action={action}
    />
  );
}

function Scoped({
  actor,
  envelopeId,
  action,
}: {
  actor: SimulationActor;
  envelopeId?: string;
  action?: 'submit' | 'activate';
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useParticipantEnvelopeLease();
  const running = useRef(false);
  const [loaded, setLoaded] = useState(false),
    [conflict, setConflict] = useState(false);
  const [review, setReview] = useState<ParticipantEnvelopeReview | null>(null);
  const [pending, setPending] = useState<ParticipantEnvelopeAttempt | null>(null);
  const [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  const [approvalStatus, setApprovalStatus] = useState<string>();
  const [completed, setCompleted] = useState<string>();
  const [reviewedEffect, setReviewedEffect] =
    useState<z.infer<typeof participantEnvelopeRecordSchema>>();
  const [purpose, setPurpose] = useState<'RUNTIME' | 'FACT_PRODUCER'>('RUNTIME');
  const [resources, setResources] = useState(''),
    [reason, setReason] = useState(''),
    [validUntil, setValidUntil] = useState('');
  const [capabilities, setCapabilities] = useState<string[]>([]),
    [riskClasses, setRiskClasses] = useState<string[]>(['LOW']);
  const [makerCheckerRequired, setMakerCheckerRequired] = useState(true),
    [stepUpRequired, setStepUpRequired] = useState(true);
  const [checker, setChecker] = useState(''),
    [checkerInput, setCheckerInput] = useState(''),
    [checkerSearch, setCheckerSearch] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => setCheckerSearch(checkerInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [checkerInput]);
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    const state = readParticipantEnvelopeState(actor);
    if (
      localStorage.getItem('openpc:participant-runtime-envelope-review:v1') !== null ||
      state.kind === 'conflict' ||
      (state.kind === 'available' &&
        !!envelopeId &&
        !!state.review &&
        state.review.review.resourceId !== envelopeId)
    )
      setConflict(true);
    else {
      setReview(state.review);
      setPending(state.attempt);
      setConflict(false);
    }
    setLoaded(true);
  }, [
    lease.state,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
    envelopeId,
  ]);
  const checkers = useQuery({
    queryKey: ['participant-envelope-checkers', ...Object.values(actor), checkerSearch],
    enabled: lease.state === 'held' && !review && !pending,
    staleTime: 60_000,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search: checkerSearch,
        state: 'ACTIVE',
        kind: 'USER',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = principalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.authorizedEmpty !== (value.items.length === 0) ||
        value.items.some(
          ({ effect }) =>
            effect.participantId !== actor.participantId ||
            effect.kind !== 'USER' ||
            effect.state !== 'ACTIVE',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.items;
    },
  });
  async function current() {
    if (!lease.isHeld()) throw Error('Workflow lease unavailable');
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    const state = readParticipantEnvelopeState(actor);
    if (state.kind !== 'available') throw Error('Saved work belongs to another context');
    return state;
  }
  async function post(body: object) {
    const response = await fetch(endpoint, {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw Error('Owner result is unconfirmed');
    return response.json() as Promise<unknown>;
  }
  async function snapshot(section: 'approvals' | 'envelopes', selector?: string) {
    await current();
    const params = new URLSearchParams({ mode: 'participant-envelopes', section });
    if (selector) params.set(section === 'approvals' ? 'approvalCursor' : 'envelopeId', selector);
    const load = async () => {
      const response = await fetch(`${endpoint}?${params}`, { cache: 'no-store' });
      if (!response.ok) throw Error('Envelope lookup unavailable');
      // Only the unrequested section is absent. Validate the requested page as usual.
      const omitted = section === 'approvals' ? { envelopes: [] } : { approvals: [] };
      return participantEnvelopeSnapshotSchema.parse({ ...omitted, ...(await response.json()) });
    };
    let value = await load();
    if (!sameSimulationActor(actor, value.actor)) throw Error('Owner context changed');
    if (value.requiresStepUp) {
      const step = value.requiresStepUp;
      await performGovernedMakerStepUp({
        actor,
        originalRef: step.resourceId ?? step.actionIntentId,
        candidateDigest: step.resourceDigest ?? step.actionIntentDigest,
        step,
        isCurrent: lease.isHeld,
        verifyCurrent: async () => {
          await current();
        },
      });
      await current();
      value = await load();
      if (value.requiresStepUp || !sameSimulationActor(actor, value.actor))
        throw Error('Owner verification unavailable');
    }
    return value;
  }
  async function findApproval(id: string) {
    let after: string | undefined;
    for (let i = 0; i < 20; i++) {
      const page = await snapshot('approvals', after);
      const found = page.approvals.find(
        (entry) => entry.approvalRequestId === `urn:openpc:resource:${id}`,
      );
      if (found) return found;
      if (!page.approvalNextCursor) break;
      after = page.approvalNextCursor;
    }
    throw Error('Original approval not visible');
  }
  async function findEnvelope(id: string) {
    const page = await snapshot('envelopes', id);
    const found = page.envelopes[0]?.effect;
    if (
      page.envelopes.length === 1 &&
      found?.id === id &&
      found.privacyDomainIds.includes(actor.privacyDomainId)
    )
      return found;
    throw Error('Original envelope not visible');
  }
  async function refreshApproval() {
    if (!review?.approvalRequestId || busy || pending) return;
    setBusy(true);
    setApprovalStatus(undefined);
    setMessage('');
    try {
      await validateParticipantEnvelopeReview(actor, review);
      const value = await findApproval(review.approvalRequestId);
      if (
        value.candidateDigest !== review.review.candidateDigest ||
        value.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        (review.review.checkerPrincipalId &&
          value.checkerSubjectRef !== `urn:openpc:resource:${review.review.checkerPrincipalId}`)
      )
        throw Error('Approval differs');
      setApprovalStatus(value.state);
    } catch {
      setMessage('The original approval status could not be confirmed.');
    } finally {
      setBusy(false);
    }
  }
  async function loadReviewedEnvelope() {
    if (!review || review.review.kind === 'CREATE_ENVELOPE' || pending || busy) return;
    setBusy(true);
    setMessage('');
    setReviewedEffect(undefined);
    try {
      const effect = await findEnvelope(review.review.resourceId);
      const expected =
        review.review.kind === 'SUBMIT_ENVELOPE' && !review.approvalRequestId
          ? ['DRAFT']
          : review.review.kind === 'SUBMIT_ENVELOPE'
            ? ['DRAFT', 'APPROVED']
            : ['APPROVED'];
      if (
        !expected.includes(effect.state) ||
        (review.review.kind === 'SUBMIT_ENVELOPE' &&
          effect.semanticDigest !== review.review.candidateDigest)
      )
        throw Error('Envelope changed');
      setReviewedEffect(effect);
    } catch {
      setMessage('The current envelope scope could not be confirmed.');
    } finally {
      setBusy(false);
    }
  }
  async function prepare(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || !loaded || conflict || pending || review) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    setApprovalStatus(undefined);
    try {
      const state = await current();
      if (
        state.review ||
        state.attempt ||
        !checker ||
        checker === actor.principalId ||
        !checkers.data?.some(({ effect }) => effect.principalId === checker)
      )
        throw Error('Workflow or checker changed');
      if (envelopeId && action) {
        const effect = await findEnvelope(envelopeId);
        if (
          effect.state !== (action === 'submit' ? 'DRAFT' : 'APPROVED') ||
          reason.trim().length < 10
        )
          throw Error('Envelope state changed');
        const input = {
          command:
            action === 'submit' ? ('PREVIEW_SUBMIT' as const) : ('PREVIEW_ACTIVATE' as const),
          envelopeId,
          checkerPrincipalId: checker,
          targetParticipantId: actor.participantId,
          targetPrivacyDomainId: actor.privacyDomainId,
          reason: reason.trim(),
        };
        const original: ParticipantEnvelopeAttempt = {
          actor,
          command: input.command,
          resourceId: envelopeId,
          intent: input,
        };
        saveParticipantEnvelopeAttempt(original);
        setPending(original);
        const value = participantEnvelopeReviewSchema.parse(await post(input));
        await current();
        if (
          value.approvalRequestId ||
          value.review.kind !== (action === 'submit' ? 'SUBMIT_ENVELOPE' : 'ACTIVATE_ENVELOPE') ||
          value.review.resourceId !== envelopeId ||
          value.review.checkerPrincipalId !== checker ||
          value.review.reason !== input.reason ||
          (action === 'submit' && value.review.candidateDigest !== effect.semanticDigest)
        )
          throw Error('Review differs');
        await validateParticipantEnvelopeReview(actor, value);
        saveParticipantEnvelopeReview(actor, value, null);
        clearParticipantEnvelopeAttempt(original);
        setPending(null);
        setReview(value);
        setMessage('Review the exact envelope change before requesting independent approval.');
        return;
      }
      const ids = [
        ...new Set(
          resources
            .split(/[\n,]+/u)
            .map((value) => value.trim())
            .filter(Boolean)
            .map((value) => (value.startsWith('urn:') ? value : `urn:openpc:resource:${value}`)),
        ),
      ].sort();
      const expires = new Date(validUntil).toISOString();
      const input = {
        command: 'PREVIEW_ENVELOPE' as const,
        envelopeId: uuidV7(),
        checkerPrincipalId: checker,
        targetParticipantId: actor.participantId,
        targetPrivacyDomainId: actor.privacyDomainId,
        scopeKind: purpose,
        resourceIds: ids,
        capabilityIds:
          purpose === 'RUNTIME'
            ? z.array(z.enum(runtimeInvocationCapabilities)).parse(capabilities)
            : [],
        riskClasses:
          purpose === 'RUNTIME' ? z.array(z.enum(risks)).parse(riskClasses) : ['STANDARD' as const],
        targetProfileIds: [],
        makerCheckerRequired: purpose === 'RUNTIME' && makerCheckerRequired,
        stepUpRequired: purpose === 'RUNTIME' && stepUpRequired,
        validUntil: expires,
        reason: reason.trim(),
      };
      if (
        !ids.length ||
        ids.length > 16 ||
        ids.some(
          (value) =>
            !/^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
              value,
            ),
        ) ||
        input.reason.length < 10 ||
        Date.parse(expires) <= Date.now() + 5 * 60_000 ||
        Date.parse(expires) > Date.now() + 366 * 86_400_000
      )
        throw Error('Input unavailable');
      if (!authoredRuntimeEnvelopeScope(input, '1', '2')) throw Error('Input scope unavailable');
      const original: ParticipantEnvelopeAttempt = {
        actor,
        command: input.command,
        resourceId: input.envelopeId,
        intent: input,
      };
      saveParticipantEnvelopeAttempt(original);
      setPending(original);
      const value = participantEnvelopeReviewSchema.parse(await post(input));
      if (sessionStorage.getItem(previewRecoveryKey) !== null)
        throw Error('Original preview response exists');
      const previewRaw = JSON.stringify({ actor, value });
      sessionStorage.setItem(previewRecoveryKey, previewRaw);
      await current();
      const r = value.review;
      if (
        value.approvalRequestId ||
        r.kind !== 'CREATE_ENVELOPE' ||
        r.resourceId !== input.envelopeId ||
        r.checkerPrincipalId !== checker ||
        r.reason !== input.reason ||
        r.scopeKind !== input.scopeKind ||
        r.validUntil !== input.validUntil ||
        !sameList(r.scopedResourceIds, input.resourceIds) ||
        !sameList(r.capabilityIds, input.capabilityIds) ||
        !sameList(r.riskClasses, input.riskClasses) ||
        r.makerCheckerRequired !== input.makerCheckerRequired ||
        r.stepUpRequired !== input.stepUpRequired
      )
        throw Error('Review differs');
      await validateParticipantEnvelopeReview(actor, value);
      if (sessionStorage.getItem(previewRecoveryKey) !== previewRaw)
        throw Error('Original preview changed');
      saveParticipantEnvelopeReview(actor, value, null);
      clearParticipantEnvelopeAttempt(original);
      sessionStorage.removeItem(previewRecoveryKey);
      setPending(null);
      setReview(value);
      setMessage(
        'Review the exact Participant permission bounds before requesting independent approval.',
      );
    } catch {
      const saved = readParticipantEnvelopeState(actor);
      setMessage(
        saved.kind === 'available' && !saved.attempt
          ? 'Review the input, current authority and checker before trying again.'
          : 'Preparation could not be confirmed. Check the original request before preparing another.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  async function recoverPreview() {
    if (running.current || !pending || pending.command !== 'PREVIEW_ENVELOPE' || review) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      const state = await current();
      if (JSON.stringify(state.attempt) !== JSON.stringify(pending) || state.review)
        throw Error('Original changed');
      const previewRaw = sessionStorage.getItem(previewRecoveryKey);
      const saved = z
        .object({ actor: simulationActor, value: participantEnvelopeReviewSchema })
        .parse(JSON.parse(previewRaw ?? 'null'));
      const intent = z
        .object({
          envelopeId: z.uuid(),
          checkerPrincipalId: z.uuid(),
          targetParticipantId: z.uuid(),
          targetPrivacyDomainId: z.uuid(),
          scopeKind: z.enum(['RUNTIME', 'FACT_PRODUCER']),
          resourceIds: z.array(z.string()),
          capabilityIds: z.array(z.string()),
          riskClasses: z.array(z.string()),
          makerCheckerRequired: z.boolean(),
          stepUpRequired: z.boolean(),
          validUntil: z.string(),
          reason: z.string(),
        })
        .parse(pending.intent);
      const before = saved.value.review;
      if (
        !sameSimulationActor(actor, saved.actor) ||
        intent.envelopeId !== pending.resourceId ||
        before.kind !== 'CREATE_ENVELOPE' ||
        before.resourceId !== intent.envelopeId ||
        before.checkerPrincipalId ||
        before.targetParticipantId !== intent.targetParticipantId ||
        before.targetPrivacyDomainId !== intent.targetPrivacyDomainId ||
        before.reason !== intent.reason ||
        before.scopeKind !== intent.scopeKind ||
        before.validUntil !== intent.validUntil ||
        !sameList(before.scopedResourceIds, intent.resourceIds) ||
        !sameList(before.capabilityIds, intent.capabilityIds) ||
        !sameList(before.riskClasses, intent.riskClasses) ||
        before.makerCheckerRequired !== intent.makerCheckerRequired ||
        before.stepUpRequired !== intent.stepUpRequired
      )
        throw Error('Original preview differs');
      await validateParticipantEnvelopeReview(actor, saved.value);
      const recovered = participantEnvelopeReviewSchema.parse(
        await post({
          command: 'RECOVER_PARTICIPANT_PREVIEW',
          reviewToken: saved.value.reviewToken,
          checkerPrincipalId: intent.checkerPrincipalId,
        }),
      );
      if (
        recovered.review.checkerPrincipalId !== intent.checkerPrincipalId ||
        recovered.review.candidateDigest !== before.candidateDigest ||
        recovered.review.resourceId !== before.resourceId
      )
        throw Error('Recovered preview differs');
      await validateParticipantEnvelopeReview(actor, recovered);
      if (sessionStorage.getItem(previewRecoveryKey) !== previewRaw)
        throw Error('Original preview changed');
      saveParticipantEnvelopeReview(actor, recovered, null);
      clearParticipantEnvelopeAttempt(pending);
      sessionStorage.removeItem(previewRecoveryKey);
      setPending(null);
      setReview(recovered);
      setMessage('The original preview was recovered. Review it before requesting approval.');
    } catch {
      setMessage(
        'The original preview could not be verified. Its saved attempt remains unchanged.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  async function submit() {
    if (running.current || !review || review.approvalRequestId || pending) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      const state = await current();
      if (state.attempt || JSON.stringify(state.review) !== JSON.stringify(review))
        throw Error('Review changed');
      await validateParticipantEnvelopeReview(actor, review);
      if (review.review.kind !== 'CREATE_ENVELOPE') {
        const effect = await findEnvelope(review.review.resourceId);
        if (
          !reviewedEffect ||
          effect.state !== reviewedEffect.state ||
          effect.semanticDigest !== reviewedEffect.semanticDigest ||
          (review.review.kind === 'SUBMIT_ENVELOPE' &&
            effect.semanticDigest !== review.review.candidateDigest)
        )
          throw Error('Reviewed envelope changed');
      }
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.approvalRequestId ?? review.review.resourceId,
        candidateDigest: review.review.candidateDigest,
        step: review.review.stepUp,
        isCurrent: () => {
          const saved = readParticipantEnvelopeState(actor);
          return (
            lease.isHeld() &&
            saved.kind === 'available' &&
            !saved.attempt &&
            JSON.stringify(saved.review) === JSON.stringify(review)
          );
        },
        verifyCurrent: async () => {
          await current();
        },
      });
      const afterProof = await current();
      if (afterProof.attempt || JSON.stringify(afterProof.review) !== JSON.stringify(review))
        throw Error('Review changed');
      const original: ParticipantEnvelopeAttempt = {
        actor,
        command: 'SUBMIT',
        resourceId: review.review.resourceId,
        candidateDigest: review.review.candidateDigest,
      };
      saveParticipantEnvelopeAttempt(original);
      setPending(original);
      const next = participantEnvelopeReviewSchema.parse(
        await post({ command: 'SUBMIT', reviewToken: review.reviewToken }),
      );
      if (
        !z.uuid().safeParse(next.approvalRequestId).success ||
        JSON.stringify(next.review) !== JSON.stringify(review.review)
      )
        throw Error('Approval changed');
      await current();
      saveParticipantEnvelopeReview(actor, next, review);
      clearParticipantEnvelopeAttempt(original);
      setReview(next);
      setPending(null);
      setApprovalStatus(undefined);
      setMessage('Approval requested. An independent Participant administrator must review it.');
    } catch {
      setMessage(
        'The original approval request could not be confirmed. Check it before another attempt.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  async function discard() {
    if (
      !review ||
      review.approvalRequestId ||
      pending ||
      running.current ||
      governedMakerVerificationPresent()
    )
      return;
    try {
      const afterProof = await current();
      if (afterProof.attempt || JSON.stringify(afterProof.review) !== JSON.stringify(review))
        throw Error('Review changed');
      await validateParticipantEnvelopeReview(actor, review);
      archiveParticipantEnvelopeReview(actor, review, 'DISCARDED');
      setReview(null);
      setMessage('Unsubmitted review retained.');
    } catch {
      setMessage('The review could not be retained.');
    }
  }
  async function finish() {
    if (!review?.approvalRequestId || pending || running.current) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      const state = await current();
      if (state.attempt || JSON.stringify(state.review) !== JSON.stringify(review))
        throw Error('Review changed');
      await validateParticipantEnvelopeReview(actor, review);
      const approval = await findApproval(review.approvalRequestId);
      if (
        approval.state !== 'APPROVED' ||
        approval.candidateDigest !== review.review.candidateDigest ||
        approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        (review.review.checkerPrincipalId &&
          approval.checkerSubjectRef !== `urn:openpc:resource:${review.review.checkerPrincipalId}`)
      )
        throw Error('Original approval not confirmed');
      if (review.review.kind === 'SUBMIT_ENVELOPE') {
        const effect = await findEnvelope(review.review.resourceId);
        if (effect.state !== 'APPROVED' || effect.semanticDigest !== review.review.candidateDigest)
          throw Error('Envelope approval not confirmed');
        archiveParticipantEnvelopeReview(actor, review, `APPROVED:${effect.semanticDigest}`);
        setReview(null);
        setCompleted('APPROVED');
        setMessage(
          'The original envelope approval was confirmed. Activation is a separate action.',
        );
        return;
      }
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.approvalRequestId ?? review.review.resourceId,
        candidateDigest: review.review.candidateDigest,
        step: review.review.stepUp,
        isCurrent: () => {
          const saved = readParticipantEnvelopeState(actor);
          return (
            lease.isHeld() &&
            saved.kind === 'available' &&
            !saved.attempt &&
            JSON.stringify(saved.review) === JSON.stringify(review)
          );
        },
        verifyCurrent: async () => {
          await current();
        },
      });
      await current();
      await validateParticipantEnvelopeReview(actor, review);
      const latest = await findApproval(review.approvalRequestId);
      if (
        latest.state !== 'APPROVED' ||
        latest.revision !== approval.revision ||
        latest.candidateDigest !== approval.candidateDigest
      )
        throw Error('Approval changed');
      const original: ParticipantEnvelopeAttempt = {
        actor,
        command: 'COMMIT',
        resourceId: review.review.resourceId,
        candidateDigest: review.review.candidateDigest,
        approvalRequestId: review.approvalRequestId,
      };
      saveParticipantEnvelopeAttempt(original);
      setPending(original);
      const receipt = z
        .object({
          effect: z.object({
            effect: z.object({ id: z.uuid(), state: z.string(), semanticDigest: z.string() }),
          }),
        })
        .parse(
          await post({
            command: 'COMMIT',
            reviewToken: review.reviewToken,
            approvalRequestId: review.approvalRequestId,
          }),
        );
      const expectedState = review.review.kind === 'CREATE_ENVELOPE' ? 'DRAFT' : 'ACTIVE';
      if (
        receipt.effect.effect.id !== original.resourceId ||
        receipt.effect.effect.state !== expectedState
      )
        throw Error('Commit response differs');
      const effect = await findEnvelope(original.resourceId);
      if (
        effect.state !== expectedState ||
        effect.semanticDigest !== receipt.effect.effect.semanticDigest
      )
        throw Error('Owner effect differs');
      if (
        review.review.kind === 'CREATE_ENVELOPE' &&
        (!sameList(effect.resourceIds, review.review.scopedResourceIds ?? []) ||
          !sameList(effect.capabilityIds, review.review.capabilityIds ?? []) ||
          !sameList(effect.riskClasses, review.review.riskClasses ?? []) ||
          effect.validUntil !== review.review.validUntil ||
          effect.makerCheckerRequired !== review.review.makerCheckerRequired ||
          effect.stepUpRequired !== review.review.stepUpRequired)
      )
        throw Error('Owner envelope scope differs from the reviewed candidate');
      archiveParticipantEnvelopeReview(
        actor,
        review,
        `${effect.state}:${effect.semanticDigest}`,
        original,
      );
      setPending(null);
      setReview(null);
      setCompleted(effect.state);
      if (review.review.kind === 'CREATE_ENVELOPE') {
        setResources('');
        setReason('');
        setValidUntil('');
        setChecker('');
        setCheckerInput('');
        setCapabilities([]);
        setRiskClasses(['LOW']);
        setMakerCheckerRequired(true);
        setStepUpRequired(true);
      }
      setMessage(
        `The owner recorded the original envelope as ${effect.state}. Runtime adoption remains separate.`,
      );
    } catch {
      setMessage(
        'The original approval or commit could not be confirmed. Check owner state before another attempt.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  async function checkOriginal() {
    if (!pending || !review || pending.command !== 'COMMIT' || running.current) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await current();
      await validateParticipantEnvelopeReview(actor, review);
      if (
        pending.resourceId !== review.review.resourceId ||
        pending.candidateDigest !== review.review.candidateDigest ||
        pending.approvalRequestId !== review.approvalRequestId
      )
        throw Error('Original differs');
      const approval = await findApproval(pending.approvalRequestId!);
      if (
        approval.state !== 'APPROVED' ||
        approval.candidateDigest !== pending.candidateDigest ||
        approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}`
      )
        throw Error('Approval differs');
      const effect = await findEnvelope(pending.resourceId);
      const expected = review.review.kind === 'CREATE_ENVELOPE' ? 'DRAFT' : 'ACTIVE';
      if (effect.state !== expected) throw Error('Owner effect not confirmed');
      if (
        review.review.kind === 'CREATE_ENVELOPE' &&
        (!sameList(effect.resourceIds, review.review.scopedResourceIds ?? []) ||
          !sameList(effect.capabilityIds, review.review.capabilityIds ?? []) ||
          !sameList(effect.riskClasses, review.review.riskClasses ?? []) ||
          effect.validUntil !== review.review.validUntil ||
          effect.makerCheckerRequired !== review.review.makerCheckerRequired ||
          effect.stepUpRequired !== review.review.stepUpRequired)
      )
        throw Error('Owner envelope scope differs');
      archiveParticipantEnvelopeReview(
        actor,
        review,
        `${effect.state}:${effect.semanticDigest}`,
        pending,
      );
      setPending(null);
      setReview(null);
      setCompleted(effect.state);
      setMessage(`The owner confirmed the original envelope as ${effect.state}.`);
    } catch {
      setMessage('The original commit is not yet confirmed. Its saved record remains unchanged.');
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/envelopes">Permission envelopes</BackLink>
      <h1>
        {action === 'submit'
          ? 'Submit Participant envelope'
          : action === 'activate'
            ? 'Activate Participant envelope'
            : 'Create Participant permission envelope'}
      </h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Define the bounds first. Independent approval, activation and effective access are separate.
      </Text>
      {lease.state !== 'held' || !loaded ? (
        <Text className="mt-5">Checking workflow custody…</Text>
      ) : conflict ? (
        <Text role="alert" className="mt-5">
          Saved envelope work needs reconciliation in its original workspace.
        </Text>
      ) : pending ? (
        <Box className="mt-5">
          <Text role="alert">
            The original {pending.command} is unconfirmed. Preserve it and check the owner before
            another attempt.
          </Text>
          {pending.command === 'PREVIEW_ENVELOPE' && !review && (
            <Button
              className="mt-3"
              variant="outline"
              disabled={busy}
              onClick={() => void recoverPreview()}
            >
              Recover original preview
            </Button>
          )}
          {pending.command === 'COMMIT' && review && (
            <Button
              className="mt-3"
              variant="outline"
              disabled={busy}
              onClick={() => void checkOriginal()}
            >
              Check original commit
            </Button>
          )}
        </Box>
      ) : completed ? (
        <Box className="mt-6">
          <h2 className="font-semibold">Envelope recorded</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            The owner confirmed the original envelope as {completed}. Review its current state and
            next action in the catalogue.
          </Text>
          <Button asChild className="primary mt-4 cursor-pointer">
            <Link href="/envelopes">View envelopes</Link>
          </Button>
        </Box>
      ) : !review ? (
        <form onSubmit={(event) => void prepare(event)} className="mt-6 max-w-[650px]">
          {envelopeId && (
            <Text className="my-4 text-sm">
              Envelope <CopyValue label="envelope ID" value={envelopeId} />
            </Text>
          )}
          {!envelopeId && (
            <>
              <FloatingChakraSelect
                label="Envelope purpose"
                placeholder="Choose a purpose"
                value={purpose}
                options={[
                  { value: 'RUNTIME', label: 'Runtime access' },
                  { value: 'FACT_PRODUCER', label: 'Fact publication' },
                ]}
                onChange={(value) => {
                  if (value === 'RUNTIME' || value === 'FACT_PRODUCER') setPurpose(value);
                }}
              />
              <FloatingTextarea
                label="Resource references"
                required
                value={resources}
                onChange={(event) => setResources(event.target.value)}
              />
              {purpose === 'RUNTIME' && (
                <>
                  <fieldset className="my-4">
                    <legend className="mb-2 text-sm">Capabilities</legend>
                    <Box className="grid gap-2 md:grid-cols-2">
                      {runtimeInvocationCapabilities.map((value) => (
                        <Checkbox.Root
                          key={value}
                          checked={capabilities.includes(value)}
                          onCheckedChange={({ checked }) =>
                            setCapabilities((prior) =>
                              checked
                                ? [...prior, value]
                                : prior.filter((entry) => entry !== value),
                            )
                          }
                        >
                          <Checkbox.HiddenInput />
                          <Checkbox.Control />
                          <Checkbox.Label>{value.replaceAll('_', ' ')}</Checkbox.Label>
                        </Checkbox.Root>
                      ))}
                    </Box>
                  </fieldset>
                  <fieldset className="my-4">
                    <legend className="mb-2 text-sm">Risk classes</legend>
                    <Flex className="flex-wrap gap-4">
                      {risks.map((value) => (
                        <Checkbox.Root
                          key={value}
                          checked={riskClasses.includes(value)}
                          onCheckedChange={({ checked }) =>
                            setRiskClasses((prior) =>
                              checked
                                ? [...prior, value]
                                : prior.filter((entry) => entry !== value),
                            )
                          }
                        >
                          <Checkbox.HiddenInput />
                          <Checkbox.Control />
                          <Checkbox.Label>{value}</Checkbox.Label>
                        </Checkbox.Root>
                      ))}
                    </Flex>
                  </fieldset>
                  <Flex className="my-4 flex-wrap gap-4">
                    <Checkbox.Root
                      checked={makerCheckerRequired}
                      onCheckedChange={({ checked }) => setMakerCheckerRequired(checked === true)}
                    >
                      <Checkbox.HiddenInput />
                      <Checkbox.Control />
                      <Checkbox.Label>Require approval per request</Checkbox.Label>
                    </Checkbox.Root>
                    <Checkbox.Root
                      checked={stepUpRequired}
                      onCheckedChange={({ checked }) => setStepUpRequired(checked === true)}
                    >
                      <Checkbox.HiddenInput />
                      <Checkbox.Control />
                      <Checkbox.Label>Require WebAuthn per request</Checkbox.Label>
                    </Checkbox.Root>
                  </Flex>
                </>
              )}
              <FloatingInput
                label="Valid until"
                type="datetime-local"
                required
                value={validUntil}
                onChange={(event) => setValidUntil(event.target.value)}
              />
            </>
          )}
          <SearchCombobox
            label="Independent checker"
            placeholder="Search active users"
            items={(checkers.data ?? [])
              .filter(({ effect }) => effect.principalId !== actor.principalId)
              .map(({ effect }) => ({ value: effect.principalId, label: effect.displayLabel }))}
            value={checker}
            loading={checkers.isFetching || checkerInput.trim() !== checkerSearch}
            onSearch={(value) => {
              setCheckerInput(value);
              setChecker('');
            }}
            onSelect={setChecker}
          />
          {checkers.isError && <Text role="alert">Checker options are unavailable.</Text>}
          <FloatingTextarea
            label="Reason"
            required
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
          <Flex className="justify-end">
            <Button type="submit" className="primary cursor-pointer" disabled={busy}>
              Review envelope
            </Button>
          </Flex>
        </form>
      ) : (
        <Box className="mt-6">
          <h2 className="text-base font-semibold">Review permission bounds</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Purpose" help="The authority bounded by this envelope.">
              {review.review.scopeKind ?? review.review.kind}
            </DetailRow>
            <DetailRow label="Resources" help="The exact resource references.">
              {review.review.scopedResourceIds?.join(', ') ??
                reviewedEffect?.resourceIds.join(', ') ??
                'Load the current envelope'}
            </DetailRow>
            <DetailRow label="Capabilities" help="The permitted runtime operations.">
              {review.review.capabilityIds?.join(', ') ||
                reviewedEffect?.capabilityIds?.join(', ') ||
                'None'}
            </DetailRow>
            <DetailRow label="Risk classes" help="The bounded risk classes.">
              {review.review.riskClasses?.join(', ') ||
                reviewedEffect?.riskClasses?.join(', ') ||
                'Not loaded'}
            </DetailRow>
            <DetailRow label="Valid until" help="The end of the envelope validity.">
              {review.review.validUntil
                ? new Date(review.review.validUntil).toLocaleString()
                : reviewedEffect?.validUntil
                  ? new Date(reviewedEffect.validUntil).toLocaleString()
                  : 'Not loaded'}
            </DetailRow>
            <DetailRow
              label="Approval per request"
              help="Whether each request requires independent approval."
            >
              {(review.review.makerCheckerRequired ?? reviewedEffect?.makerCheckerRequired) ===
              undefined
                ? 'Not loaded'
                : (review.review.makerCheckerRequired ?? reviewedEffect?.makerCheckerRequired)
                  ? 'Required'
                  : 'Not required'}
            </DetailRow>
            <DetailRow
              label="WebAuthn per request"
              help="Whether each request requires authentication."
            >
              {(review.review.stepUpRequired ?? reviewedEffect?.stepUpRequired) === undefined
                ? 'Not loaded'
                : (review.review.stepUpRequired ?? reviewedEffect?.stepUpRequired)
                  ? 'Required'
                  : 'Not required'}
            </DetailRow>
            <DetailRow label="Reason" help="The recorded reason.">
              {review.review.reason}
            </DetailRow>
            <DetailRow label="Envelope ID" help="The owner identifier.">
              <CopyValue label="envelope ID" value={review.review.resourceId} />
            </DetailRow>
            <DetailRow label="Candidate digest" help="The exact reviewed candidate.">
              <CopyValue label="candidate digest" value={review.review.candidateDigest} />
            </DetailRow>
            {review.approvalRequestId && (
              <DetailRow label="Approval ID" help="The independent approval request.">
                <CopyValue label="approval ID" value={review.approvalRequestId} />
              </DetailRow>
            )}
          </dl>
          <Flex className="mt-5 justify-end gap-2">
            {review.review.kind !== 'CREATE_ENVELOPE' && !reviewedEffect && (
              <Button variant="outline" disabled={busy} onClick={() => void loadReviewedEnvelope()}>
                Load current envelope
              </Button>
            )}
            {!review.approvalRequestId && (
              <>
                <Button
                  variant="outline"
                  disabled={busy || verificationBlocked}
                  onClick={() => void discard()}
                >
                  Close review
                </Button>
                <Button
                  className="primary cursor-pointer"
                  disabled={
                    busy ||
                    verificationBlocked ||
                    (review.review.kind !== 'CREATE_ENVELOPE' && !reviewedEffect)
                  }
                  onClick={() => void submit()}
                >
                  Verify and request approval
                </Button>
              </>
            )}
            {review.approvalRequestId && (
              <>
                <Text className="self-center text-sm">
                  Approval: {approvalStatus ?? 'Not checked'}
                </Text>
                <Button variant="outline" disabled={busy} onClick={() => void refreshApproval()}>
                  Refresh approval
                </Button>
                <Button
                  className="primary cursor-pointer"
                  disabled={busy || verificationBlocked || approvalStatus !== 'APPROVED'}
                  onClick={() => void finish()}
                >
                  {review.review.kind === 'SUBMIT_ENVELOPE'
                    ? 'Confirm approval'
                    : 'Verify and commit'}
                </Button>
              </>
            )}
          </Flex>
        </Box>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
    </Box>
  );
}
