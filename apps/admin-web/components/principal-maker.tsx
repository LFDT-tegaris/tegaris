'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  principalReview,
  principalMakerPending,
  principalMakerPendingKey,
  readPrincipalReview,
  savePrincipalReview,
  clearPrincipalReview,
  type PrincipalReview,
  type PrincipalMakerPending,
} from '../lib/principal-maker';
import { verifySessionActor } from '../lib/verify-session-actor';
import { approvalStorageKey } from '../lib/participant-decision-storage';
import { useParticipantApprovalLease } from '../lib/use-workflow-lease';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
const changeLabels = {
  PROVISION: 'Provision principal',
  ACTIVATE: 'Activate principal',
  SUSPEND: 'Suspend principal',
  REMOVE: 'Remove principal',
} as const;
const revision = z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  record = z.object({
    principalId: z.uuid(),
    participantId: z.uuid(),
    displayLabel: z.string(),
    kind: z.string(),
    state: z.string(),
    revision,
    identityEpoch: revision,
    identitySubjectId: z.uuid().optional(),
    membershipId: z.uuid().optional(),
  });
const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string(),
  state: z.string(),
  makerSubjectRef: z.string(),
  proposal: z.object({
    candidateDigest: z.string(),
    resourceId: z.uuid(),
    mutation: z.enum(['PROVISION', 'ACTIVATE', 'SUSPEND', 'REMOVE']),
    expectedRevision: revision,
    proposedPrincipal: principalReview.shape.review.shape.proposedPrincipal,
  }),
});
async function sha(value: unknown) {
  const hash = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(hash))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function post(body: unknown) {
  const response = await fetch('/api/v1/ui/principal-workbench', {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Owner unavailable');
  return response.json() as Promise<unknown>;
}
export function PrincipalMaker({ id }: { id?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <Box aria-busy="true" className="h-40 animate-pulse rounded bg-[var(--ui-subtle)]" />;
  if (!actor.success) return <Box className="state">Principal context is unavailable.</Box>;
  return (
    <Scoped key={`${actorKey(session.data).join(':')}:${id ?? 'new'}`} actor={actor.data} id={id} />
  );
}
function Scoped({ actor, id }: { actor: SimulationActor; id?: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useParticipantApprovalLease('principal'),
    [name, setName] = useState(''),
    [kind, setKind] = useState('USER'),
    [reason, setReason] = useState(''),
    [change, setChange] = useState<'ACTIVATE' | 'SUSPEND' | 'REMOVE'>('ACTIVATE'),
    [review, setReview] = useState<PrincipalReview>(),
    [pending, setPending] = useState<PrincipalMakerPending>(),
    [loaded, setLoaded] = useState(false),
    [conflict, setConflict] = useState(false),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState('');
  const active = useRef(true),
    running = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const saved = readPrincipalReview(actor),
        raw = localStorage.getItem(principalMakerPendingKey),
        original = raw !== null ? principalMakerPending.parse(JSON.parse(raw)) : undefined;
      if (
        saved.state === 'conflict' ||
        (saved.state === 'saved' &&
          (id
            ? saved.value.review.proposedPrincipal.principalId !== id
            : saved.value.review.mutation !== 'PROVISION')) ||
        (original &&
          (!sameSimulationActor(original.actor, actor) ||
            saved.state !== 'saved' ||
            original.candidateDigest !== saved.value.review.candidateDigest ||
            original.principalId !== saved.value.review.proposedPrincipal.principalId ||
            (original.phase === 'COMMIT' &&
              original.approvalRequestId !== saved.value.approvalRequestId)))
      )
        throw Error('Saved work differs');
      setReview(saved.state === 'saved' ? saved.value : undefined);
      setPending(original);
      setConflict(false);
    } catch {
      setConflict(true);
    }
    setLoaded(true);
  }, [
    lease.state,
    id,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  const source = useQuery({
    queryKey: [
      'principal-maker-source',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    enabled: !!id,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/principal-workbench?${new URLSearchParams({ read: 'resource', principalId: id! })}`,
        { cache: 'no-store', signal },
      );
      const value = z
        .object({ actor: simulationActor, effect: z.object({ effect: record }) })
        .parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.effect.effect.principalId !== id ||
        value.effect.effect.participantId !== actor.participantId
      )
        throw Error('Scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.effect.effect;
    },
  });
  async function current() {
    if (
      !active.current ||
      !lease.isHeld() ||
      localStorage.getItem(approvalStorageKey('principal')) !== null
    )
      throw Error('Coordination unavailable');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (
      !active.current ||
      !lease.isHeld() ||
      localStorage.getItem(approvalStorageKey('principal')) !== null
    )
      throw Error('Context changed');
  }
  async function verifyReview(selected: PrincipalReview) {
    const r = selected.review,
      p = r.proposedPrincipal;
    const target =
      r.mutation === 'PROVISION'
        ? 'PROVISIONED'
        : r.mutation === 'ACTIVATE'
          ? 'ACTIVE'
          : r.mutation === 'SUSPEND'
            ? 'SUSPENDED'
            : 'OFFBOARDED';
    const action =
      r.mutation === 'PROVISION'
        ? onboardingActions.createMember
        : onboardingActions.updateParticipant;
    const actionDigest =
      r.mutation === 'PROVISION'
        ? onboardingActionDigests.createMember
        : onboardingActionDigests.updateParticipant;
    const candidate =
      r.mutation === 'PROVISION'
        ? { ...p, identityEpoch: '0' }
        : { principalId: p.principalId, state: p.state };
    if (
      p.participantId !== actor.participantId ||
      p.state !== target ||
      (id && p.principalId !== id) ||
      r.stepUp.actionIntentId !== action ||
      r.stepUp.actionIntentDigest !== actionDigest ||
      r.stepUp.resourceId !== p.principalId ||
      r.stepUp.resourceDigest !== r.candidateDigest ||
      (await sha(candidate)) !== r.candidateDigest
    )
      throw Error('Review binding changed');
  }
  function ensure(selected: PrincipalReview) {
    const saved = readPrincipalReview(actor);
    if (saved.state !== 'saved' || JSON.stringify(saved.value) !== JSON.stringify(selected))
      throw Error('Review changed');
  }
  function hold(phase: 'SUBMIT' | 'COMMIT', selected: PrincipalReview) {
    if (localStorage.getItem(principalMakerPendingKey) !== null) throw Error('Original exists');
    const original = principalMakerPending.parse({
      actor,
      phase,
      principalId: selected.review.proposedPrincipal.principalId,
      candidateDigest: selected.review.candidateDigest,
      ...(selected.approvalRequestId ? { approvalRequestId: selected.approvalRequestId } : {}),
    });
    localStorage.setItem(principalMakerPendingKey, JSON.stringify(original));
    if (
      JSON.stringify(
        principalMakerPending.parse(
          JSON.parse(localStorage.getItem(principalMakerPendingKey) ?? 'null'),
        ),
      ) !== JSON.stringify(original)
    )
      throw Error('Original not saved');
    setPending(original);
    return original;
  }
  function clear(original: PrincipalMakerPending) {
    const raw = localStorage.getItem(principalMakerPendingKey);
    if (
      !raw ||
      JSON.stringify(principalMakerPending.parse(JSON.parse(raw))) !== JSON.stringify(original)
    )
      throw Error('Original changed');
    localStorage.removeItem(principalMakerPendingKey);
    if (localStorage.getItem(principalMakerPendingKey) !== null)
      throw Error('Original not released');
    setPending(undefined);
  }
  function matches(item: z.infer<typeof approval>, selected: PrincipalReview) {
    return (
      item.candidateDigest === selected.review.candidateDigest &&
      item.proposal.candidateDigest === selected.review.candidateDigest &&
      item.proposal.resourceId === selected.review.proposedPrincipal.principalId &&
      item.proposal.mutation === selected.review.mutation &&
      item.proposal.expectedRevision === selected.review.expectedRevision &&
      canonicalJson(item.proposal.proposedPrincipal) ===
        canonicalJson(selected.review.proposedPrincipal) &&
      item.makerSubjectRef === `urn:openpc:resource:${actor.principalId}`
    );
  }
  async function readApproval(approvalId: string) {
    const response = await fetch(
      `/api/v1/ui/principal-workbench?${new URLSearchParams({ detailApprovalId: approvalId })}`,
      { cache: 'no-store' },
    );
    const value = z
      .object({ actor: simulationActor, approval })
      .parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(actor, value.actor) ||
      value.approval.approvalRequestId !== `urn:openpc:resource:${approvalId}`
    )
      throw Error('Approval changed');
    await current();
    return value.approval;
  }
  async function reconcile(selected: PrincipalReview, original: PrincipalMakerPending) {
    await current();
    ensure(selected);
    await verifyReview(selected);
    await current();
    ensure(selected);
    if (original.phase === 'COMMIT') {
      const response = await fetch(
        `/api/v1/ui/principal-workbench?${new URLSearchParams({ read: 'resource', principalId: original.principalId })}`,
        { cache: 'no-store' },
      );
      const value = z
        .object({ actor: simulationActor, effect: z.object({ effect: record }) })
        .parse(response.ok ? await response.json() : undefined);
      await current();
      ensure(selected);
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.effect.effect.principalId !== original.principalId ||
        value.effect.effect.participantId !== actor.participantId
      )
        throw Error('Owner record changed');
      setStatus(
        `The owner currently records ${value.effect.effect.state} at revision ${value.effect.effect.revision}. The original commit remains unconfirmed; this record alone does not identify the original operation.`,
      );
      return;
    }
    let cursor: string | undefined;
    const found: string[] = original.approvalRequestId
      ? [`urn:openpc:resource:${original.approvalRequestId}`]
      : [];
    let complete = !!original.approvalRequestId;
    for (let i = 0; !complete && i < 20; i++) {
      const params = new URLSearchParams({ limit: '50', ...(cursor ? { cursor } : {}) });
      const response = await fetch(`/api/v1/ui/principal-workbench?${params}`, {
        cache: 'no-store',
      });
      const page = z
        .object({
          actor: simulationActor,
          approvals: z.array(approval),
          nextCursor: z.string().nullable(),
          completeness: z.enum(['COMPLETE', 'UNKNOWN']),
        })
        .parse(response.ok ? await response.json() : undefined);
      await current();
      ensure(selected);
      if (!sameSimulationActor(actor, page.actor)) throw Error('Context changed');
      found.push(
        ...page.approvals.filter((x) => matches(x, selected)).map((x) => x.approvalRequestId),
      );
      if (found.length > 1) throw Error('Multiple originals');
      if (!page.nextCursor) {
        complete = page.completeness === 'COMPLETE';
        break;
      }
      cursor = page.nextCursor;
    }
    if (!complete) throw Error('Approval search incomplete');
    if (found.length !== 1) {
      setStatus('The original submission is not yet confirmed. It remains saved.');
      return;
    }
    const approvalId = found[0]!.slice(-36);
    if (!z.uuid().safeParse(approvalId).success || found[0] !== `urn:openpc:resource:${approvalId}`)
      throw Error('Approval reference changed');
    const item = await readApproval(approvalId);
    if (!matches(item, selected)) throw Error('Approval changed');
    const next = principalReview.parse({ ...selected, approvalRequestId: approvalId });
    if (!savePrincipalReview(actor, next, selected)) throw Error('Review changed');
    clear(original);
    setReview(next);
    setStatus(`The original request was found with approval state ${item.state}.`);
  }
  async function prepare(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || review || pending || conflict || !lease.isHeld()) return;
    const why = reason.trim(),
      label = name.trim(),
      mutation = id ? change : 'PROVISION',
      existing = id ? source.data : undefined;
    if (
      why.length < 10 ||
      why.length > 1024 ||
      (!id && (!label || label.length > 160 || !['USER', 'WALLET', 'WORKLOAD'].includes(kind)))
    ) {
      setStatus('Complete the principal change and enter a reason of at least 10 characters.');
      return;
    }
    if (
      id &&
      (source.isFetching ||
        !existing ||
        existing.principalId === actor.principalId ||
        (change === 'ACTIVATE'
          ? existing.state !== 'PROVISIONED'
          : change === 'SUSPEND'
            ? existing.state !== 'ACTIVE'
            : !['PROVISIONED', 'ACTIVE', 'SUSPENDED'].includes(existing.state)))
    ) {
      setStatus('The selected principal cannot be confirmed for this change.');
      return;
    }
    running.current = true;
    setBusy(true);
    try {
      await current();
      if (
        readPrincipalReview(actor).state !== 'empty' ||
        localStorage.getItem(principalMakerPendingKey) !== null
      )
        throw Error('Saved work exists');
      const value = principalReview.parse(
        await post(
          id
            ? { command: `PREVIEW_${mutation}`, principalId: id, reason: why }
            : { command: 'PREVIEW_PROVISION', displayLabel: label, kind, reason: why },
        ),
      );
      await current();
      const r = value.review,
        p = r.proposedPrincipal,
        target =
          mutation === 'PROVISION'
            ? 'PROVISIONED'
            : mutation === 'ACTIVATE'
              ? 'ACTIVE'
              : mutation === 'SUSPEND'
                ? 'SUSPENDED'
                : 'OFFBOARDED',
        action =
          mutation === 'PROVISION'
            ? onboardingActions.createMember
            : onboardingActions.updateParticipant,
        actionDigest =
          mutation === 'PROVISION'
            ? onboardingActionDigests.createMember
            : onboardingActionDigests.updateParticipant,
        expected =
          mutation === 'PROVISION'
            ? { ...p, identityEpoch: '0' }
            : { principalId: p.principalId, state: p.state };
      if (
        r.mutation !== mutation ||
        p.participantId !== actor.participantId ||
        p.state !== target ||
        (id
          ? p.principalId !== id ||
            p.displayLabel !== existing?.displayLabel ||
            p.kind !== existing?.kind
          : p.displayLabel !== label || p.kind !== kind) ||
        r.expectedRevision !== (existing?.revision ?? '0') ||
        r.reason !== why ||
        r.stepUp.actionIntentId !== action ||
        r.stepUp.actionIntentDigest !== actionDigest ||
        r.stepUp.resourceId !== p.principalId ||
        r.stepUp.resourceDigest !== r.candidateDigest ||
        (await sha(expected)) !== r.candidateDigest ||
        value.approvalRequestId
      )
        throw Error('Review changed');
      if (!savePrincipalReview(actor, value)) throw Error('Review not saved');
      setReview(value);
      setStatus('Review the exact principal change before requesting approval.');
    } catch {
      setStatus('The principal review could not be confirmed. Existing saved work was preserved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function submit() {
    if (running.current || !review || review.approvalRequestId || pending || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    let original: PrincipalMakerPending | undefined;
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      await current();
      ensure(review);
      original = hold('SUBMIT', review);
      const raw = await post({ command: 'SUBMIT', reviewToken: review.reviewToken });
      const result = principalReview
        .extend({ approval: z.object({ approvalRequestId: z.string() }) })
        .parse(raw);
      if (
        canonicalJson(result.review) !== canonicalJson(review.review) ||
        !z.uuid().safeParse(result.approval.approvalRequestId.slice(-36)).success ||
        result.approval.approvalRequestId !==
          `urn:openpc:resource:${result.approval.approvalRequestId.slice(-36)}`
      )
        throw Error('Submission changed');
      const retained = principalMakerPending.parse({
        ...original,
        approvalRequestId: result.approval.approvalRequestId.slice(-36),
      });
      const rawPending = localStorage.getItem(principalMakerPendingKey);
      if (
        !rawPending ||
        canonicalJson(principalMakerPending.parse(JSON.parse(rawPending))) !==
          canonicalJson(original)
      )
        throw Error('Original changed');
      localStorage.setItem(principalMakerPendingKey, JSON.stringify(retained));
      if (
        canonicalJson(
          principalMakerPending.parse(
            JSON.parse(localStorage.getItem(principalMakerPendingKey) ?? 'null'),
          ),
        ) !== canonicalJson(retained)
      )
        throw Error('Original not retained');
      original = retained;
      setPending(retained);
      await current();
      ensure(review);
      const submitted = await readApproval(result.approval.approvalRequestId.slice(-36));
      ensure(review);
      if (!matches(submitted, review)) throw Error('Submitted approval changed');
      const next = principalReview.parse({
        reviewToken: result.reviewToken,
        review: result.review,
        approvalRequestId: result.approval.approvalRequestId.slice(-36),
      });
      if (!savePrincipalReview(actor, next, review)) throw Error('Review changed');
      clear(original);
      setReview(next);
      setStatus('Approval requested. An independent checker must review it.');
    } catch {
      setStatus(
        original
          ? 'The original submission is unconfirmed. Check it before taking another action.'
          : 'The review could not be confirmed. No request was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function commit() {
    if (!review?.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()) return;
    if (running.current || !review?.approvalRequestId || pending || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    let original: PrincipalMakerPending | undefined;
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      const a = await readApproval(review.approvalRequestId);
      if (!matches(a, review) || a.state !== 'APPROVED') throw Error('Approval changed');
      const step = review.review.stepUp;
      if (
        step.resourceId !== review.review.proposedPrincipal.principalId ||
        step.resourceDigest !== review.review.candidateDigest
      )
        throw Error('Binding changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.approvalRequestId,
        candidateDigest: review.review.candidateDigest,
        step,
        isCurrent: () => {
          if (!active.current || !lease.isHeld()) return false;
          try {
            ensure(review);
            return true;
          } catch {
            return false;
          }
        },
        verifyCurrent: current,
      });
      await current();
      ensure(review);
      if (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now())
        throw Error('Review expired');
      const fresh = await readApproval(review.approvalRequestId);
      if (!matches(fresh, review) || fresh.state !== 'APPROVED') throw Error('Approval changed');
      original = hold('COMMIT', review);
      const result = z
        .object({
          truthState: z.string(),
          effect: record.optional(),
          operationId: z.uuid().nullable().optional(),
          humanIdentity: z
            .object({
              identitySubjectId: z.uuid(),
              membershipId: z.uuid(),
              participantId: z.uuid(),
              state: z.string(),
              revision,
              membershipEpoch: revision,
            })
            .optional(),
        })
        .parse(
          await post({
            command: 'COMMIT',
            reviewToken: review.reviewToken,
            approvalRequestId: review.approvalRequestId,
          }),
        );
      await current();
      ensure(review);
      const p = review.review.proposedPrincipal,
        e = result.effect;
      if (
        result.truthState !== 'SUCCESS' ||
        !e ||
        !result.operationId ||
        e.principalId !== p.principalId ||
        e.participantId !== actor.participantId ||
        e.displayLabel !== p.displayLabel ||
        e.kind !== p.kind ||
        e.state !== p.state ||
        (e.identitySubjectId === undefined) !== (e.membershipId === undefined) ||
        (e.membershipId !== undefined && e.membershipId !== e.principalId) ||
        (e.identitySubjectId !== undefined &&
          (!result.humanIdentity ||
            result.humanIdentity.identitySubjectId !== e.identitySubjectId ||
            result.humanIdentity.membershipId !== e.membershipId ||
            result.humanIdentity.participantId !== e.participantId ||
            result.humanIdentity.state !== e.state ||
            result.humanIdentity.revision !== e.revision ||
            result.humanIdentity.membershipEpoch !== e.identityEpoch)) ||
        (e.identitySubjectId === undefined && result.humanIdentity !== undefined) ||
        BigInt(e.revision) <= BigInt(review.review.expectedRevision)
      )
        throw Error('Effect unconfirmed');
      const key = `openpc:principal-review-history:v1:${original.candidateDigest}`,
        archive = JSON.stringify({ actor, value: review, operationId: result.operationId });
      const prior = localStorage.getItem(key);
      if (prior !== null && prior !== archive) throw Error('History conflicts');
      localStorage.setItem(key, archive);
      if (localStorage.getItem(key) !== archive || !clearPrincipalReview(actor, review))
        throw Error('History not preserved');
      clear(original);
      setReview(undefined);
      if (id) void source.refetch();
      setStatus('The principal change was recorded by its owner.');
    } catch {
      setStatus(
        original
          ? 'The original commit is unconfirmed. Check its owner state before taking another action.'
          : 'The approval or authentication could not be confirmed. No commit was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function discard() {
    if (running.current || !review || review.approvalRequestId || pending || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      await current();
      ensure(review);
      const key = `openpc:principal-review-history:v1:${review.review.candidateDigest}`,
        archived = JSON.stringify({ actor, value: review, discarded: true });
      const existing = localStorage.getItem(key);
      if (existing !== null && existing !== archived) throw Error('History conflicts');
      localStorage.setItem(key, archived);
      if (localStorage.getItem(key) !== archived || !clearPrincipalReview(actor, review))
        throw Error('Review not preserved');
      setReview(undefined);
      setStatus('The unsubmitted review was preserved and closed.');
    } catch {
      setStatus('The review could not be closed. Existing saved work was preserved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function check() {
    if (running.current || !review || !pending || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      await reconcile(review, pending);
    } catch {
      setStatus('The original request could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={id ? `/principals/${id}` : '/principals'}>
        {id ? 'Principal' : 'Principals'}
      </BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>{id ? 'Change principal' : 'Create principal'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Prepare an identity change for independent approval.
          </Text>
        </Box>
        {lease.state === 'held' && loaded && !conflict && review && (
          <Flex className="flex-wrap justify-end gap-2">
            {!pending && !review.approvalRequestId && (
              <Button
                className="secondary cursor-pointer"
                disabled={busy}
                onClick={() => void discard()}
              >
                Close review
              </Button>
            )}
            {pending ? (
              <Button
                className="secondary cursor-pointer"
                disabled={busy}
                onClick={() => void check()}
              >
                Check original request
              </Button>
            ) : review.approvalRequestId ? (
              <Button
                className="primary cursor-pointer"
                disabled={
                  busy ||
                  verificationBlocked ||
                  !review.review.reviewExpiresAt ||
                  review.review.reviewExpiresAt <= Date.now()
                }
                onClick={() => void commit()}
              >
                Verify and commit
              </Button>
            ) : (
              <Button
                className="primary cursor-pointer"
                disabled={busy}
                onClick={() => void submit()}
              >
                Request approval
              </Button>
            )}
          </Flex>
        )}
      </Flex>
      <Text className="mb-5 text-xs text-[var(--ui-muted)]">
        Older Workbench tabs do not share this screen’s coordination.
      </Text>
      {lease.state === 'checking' || (lease.state === 'held' && !loaded) ? (
        <Box aria-busy="true" className="h-32 animate-pulse rounded bg-[var(--ui-subtle)]" />
      ) : lease.state !== 'held' ? (
        <Box className="state">
          <h2>Principal workflow unavailable</h2>
          <p>Close another principal workflow tab or use a browser that supports coordination.</p>
          <Button onClick={lease.retry}>Check again</Button>
        </Box>
      ) : conflict ? (
        <Box className="state">
          <h2>Saved principal work needs attention</h2>
          <p>
            Existing work belongs to another context or could not be read. It has not been changed.
          </p>
        </Box>
      ) : !review && id && source.isLoading ? (
        <Box aria-busy="true" className="h-32 animate-pulse rounded bg-[var(--ui-subtle)]" />
      ) : !review && id && (source.isError || !source.data) ? (
        <Box className="state">
          <h2>Principal unavailable</h2>
          <Button onClick={() => void source.refetch()}>Try again</Button>
        </Box>
      ) : !review ? (
        <form className="w-full" onSubmit={(event) => void prepare(event)}>
          {id ? (
            <>
              <Text className="mb-3 text-sm text-[var(--ui-muted)]">
                Current principal: {source.data?.displayLabel}
              </Text>
              <FloatingChakraSelect
                label="Principal change"
                placeholder="Choose a change"
                value={change}
                disabled={busy}
                options={[
                  { value: 'ACTIVATE', label: 'Activate principal' },
                  { value: 'SUSPEND', label: 'Suspend principal' },
                  { value: 'REMOVE', label: 'Remove principal' },
                ]}
                onChange={(value) => {
                  if (value === 'ACTIVATE' || value === 'SUSPEND' || value === 'REMOVE')
                    setChange(value);
                }}
              />
            </>
          ) : (
            <div className="grid gap-x-4 md:grid-cols-2">
              <FloatingInput
                label="Display name"
                required
                value={name}
                maxLength={160}
                disabled={busy}
                onChange={(event) => setName(event.target.value)}
              />
              <div className="my-4">
                <FloatingChakraSelect
                  label="Principal type"
                  placeholder="Choose a type"
                  value={kind}
                  disabled={busy}
                  options={[
                    { value: 'USER', label: 'User' },
                    { value: 'WALLET', label: 'Wallet' },
                    { value: 'WORKLOAD', label: 'Workload' },
                  ]}
                  onChange={setKind}
                />
              </div>
            </div>
          )}
          <FloatingInput
            label="Reason"
            required
            value={reason}
            maxLength={1024}
            disabled={busy}
            onChange={(event) => setReason(event.target.value)}
          />
          <Flex className="justify-end">
            <Button
              type="submit"
              className="primary cursor-pointer"
              disabled={busy || (!!id && source.isFetching)}
            >
              Review principal
            </Button>
          </Flex>
        </form>
      ) : (
        <>
          <h2 className="mb-3 text-base font-medium">Review principal change</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Change" help="The exact proposed lifecycle change.">
              {changeLabels[review.review.mutation]}
            </DetailRow>
            <DetailRow label="Principal" help="The proposed principal name.">
              {review.review.proposedPrincipal.displayLabel}
            </DetailRow>
            <DetailRow label="Type" help="The proposed principal type.">
              {review.review.proposedPrincipal.kind}
            </DetailRow>
            <DetailRow label="Proposed state" help="The state requested from the owner.">
              <StatusBadge label={review.review.proposedPrincipal.state} />
            </DetailRow>
            <DetailRow label="Reason" help="The reason recorded with this review.">
              {review.review.reason}
            </DetailRow>
          </dl>
          <details className="mt-6 text-sm">
            <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4">
              <DetailRow label="Principal ID" help="The owner identifier.">
                <CopyValue
                  value={review.review.proposedPrincipal.principalId}
                  label="principal ID"
                />
              </DetailRow>
              <DetailRow label="Candidate digest" help="The immutable reviewed candidate.">
                <CopyValue value={review.review.candidateDigest} label="candidate digest" />
              </DetailRow>
              {review.approvalRequestId && (
                <DetailRow label="Approval ID" help="The independent approval identifier.">
                  <CopyValue value={review.approvalRequestId} label="approval ID" />
                </DetailRow>
              )}
            </dl>
          </details>
          {review.approvalRequestId &&
          !pending &&
          (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()) ? (
            <Text role="status" className="mt-4 rounded-md bg-[var(--ui-subtle)] p-4 text-sm">
              This review has expired or has no verified expiry. The original remains saved.
            </Text>
          ) : null}
        </>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {status && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </Box>
  );
}
