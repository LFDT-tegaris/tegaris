'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  invitationRecord,
  invitationState,
  savedInvitationReview,
} from '../lib/workbench-shared/lib/invitation-workflow';
import { uuidV7 } from '../lib/workbench-shared/lib/uuid-v7';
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
  invitationMakerPending,
  invitationMakerPendingKey,
  invitationSecret,
  invitationSecretKey,
  readInvitationReview,
  saveInvitationReview,
  clearInvitationReview,
  type InvitationReview,
  type InvitationMakerPending,
} from '../lib/invitation-maker';
import { approvalStorageKey } from '../lib/participant-decision-storage';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useParticipantApprovalLease } from '../lib/use-workflow-lease';
import { roleSummary } from '../lib/roles';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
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
  nextCursor: z.string().nullable(),
});
const rolePage = z.object({
  actor: simulationActor,
  items: z.array(z.object({ effect: roleSummary })).max(10),
  authorizedEmpty: z.boolean(),
  nextCursor: z.string().nullable(),
});
const labels = {
  CREATE: 'Create invitation',
  RESEND: 'Resend invitation',
  REVOKE: 'Revoke invitation',
} as const;
async function sha(value: unknown) {
  const hash = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(typeof value === 'string' ? value : canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(hash))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function post(body: unknown) {
  const response = await fetch('/api/v1/ui/invitation-workbench', {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Owner unavailable');
  return response.json() as Promise<unknown>;
}
export function InvitationMaker({ invitationId }: { invitationId?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <Box aria-busy="true" className="h-40 animate-pulse rounded bg-[var(--ui-subtle)]" />;
  if (!actor.success) return <Box className="state">Invitation context is unavailable.</Box>;
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${invitationId ?? 'new'}`}
      actor={actor.data}
      invitationId={invitationId}
    />
  );
}
function Scoped({ actor, invitationId }: { actor: SimulationActor; invitationId?: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useParticipantApprovalLease('invitation'),
    [mutation, setMutation] = useState<'CREATE' | 'RESEND' | 'REVOKE'>(
      invitationId ? 'RESEND' : 'CREATE',
    ),
    [id, setId] = useState(invitationId ?? ''),
    [name, setName] = useState(''),
    [email, setEmail] = useState(''),
    [ttl, setTtl] = useState('1440'),
    [role, setRole] = useState(''),
    [checker, setChecker] = useState(''),
    [reason, setReason] = useState(''),
    [checkerInput, setCheckerInput] = useState(''),
    [checkerSearch, setCheckerSearch] = useState(''),
    [roleInput, setRoleInput] = useState(''),
    [roleSearch, setRoleSearch] = useState(''),
    [roleReset, setRoleReset] = useState(0),
    [review, setReview] = useState<InvitationReview>(),
    [pending, setPending] = useState<InvitationMakerPending>(),
    [complete, setComplete] = useState(false),
    [secretState, setSecretState] = useState<'checking' | 'available' | 'missing'>('checking'),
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
    const timer = setTimeout(() => setCheckerSearch(checkerInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [checkerInput]);
  useEffect(() => {
    const timer = setTimeout(() => setRoleSearch(roleInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [roleInput]);
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const saved = readInvitationReview(actor),
        raw = localStorage.getItem(invitationMakerPendingKey),
        original = raw !== null ? invitationMakerPending.parse(JSON.parse(raw)) : undefined,
        secretRaw = sessionStorage.getItem(invitationSecretKey),
        secret = secretRaw !== null ? invitationSecret.parse(JSON.parse(secretRaw)) : undefined;
      if (
        saved.state === 'conflict' ||
        (invitationId &&
          saved.state === 'saved' &&
          saved.value.review.resourceId !== invitationId) ||
        (invitationId && original && original.invitationId !== invitationId) ||
        (invitationId && secret && secret.invitationId !== invitationId) ||
        (secret && !sameSimulationActor(secret.actor, actor)) ||
        (secret && !secret.completion && saved.state === 'empty' && !original) ||
        (original &&
          (!sameSimulationActor(original.actor, actor) ||
            (original.phase === 'PREPARE'
              ? saved.state !== 'empty'
              : saved.state !== 'saved' ||
                original.candidateDigest !== saved.value.review.candidateDigest ||
                original.invitationId !== saved.value.review.resourceId ||
                (original.phase === 'COMMIT' &&
                  original.approvalRequestId !== saved.value.approvalRequestId))))
      )
        throw Error('Saved work differs');
      setReview(saved.state === 'saved' ? saved.value : undefined);
      setPending(original);
      setComplete(!!secret?.completion && !original && saved.state === 'empty');
      setConflict(false);
    } catch {
      setConflict(true);
    }
    setLoaded(true);
  }, [
    lease.state,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
    invitationId,
  ]);
  const checkers = useQuery({
    queryKey: [
      'invitation-maker-checkers',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      checkerSearch,
    ],
    enabled: lease.state === 'held' && !review && !pending && !complete,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams({
        search: checkerSearch,
        state: 'ACTIVE',
        kind: 'USER',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${p}`, {
        cache: 'no-store',
        signal,
      });
      const v = principalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, v.actor) ||
        v.authorizedEmpty !== (v.items.length === 0) ||
        v.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.kind !== 'USER' ||
            x.effect.state !== 'ACTIVE',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return v;
    },
  });
  const roles = useQuery({
    queryKey: [
      'invitation-maker-roles',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      roleSearch,
    ],
    enabled: lease.state === 'held' && !review && !pending && !complete && mutation === 'CREATE',
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams({
        search: roleSearch,
        state: 'ACTIVE',
        limit: '10',
        view: 'summary',
      });
      const response = await fetch(`/api/v1/ui/role-catalogue?${p}`, { cache: 'no-store', signal });
      const v = rolePage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, v.actor) ||
        v.authorizedEmpty !== (v.items.length === 0 && v.nextCursor === null) ||
        v.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            x.effect.roleId !== `urn:openpc:role:${x.effect.id}`,
        )
      )
        throw Error('Role context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return v;
    },
  });
  async function current() {
    if (
      !active.current ||
      !lease.isHeld() ||
      localStorage.getItem(approvalStorageKey('invitation')) !== null
    )
      throw Error('Coordination unavailable');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (
      !active.current ||
      !lease.isHeld() ||
      localStorage.getItem(approvalStorageKey('invitation')) !== null
    )
      throw Error('Context changed');
  }
  function ensure(selected: InvitationReview) {
    const saved = readInvitationReview(actor);
    if (saved.state !== 'saved' || JSON.stringify(saved.value) !== JSON.stringify(selected))
      throw Error('Review changed');
  }
  async function secretFor(selected: InvitationReview, allowCompleted = false) {
    const raw = sessionStorage.getItem(invitationSecretKey);
    if (!raw) return undefined;
    const value = invitationSecret.parse(JSON.parse(raw));
    const change = selected.review.candidate.change;
    if (
      !sameSimulationActor(value.actor, actor) ||
      value.invitationId !== change.invitationId ||
      !('tokenDigest' in change) ||
      value.digest !== change.tokenDigest ||
      (await sha(value.raw)) !== value.digest ||
      sessionStorage.getItem(invitationSecretKey) !== raw ||
      (value.completion && !allowCompleted)
    )
      return undefined;
    return value;
  }
  useEffect(() => {
    let cancelled = false;
    if (!review || review.review.candidate.change.mutation === 'REVOKE') {
      setSecretState('available');
      return () => {
        cancelled = true;
      };
    }
    setSecretState('checking');
    void secretFor(review, pending?.phase === 'COMMIT')
      .then((value) => {
        if (!cancelled) setSecretState(value ? 'available' : 'missing');
      })
      .catch(() => {
        if (!cancelled) setSecretState('missing');
      });
    return () => {
      cancelled = true;
    };
  }, [review, pending?.phase]);
  async function verifyReview(selected: InvitationReview) {
    const r = selected.review,
      c = r.candidate,
      change = c.change,
      action =
        change.mutation === 'CREATE'
          ? onboardingActions.createMember
          : onboardingActions.updateParticipant,
      actionDigest =
        change.mutation === 'CREATE'
          ? onboardingActionDigests.createMember
          : onboardingActionDigests.updateParticipant;
    if (
      r.resourceId !== change.invitationId ||
      (invitationId !== undefined && r.resourceId !== invitationId) ||
      c.expectedRevision !== r.expectedRevision ||
      r.checkerPrincipalId === actor.principalId ||
      r.stepUp.actionIntentId !== action ||
      r.stepUp.actionIntentDigest !== actionDigest ||
      r.stepUp.resourceId !== r.resourceId ||
      r.stepUp.resourceDigest !== r.candidateDigest ||
      (await sha(c)) !== r.candidateDigest ||
      (change.mutation === 'CREATE' &&
        (change.intendedRoleId ?? null) !== (c.roleSnapshot?.roleId ?? null))
    )
      throw Error('Review binding changed');
  }
  function hold(
    phase: 'PREPARE' | 'SUBMIT' | 'COMMIT',
    invitationId: string,
    candidateDigest?: string,
    approvalRequestId?: string,
  ) {
    if (localStorage.getItem(invitationMakerPendingKey) !== null) throw Error('Original exists');
    const original = invitationMakerPending.parse({
      actor,
      phase,
      invitationId,
      ...(candidateDigest ? { candidateDigest } : {}),
      ...(approvalRequestId ? { approvalRequestId } : {}),
    });
    localStorage.setItem(invitationMakerPendingKey, JSON.stringify(original));
    if (
      JSON.stringify(
        invitationMakerPending.parse(
          JSON.parse(localStorage.getItem(invitationMakerPendingKey) ?? 'null'),
        ),
      ) !== JSON.stringify(original)
    )
      throw Error('Original not saved');
    setPending(original);
    return original;
  }
  function clear(original: InvitationMakerPending) {
    const raw = localStorage.getItem(invitationMakerPendingKey);
    if (
      !raw ||
      JSON.stringify(invitationMakerPending.parse(JSON.parse(raw))) !== JSON.stringify(original)
    )
      throw Error('Original changed');
    localStorage.removeItem(invitationMakerPendingKey);
    if (localStorage.getItem(invitationMakerPendingKey) !== null)
      throw Error('Original not released');
    setPending(undefined);
  }
  function matches(
    item: z.infer<typeof invitationState>['approvals'][number],
    selected: InvitationReview,
  ) {
    const r = selected.review;
    return (
      item.candidateDigest === r.candidateDigest &&
      item.proposal.candidateDigest === r.candidateDigest &&
      item.proposal.resourceId === r.resourceId &&
      item.proposal.expectedRevision === r.expectedRevision &&
      item.proposal.catalogOperationId === `ID-OP-INVITATION-${r.candidate.change.mutation}` &&
      item.proposal.makerPrincipalId === actor.principalId &&
      item.makerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
      item.checkerSubjectRef === `urn:openpc:resource:${r.checkerPrincipalId}` &&
      item.proposal.approval?.reason === r.reason &&
      canonicalJson(item.proposal.candidate) === canonicalJson(r.candidate)
    );
  }
  async function exact(id: string) {
    const response = await fetch(
      `/api/v1/ui/invitation-workbench?${new URLSearchParams({ detailApprovalId: id })}`,
      { cache: 'no-store' },
    );
    const v = z
      .object({ actor: simulationActor, approval: invitationState.shape.approvals.element })
      .parse(response.ok ? await response.json() : undefined);
    await current();
    if (
      !sameSimulationActor(v.actor, actor) ||
      v.approval.approvalRequestId !== `urn:openpc:resource:${id}`
    )
      throw Error('Approval changed');
    return v.approval;
  }
  async function readOriginal(
    selected: InvitationReview,
    original: InvitationMakerPending,
    hint?: string,
  ) {
    let approvalId = original.approvalRequestId ?? hint;
    if (!approvalId) {
      let cursor: string | undefined,
        complete = false;
      const found: string[] = [];
      for (let i = 0; i < 20; i++) {
        const p = new URLSearchParams({
          lane: 'maker',
          limit: '10',
          ...(cursor ? { cursor } : {}),
        });
        const response = await fetch(`/api/v1/ui/invitation-workbench?${p}`, { cache: 'no-store' });
        const page = invitationState.parse(response.ok ? await response.json() : undefined);
        await current();
        ensure(selected);
        if (!sameSimulationActor(actor, page.actor)) throw Error('Context changed');
        found.push(
          ...page.approvals.filter((x) => matches(x, selected)).map((x) => x.approvalRequestId),
        );
        if (found.length > 1) throw Error('Multiple originals');
        if (!page.nextCursor) {
          complete = true;
          break;
        }
        cursor = page.nextCursor;
      }
      if (!complete) throw Error('Approval search incomplete');
      if (found.length !== 1) {
        setStatus('The original submission is not yet confirmed. It remains saved.');
        return;
      }
      approvalId = found[0]!.slice(-36);
      if (found[0] !== `urn:openpc:resource:${approvalId}`)
        throw Error('Approval reference changed');
    }
    if (!z.uuid().safeParse(approvalId).success) throw Error('Approval reference unavailable');
    const item = await exact(approvalId);
    ensure(selected);
    if (!matches(item, selected)) throw Error('Original changed');
    if (original.phase === 'SUBMIT') {
      const next = savedInvitationReview.parse({ ...selected, approvalRequestId: approvalId });
      if (!saveInvitationReview(actor, next, selected)) throw Error('Review changed');
      clear(original);
      setReview(next);
      setStatus(`The original request was found with approval state ${item.state}.`);
      return;
    }
    if (item.proposal.state !== 'CONSUMED' || !item.proposal.operationId) {
      setStatus('The original commit is not yet confirmed. It remains saved.');
      return;
    }
    const response = await fetch(
      `/api/v1/ui/invitation-workbench?${new URLSearchParams({ invitationId: selected.review.resourceId })}`,
      { cache: 'no-store' },
    );
    const value = z
      .object({ actor: simulationActor, effect: invitationRecord })
      .parse(response.ok ? await response.json() : undefined);
    await current();
    ensure(selected);
    const c = selected.review.candidate.change,
      e = value.effect;
    if (
      !sameSimulationActor(actor, value.actor) ||
      e.invitationId !== c.invitationId ||
      e.participantId !== actor.participantId ||
      e.privacyDomainId !== actor.privacyDomainId ||
      e.operationId !== item.proposal.operationId ||
      BigInt(e.revision) !== BigInt(selected.review.expectedRevision) + 1n ||
      e.state !== (c.mutation === 'REVOKE' ? 'REVOKED' : 'PENDING')
    )
      throw Error('Invitation effect changed');
    if ('tokenDigest' in c) {
      const secretRaw = sessionStorage.getItem(invitationSecretKey);
      const secret = await secretFor(selected, true);
      if (!secret) throw Error('Acceptance secret unavailable');
      if (
        secret.completion &&
        (secret.completion.participantId !== e.participantId ||
          secret.completion.privacyDomainId !== e.privacyDomainId ||
          secret.completion.tokenVersion !== e.tokenVersion ||
          secret.completion.expiresAt !== e.expiresAt)
      )
        throw Error('Completed link changed');
      const completedSecret = invitationSecret.parse({
          ...secret,
          completion: {
            participantId: e.participantId,
            privacyDomainId: e.privacyDomainId,
            tokenVersion: e.tokenVersion,
            expiresAt: e.expiresAt,
          },
        }),
        encoded = JSON.stringify(completedSecret);
      if (sessionStorage.getItem(invitationSecretKey) !== secretRaw)
        throw Error('Acceptance secret changed');
      sessionStorage.setItem(invitationSecretKey, encoded);
      if (sessionStorage.getItem(invitationSecretKey) !== encoded)
        throw Error('Link custody unavailable');
    }
    await current();
    ensure(selected);
    const key = `openpc:invitation-review-history:v1:${original.candidateDigest}`,
      archived = JSON.stringify({ actor, value: selected, operationId: item.proposal.operationId }),
      prior = localStorage.getItem(key);
    if (prior !== null && prior !== archived) throw Error('History conflicts');
    localStorage.setItem(key, archived);
    if (localStorage.getItem(key) !== archived || !clearInvitationReview(actor, selected))
      throw Error('History not preserved');
    clear(original);
    setReview(undefined);
    if ('tokenDigest' in c) setComplete(true);
    setStatus(
      c.mutation === 'REVOKE'
        ? 'The invitation was revoked by its owner.'
        : 'The invitation was recorded. Copy its acceptance link from this tab.',
    );
  }
  async function prepare(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || review || pending || conflict || complete || !lease.isHeld()) return;
    const why = reason.trim(),
      displayName = name.trim(),
      recipientEmail = email.trim(),
      minutes = Number(ttl),
      invitationId = mutation === 'CREATE' ? uuidV7() : id.trim();
    if (
      !z.uuidv7().safeParse(invitationId).success ||
      !z.uuid().safeParse(checker).success ||
      checker === actor.principalId ||
      why.length < 10 ||
      why.length > 1024 ||
      (mutation === 'CREATE' &&
        (!displayName ||
          displayName.length > 160 ||
          !z.email().safeParse(recipientEmail).success)) ||
      (mutation !== 'REVOKE' && (!Number.isInteger(minutes) || minutes < 15 || minutes > 10080)) ||
      (role && !z.uuidv7().safeParse(role).success)
    ) {
      setStatus('Complete the invitation details, independent checker and reason.');
      return;
    }
    running.current = true;
    setBusy(true);
    let original: InvitationMakerPending | undefined;
    let generatedSecret: string | undefined;
    try {
      await current();
      if (
        readInvitationReview(actor).state !== 'empty' ||
        localStorage.getItem(invitationMakerPendingKey) !== null ||
        sessionStorage.getItem(invitationSecretKey) !== null
      )
        throw Error('Saved work exists');
      let expectedRevision = '0';
      if (mutation !== 'CREATE') {
        const response = await fetch(
          `/api/v1/ui/invitation-workbench?${new URLSearchParams({ invitationId })}`,
          { cache: 'no-store' },
        );
        const value = z
          .object({ actor: simulationActor, effect: invitationRecord })
          .parse(response.ok ? await response.json() : undefined);
        await current();
        if (
          !sameSimulationActor(actor, value.actor) ||
          value.effect.invitationId !== invitationId ||
          value.effect.participantId !== actor.participantId ||
          value.effect.privacyDomainId !== actor.privacyDomainId
        )
          throw Error('Invitation changed');
        expectedRevision = value.effect.revision;
      }
      let secret: z.infer<typeof invitationSecret> | undefined;
      if (mutation !== 'REVOKE') {
        const bytes = crypto.getRandomValues(new Uint8Array(32)),
          raw = btoa(String.fromCharCode(...bytes))
            .replaceAll('+', '-')
            .replaceAll('/', '_')
            .replaceAll('=', '');
        secret = invitationSecret.parse({ actor, invitationId, raw, digest: await sha(raw) });
        await current();
        const encoded = JSON.stringify(secret);
        sessionStorage.setItem(invitationSecretKey, encoded);
        if (sessionStorage.getItem(invitationSecretKey) !== encoded)
          throw Error('Secret custody unavailable');
        generatedSecret = encoded;
      }
      const input =
        mutation === 'CREATE'
          ? {
              mutation,
              invitationId,
              displayName,
              recipientEmail,
              ...(role ? { intendedRoleId: role } : {}),
              tokenDigest: secret!.digest,
              ttlSeconds: minutes * 60,
            }
          : mutation === 'RESEND'
            ? { mutation, invitationId, tokenDigest: secret!.digest, ttlSeconds: minutes * 60 }
            : { mutation, invitationId };
      await current();
      original = hold('PREPARE', invitationId);
      const value = savedInvitationReview.parse(
        await post({
          command: 'PREPARE',
          input,
          checkerPrincipalId: checker,
          reason: why,
          expectedSessionId: actor.sessionId,
        }),
      );
      await current();
      const r = value.review;
      if (
        canonicalJson(r.candidate.change) !== canonicalJson(input) ||
        r.expectedRevision !== expectedRevision ||
        r.checkerPrincipalId !== checker ||
        r.reason !== why ||
        value.approvalRequestId ||
        Date.parse(r.expiresAt) <= Date.now()
      )
        throw Error('Review changed');
      await verifyReview(value);
      await current();
      if (!saveInvitationReview(actor, value)) throw Error('Review not saved');
      clear(original);
      setReview(value);
      setStatus('Review the exact invitation before requesting approval.');
    } catch {
      if (!original && generatedSecret) {
        try {
          if (sessionStorage.getItem(invitationSecretKey) === generatedSecret)
            sessionStorage.removeItem(invitationSecretKey);
        } catch {
          /* Keep unknown custody intact. */
        }
      }
      setStatus(
        original
          ? 'The original preparation is unconfirmed. The current owner interface cannot identify it from the lost response; do not prepare a replacement.'
          : 'The invitation review could not be confirmed. Existing saved work was preserved.',
      );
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
    let original: InvitationMakerPending | undefined;
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      await current();
      ensure(review);
      if (Date.parse(review.review.expiresAt) <= Date.now()) throw Error('Review expired');
      if (
        review.review.candidate.roleSnapshot &&
        Date.parse(review.review.candidate.roleSnapshot.validUntil) <= Date.now()
      )
        throw Error('Role snapshot expired');
      if (review.review.candidate.change.mutation !== 'REVOKE' && !(await secretFor(review)))
        throw Error('Acceptance secret unavailable');
      await current();
      ensure(review);
      original = hold('SUBMIT', review.review.resourceId, review.review.candidateDigest);
      const result = savedInvitationReview
        .extend({ approval: z.object({ approvalRequestId: z.string() }) })
        .parse(await post({ command: 'SUBMIT', reviewToken: review.reviewToken }));
      if (
        canonicalJson(result.review) !== canonicalJson(review.review) ||
        !z.uuid().safeParse(result.approval.approvalRequestId.slice(-36)).success ||
        result.approval.approvalRequestId !==
          `urn:openpc:resource:${result.approval.approvalRequestId.slice(-36)}`
      )
        throw Error('Submission changed');
      const retained = invitationMakerPending.parse({
        ...original,
        approvalRequestId: result.approval.approvalRequestId.slice(-36),
      });
      const rawPending = localStorage.getItem(invitationMakerPendingKey);
      if (
        !rawPending ||
        canonicalJson(invitationMakerPending.parse(JSON.parse(rawPending))) !==
          canonicalJson(original)
      )
        throw Error('Original changed');
      localStorage.setItem(invitationMakerPendingKey, JSON.stringify(retained));
      if (
        canonicalJson(
          invitationMakerPending.parse(
            JSON.parse(localStorage.getItem(invitationMakerPendingKey) ?? 'null'),
          ),
        ) !== canonicalJson(retained)
      )
        throw Error('Original not retained');
      original = retained;
      setPending(retained);
      await current();
      ensure(review);
      await readOriginal(review, original);
      if (localStorage.getItem(invitationMakerPendingKey) !== null)
        throw Error('Original unconfirmed');
    } catch {
      setStatus(
        original
          ? 'The original submission is unconfirmed. Check it before taking another action.'
          : 'The review or acceptance secret could not be confirmed. No request was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function commit() {
    if (running.current || !review?.approvalRequestId || pending || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    let original: InvitationMakerPending | undefined;
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      if (Date.parse(review.review.expiresAt) <= Date.now()) throw Error('Review expired');
      if (
        review.review.candidate.roleSnapshot &&
        Date.parse(review.review.candidate.roleSnapshot.validUntil) <= Date.now()
      )
        throw Error('Role snapshot expired');
      if (review.review.candidate.change.mutation !== 'REVOKE' && !(await secretFor(review)))
        throw Error('Acceptance secret unavailable');
      const a = await exact(review.approvalRequestId);
      ensure(review);
      if (!matches(a, review) || a.state !== 'APPROVED') throw Error('Approval changed');
      const step = review.review.stepUp;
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
      const fresh = await exact(review.approvalRequestId);
      ensure(review);
      if (
        !matches(fresh, review) ||
        fresh.state !== 'APPROVED' ||
        fresh.revision !== a.revision ||
        Date.parse(review.review.expiresAt) <= Date.now() ||
        (review.review.candidate.roleSnapshot &&
          Date.parse(review.review.candidate.roleSnapshot.validUntil) <= Date.now())
      )
        throw Error('Approval changed');
      original = hold(
        'COMMIT',
        review.review.resourceId,
        review.review.candidateDigest,
        review.approvalRequestId,
      );
      await post({
        command: 'COMMIT',
        reviewToken: review.reviewToken,
        approvalRequestId: review.approvalRequestId,
      });
      await current();
      ensure(review);
      await readOriginal(review, original);
      if (localStorage.getItem(invitationMakerPendingKey) !== null)
        throw Error('Original unconfirmed');
    } catch {
      setStatus(
        original
          ? 'The original commit is unconfirmed. Check it before taking another action.'
          : 'The approval, authentication or acceptance secret could not be confirmed. No commit was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function check() {
    if (running.current || !pending || !lease.isHeld()) return;
    if (pending.phase === 'PREPARE') {
      setStatus(
        'The original preparation is unconfirmed. The current owner interface cannot identify it from the lost response; do not prepare a replacement.',
      );
      return;
    }
    if (!review) return;
    running.current = true;
    setBusy(true);
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      await current();
      ensure(review);
      await readOriginal(review, pending);
    } catch {
      setStatus('The original request could not be confirmed. It remains saved.');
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
      const secret =
        review.review.candidate.change.mutation === 'REVOKE' ? undefined : await secretFor(review);
      await current();
      ensure(review);
      const key = `openpc:invitation-review-history:v1:${review.review.candidateDigest}`,
        archived = JSON.stringify({ actor, value: review, discarded: true }),
        existing = localStorage.getItem(key);
      if (existing !== null && existing !== archived) throw Error('History conflicts');
      localStorage.setItem(key, archived);
      if (localStorage.getItem(key) !== archived || !clearInvitationReview(actor, review))
        throw Error('Review not preserved');
      if (secret) {
        const raw = sessionStorage.getItem(invitationSecretKey);
        if (
          !raw ||
          JSON.stringify(invitationSecret.parse(JSON.parse(raw))) !== JSON.stringify(secret)
        )
          throw Error('Secret changed');
        sessionStorage.removeItem(invitationSecretKey);
      }
      setReview(undefined);
      setStatus(
        'The review was preserved and closed. Its prepared proposal may remain with the owner.',
      );
    } catch {
      setStatus('The review could not be closed. Existing saved work was preserved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function copyLink() {
    try {
      await current();
      const raw = sessionStorage.getItem(invitationSecretKey),
        secret = invitationSecret.parse(raw ? JSON.parse(raw) : undefined);
      if (
        !sameSimulationActor(secret.actor, actor) ||
        !secret.completion ||
        (await sha(secret.raw)) !== secret.digest ||
        Date.parse(secret.completion.expiresAt) <= Date.now()
      )
        throw Error('Link unavailable');
      const response = await fetch(
        `/api/v1/ui/invitation-workbench?${new URLSearchParams({ invitationId: secret.invitationId })}`,
        { cache: 'no-store' },
      );
      const value = z
        .object({ actor: simulationActor, effect: invitationRecord })
        .parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.effect.invitationId !== secret.invitationId ||
        value.effect.participantId !== actor.participantId ||
        value.effect.privacyDomainId !== actor.privacyDomainId ||
        value.effect.state !== 'PENDING' ||
        value.effect.tokenVersion !== secret.completion.tokenVersion ||
        value.effect.expiresAt !== secret.completion.expiresAt ||
        Date.parse(value.effect.expiresAt) <= Date.now()
      )
        throw Error('Link is no longer current');
      await current();
      const target = new URL('/invitations/accept', window.location.origin);
      target.hash = new URLSearchParams({
        invitationId: secret.invitationId,
        participantId: secret.completion.participantId,
        privacyDomainId: secret.completion.privacyDomainId,
        tokenVersion: secret.completion.tokenVersion,
        token: secret.raw,
      }).toString();
      await navigator.clipboard.writeText(target.href);
      setStatus('Acceptance link copied. Share it securely with the intended recipient.');
    } catch {
      setStatus(
        'The acceptance link could not be copied or confirmed current. It remains in this tab.',
      );
    }
  }
  async function finishLink() {
    try {
      await current();
      const raw = sessionStorage.getItem(invitationSecretKey),
        secret = invitationSecret.parse(raw ? JSON.parse(raw) : undefined);
      if (!sameSimulationActor(secret.actor, actor) || !secret.completion || !lease.isHeld())
        throw Error('Link changed');
      sessionStorage.removeItem(invitationSecretKey);
      setComplete(false);
      setStatus('The acceptance link was cleared from this tab.');
    } catch {
      setStatus('The acceptance link could not be cleared.');
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/invitations">Invitations</BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Manage invitation</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Prepare an invitation change for independent approval.
          </Text>
        </Box>
        {lease.state === 'held' &&
          loaded &&
          !conflict &&
          !complete &&
          pending?.phase !== 'PREPARE' &&
          review && (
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
                  disabled={busy || verificationBlocked || secretState !== 'available'}
                  onClick={() => void commit()}
                >
                  Verify and commit
                </Button>
              ) : (
                <Button
                  className="primary cursor-pointer"
                  disabled={busy || secretState !== 'available'}
                  onClick={() => void submit()}
                >
                  Request approval
                </Button>
              )}
            </Flex>
          )}
      </Flex>
      <Text className="mb-5 text-xs text-[var(--ui-muted)]">
        Keep this tab open until the invitation is committed and its acceptance link is copied.
      </Text>
      {lease.state === 'checking' || (lease.state === 'held' && !loaded) ? (
        <Box aria-busy="true" className="h-32 animate-pulse rounded bg-[var(--ui-subtle)]" />
      ) : lease.state !== 'held' ? (
        <Box className="state">
          <h2>Invitation workflow unavailable</h2>
          <p>Close another invitation workflow tab or use a browser that supports coordination.</p>
          <Button onClick={lease.retry}>Check again</Button>
        </Box>
      ) : conflict ? (
        <Box className="state">
          <h2>Saved invitation work needs attention</h2>
          <p>
            Existing work belongs to another context or could not be read. It has not been changed.
          </p>
        </Box>
      ) : complete ? (
        <Box className="rounded-lg border border-[var(--ui-border)] p-5">
          <h2 className="font-semibold">Acceptance link ready</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            The link contains a secret and is available only in this tab. Share it securely with the
            intended recipient.
          </Text>
          <Flex className="mt-4 justify-end gap-2">
            <Button className="secondary cursor-pointer" onClick={finishLink}>
              Clear link
            </Button>
            <Button className="primary cursor-pointer" onClick={() => void copyLink()}>
              Copy acceptance link
            </Button>
          </Flex>
        </Box>
      ) : pending?.phase === 'PREPARE' ? (
        <Box className="state">
          <h2>Preparation outcome unconfirmed</h2>
          <p>
            The owner may have received the original preparation. Its exact proposal cannot be
            identified from the lost response using the current interface. Share the invitation ID
            with the operator for reconciliation before preparing a replacement.
          </p>
          <CopyValue value={pending.invitationId} label="invitation ID" />
        </Box>
      ) : !review ? (
        <form className="w-full" onSubmit={(event) => void prepare(event)}>
          <FloatingChakraSelect
            label="Invitation change"
            placeholder="Choose a change"
            value={mutation}
            disabled={busy}
            options={[
              ...(!invitationId ? [{ value: 'CREATE', label: 'Create invitation' }] : []),
              { value: 'RESEND', label: 'Resend invitation' },
              { value: 'REVOKE', label: 'Revoke invitation' },
            ]}
            onChange={(value) => {
              if (value === 'CREATE' || value === 'RESEND' || value === 'REVOKE')
                setMutation(value);
            }}
          />
          {mutation === 'CREATE' ? (
            <>
              <Box className="grid gap-x-4 md:grid-cols-2">
                <FloatingInput
                  label="Recipient name"
                  required
                  value={name}
                  maxLength={160}
                  disabled={busy}
                  onChange={(event) => setName(event.target.value)}
                />
                <FloatingInput
                  label="Recipient email"
                  required
                  type="email"
                  value={email}
                  maxLength={254}
                  disabled={busy}
                  onChange={(event) => setEmail(event.target.value)}
                />
              </Box>
              <SearchCombobox
                key={roleReset}
                label="Initial role"
                required={false}
                placeholder="Search active roles"
                items={(roles.data?.items ?? []).map((x) => ({
                  value: x.effect.id,
                  label: x.effect.displayName,
                }))}
                value={role}
                disabled={busy}
                loading={roles.isFetching || roleInput.trim() !== roleSearch}
                onSearch={(value) => {
                  setRoleInput(value);
                  setRole('');
                }}
                onSelect={setRole}
              />
              {role && (
                <Button
                  variant="ghost"
                  onClick={() => {
                    setRole('');
                    setRoleInput('');
                    setRoleReset((value) => value + 1);
                  }}
                >
                  Clear initial role
                </Button>
              )}
              <Text className="text-xs text-[var(--ui-muted)]">
                Optional. Membership alone does not grant access.
              </Text>
            </>
          ) : (
            <FloatingInput
              label="Invitation ID"
              required
              value={id}
              disabled={busy}
              readOnly={!!invitationId}
              onChange={(event) => setId(event.target.value)}
            />
          )}
          {mutation !== 'REVOKE' && (
            <FloatingInput
              label="Validity in minutes"
              type="number"
              min={15}
              max={10080}
              required
              value={ttl}
              disabled={busy}
              onChange={(event) => setTtl(event.target.value)}
            />
          )}
          <SearchCombobox
            label="Independent checker"
            placeholder="Search active users"
            items={(checkers.data?.items ?? [])
              .filter((x) => x.effect.principalId !== actor.principalId)
              .map((x) => ({ value: x.effect.principalId, label: x.effect.displayLabel }))}
            value={checker}
            disabled={busy}
            loading={checkers.isFetching || checkerInput.trim() !== checkerSearch}
            onSearch={(value) => {
              setCheckerInput(value);
              setChecker('');
            }}
            onSelect={setChecker}
          />
          {(checkers.isError || roles.isError) && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Selection options are unavailable. Refresh the affected search before continuing.
            </Text>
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
            <Button type="submit" className="primary cursor-pointer" disabled={busy}>
              Review invitation
            </Button>
          </Flex>
        </form>
      ) : (
        <>
          <h2 className="mb-3 text-base font-medium">Review invitation change</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Change" help="The proposed invitation operation.">
              {labels[review.review.candidate.change.mutation]}
            </DetailRow>
            {review.review.candidate.change.mutation === 'CREATE' && (
              <>
                <DetailRow label="Recipient" help="The name recorded for this invitation.">
                  {review.review.candidate.change.displayName}
                </DetailRow>
                <DetailRow label="Email" help="The intended recipient identity.">
                  {review.review.candidate.change.recipientEmail ?? 'Not provided'}
                </DetailRow>
              </>
            )}
            {review.review.candidate.change.mutation === 'CREATE' && (
              <DetailRow label="Initial role" help="The proposed initial authority intent.">
                {review.review.candidate.roleSnapshot?.roleName ?? 'No initial role'}
              </DetailRow>
            )}
            {'ttlSeconds' in review.review.candidate.change && (
              <DetailRow
                label="Invitation validity"
                help="The proposed lifetime of the acceptance link."
              >
                {review.review.candidate.change.ttlSeconds / 60} minutes
              </DetailRow>
            )}
            <DetailRow label="Checker" help="The independent checker assigned to this review.">
              <CopyValue value={review.review.checkerPrincipalId} label="checker ID" />
            </DetailRow>
            <DetailRow label="Reason" help="The reason recorded with this review.">
              {review.review.reason}
            </DetailRow>
            <DetailRow label="Expires" help="The review expiry.">
              {new Date(review.review.expiresAt).toLocaleString()}
            </DetailRow>
          </dl>
          <details className="mt-6 text-sm">
            <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4">
              <DetailRow label="Invitation ID" help="The owner identifier.">
                <CopyValue value={review.review.resourceId} label="invitation ID" />
              </DetailRow>
              <DetailRow label="Candidate digest" help="The immutable proposed change.">
                <CopyValue value={review.review.candidateDigest} label="candidate digest" />
              </DetailRow>
            </dl>
          </details>
          {secretState === 'missing' && (
            <Box
              role="alert"
              className="mt-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
            >
              The acceptance secret is unavailable in this tab. Continue from the original tab or
              reconcile the saved work before committing.
            </Box>
          )}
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
