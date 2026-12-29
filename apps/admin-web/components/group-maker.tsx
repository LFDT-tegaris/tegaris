'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  savedGroupReview,
  groupState,
  groupReadback,
  groupResumeState,
  groupOperationIds,
} from '../lib/workbench-shared/lib/group-workflow';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  groupMakerPending,
  groupMakerPendingKey,
  readGroupReview,
  saveGroupReview,
  clearGroupReview,
  type GroupMakerPending,
  type GroupReview,
} from '../lib/group-maker';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useParticipantApprovalLease } from '../lib/use-workflow-lease';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { SearchCombobox } from './search-combobox';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
const checkerPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuid(),
          participantId: z.uuid(),
          displayLabel: z.string(),
          state: z.string(),
          kind: z.string(),
        }),
      }),
    )
    .max(10),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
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
async function post(body: unknown) {
  const response = await fetch('/api/v1/ui/group-workbench', {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Owner response unavailable');
  return response.json() as Promise<unknown>;
}
export function GroupMaker({ groupId }: { groupId?: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <Box aria-busy="true" className="h-40 animate-pulse rounded bg-[var(--ui-subtle)]" />;
  if (!actor.success) return <Box className="state">Group context is unavailable.</Box>;
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${groupId ?? 'new'}`}
      actor={actor.data}
      groupId={groupId}
    />
  );
}
function Scoped({ actor, groupId }: { actor: SimulationActor; groupId?: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useParticipantApprovalLease('group');
  const [name, setName] = useState('');
  const [reason, setReason] = useState('');
  const [checker, setChecker] = useState('');
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  const [review, setReview] = useState<GroupReview>();
  const [pending, setPending] = useState<GroupMakerPending>();
  const [conflict, setConflict] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const [change, setChange] = useState<'RENAME' | 'RETIRE' | 'ADD_MEMBER' | 'REMOVE_MEMBER'>(
    'RENAME',
  );
  const [member, setMember] = useState('');
  const [memberInput, setMemberInput] = useState('');
  const [memberSearch, setMemberSearch] = useState('');
  const active = useRef(true);
  const running = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(timer);
  }, [input]);
  useEffect(() => {
    const timer = setTimeout(() => setMemberSearch(memberInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [memberInput]);
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const saved = readGroupReview(actor);
      const raw = localStorage.getItem(groupMakerPendingKey);
      const original = raw !== null ? groupMakerPending.parse(JSON.parse(raw)) : undefined;
      if (
        saved.state === 'conflict' ||
        (saved.state === 'saved' &&
          (groupId
            ? !['RENAME', 'RETIRE', 'ADD_MEMBER', 'REMOVE_MEMBER'].includes(
                saved.value.review.mutation,
              ) || saved.value.review.candidate.groupId !== groupId
            : saved.value.review.mutation !== 'CREATE')) ||
        (original &&
          (!sameSimulationActor(original.actor, actor) ||
            saved.state !== 'saved' ||
            original.candidateDigest !== saved.value.review.candidateDigest ||
            original.groupId !== saved.value.review.candidate.groupId ||
            (original.phase === 'COMMIT' &&
              (!original.approvalRequestId ||
                original.approvalRequestId !== saved.value.approvalRequestId))))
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
    groupId,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  const source = useQuery({
    queryKey: [
      'group-maker-source',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      groupId,
    ],
    enabled: !!groupId,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/group-workbench?${new URLSearchParams({ groupId: groupId! })}`,
        { cache: 'no-store', signal },
      );
      const data = groupReadback.parse(response.ok ? await response.json() : undefined);
      if (data.effect.groupId !== groupId || data.effect.participantId !== actor.participantId)
        throw Error('Group scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return data.effect;
    },
  });
  const checkers = useQuery({
    queryKey: [
      'group-maker-checkers',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      search,
    ],
    enabled: lease.state === 'held' && !review && !pending,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ search, state: 'ACTIVE', kind: 'USER', limit: '10' });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = checkerPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.authorizedEmpty !== (value.items.length === 0) ||
        value.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            x.effect.kind !== 'USER',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const members = useQuery({
    queryKey: [
      'group-maker-members',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      memberSearch,
    ],
    enabled:
      !!groupId && (change === 'ADD_MEMBER' || change === 'REMOVE_MEMBER') && !review && !pending,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search: memberSearch,
        state: 'ALL',
        kind: 'ALL',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = checkerPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.authorizedEmpty !== (value.items.length === 0) ||
        value.items.some((x) => x.effect.participantId !== actor.participantId)
      )
        throw Error('Principal context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  async function current() {
    if (!active.current || !lease.isHeld()) throw Error('Coordination unavailable');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!active.current || !lease.isHeld()) throw Error('Context changed');
  }
  function ensureReview(selected: GroupReview) {
    const saved = readGroupReview(actor);
    if (saved.state !== 'saved' || JSON.stringify(saved.value) !== JSON.stringify(selected))
      throw Error('Saved review changed');
  }
  function hold(phase: 'SUBMIT' | 'COMMIT', selected: GroupReview) {
    if (localStorage.getItem(groupMakerPendingKey) !== null) throw Error('Original exists');
    const original = groupMakerPending.parse({
      actor,
      phase,
      candidateDigest: selected.review.candidateDigest,
      groupId: selected.review.candidate.groupId,
      ...(selected.approvalRequestId ? { approvalRequestId: selected.approvalRequestId } : {}),
    });
    localStorage.setItem(groupMakerPendingKey, JSON.stringify(original));
    if (
      JSON.stringify(
        groupMakerPending.parse(JSON.parse(localStorage.getItem(groupMakerPendingKey) ?? 'null')),
      ) !== JSON.stringify(original)
    )
      throw Error('Original not retained');
    setPending(original);
    return original;
  }
  function clear(original: GroupMakerPending) {
    const raw = localStorage.getItem(groupMakerPendingKey);
    if (
      !raw ||
      JSON.stringify(groupMakerPending.parse(JSON.parse(raw))) !== JSON.stringify(original)
    )
      throw Error('Original changed');
    localStorage.removeItem(groupMakerPendingKey);
    if (localStorage.getItem(groupMakerPendingKey) !== null) throw Error('Original not released');
    setPending(undefined);
  }
  async function approval(id: string) {
    const response = await fetch(
      `/api/v1/ui/group-workbench?${new URLSearchParams({ detailApprovalId: id })}`,
      { cache: 'no-store' },
    );
    const value = z
      .object({ actor: simulationActor, approval: groupState.shape.approvals.element })
      .parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(value.actor, actor) ||
      value.approval.approvalRequestId !== `urn:openpc:resource:${id}`
    )
      throw Error('Approval context changed');
    await current();
    return value.approval;
  }
  function matches(item: z.infer<typeof groupState>['approvals'][number], selected: GroupReview) {
    return (
      item.candidateDigest === selected.review.candidateDigest &&
      item.proposal.candidateDigest === selected.review.candidateDigest &&
      item.proposal.resourceId === selected.review.resourceId &&
      item.proposal.expectedRevision === selected.review.expectedRevision &&
      item.proposal.catalogOperationId === groupOperationIds[selected.review.mutation] &&
      item.proposal.makerPrincipalId === actor.principalId &&
      item.makerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
      item.checkerSubjectRef === `urn:openpc:resource:${selected.review.checkerPrincipalId}` &&
      item.proposal.approval?.reason === selected.review.reason &&
      canonicalJson(item.proposal.candidate) === canonicalJson(selected.review.candidate)
    );
  }
  async function verifyProof(selected: GroupReview) {
    const step = selected.review.stepUp;
    if (
      step.actionIntentId !== onboardingActions.updateParticipant ||
      step.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
      step.resourceId !== selected.review.resourceId ||
      step.resourceDigest !== selected.review.candidateDigest ||
      (await sha(selected.review.candidate)) !== selected.review.candidateDigest
    )
      throw Error('Review binding changed');
    await performGovernedMakerStepUp({
      actor,
      originalRef: selected.approvalRequestId ?? selected.review.resourceId,
      candidateDigest: selected.review.candidateDigest,
      step,
      isCurrent: () => {
        if (!active.current || !lease.isHeld()) return false;
        try {
          ensureReview(selected);
          return true;
        } catch {
          return false;
        }
      },
      verifyCurrent: current,
    });
    await current();
    ensureReview(selected);
  }
  async function reconcile(selected: GroupReview, original: GroupMakerPending) {
    await current();
    ensureReview(selected);
    let id = original.approvalRequestId;
    if (original.phase === 'SUBMIT' && !id) {
      let cursor: string | undefined;
      const found: string[] = [];
      let complete = false;
      for (let i = 0; i < 20; i++) {
        const params = new URLSearchParams({
          lane: 'maker',
          limit: '10',
          ...(cursor ? { cursor } : {}),
        });
        const response = await fetch(`/api/v1/ui/group-workbench?${params}`, { cache: 'no-store' });
        const page = groupState.parse(response.ok ? await response.json() : undefined);
        if (!sameSimulationActor(page.actor, actor)) throw Error('Approval context changed');
        found.push(
          ...page.approvals
            .filter((item) => matches(item, selected))
            .map((item) => item.approvalRequestId),
        );
        if (found.length > 1) throw Error('Multiple originals require review');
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
      id = found[0]!.slice(-36);
    }
    if (!id || !z.uuid().safeParse(id).success) throw Error('Approval reference unavailable');
    const item = await approval(id);
    if (!matches(item, selected)) throw Error('Approval does not match the review');
    await current();
    ensureReview(selected);
    if (original.phase === 'SUBMIT') {
      const next = savedGroupReview.parse({ ...selected, approvalRequestId: id });
      if (!saveGroupReview(actor, next, selected)) throw Error('Saved review changed');
      clear(original);
      setReview(next);
      setStatus(`The original request was found with approval state ${item.state}.`);
      return;
    }
    const params = new URLSearchParams({
      resumeApprovalRequestId: id,
      candidateDigest: original.candidateDigest,
    });
    const response = await fetch(`/api/v1/ui/group-workbench?${params}`, { cache: 'no-store' });
    const value = groupResumeState.parse(response.ok ? await response.json() : undefined);
    await current();
    ensureReview(selected);
    if (value.candidateDigest !== original.candidateDigest) throw Error('Original changed');
    if (value.state !== 'CONSUMED' || !value.readback || !value.operationId) {
      setStatus('The original commit is not yet confirmed. It remains saved.');
      return;
    }
    let page = groupReadback.parse(value.readback);
    const effect = page.effect;
    const candidate = selected.review.candidate;
    if (
      effect.groupId !== candidate.groupId ||
      effect.participantId !== actor.participantId ||
      ('groupName' in candidate && effect.groupName !== candidate.groupName) ||
      effect.state !== (candidate.mutation === 'RETIRE' ? 'RETIRED' : 'ACTIVE') ||
      effect.operationId !== value.operationId ||
      BigInt(effect.revision) !== BigInt(selected.review.expectedRevision) + 1n
    )
      throw Error('Group effect does not match');
    if ('principalId' in candidate) {
      const matching = [
        ...page.members.filter((member) => member.principalId === candidate.principalId),
      ];
      const seen = new Set<string>();
      while (page.nextCursor) {
        const cursor = page.nextCursor;
        if (seen.has(cursor) || seen.size >= 20) throw Error('Membership search incomplete');
        seen.add(cursor);
        const query = new URLSearchParams({ groupId: candidate.groupId, memberCursor: cursor });
        const next = await fetch(`/api/v1/ui/group-workbench?${query}`, { cache: 'no-store' });
        page = groupReadback.parse(next.ok ? await next.json() : undefined);
        await current();
        ensureReview(selected);
        if (canonicalJson(page.effect) !== canonicalJson(effect))
          throw Error('Group changed during readback');
        matching.push(
          ...page.members.filter((member) => member.principalId === candidate.principalId),
        );
      }
      if (
        candidate.mutation === 'ADD_MEMBER'
          ? !matching.some((member) => member.state === 'ACTIVE')
          : !matching.some((member) => member.state === 'REVOKED') ||
            matching.some((member) => member.state === 'ACTIVE' || member.state === 'SUSPENDED')
      )
        throw Error('Membership effect does not match');
    }
    const historyKey = `openpc:group-review-history:v1:${original.candidateDigest}`;
    const archived = JSON.stringify({ actor, value: selected, operationId: value.operationId });
    const existing = localStorage.getItem(historyKey);
    if (existing !== null && existing !== archived) throw Error('History conflicts');
    localStorage.setItem(historyKey, archived);
    if (localStorage.getItem(historyKey) !== archived || !clearGroupReview(actor, selected))
      throw Error('Could not preserve review');
    clear(original);
    setReview(undefined);
    if (groupId) void source.refetch();
    setStatus('The group was recorded by its owner.');
  }
  async function prepare(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || review || pending || conflict || !lease.isHeld()) return;
    const groupName = name.trim(),
      why = reason.trim();
    const mutation = groupId ? change : 'CREATE';
    const existing = groupId ? source.data : undefined;
    if (
      ((mutation === 'CREATE' || mutation === 'RENAME') && !groupName) ||
      groupName.length > 160 ||
      ((mutation === 'ADD_MEMBER' || mutation === 'REMOVE_MEMBER') &&
        !z.uuid().safeParse(member).success) ||
      why.length < 10 ||
      why.length > 1024 ||
      !z.uuid().safeParse(checker).success ||
      checker === actor.principalId
    ) {
      setStatus(
        'Complete the change, choose an independent checker and enter a reason of at least 10 characters.',
      );
      return;
    }
    if (groupId && (source.isFetching || !existing || existing.state !== 'ACTIVE')) {
      setStatus('The active group could not be confirmed.');
      return;
    }
    running.current = true;
    setBusy(true);
    try {
      await current();
      if (
        readGroupReview(actor).state !== 'empty' ||
        localStorage.getItem(groupMakerPendingKey) !== null
      )
        throw Error('Saved work exists');
      const value = savedGroupReview.parse(
        await post({
          command: 'PREPARE',
          input:
            mutation === 'CREATE'
              ? { mutation, groupName }
              : mutation === 'RENAME'
                ? { mutation, groupId, groupName }
                : mutation === 'RETIRE'
                  ? { mutation, groupId }
                  : { mutation, groupId, principalId: member },
          checkerPrincipalId: checker,
          reason: why,
          expectedSessionId: actor.sessionId,
        }),
      );
      await current();
      const r = value.review;
      if (
        r.mutation !== mutation ||
        r.candidate.mutation !== mutation ||
        ((mutation === 'CREATE' || mutation === 'RENAME') &&
          (!('groupName' in r.candidate) || r.candidate.groupName !== groupName)) ||
        ((mutation === 'ADD_MEMBER' || mutation === 'REMOVE_MEMBER') &&
          (!('principalId' in r.candidate) || r.candidate.principalId !== member)) ||
        (groupId !== undefined && r.candidate.groupId !== groupId) ||
        r.resourceId !== r.candidate.groupId ||
        r.expectedRevision !== (existing?.revision ?? '0') ||
        r.candidate.expectedRevision !== r.expectedRevision ||
        r.checkerPrincipalId !== checker ||
        r.reason !== why ||
        r.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
        r.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
        r.stepUp.resourceId !== r.resourceId ||
        r.stepUp.resourceDigest !== r.candidateDigest ||
        (await sha(r.candidate)) !== r.candidateDigest ||
        value.approvalRequestId ||
        Date.parse(r.expiresAt) <= Date.now()
      )
        throw Error('Review changed');
      if (!saveGroupReview(actor, value)) throw Error('Review could not be saved');
      setReview(value);
      setStatus('Review the exact group change before requesting approval.');
    } catch {
      setStatus('The group review could not be confirmed. Existing saved work was preserved.');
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
    let original: GroupMakerPending | undefined;
    try {
      await current();
      ensureReview(review);
      if (Date.parse(review.review.expiresAt) <= Date.now()) throw Error('Review expired');
      await verifyProof(review);
      original = hold('SUBMIT', review);
      const raw = await post({ command: 'SUBMIT', reviewToken: review.reviewToken });
      const value = z
        .object({
          reviewToken: savedGroupReview.shape.reviewToken,
          review: savedGroupReview.shape.review,
          approval: z.object({ approvalRequestId: z.string() }),
        })
        .parse(raw);
      if (
        canonicalJson(value.review) !== canonicalJson(review.review) ||
        !z.uuid().safeParse(value.approval.approvalRequestId.slice(-36)).success ||
        value.approval.approvalRequestId !==
          `urn:openpc:resource:${value.approval.approvalRequestId.slice(-36)}`
      )
        throw Error('Submitted review changed');
      const retained = groupMakerPending.parse({
        ...original,
        approvalRequestId: value.approval.approvalRequestId.slice(-36),
      });
      const rawPending = localStorage.getItem(groupMakerPendingKey);
      if (
        !rawPending ||
        canonicalJson(groupMakerPending.parse(JSON.parse(rawPending))) !== canonicalJson(original)
      )
        throw Error('Original changed');
      localStorage.setItem(groupMakerPendingKey, JSON.stringify(retained));
      if (
        canonicalJson(
          groupMakerPending.parse(JSON.parse(localStorage.getItem(groupMakerPendingKey) ?? 'null')),
        ) !== canonicalJson(retained)
      )
        throw Error('Original not retained');
      original = retained;
      setPending(retained);
      await current();
      ensureReview(review);
      const next = savedGroupReview.parse({
        reviewToken: value.reviewToken,
        review: value.review,
        approvalRequestId: value.approval.approvalRequestId.slice(-36),
      });
      if (!saveGroupReview(actor, next, review)) throw Error('Saved review changed');
      clear(original);
      setReview(next);
      setStatus('Approval requested. The assigned checker must review it.');
    } catch {
      setStatus(
        original
          ? 'The original submission is unconfirmed. Check it before taking another action.'
          : 'The review or authentication could not be confirmed. No request was sent.',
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
    let original: GroupMakerPending | undefined;
    try {
      await current();
      ensureReview(review);
      const item = await approval(review.approvalRequestId);
      if (
        !matches(item, review) ||
        item.state !== 'APPROVED' ||
        Date.parse(review.review.expiresAt) <= Date.now()
      )
        throw Error('Approval not current');
      await verifyProof(review);
      const fresh = await approval(review.approvalRequestId);
      if (!matches(fresh, review) || fresh.state !== 'APPROVED' || fresh.revision !== item.revision)
        throw Error('Approval changed');
      original = hold('COMMIT', review);
      await post({
        command: 'COMMIT',
        reviewToken: review.reviewToken,
        approvalRequestId: review.approvalRequestId,
      });
      await reconcile(review, original);
    } catch {
      setStatus(
        original
          ? 'The original commit is unconfirmed. Check it before taking another action.'
          : 'The approval or authentication could not be confirmed. No commit was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function checkOriginal() {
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
  const choices = (checkers.data?.items ?? [])
    .filter((x) => x.effect.principalId !== actor.principalId)
    .map((x) => ({ value: x.effect.principalId, label: x.effect.displayLabel }));
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={groupId ? `/groups/${groupId}` : '/groups'}>
        {groupId ? 'Group' : 'Groups'}
      </BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>{groupId ? 'Change group' : 'Create group'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Prepare a group change and request independent approval.
          </Text>
        </Box>
      </Flex>
      {lease.state === 'checking' || (lease.state === 'held' && !loaded) ? (
        <Box aria-busy="true" className="h-32 animate-pulse rounded bg-[var(--ui-subtle)]" />
      ) : lease.state !== 'held' ? (
        <Box className="state">
          <h2>Group workflow unavailable</h2>
          <p>Close another group workflow tab or use a browser that supports coordination.</p>
          <Button onClick={lease.retry}>Check again</Button>
        </Box>
      ) : conflict ? (
        <Box className="state">
          <h2>Saved group work needs attention</h2>
          <p>
            Existing work belongs to another context or could not be read. It has not been changed.
          </p>
        </Box>
      ) : !review && groupId && source.isLoading ? (
        <Box aria-busy="true" className="h-32 animate-pulse rounded bg-[var(--ui-subtle)]" />
      ) : !review &&
        groupId &&
        (source.isError || !source.data || source.data.state !== 'ACTIVE') ? (
        <Box className="state">
          <h2>Group unavailable</h2>
          <p>The active group could not be confirmed.</p>
          <Button onClick={() => void source.refetch()}>Try again</Button>
        </Box>
      ) : !review ? (
        <form className="w-full" onSubmit={(event) => void prepare(event)}>
          {groupId && (
            <>
              <Text className="mb-3 text-sm text-[var(--ui-muted)]">
                Current group: {source.data?.groupName}
              </Text>
              <FloatingChakraSelect
                label="Group change"
                placeholder="Choose a change"
                value={change}
                disabled={busy}
                options={[
                  { value: 'RENAME', label: 'Rename group' },
                  { value: 'RETIRE', label: 'Retire group' },
                  { value: 'ADD_MEMBER', label: 'Add member' },
                  { value: 'REMOVE_MEMBER', label: 'Remove member' },
                ]}
                onChange={(value) => {
                  if (
                    value === 'RENAME' ||
                    value === 'RETIRE' ||
                    value === 'ADD_MEMBER' ||
                    value === 'REMOVE_MEMBER'
                  ) {
                    setChange(value);
                    setMember('');
                  }
                }}
              />
            </>
          )}
          {groupId && (change === 'REMOVE_MEMBER' || change === 'RETIRE') && (
            <Text className="mt-3 text-sm leading-6 text-[var(--ui-muted)]">
              The owner cannot complete this change while affected group-linked assignments are
              active or suspended. Group membership does not grant permissions by itself.
            </Text>
          )}
          {(!groupId || change === 'RENAME') && (
            <FloatingInput
              label="Group name"
              required
              value={name}
              maxLength={160}
              disabled={busy}
              onChange={(event) => setName(event.target.value)}
            />
          )}
          {groupId && (change === 'ADD_MEMBER' || change === 'REMOVE_MEMBER') && (
            <>
              <SearchCombobox
                label="Member"
                placeholder="Search principals"
                items={(members.data?.items ?? []).map(({ effect }) => ({
                  value: effect.principalId,
                  label: `${effect.displayLabel} · ${effect.kind} · ${effect.state}`,
                  disabled:
                    change === 'ADD_MEMBER' &&
                    (effect.state !== 'ACTIVE' ||
                      !['USER', 'PLATFORM_OPERATOR'].includes(effect.kind)),
                }))}
                value={member}
                disabled={busy}
                loading={members.isFetching || memberInput.trim() !== memberSearch}
                onSearch={(value) => {
                  setMemberInput(value);
                  setMember('');
                }}
                onSelect={setMember}
              />
              {members.isError && (
                <Text role="alert" className="text-sm text-[var(--ui-error)]">
                  Principals are unavailable.{' '}
                  <Button variant="ghost" onClick={() => void members.refetch()}>
                    Try again
                  </Button>
                </Text>
              )}
            </>
          )}
          <SearchCombobox
            label="Independent checker"
            placeholder="Search active users"
            items={choices}
            value={checker}
            disabled={busy}
            loading={checkers.isFetching || input.trim() !== search}
            onSearch={(value) => {
              setInput(value);
              setChecker('');
            }}
            onSelect={setChecker}
          />
          {checkers.isError && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Checkers are unavailable.{' '}
              <Button variant="ghost" onClick={() => void checkers.refetch()}>
                Try again
              </Button>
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
            <Button
              type="submit"
              className="primary cursor-pointer"
              disabled={busy || (!!groupId && source.isFetching)}
            >
              Review group
            </Button>
          </Flex>
        </form>
      ) : (
        <>
          <h2 className="mb-3 text-base font-medium">Review group change</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Change" help="The exact proposed group operation.">
              {review.review.mutation}
            </DetailRow>
            <DetailRow label="Group" help="The name selected for this group.">
              {'groupName' in review.review.candidate
                ? review.review.candidate.groupName
                : (source.data?.groupName ?? 'Selected group')}
            </DetailRow>
            <DetailRow label="Checker" help="The independent principal assigned to this review.">
              <CopyValue value={review.review.checkerPrincipalId} label="checker ID" />
            </DetailRow>
            {'principalId' in review.review.candidate && (
              <DetailRow label="Member" help="The principal selected for the group change.">
                <CopyValue value={review.review.candidate.principalId} label="member ID" />
              </DetailRow>
            )}
            <DetailRow label="Reason" help="The reason recorded with this review.">
              {review.review.reason}
            </DetailRow>
            <DetailRow label="Expires" help="When this review expires.">
              {new Date(review.review.expiresAt).toLocaleString()}
            </DetailRow>
          </dl>
          <details className="mt-6 text-sm">
            <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4">
              <DetailRow label="Group ID" help="The owner identifier for this proposed group.">
                <CopyValue value={review.review.resourceId} label="group ID" />
              </DetailRow>
              <DetailRow label="Candidate digest" help="The immutable proposed change.">
                <CopyValue value={review.review.candidateDigest} label="candidate digest" />
              </DetailRow>
              {review.approvalRequestId && (
                <DetailRow label="Approval ID" help="The original independent review.">
                  <CopyValue value={review.approvalRequestId} label="approval ID" />
                </DetailRow>
              )}
            </dl>
          </details>
          <Flex className="mt-6 justify-end gap-2">
            {pending ? (
              <Button
                className="secondary cursor-pointer"
                disabled={busy}
                onClick={() => void checkOriginal()}
              >
                Check original request
              </Button>
            ) : review.approvalRequestId ? (
              <Button
                className="primary cursor-pointer"
                disabled={busy || verificationBlocked}
                onClick={() => void commit()}
              >
                Verify and commit
              </Button>
            ) : (
              <Button
                className="primary cursor-pointer"
                disabled={busy || verificationBlocked}
                onClick={() => void submit()}
              >
                Request approval
              </Button>
            )}
          </Flex>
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
