'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  savedWorkloadReview,
  workloadCertificate,
  workloadState,
  workloadId,
} from '../lib/workbench-shared/lib/workload-workflow';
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
  workloadMakerPending,
  workloadMakerPendingKey,
  legacyWorkloadPendingState,
  readWorkloadReview,
  saveWorkloadReview,
  clearWorkloadReview,
  type WorkloadMakerPending,
  type WorkloadReview,
} from '../lib/workload-maker';
import { approvalStorageKey } from '../lib/participant-decision-storage';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useParticipantApprovalLease } from '../lib/use-workflow-lease';
import { actorKey, useSession } from './session';
import { FloatingInput, FloatingTextarea } from './floating-field';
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
const labels = {
  ISSUE: 'Issue credential',
  ROTATE: 'Rotate credential',
  REVOKE: 'Revoke credential',
} as const;
async function digest(value: unknown) {
  const hash = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(hash))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function keyDigest(value: string) {
  const bytes = Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return `sha256:${Array.from(new Uint8Array(hash))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function post(body: unknown) {
  const response = await fetch('/api/v1/ui/workload-workbench', {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Owner unavailable');
  return response.json() as Promise<unknown>;
}
export function WorkloadMaker() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <Box aria-busy="true" className="h-40 animate-pulse rounded bg-[var(--ui-subtle)]" />;
  if (!actor.success) return <Box className="state">Workload context is unavailable.</Box>;
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useParticipantApprovalLease('workload'),
    [mutation, setMutation] = useState<'ISSUE' | 'ROTATE' | 'REVOKE'>('ISSUE'),
    [credential, setCredential] = useState(''),
    [replaced, setReplaced] = useState(''),
    [principal, setPrincipal] = useState(''),
    [workload, setWorkload] = useState(''),
    [publicKey, setPublicKey] = useState(''),
    [checker, setChecker] = useState(''),
    [reason, setReason] = useState(''),
    [checkerInput, setCheckerInput] = useState(''),
    [checkerSearch, setCheckerSearch] = useState(''),
    [principalInput, setPrincipalInput] = useState(''),
    [principalSearch, setPrincipalSearch] = useState(''),
    [review, setReview] = useState<WorkloadReview>(),
    [pending, setPending] = useState<WorkloadMakerPending>(),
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
    const timer = setTimeout(() => setPrincipalSearch(principalInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [principalInput]);
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const saved = readWorkloadReview(actor),
        raw = localStorage.getItem(workloadMakerPendingKey),
        original = raw !== null ? workloadMakerPending.parse(JSON.parse(raw)) : undefined;
      if (
        legacyWorkloadPendingState(actor) !== 'empty' ||
        saved.state === 'conflict' ||
        (saved.state === 'saved' && (saved.value.review.resumeDraft || saved.value.resumeSent)) ||
        (original &&
          (!sameSimulationActor(original.actor, actor) ||
            saved.state !== 'saved' ||
            original.candidateDigest !== saved.value.review.candidateDigest ||
            original.expectedRevision !== saved.value.review.expectedRevision ||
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
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  function usePrincipalChoices(type: 'USER' | 'WORKLOAD', search: string, enabled: boolean) {
    return useQuery({
      queryKey: [
        'workload-maker-principals',
        actor.sessionId,
        actor.principalId,
        actor.participantId,
        actor.privacyDomainId,
        actor.contextEpoch,
        type,
        search,
      ],
      enabled,
      staleTime: 60000,
      refetchOnWindowFocus: false,
      queryFn: async ({ signal }) => {
        const p = new URLSearchParams({ search, state: 'ACTIVE', kind: type, limit: '10' });
        const response = await fetch(`/api/v1/ui/principal-catalogue?${p}`, {
          cache: 'no-store',
          signal,
        });
        const data = principalPage.parse(response.ok ? await response.json() : undefined);
        if (
          !sameSimulationActor(actor, data.actor) ||
          data.authorizedEmpty !== (data.items.length === 0) ||
          data.items.some(
            (x) =>
              x.effect.participantId !== actor.participantId ||
              x.effect.kind !== type ||
              x.effect.state !== 'ACTIVE',
          )
        )
          throw Error('Principal context changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return data;
      },
    });
  }
  const checkers = usePrincipalChoices(
      'USER',
      checkerSearch,
      lease.state === 'held' && !review && !pending,
    ),
    principals = usePrincipalChoices(
      'WORKLOAD',
      principalSearch,
      lease.state === 'held' && !review && !pending && mutation === 'ISSUE',
    );
  async function current() {
    if (
      !active.current ||
      !lease.isHeld() ||
      localStorage.getItem(approvalStorageKey('workload')) !== null ||
      legacyWorkloadPendingState(actor) !== 'empty'
    )
      throw Error('Coordination unavailable');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (
      !active.current ||
      !lease.isHeld() ||
      localStorage.getItem(approvalStorageKey('workload')) !== null ||
      legacyWorkloadPendingState(actor) !== 'empty'
    )
      throw Error('Context changed');
  }
  function ensure(selected: WorkloadReview) {
    const saved = readWorkloadReview(actor);
    if (saved.state !== 'saved' || JSON.stringify(saved.value) !== JSON.stringify(selected))
      throw Error('Review changed');
  }
  async function verifyReview(selected: WorkloadReview) {
    const r = selected.review,
      c = r.candidate;
    if (
      r.resumeDraft ||
      selected.resumeSent ||
      r.checkerPrincipalId === actor.principalId ||
      r.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
      r.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
      r.stepUp.resourceId !== r.resourceId ||
      r.stepUp.resourceDigest !== r.candidateDigest ||
      (await digest(c)) !== r.candidateDigest ||
      r.resourceId !== ('replacedCredentialId' in c ? c.replacedCredentialId : c.credentialId) ||
      (r.mutation === 'ISSUE'
        ? !('participantId' in c) || c.participantId !== actor.participantId
        : r.mutation === 'ROTATE'
          ? !('replacedCredentialId' in c)
          : !('state' in c))
    )
      throw Error('Review binding changed');
  }
  function hold(phase: 'SUBMIT' | 'COMMIT', selected: WorkloadReview) {
    if (localStorage.getItem(workloadMakerPendingKey) !== null) throw Error('Original exists');
    const original = workloadMakerPending.parse({
      actor,
      phase,
      candidateDigest: selected.review.candidateDigest,
      expectedRevision: selected.review.expectedRevision,
      ...(selected.approvalRequestId ? { approvalRequestId: selected.approvalRequestId } : {}),
    });
    localStorage.setItem(workloadMakerPendingKey, JSON.stringify(original));
    if (
      JSON.stringify(
        workloadMakerPending.parse(
          JSON.parse(localStorage.getItem(workloadMakerPendingKey) ?? 'null'),
        ),
      ) !== JSON.stringify(original)
    )
      throw Error('Original not saved');
    setPending(original);
    return original;
  }
  function clear(original: WorkloadMakerPending) {
    const raw = localStorage.getItem(workloadMakerPendingKey);
    if (
      !raw ||
      JSON.stringify(workloadMakerPending.parse(JSON.parse(raw))) !== JSON.stringify(original)
    )
      throw Error('Original changed');
    localStorage.removeItem(workloadMakerPendingKey);
    if (localStorage.getItem(workloadMakerPendingKey) !== null)
      throw Error('Original not released');
    setPending(undefined);
  }
  function matches(
    item: z.infer<typeof workloadState>['approvals'][number],
    selected: WorkloadReview,
  ) {
    const r = selected.review;
    return (
      item.candidateDigest === r.candidateDigest &&
      item.proposal.candidateDigest === r.candidateDigest &&
      item.proposal.resourceId === r.resourceId &&
      item.proposal.expectedRevision === r.expectedRevision &&
      item.proposal.catalogOperationId === `ID-OP-WORKLOAD-${r.mutation}` &&
      item.proposal.makerPrincipalId === actor.principalId &&
      item.makerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
      item.checkerSubjectRef === `urn:openpc:resource:${r.checkerPrincipalId}` &&
      item.proposal.approval?.reason === r.reason &&
      canonicalJson(item.proposal.candidate) === canonicalJson(r.candidate)
    );
  }
  async function readOriginal(
    selected: WorkloadReview,
    original: WorkloadMakerPending,
    approvalHint?: string,
  ) {
    const approvalId = original.approvalRequestId ?? approvalHint;
    const p = approvalId
      ? new URLSearchParams({ originalApprovalRequestId: approvalId })
      : new URLSearchParams({
          candidateDigest: original.candidateDigest,
          expectedRevision: original.expectedRevision,
        });
    const response = await fetch(`/api/v1/ui/workload-workbench?${p}`, { cache: 'no-store' });
    const value = workloadState.parse(response.ok ? await response.json() : undefined);
    await current();
    ensure(selected);
    if (!sameSimulationActor(actor, value.actor) || value.approvals.length > 1)
      throw Error('Owner scope changed');
    const item = value.approvals[0];
    if (!item) {
      setStatus('The original request is not yet confirmed. It remains saved.');
      return;
    }
    if (
      !matches(item, selected) ||
      !z.uuid().safeParse(item.approvalRequestId.slice(-36)).success ||
      item.approvalRequestId !== `urn:openpc:resource:${item.approvalRequestId.slice(-36)}` ||
      (approvalId && item.approvalRequestId !== `urn:openpc:resource:${approvalId}`)
    )
      throw Error('Original changed');
    if (original.phase === 'SUBMIT') {
      const next = savedWorkloadReview.parse({
        ...selected,
        approvalRequestId: item.approvalRequestId.slice(-36),
      });
      if (!saveWorkloadReview(actor, next, selected)) throw Error('Review changed');
      clear(original);
      setReview(next);
      setStatus(`The original request was found with approval state ${item.state}.`);
      return;
    }
    if (item.proposal.state !== 'CONSUMED' || !item.proposal.operationId) {
      setStatus('The original commit is not yet confirmed. It remains saved.');
      return;
    }
    const certResponse = await fetch(
      `/api/v1/ui/workload-workbench?${new URLSearchParams({ credentialId: selected.review.candidate.credentialId })}`,
      { cache: 'no-store' },
    );
    const cert = workloadCertificate.parse(certResponse.ok ? await certResponse.json() : undefined);
    await current();
    ensure(selected);
    const c = selected.review.candidate;
    if (
      cert.credentialId !== c.credentialId ||
      cert.participantId !== actor.participantId ||
      ('participantId' in c &&
        (cert.principalId !== c.principalId || cert.workloadId !== c.workloadId)) ||
      ('publicKeySpkiDer' in c && cert.keyId !== (await keyDigest(c.publicKeySpkiDer))) ||
      (selected.review.mutation === 'REVOKE' && cert.state !== 'REVOKED')
    )
      throw Error('Credential effect changed');
    await current();
    ensure(selected);
    const key = `openpc:workload-review-history:v1:${original.candidateDigest}`,
      archived = JSON.stringify({ actor, value: selected, operationId: item.proposal.operationId }),
      prior = localStorage.getItem(key);
    if (prior !== null && prior !== archived) throw Error('History conflicts');
    localStorage.setItem(key, archived);
    if (localStorage.getItem(key) !== archived || !clearWorkloadReview(actor, selected))
      throw Error('History not preserved');
    clear(original);
    setReview(undefined);
    setStatus(
      'The workload credential change was recorded by its owner. Consumer adoption remains separate.',
    );
  }
  async function prepare(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || review || pending || conflict || !lease.isHeld()) return;
    const why = reason.trim(),
      key = publicKey.trim(),
      id = credential.trim(),
      old = replaced.trim(),
      work = workload.trim();
    if (
      !z.uuid().safeParse(id).success ||
      !z.uuid().safeParse(checker).success ||
      checker === actor.principalId ||
      why.length < 10 ||
      why.length > 1024 ||
      (mutation === 'ISSUE' &&
        (!z.uuid().safeParse(principal).success || !workloadId.safeParse(work).success)) ||
      (mutation === 'ROTATE' && (!z.uuid().safeParse(old).success || old === id)) ||
      (mutation !== 'REVOKE' && (!key || key.length > 4096))
    ) {
      setStatus('Complete the credential change, independent checker and reason.');
      return;
    }
    running.current = true;
    setBusy(true);
    try {
      await current();
      if (
        readWorkloadReview(actor).state !== 'empty' ||
        localStorage.getItem(workloadMakerPendingKey) !== null
      )
        throw Error('Saved work exists');
      let expectedRevision = '0';
      if (mutation !== 'ISSUE') {
        const existingId = mutation === 'ROTATE' ? old : id;
        const response = await fetch(
          `/api/v1/ui/workload-workbench?${new URLSearchParams({ credentialId: existingId })}`,
          { cache: 'no-store' },
        );
        const existing = workloadCertificate.parse(response.ok ? await response.json() : undefined);
        await current();
        if (
          existing.credentialId !== existingId ||
          existing.participantId !== actor.participantId ||
          !['ACTIVE', 'ROTATING', 'ISSUED'].includes(existing.state) ||
          (mutation === 'ROTATE' && existing.state !== 'ACTIVE')
        )
          throw Error('Credential changed');
        expectedRevision = existing.revision;
      }
      const input =
        mutation === 'ISSUE'
          ? {
              mutation,
              credentialId: id,
              principalId: principal,
              workloadId: work,
              publicKeySpkiDer: key,
            }
          : mutation === 'ROTATE'
            ? { mutation, credentialId: id, replacedCredentialId: old, publicKeySpkiDer: key }
            : { mutation, credentialId: id };
      const value = savedWorkloadReview.parse(
        await post({
          command: 'PREPARE',
          input,
          checkerPrincipalId: checker,
          reason: why,
          expectedSessionId: actor.sessionId,
        }),
      );
      await current();
      const r = value.review,
        c = r.candidate,
        expected =
          mutation === 'ISSUE'
            ? {
                credentialId: id,
                principalId: principal,
                participantId: actor.participantId,
                workloadId: work,
                publicKeySpkiDer: key,
              }
            : mutation === 'ROTATE'
              ? { credentialId: id, replacedCredentialId: old, publicKeySpkiDer: key }
              : { credentialId: id, state: 'REVOKED' };
      if (
        r.mutation !== mutation ||
        r.expectedRevision !== expectedRevision ||
        canonicalJson(c) !== canonicalJson(expected) ||
        r.checkerPrincipalId !== checker ||
        r.reason !== why ||
        value.approvalRequestId ||
        Date.parse(r.expiresAt) <= Date.now()
      )
        throw Error('Review changed');
      await verifyReview(value);
      await current();
      if (!saveWorkloadReview(actor, value)) throw Error('Review not saved');
      setReview(value);
      setStatus('Review the exact credential change before requesting approval.');
    } catch {
      setStatus('The workload review could not be confirmed. Existing saved work was preserved.');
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
    let original: WorkloadMakerPending | undefined;
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      await current();
      ensure(review);
      if (Date.parse(review.review.expiresAt) <= Date.now()) throw Error('Review expired');
      original = hold('SUBMIT', review);
      const result = savedWorkloadReview
        .extend({ approval: z.object({ approvalRequestId: z.string() }) })
        .parse(await post({ command: 'SUBMIT', reviewToken: review.reviewToken }));
      await current();
      ensure(review);
      if (
        canonicalJson(result.review) !== canonicalJson(review.review) ||
        !z.uuid().safeParse(result.approval.approvalRequestId.slice(-36)).success ||
        result.approval.approvalRequestId !==
          `urn:openpc:resource:${result.approval.approvalRequestId.slice(-36)}`
      )
        throw Error('Submission changed');
      await readOriginal(review, original, result.approval.approvalRequestId.slice(-36));
      if (localStorage.getItem(workloadMakerPendingKey) !== null)
        throw Error('Original unconfirmed');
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
    if (running.current || !review?.approvalRequestId || pending || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    let original: WorkloadMakerPending | undefined;
    try {
      await current();
      ensure(review);
      await verifyReview(review);
      if (Date.parse(review.review.expiresAt) <= Date.now()) throw Error('Review expired');
      const p = new URLSearchParams({ originalApprovalRequestId: review.approvalRequestId });
      const response = await fetch(`/api/v1/ui/workload-workbench?${p}`, { cache: 'no-store' });
      const value = workloadState.parse(response.ok ? await response.json() : undefined);
      await current();
      ensure(review);
      const a = value.approvals[0];
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.approvals.length !== 1 ||
        !a ||
        !matches(a, review) ||
        a.approvalRequestId !== `urn:openpc:resource:${review.approvalRequestId}` ||
        a.state !== 'APPROVED'
      )
        throw Error('Approval changed');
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
      const freshResponse = await fetch(`/api/v1/ui/workload-workbench?${p}`, {
        cache: 'no-store',
      });
      const fresh = workloadState.parse(freshResponse.ok ? await freshResponse.json() : undefined);
      await current();
      ensure(review);
      const refreshed = fresh.approvals[0];
      if (
        !sameSimulationActor(actor, fresh.actor) ||
        fresh.approvals.length !== 1 ||
        !refreshed ||
        !matches(refreshed, review) ||
        refreshed.approvalRequestId !== a.approvalRequestId ||
        refreshed.revision !== a.revision ||
        refreshed.state !== 'APPROVED' ||
        Date.parse(review.review.expiresAt) <= Date.now()
      )
        throw Error('Approval changed');
      original = hold('COMMIT', review);
      await post({
        command: 'COMMIT',
        reviewToken: review.reviewToken,
        approvalRequestId: review.approvalRequestId,
      });
      await current();
      ensure(review);
      await readOriginal(review, original);
      if (localStorage.getItem(workloadMakerPendingKey) !== null)
        throw Error('Original unconfirmed');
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
      const key = `openpc:workload-review-history:v1:${review.review.candidateDigest}`,
        archived = JSON.stringify({ actor, value: review, discarded: true }),
        existing = localStorage.getItem(key);
      if (existing !== null && existing !== archived) throw Error('History conflicts');
      localStorage.setItem(key, archived);
      if (localStorage.getItem(key) !== archived || !clearWorkloadReview(actor, review))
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
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/workload-credentials">Workload credentials</BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Change workload credential</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Prepare a credential change for independent approval.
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
                disabled={busy || verificationBlocked}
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
        Discovery recovery is not yet available in this workspace. Preserve an unconfirmed original
        request for reconciliation.
      </Text>
      {lease.state === 'checking' || (lease.state === 'held' && !loaded) ? (
        <Box aria-busy="true" className="h-32 animate-pulse rounded bg-[var(--ui-subtle)]" />
      ) : lease.state !== 'held' ? (
        <Box className="state">
          <h2>Workload workflow unavailable</h2>
          <p>Close another workload workflow tab or use a browser that supports coordination.</p>
          <Button onClick={lease.retry}>Check again</Button>
        </Box>
      ) : conflict ? (
        <Box className="state">
          <h2>Saved workload work needs attention</h2>
          <p>
            Existing work belongs to another context, requires discovery recovery, or could not be
            read. It has not been changed.
          </p>
        </Box>
      ) : !review ? (
        <form className="w-full" onSubmit={(event) => void prepare(event)}>
          <FloatingChakraSelect
            label="Credential change"
            placeholder="Choose a change"
            value={mutation}
            disabled={busy}
            options={[
              { value: 'ISSUE', label: 'Issue credential' },
              { value: 'ROTATE', label: 'Rotate credential' },
              { value: 'REVOKE', label: 'Revoke credential' },
            ]}
            onChange={(value) => {
              if (value === 'ISSUE' || value === 'ROTATE' || value === 'REVOKE') setMutation(value);
            }}
          />
          <Box className={mutation === 'ROTATE' ? 'grid gap-x-4 md:grid-cols-2' : ''}>
            <FloatingInput
              label={mutation === 'ROTATE' ? 'New credential ID' : 'Credential ID'}
              required
              value={credential}
              disabled={busy}
              onChange={(event) => setCredential(event.target.value)}
            />
            {mutation === 'ROTATE' && (
              <FloatingInput
                label="Existing credential ID"
                required
                value={replaced}
                disabled={busy}
                onChange={(event) => setReplaced(event.target.value)}
              />
            )}
          </Box>
          {mutation === 'ISSUE' && (
            <>
              <SearchCombobox
                label="Workload principal"
                placeholder="Search active workloads"
                items={(principals.data?.items ?? []).map((x) => ({
                  value: x.effect.principalId,
                  label: x.effect.displayLabel,
                }))}
                value={principal}
                disabled={busy}
                loading={principals.isFetching || principalInput.trim() !== principalSearch}
                onSearch={(value) => {
                  setPrincipalInput(value);
                  setPrincipal('');
                }}
                onSelect={setPrincipal}
              />
              <FloatingInput
                label="Workload reference"
                required
                value={workload}
                disabled={busy}
                onChange={(event) => setWorkload(event.target.value)}
              />
            </>
          )}
          {mutation !== 'REVOKE' && (
            <FloatingTextarea
              label="Public key (base64 SPKI DER)"
              required
              value={publicKey}
              maxLength={4096}
              disabled={busy}
              onChange={(event) => setPublicKey(event.target.value)}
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
          {(checkers.isError || principals.isError) && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Principal options are unavailable. Refresh the affected search before continuing.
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
              Review credential
            </Button>
          </Flex>
        </form>
      ) : (
        <>
          <h2 className="mb-3 text-base font-medium">Review credential change</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Change" help="The proposed credential operation.">
              {labels[review.review.mutation]}
            </DetailRow>
            <DetailRow label="Credential" help="The target credential identifier.">
              <CopyValue value={review.review.candidate.credentialId} label="credential ID" />
            </DetailRow>
            {'participantId' in review.review.candidate && (
              <>
                <DetailRow label="Principal" help="The workload principal.">
                  <CopyValue value={review.review.candidate.principalId} label="principal ID" />
                </DetailRow>
                <DetailRow label="Workload" help="The workload named by this credential.">
                  <CopyValue value={review.review.candidate.workloadId} label="workload ID" />
                </DetailRow>
              </>
            )}
            {'replacedCredentialId' in review.review.candidate && (
              <DetailRow label="Replaces" help="The existing credential to rotate.">
                <CopyValue
                  value={review.review.candidate.replacedCredentialId}
                  label="replaced credential ID"
                />
              </DetailRow>
            )}
            <DetailRow label="Checker" help="The independent checker assigned to the review.">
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
              <DetailRow label="Candidate digest" help="The immutable proposed change.">
                <CopyValue value={review.review.candidateDigest} label="candidate digest" />
              </DetailRow>
              {'publicKeySpkiDer' in review.review.candidate && (
                <DetailRow
                  label="Public key"
                  help="The proposed public key; it contains no private key."
                >
                  <CopyValue value={review.review.candidate.publicKeySpkiDer} label="public key" />
                </DetailRow>
              )}
            </dl>
          </details>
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
