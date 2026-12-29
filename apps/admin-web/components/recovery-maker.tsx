'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import {
  recoveryCandidates,
  recoveryMutation,
  recoverySavedReview,
} from '../lib/workbench-shared/lib/recovery-workflow';
import { recoveryApprovalPage, recoveryHash } from '../lib/recovery-approval';
import { recoveryMakerInput, type RecoveryMakerInput } from '../lib/recovery-maker-contract';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useRecoveryMakerLease } from '../lib/use-workflow-lease';
import {
  archiveRecoveryMaker,
  readRecoveryMaker,
  saveRecoveryMaker,
  type RecoveryMakerRecord,
} from '../lib/recovery-maker-custody';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
type Mutation = z.infer<typeof recoveryMutation>;
type Review = z.infer<typeof recoverySavedReview>;
type Approval = z.infer<typeof recoveryApprovalPage>['approvals'][number];
const labels: Record<Mutation, string> = {
  QUALIFY: 'Qualify recovery executor',
  REVOKE: 'Revoke recovery executor',
  BEGIN: 'Open recovery case',
  CUSTODY: 'Record custodian consent',
  COMPLETE: 'Execute recovery',
  POST_REVIEW: 'Complete post-recovery review',
};
const principalPage = z.object({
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
async function validateReview(value: Review, input: RecoveryMakerInput, actor: SimulationActor) {
  const r = value.review,
    candidate = recoveryCandidates[input.mutation].parse(r.candidate);
  if (
    r.mutation !== input.mutation ||
    r.checkerPrincipalId !== input.checkerPrincipalId ||
    r.reason !== input.reason ||
    r.checkerPrincipalId === actor.principalId ||
    (await recoveryHash(candidate)) !== r.candidateDigest ||
    r.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
    r.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
    r.stepUp.resourceId !== r.resourceId ||
    r.stepUp.resourceDigest !== r.candidateDigest
  )
    throw Error('Review changed');
  if (input.mutation === 'QUALIFY') {
    const c = recoveryCandidates.QUALIFY.parse(candidate);
    if (
      c.principalId !== input.principalId ||
      c.credentialId !== input.credentialId ||
      c.credentialEpoch !== input.credentialEpoch ||
      r.resourceId !== input.principalId
    )
      throw Error('Candidate changed');
  } else if (input.mutation === 'REVOKE') {
    const c = recoveryCandidates.REVOKE.parse(candidate);
    if (c.principalId !== input.principalId || r.resourceId !== input.principalId)
      throw Error('Candidate changed');
  } else if (input.mutation === 'BEGIN') {
    const c = recoveryCandidates.BEGIN.parse(candidate);
    if (
      (input.recoveryId && c.recoveryId !== input.recoveryId) ||
      c.recoveryId !== r.resourceId ||
      c.participantId !== actor.participantId ||
      c.subjectId !== input.subjectId ||
      c.recoveryPrincipalId !== input.recoveryPrincipalId ||
      c.custodianPrincipalIds[0] !== input.custodianPrincipalIds[0] ||
      c.custodianPrincipalIds[1] !== input.custodianPrincipalIds[1] ||
      c.purposeDigest !== (input.purposeDigest ?? (await recoveryHash(input.reason)))
    )
      throw Error('Candidate changed');
  } else if (input.mutation === 'CUSTODY') {
    const c = recoveryCandidates.CUSTODY.parse(candidate);
    if (
      c.recoveryId !== input.recoveryId ||
      r.resourceId !== input.recoveryId ||
      c.purposeDigest !== (input.purposeDigest ?? (await recoveryHash(input.reason)))
    )
      throw Error('Candidate changed');
  } else if (input.mutation === 'COMPLETE') {
    const c = recoveryCandidates.COMPLETE.parse(candidate);
    if (c.recoveryId !== input.recoveryId || r.resourceId !== input.recoveryId)
      throw Error('Candidate changed');
  } else if (input.mutation === 'POST_REVIEW') {
    const c = recoveryCandidates.POST_REVIEW.parse(candidate);
    if (
      c.recoveryId !== input.recoveryId ||
      r.resourceId !== input.recoveryId ||
      c.note !== input.note
    )
      throw Error('Candidate changed');
  } else {
    throw Error('Unsupported recovery transition');
  }
}
export function RecoveryMaker() {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Recovery transition']} status="Loading workspace…" />
    );
  if (
    session.isError ||
    !parsed.success ||
    !session.data?.authenticated ||
    session.data.contextMode !== 'PARTICIPANT'
  )
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to prepare a recovery transition.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={parsed.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useRecoveryMakerLease();
  const [mutation, setMutation] = useState<Mutation>('BEGIN'),
    [principal, setPrincipal] = useState(''),
    [credential, setCredential] = useState(''),
    [epoch, setEpoch] = useState('1'),
    [recovery, setRecovery] = useState(''),
    [subject, setSubject] = useState(''),
    [executor, setExecutor] = useState(''),
    [custodian1, setCustodian1] = useState(''),
    [custodian2, setCustodian2] = useState(''),
    [purpose, setPurpose] = useState(''),
    [note, setNote] = useState(''),
    [checker, setChecker] = useState(''),
    [search, setSearch] = useState(''),
    [debounced, setDebounced] = useState(''),
    [reason, setReason] = useState(''),
    [owner, setOwner] = useState<Approval>(),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [, setRevision] = useState(0);
  const active = useRef(true),
    running = useRef(false),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const saved = lease.state === 'held' ? readRecoveryMaker(actor) : { state: 'empty' as const };
  const checkers = useQuery({
    queryKey: ['recovery-maker-checkers', ...Object.values(actor), debounced],
    refetchOnWindowFocus: false,
    staleTime: 60000,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
          search: debounced,
          state: 'ACTIVE',
          kind: 'USER',
          limit: '10',
        }),
        response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
          cache: 'no-store',
          signal,
        });
      const page = principalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            x.effect.kind !== 'USER',
        )
      )
        throw Error('Checker scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page.items.filter((x) => x.effect.principalId !== actor.principalId);
    },
  });
  function save(value: RecoveryMakerRecord, raw: string | null) {
    const result = saveRecoveryMaker(actor, value, raw);
    setRevision((v) => v + 1);
    return result;
  }
  async function post(value: unknown, signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/recovery-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(value),
      signal,
    });
    if (!response.ok) throw Error('Recovery owner unavailable');
    return response.json();
  }
  async function original(value: RecoveryMakerRecord, signal: AbortSignal) {
    const r = value.saved.review;
    let cursor: string | undefined;
    const seen = new Set<string>();
    let found: Approval | undefined;
    do {
      const params = new URLSearchParams({
          lane: 'maker',
          ...(value.saved.approvalRequestId
            ? { approvalRequestId: value.saved.approvalRequestId }
            : cursor
              ? { cursor }
              : {}),
        }),
        response = await fetch(`/api/v1/ui/recovery-workbench?${params}`, {
          cache: 'no-store',
          signal,
        });
      const page = recoveryApprovalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.approvalListAccess === 'DENIED' ||
        page.approvals.some((x) => x.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}`)
      )
        throw Error('Approval unavailable');
      for (const item of page.approvals) {
        if (
          item.candidateDigest === r.candidateDigest &&
          item.checkerSubjectRef === `urn:openpc:resource:${r.checkerPrincipalId}`
        ) {
          if (
            found ||
            item.proposal.resourceId !== r.resourceId ||
            item.proposal.expectedRevision !== r.expectedRevision ||
            item.proposal.mutation !== r.mutation ||
            item.proposal.approval?.reason !== r.reason ||
            (await recoveryHash(item.proposal.candidate)) !== r.candidateDigest
          )
            throw Error('Original changed');
          found = item;
        }
      }
      if (page.nextCursor && seen.has(page.nextCursor)) throw Error('Cursor cycle');
      if (page.nextCursor) seen.add(page.nextCursor);
      cursor = page.nextCursor ?? undefined;
    } while (cursor && !value.saved.approvalRequestId);
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return found;
  }
  async function readOriginal() {
    if (saved.state !== 'saved' || running.current || !lease.isHeld()) return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      const item = await original(saved.value, run.signal);
      if (!item) {
        setStatus(
          'No matching approval is currently visible. Keep the original and check again before another submission.',
        );
        return;
      }
      const id = item.approvalRequestId.slice(-36);
      if (
        !z.uuid().safeParse(id).success ||
        (saved.value.saved.approvalRequestId && saved.value.saved.approvalRequestId !== id)
      )
        throw Error('Original changed');
      if (!lease.isHeld()) throw Error('Coordination lost');
      setOwner(item);
      let raw = saved.raw,
        value = saved.value;
      if (value.pending === 'SUBMIT' || !value.saved.approvalRequestId) {
        value = { ...value, pending: undefined, saved: { ...value.saved, approvalRequestId: id } };
        raw = save(value, raw);
      }
      if (value.pending === 'COMMIT' && item.proposal.state === 'CONSUMED') {
        archiveRecoveryMaker(id, raw);
        setRevision((v) => v + 1);
        setStatus(
          'The owner records the original recovery candidate as consumed. Its original remains in history; inspect the current recovery record separately.',
        );
        return;
      }
      setStatus(
        value.pending === 'COMMIT'
          ? 'The original recovery transition is unresolved. Check again before another action.'
          : 'The exact approval was read from its owner. Approval and execution are separate.',
      );
    } catch {
      if (active.current)
        setStatus('The original recovery approval could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function preview() {
    if (saved.state !== 'empty' || running.current || !lease.isHeld()) return;
    let input: RecoveryMakerInput;
    try {
      const common = { mutation, checkerPrincipalId: checker, reason: reason.trim() },
        p = purpose.trim() ? { purposeDigest: purpose.trim() } : {};
      input = recoveryMakerInput.parse(
        mutation === 'QUALIFY'
          ? {
              ...common,
              principalId: principal.trim(),
              credentialId: credential.trim(),
              credentialEpoch: epoch.trim(),
            }
          : mutation === 'REVOKE'
            ? { ...common, principalId: principal.trim() }
            : mutation === 'BEGIN'
              ? {
                  ...common,
                  ...p,
                  ...(recovery.trim() ? { recoveryId: recovery.trim() } : {}),
                  subjectId: subject.trim(),
                  recoveryPrincipalId: executor.trim(),
                  custodianPrincipalIds: [custodian1.trim(), custodian2.trim()],
                }
              : {
                  ...common,
                  ...p,
                  recoveryId: recovery.trim(),
                  ...(mutation === 'POST_REVIEW' ? { note: note.trim() } : {}),
                },
      );
      if (
        !checkers.data?.some((x) => x.effect.principalId === checker) ||
        checker === actor.principalId ||
        (input.mutation === 'BEGIN' &&
          new Set([input.subjectId, input.recoveryPrincipalId, ...input.custodianPrincipalIds])
            .size !== 4)
      )
        throw Error('Fields invalid');
    } catch {
      setStatus('Review the required fields, independent participants, checker and reason.');
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const fresh = await checkers.refetch();
      if (
        fresh.isError ||
        !fresh.data?.some((x) => x.effect.principalId === checker) ||
        !lease.isHeld() ||
        readRecoveryMaker(actor).state !== 'empty'
      )
        throw Error('Checker changed');
      const result = recoverySavedReview.parse(
        await post({ command: 'PREVIEW', input }, run.signal),
      );
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      await validateReview(result, input, actor);
      if (!lease.isHeld()) throw Error('Coordination lost');
      save({ actor, input, saved: result, originalReviewToken: result.reviewToken }, null);
      setStatus(
        'The transition is prepared. Review the exact candidate before requesting approval.',
      );
    } catch {
      if (active.current)
        setStatus('The recovery review could not be prepared. No recovery submission was sent.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function submit() {
    if (
      saved.state !== 'saved' ||
      saved.value.pending ||
      saved.value.saved.approvalRequestId ||
      running.current ||
      !lease.isHeld()
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      const input = recoveryMakerInput.parse(saved.value.input);
      await validateReview(saved.value.saved, input, actor);
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!lease.isHeld()) throw Error('Coordination lost');
      let raw = save({ ...saved.value, pending: 'SUBMIT' }, saved.raw);
      dispatched = true;
      const response = z
        .object({
          reviewToken: recoverySavedReview.shape.reviewToken,
          review: recoverySavedReview.shape.review,
          approval: z.object({
            approvalRequestId: z.string(),
            candidateDigest: z.string(),
            makerSubjectRef: z.string(),
            checkerSubjectRef: z.string(),
          }),
        })
        .parse(
          await post({ command: 'SUBMIT', reviewToken: saved.value.saved.reviewToken }, run.signal),
        );
      const id = response.approval.approvalRequestId.slice(-36);
      if (
        !z.uuid().safeParse(id).success ||
        response.approval.approvalRequestId !== `urn:openpc:resource:${id}` ||
        response.approval.candidateDigest !== saved.value.saved.review.candidateDigest ||
        response.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        response.approval.checkerSubjectRef !== `urn:openpc:resource:${input.checkerPrincipalId}`
      )
        throw Error('Approval changed');
      const next: Review = {
        reviewToken: response.reviewToken,
        review: response.review,
        approvalRequestId: id,
      };
      await validateReview(next, input, actor);
      if (JSON.stringify(next.review) !== JSON.stringify(saved.value.saved.review))
        throw Error('Original review changed');
      raw = save({ ...saved.value, saved: next, pending: 'SUBMIT' }, raw);
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!lease.isHeld()) throw Error('Coordination lost');
      save({ ...saved.value, saved: next, pending: undefined }, raw);
      setStatus('Approval requested. An independent checker must decide before execution.');
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original approval request may have continued. Check the same owner record before another submission.'
            : 'The approval request was not sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function commit() {
    if (
      saved.state !== 'saved' ||
      !saved.value.saved.approvalRequestId ||
      saved.value.pending ||
      running.current ||
      !lease.isHeld()
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      const review = saved.value.saved,
        input = recoveryMakerInput.parse(saved.value.input);
      await validateReview(review, input, actor);
      const current = await original(saved.value, run.signal);
      if (
        !current ||
        current.approvalRequestId.slice(-36) !== review.approvalRequestId ||
        current.state !== 'APPROVED' ||
        current.proposal.state !== 'APPROVED' ||
        Date.parse(current.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval unavailable');
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.approvalRequestId,
        candidateDigest: review.review.candidateDigest,
        step: review.review.stepUp,
        signal: run.signal,
        isCurrent: () => {
          const original = readRecoveryMaker(actor);
          return (
            active.current &&
            lease.isHeld() &&
            !run.signal.aborted &&
            original.state === 'saved' &&
            original.raw === saved.raw
          );
        },
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', run.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const fresh = await original(saved.value, run.signal);
      if (
        !fresh ||
        fresh.approvalRequestId !== current.approvalRequestId ||
        fresh.revision !== current.revision ||
        fresh.state !== 'APPROVED' ||
        fresh.proposal.state !== 'APPROVED' ||
        Date.parse(fresh.proposal.expiresAt) <= Date.now() ||
        !lease.isHeld()
      )
        throw Error('Approval changed');
      save({ ...saved.value, pending: 'COMMIT' }, saved.raw);
      dispatched = true;
      const result = z
        .object({ truthState: z.enum(['SUCCESS', 'WRITE_AMBIGUITY']), resourceId: z.uuid() })
        .parse(
          await post(
            {
              command: 'COMMIT',
              reviewToken: review.reviewToken,
              approvalRequestId: review.approvalRequestId,
            },
            run.signal,
          ),
        );
      if (result.resourceId !== review.review.resourceId) throw Error('Resource changed');
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus('Execution sent. Check the original owner record to confirm its outcome.');
      }
    } catch {
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The original recovery transition may have continued. Check the same owner record before another action.'
            : 'The approval or identity verification could not be confirmed. No recovery transition was sent.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const review = saved.state === 'saved' ? saved.value.saved.review : undefined;
  const executorChange = mutation === 'QUALIFY' || mutation === 'REVOKE',
    caseChange = mutation === 'CUSTODY' || mutation === 'COMPLETE' || mutation === 'POST_REVIEW';
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/account-recovery">Account recovery</BackLink>
      <h1>Prepare recovery transition</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Recovery requires a qualified executor, two distinct custodians, a purpose-bound lease and
        independent post-recovery review.
      </Text>
      {lease.state !== 'held' ? (
        <Box className="state mt-6">
          <h2>Recovery workflow unavailable</h2>
          <p>Close another recovery workflow tab or use a browser that supports coordination.</p>
        </Box>
      ) : saved.state === 'conflict' ? (
        <Box className="state mt-6">
          <h2>Saved recovery work needs attention</h2>
          <p>
            Existing work belongs to another context, came from the previous workspace, or could not
            be read. It has not been changed.
          </p>
        </Box>
      ) : null}
      {lease.state === 'held' && saved.state === 'empty' && (
        <form
          className="mt-5"
          onSubmit={(e) => {
            e.preventDefault();
            void preview();
          }}
        >
          <div className="grid gap-x-4 md:grid-cols-2">
            <div className="my-4">
              <FloatingChakraSelect
                label="Transition"
                placeholder="Choose a transition"
                value={mutation}
                options={Object.entries(labels).map(([value, label]) => ({ value, label }))}
                onChange={(value) => {
                  const result = recoveryMutation.safeParse(value);
                  if (result.success) setMutation(result.data);
                }}
              />
            </div>
            {executorChange && (
              <FloatingInput
                label="Recovery executor principal ID"
                required
                value={principal}
                onChange={(e) => setPrincipal(e.target.value)}
              />
            )}
            {mutation === 'QUALIFY' && (
              <>
                <FloatingInput
                  label="Hardware authenticator credential ID"
                  required
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                />
                <FloatingInput
                  label="Authenticator epoch"
                  required
                  inputMode="numeric"
                  value={epoch}
                  onChange={(e) => setEpoch(e.target.value)}
                />
              </>
            )}
            {mutation === 'BEGIN' && (
              <>
                <FloatingInput
                  label="New case ID (optional)"
                  value={recovery}
                  onChange={(e) => setRecovery(e.target.value)}
                />
                <FloatingInput
                  label="Account to recover"
                  required
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                />
                <FloatingInput
                  label="Qualified recovery executor"
                  required
                  value={executor}
                  onChange={(e) => setExecutor(e.target.value)}
                />
                <FloatingInput
                  label="First custodian"
                  required
                  value={custodian1}
                  onChange={(e) => setCustodian1(e.target.value)}
                />
                <FloatingInput
                  label="Second custodian"
                  required
                  value={custodian2}
                  onChange={(e) => setCustodian2(e.target.value)}
                />
              </>
            )}
            {caseChange && (
              <FloatingInput
                label="Recovery case ID"
                required
                value={recovery}
                onChange={(e) => setRecovery(e.target.value)}
              />
            )}
            {!executorChange && (
              <FloatingInput
                label="Purpose digest (optional)"
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
              />
            )}
            <SearchCombobox
              label="Independent checker"
              placeholder="Search users"
              value={checker}
              items={(checkers.data ?? []).map((x) => ({
                value: x.effect.principalId,
                label: x.effect.displayLabel,
              }))}
              loading={checkers.isFetching}
              onSearch={(value) => {
                setChecker('');
                setSearch(value);
              }}
              onSelect={setChecker}
            />
            <div className="md:col-span-2">
              <FloatingTextarea
                label={
                  caseChange
                    ? 'Original recovery purpose'
                    : mutation === 'BEGIN'
                      ? 'Recovery purpose'
                      : 'Reason'
                }
                required
                rows={3}
                maxLength={1024}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
            {mutation === 'POST_REVIEW' && (
              <div className="md:col-span-2">
                <FloatingTextarea
                  label="Post-recovery findings and resolution"
                  required
                  rows={3}
                  maxLength={1024}
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              </div>
            )}
          </div>
          {checkers.isError && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Eligible checkers could not be loaded.
            </Text>
          )}
          <Flex className="mt-5 justify-end">
            <Button
              type="submit"
              className="primary cursor-pointer"
              disabled={busy || !checkers.data}
            >
              Review transition
            </Button>
          </Flex>
        </form>
      )}
      {saved.state === 'saved' && (
        <Box className="mt-6">
          <h2>Saved original</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {saved.value.pending
              ? 'The original outcome must be checked before another action.'
              : 'The exact reviewed original is retained in this workspace.'}
          </Text>
          <Flex className="mt-4 justify-end">
            <Button
              className="secondary cursor-pointer"
              disabled={busy}
              onClick={() => void readOriginal()}
            >
              Check original
            </Button>
          </Flex>
        </Box>
      )}
      {review && (
        <Box className="mt-6">
          <h2>Recovery transition review</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Action" help="The exact recovery operation.">
              {labels[review.mutation]}
            </DetailRow>
            <DetailRow label="Resource" help="The exact recovery resource.">
              <CopyValue value={review.resourceId} label="resource ID" />
            </DetailRow>
            <DetailRow label="Expected revision" help="The owner revision bound to this candidate.">
              {review.expectedRevision}
            </DetailRow>
            <DetailRow label="Candidate digest" help="The immutable reviewed change.">
              <CopyValue value={review.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow label="Checker" help="The independent reviewer.">
              <CopyValue value={review.checkerPrincipalId} label="checker ID" />
            </DetailRow>
            <DetailRow label="Reason" help="The recorded reason for this transition.">
              {review.reason}
            </DetailRow>
            {owner && (
              <>
                <DetailRow label="Approval" help="The owner-recorded approval state.">
                  <StatusBadge label={owner.state} />
                </DetailRow>
                <DetailRow label="Candidate" help="The separate owner candidate state.">
                  <StatusBadge label={owner.proposal.state} />
                </DetailRow>
              </>
            )}
          </dl>
          <details className="mt-5 text-sm">
            <summary className="cursor-pointer text-[var(--ui-link)]">
              View exact proposed change
            </summary>
            <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
              {JSON.stringify(review.candidate, null, 2)}
            </pre>
          </details>
          <Flex className="mt-5 justify-end gap-2">
            {saved.state === 'saved' &&
              !saved.value.pending &&
              !saved.value.saved.approvalRequestId && (
                <Button
                  className="primary cursor-pointer"
                  disabled={busy}
                  onClick={() => void submit()}
                >
                  Request approval
                </Button>
              )}
            {saved.state === 'saved' &&
              !saved.value.pending &&
              owner?.state === 'APPROVED' &&
              owner.proposal.state === 'APPROVED' && (
                <Button
                  className="primary cursor-pointer"
                  disabled={busy || verificationBlocked}
                  onClick={() => void commit()}
                >
                  Verify and execute
                </Button>
              )}
          </Flex>
        </Box>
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
