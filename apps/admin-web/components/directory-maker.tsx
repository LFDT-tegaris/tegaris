'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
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
  directoryChange,
  directoryReconcile,
  directoryState,
  directoryResource,
  savedDirectoryReview,
} from '../lib/workbench-shared/lib/directory-workflow';
import { directoryGroupChange } from '../lib/workbench-shared/lib/directory-group-workflow';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useDirectoryMakerLease } from '../lib/use-workflow-lease';
import {
  archiveDirectoryMaker,
  readDirectoryMaker,
  saveDirectoryMaker,
  type DirectoryMakerRecord,
} from '../lib/directory-maker-custody';
import { uuidV7 } from '../lib/workbench-shared/lib/uuid-v7';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';

type Change =
  | 'CREATE'
  | 'CONFIGURE'
  | 'SUSPEND'
  | 'RESUME'
  | 'RETIRE'
  | 'PROVISION'
  | 'RECONCILE'
  | 'MAP_DIRECTORY'
  | 'REFRESH_DIRECTORY';
const changes: { value: Change; label: string }[] = [
  { value: 'CREATE', label: 'Create connector' },
  { value: 'CONFIGURE', label: 'Configure connector' },
  { value: 'SUSPEND', label: 'Suspend connector' },
  { value: 'RESUME', label: 'Resume connector' },
  { value: 'RETIRE', label: 'Retire connector' },
  { value: 'PROVISION', label: 'Provision member' },
  { value: 'RECONCILE', label: 'Reconcile member' },
  { value: 'MAP_DIRECTORY', label: 'Map directory group' },
  { value: 'REFRESH_DIRECTORY', label: 'Refresh directory group' },
];
const inputSchema = z.union([directoryChange, directoryReconcile, directoryGroupChange]);
type Input = z.infer<typeof inputSchema>;
type Review = z.infer<typeof savedDirectoryReview>;
type Approval = z.infer<typeof directoryState>['approvals'][number];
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
async function hash(value: unknown) {
  const result = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(result), (x) => x.toString(16).padStart(2, '0')).join('')}`;
}
function matches(input: Input, review: Review['review']) {
  const candidate = review.candidate;
  if (
    'mutation' in input &&
    (input.mutation === 'MAP_DIRECTORY' || input.mutation === 'REFRESH_DIRECTORY')
  )
    return (
      'observation' in candidate &&
      candidate.mutation === input.mutation &&
      candidate.groupId === input.groupId &&
      candidate.connectorId === input.connectorId &&
      candidate.externalGroupId === input.externalGroupId
    );
  if ('mutation' in input)
    return 'change' in candidate && canonicalJson(candidate.change) === canonicalJson(input);
  return (
    !('change' in candidate) &&
    !('observation' in candidate) &&
    candidate.connectorId === input.connectorId &&
    candidate.mode === input.mode &&
    candidate.members.length === input.members.length &&
    input.members.every(
      (m, i) =>
        candidate.members[i]?.externalId === m.externalId &&
        candidate.members[i]?.principalId === m.principalId &&
        candidate.members[i]?.displayName === m.displayName,
    )
  );
}
export function DirectoryMaker() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Directory change']} status="Loading workspace…" />
    );
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace before preparing a directory change.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useDirectoryMakerLease();
  const [change, setChange] = useState<Change>('CREATE'),
    [connector, setConnector] = useState(''),
    [profile, setProfile] = useState(''),
    [name, setName] = useState(''),
    [threshold, setThreshold] = useState('5'),
    [freshness, setFreshness] = useState('900'),
    [external, setExternal] = useState(''),
    [principal, setPrincipal] = useState(''),
    [memberName, setMemberName] = useState(''),
    [group, setGroup] = useState(''),
    [externalGroup, setExternalGroup] = useState(''),
    [checker, setChecker] = useState(''),
    [search, setSearch] = useState(''),
    [debouncedSearch, setDebouncedSearch] = useState(''),
    [reason, setReason] = useState(''),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [owner, setOwner] = useState<Approval>(),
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
    const timer = setTimeout(() => setDebouncedSearch(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const saved = lease.state === 'held' ? readDirectoryMaker(actor) : { state: 'empty' as const };
  const profiles = useQuery({
    queryKey: ['directory-maker-profiles', ...Object.values(actor)],
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch('/api/v1/ui/directory-workbench?read=profiles', {
        cache: 'no-store',
        signal,
      });
      const data = directoryState.parse(response.ok ? await response.json() : undefined);
      if (!sameSimulationActor(data.actor, actor) || data.approvals.length || data.nextCursor)
        throw Error('Profile scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return data.profiles;
    },
  });
  const checkers = useQuery({
    queryKey: ['directory-maker-checkers', ...Object.values(actor), debouncedSearch],
    refetchOnWindowFocus: false,
    staleTime: 60000,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams({
          search: debouncedSearch,
          state: 'ACTIVE',
          kind: 'USER',
          limit: '10',
        }),
        response = await fetch(`/api/v1/ui/principal-catalogue?${p}`, {
          cache: 'no-store',
          signal,
        });
      const data = principalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(data.actor, actor) ||
        data.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            x.effect.kind !== 'USER',
        )
      )
        throw Error('Checker scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return data.items.filter((x) => x.effect.principalId !== actor.principalId);
    },
  });
  function save(value: DirectoryMakerRecord, raw: string | null) {
    const next = saveDirectoryMaker(actor, value, raw);
    setRevision((v) => v + 1);
    return next;
  }
  async function post(body: unknown, signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/directory-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal,
    });
    if (!response.ok) throw Error('Owner unavailable');
    return response.json();
  }
  async function validateReview(
    value: Review,
    input: Input,
    expectedChecker: string,
    expectedReason: string,
  ) {
    const r = value.review;
    const isProvision = 'mode' in input && input.mode === 'PROVISION';
    if (
      !matches(input, r) ||
      directoryResource(r.candidate) !== r.resourceId ||
      (await hash(r.candidate)) !== r.candidateDigest ||
      r.checkerPrincipalId !== expectedChecker ||
      r.reason !== expectedReason ||
      r.candidate.expectedRevision !== r.expectedRevision ||
      r.stepUp.actionIntentId !==
        (isProvision ? onboardingActions.createMember : onboardingActions.updateParticipant) ||
      r.stepUp.actionIntentDigest !==
        (isProvision
          ? onboardingActionDigests.createMember
          : onboardingActionDigests.updateParticipant) ||
      r.stepUp.resourceId !== r.resourceId ||
      r.stepUp.resourceDigest !== r.candidateDigest
    )
      throw Error('Review changed');
  }
  async function findOriginal(value: DirectoryMakerRecord, signal: AbortSignal) {
    if (!value.saved) throw Error('Review unavailable');
    const expected = value.saved.review;
    let cursor: string | undefined;
    const seen = new Set<string>();
    let found: Approval | undefined;
    do {
      const params = new URLSearchParams(
          value.saved.approvalRequestId
            ? { detailApprovalId: value.saved.approvalRequestId }
            : { read: 'approvals', lane: 'maker', limit: '50', ...(cursor ? { cursor } : {}) },
        ),
        response = await fetch(`/api/v1/ui/directory-workbench?${params}`, {
          cache: 'no-store',
          signal,
        });
      const body: unknown = response.ok ? await response.json() : undefined;
      const page = value.saved.approvalRequestId
        ? (() => {
            const detail = z
              .object({ actor: simulationActor, approval: directoryState.shape.approvals.element })
              .parse(body);
            if (
              detail.approval.approvalRequestId !==
              `urn:openpc:resource:${value.saved!.approvalRequestId}`
            )
              throw Error('Approval reference changed');
            return { actor: detail.actor, approvals: [detail.approval], nextCursor: null };
          })()
        : directoryState.parse(body);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.approvals.some((a) => a.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}`)
      )
        throw Error('Approval scope changed');
      for (const a of page.approvals) {
        if (
          a.candidateDigest === expected.candidateDigest &&
          a.checkerSubjectRef === `urn:openpc:resource:${value.checkerPrincipalId}`
        ) {
          if (
            found ||
            (await hash(a.proposal.candidate)) !== expected.candidateDigest ||
            a.proposal.expectedRevision !== expected.expectedRevision ||
            a.proposal.resourceId !== expected.resourceId ||
            a.proposal.makerPrincipalId !== actor.principalId ||
            a.proposal.approval?.reason !== value.reason
          )
            throw Error('Original changed');
          found = a;
        }
      }
      if (page.nextCursor && seen.has(page.nextCursor)) throw Error('Cursor cycle');
      if (page.nextCursor) seen.add(page.nextCursor);
      cursor = page.nextCursor ?? undefined;
    } while (cursor);
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return found;
  }
  async function readOriginal() {
    if (saved.state !== 'saved' || !saved.value.saved || running.current || !lease.isHeld()) return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      const item = await findOriginal(saved.value, run.signal);
      if (!item) {
        setStatus(
          'No matching approval is currently visible. The original remains saved and must not be submitted again.',
        );
        return;
      }
      const id = item.approvalRequestId.slice(-36);
      if (
        !z.uuid().safeParse(id).success ||
        (saved.value.saved.approvalRequestId && saved.value.saved.approvalRequestId !== id)
      )
        throw Error('Approval changed');
      if (!lease.isHeld()) throw Error('Coordination lost');
      setOwner(item);
      let raw = saved.raw,
        value = saved.value;
      if (value.pending === 'SUBMIT' || !value.saved?.approvalRequestId) {
        value = { ...value, pending: undefined, saved: { ...value.saved!, approvalRequestId: id } };
        raw = save(value, raw);
      }
      if (
        value.pending === 'COMMIT' &&
        item.proposal.state === 'CONSUMED' &&
        item.proposal.operationId
      ) {
        archiveDirectoryMaker(item.proposal.operationId, raw);
        setRevision((v) => v + 1);
        setStatus(
          'The original directory operation is recorded by its owner; its original remains in history.',
        );
        return;
      }
      setStatus(
        value.pending === 'COMMIT'
          ? 'The original commit remains unresolved. Check again before another action.'
          : 'The exact approval was read from its owner. Approval and commit are separate.',
      );
    } catch {
      if (active.current)
        setStatus('The original approval could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function prepare() {
    if (saved.state !== 'empty' || running.current || !lease.isHeld()) return;
    let input: Input;
    try {
      const connectorId = connector.trim() || (change === 'CREATE' ? uuidV7() : '');
      input = inputSchema.parse(
        change === 'MAP_DIRECTORY' || change === 'REFRESH_DIRECTORY'
          ? {
              mutation: change,
              groupId: group.trim(),
              connectorId,
              externalGroupId: externalGroup.trim(),
            }
          : change === 'PROVISION' || change === 'RECONCILE'
            ? {
                mode: change,
                connectorId,
                members: [
                  {
                    externalId: external.trim(),
                    principalId: principal.trim(),
                    displayName: memberName.trim(),
                  },
                ],
              }
            : change === 'CREATE' || change === 'CONFIGURE'
              ? {
                  mutation: change,
                  connectorId,
                  ...(change === 'CREATE' ? { profileId: profile } : {}),
                  displayName: name.trim(),
                  massChangeThreshold: Number(threshold),
                  externalGroupFreshnessSeconds: Number(freshness),
                }
              : { mutation: change, connectorId },
      );
      if (
        reason.trim().length < 10 ||
        reason.trim().length > 1024 ||
        !checkers.data?.some((x) => x.effect.principalId === checker) ||
        checker === actor.principalId ||
        (change === 'CREATE' && !profiles.data?.some((x) => x.profileId === profile))
      )
        throw Error('Fields invalid');
    } catch {
      setStatus('Review the required fields, registered profile, independent checker and reason.');
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const fresh = await checkers.refetch();
      if (
        fresh.isError ||
        !fresh.data?.some((x) => x.effect.principalId === checker) ||
        !lease.isHeld()
      )
        throw Error('Checker changed');
      let record: DirectoryMakerRecord = {
        actor,
        input,
        checkerPrincipalId: checker,
        reason: reason.trim(),
        pending: 'PREPARE',
      };
      let raw = save(record, null);
      dispatched = true;
      const result = savedDirectoryReview.parse(
        await post(
          {
            command: 'PREPARE',
            input,
            checkerPrincipalId: checker,
            reason: record.reason,
            expectedSessionId: actor.sessionId,
          },
          run.signal,
        ),
      );
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      await validateReview(result, input, checker, record.reason);
      record = {
        ...record,
        pending: undefined,
        saved: result,
        originalReviewToken: result.reviewToken,
      };
      raw = save(record, raw);
      setStatus('The candidate is prepared. Review the exact change before requesting approval.');
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original preparation may have continued. Its input remains saved; do not prepare it again until the owner outcome is reconciled.'
            : 'Preparation was not sent. Check the workspace and required fields.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function submit() {
    if (
      saved.state !== 'saved' ||
      !saved.value.saved ||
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
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const input = inputSchema.parse(saved.value.input);
      await validateReview(
        saved.value.saved,
        input,
        saved.value.checkerPrincipalId,
        saved.value.reason,
      );
      if (Date.parse(saved.value.saved.review.expiresAt) <= Date.now())
        throw Error('Review expired');
      if (!lease.isHeld()) throw Error('Coordination lost');
      let raw = save({ ...saved.value, pending: 'SUBMIT' }, saved.raw);
      dispatched = true;
      const result = z
        .object({
          reviewToken: savedDirectoryReview.shape.reviewToken,
          review: savedDirectoryReview.shape.review,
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
      const id = result.approval.approvalRequestId.slice(-36);
      if (
        !z.uuid().safeParse(id).success ||
        result.approval.approvalRequestId !== `urn:openpc:resource:${id}` ||
        result.approval.candidateDigest !== saved.value.saved.review.candidateDigest ||
        result.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        result.approval.checkerSubjectRef !==
          `urn:openpc:resource:${saved.value.checkerPrincipalId}`
      )
        throw Error('Approval changed');
      const next: Review = {
        reviewToken: result.reviewToken,
        review: result.review,
        approvalRequestId: id,
      };
      await validateReview(next, input, saved.value.checkerPrincipalId, saved.value.reason);
      if (canonicalJson(next.review) !== canonicalJson(saved.value.saved.review))
        throw Error('Original review changed');
      raw = save({ ...saved.value, saved: next, pending: 'SUBMIT' }, raw);
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!lease.isHeld()) throw Error('Coordination lost');
      save({ ...saved.value, saved: next, pending: undefined }, raw);
      setStatus('Approval requested. The independent checker must decide before commit.');
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original approval request may have continued. Check its owner record before another submission.'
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
      !saved.value.saved?.approvalRequestId ||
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
        input = inputSchema.parse(saved.value.input);
      await validateReview(review, input, saved.value.checkerPrincipalId, saved.value.reason);
      let current = await findOriginal(saved.value, run.signal);
      if (
        !current ||
        current.approvalRequestId.slice(-36) !== review.approvalRequestId ||
        current.state !== 'APPROVED' ||
        current.proposal.state !== 'APPROVED' ||
        Date.parse(review.review.expiresAt) <= Date.now()
      )
        throw Error('Approval unavailable');
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.approvalRequestId,
        candidateDigest: review.review.candidateDigest,
        step: review.review.stepUp,
        signal: run.signal,
        isCurrent: () => {
          const original = readDirectoryMaker(actor);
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
      const fresh = await findOriginal(saved.value, run.signal);
      if (
        !fresh ||
        fresh.approvalRequestId !== current.approvalRequestId ||
        fresh.revision !== current.revision ||
        fresh.state !== 'APPROVED' ||
        fresh.proposal.state !== 'APPROVED' ||
        !lease.isHeld()
      )
        throw Error('Approval changed');
      save({ ...saved.value, pending: 'COMMIT' }, saved.raw);
      dispatched = true;
      await post(
        {
          command: 'COMMIT',
          reviewToken: review.reviewToken,
          approvalRequestId: review.approvalRequestId,
        },
        run.signal,
      );
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus('Commit sent. Check the original owner operation to confirm its outcome.');
      }
    } catch {
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The original commit may have continued. Check the same owner record before another action.'
            : 'The approval or identity verification could not be confirmed. No commit was sent.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const review = saved.state === 'saved' ? saved.value.saved?.review : undefined;
  const defining = change === 'CREATE' || change === 'CONFIGURE',
    member = change === 'PROVISION' || change === 'RECONCILE',
    groupChange = change === 'MAP_DIRECTORY' || change === 'REFRESH_DIRECTORY';
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/directory">Directory</BackLink>
      <h1>Change directory configuration</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Prepare the owner candidate, obtain independent approval, then commit the exact reviewed
        change.
      </Text>
      {lease.state !== 'held' ? (
        <Box className="state mt-6">
          <h2>Directory workflow unavailable</h2>
          <p>Close another directory workflow tab or use a browser that supports coordination.</p>
        </Box>
      ) : saved.state === 'conflict' ? (
        <Box className="state mt-6">
          <h2>Saved directory work needs attention</h2>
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
            void prepare();
          }}
        >
          <div className="grid gap-x-4 md:grid-cols-2">
            <div className="my-4">
              <FloatingChakraSelect
                label="Change"
                placeholder="Choose a change"
                value={change}
                options={changes}
                onChange={(v) => {
                  if (changes.some((x) => x.value === v)) setChange(v as Change);
                }}
              />
            </div>
            <FloatingInput
              label="Connector ID"
              required={change !== 'CREATE'}
              value={connector}
              onChange={(e) => setConnector(e.target.value)}
              placeholder={change === 'CREATE' ? 'Generated if left blank' : undefined}
            />
            {change === 'CREATE' && (
              <div className="my-4">
                <FloatingChakraSelect
                  label="Registered directory profile"
                  required
                  placeholder="Choose a profile"
                  value={profile}
                  options={(profiles.data ?? []).map((x) => ({
                    value: x.profileId,
                    label: x.label,
                  }))}
                  onChange={setProfile}
                />
              </div>
            )}
            {defining && (
              <>
                <FloatingInput
                  label="Connector name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
                <FloatingInput
                  label="Mass-change threshold (%)"
                  required
                  inputMode="numeric"
                  value={threshold}
                  onChange={(e) => setThreshold(e.target.value)}
                />
                <FloatingInput
                  label="Maximum external group age (seconds)"
                  required
                  inputMode="numeric"
                  value={freshness}
                  onChange={(e) => setFreshness(e.target.value)}
                />
              </>
            )}
            {member && (
              <>
                <FloatingInput
                  label="External member ID"
                  required
                  value={external}
                  onChange={(e) => setExternal(e.target.value)}
                />
                <FloatingInput
                  label="Local member principal ID"
                  required
                  value={principal}
                  onChange={(e) => setPrincipal(e.target.value)}
                />
                <FloatingInput
                  label="Local member display name"
                  required
                  value={memberName}
                  onChange={(e) => setMemberName(e.target.value)}
                />
              </>
            )}
            {groupChange && (
              <>
                <Text className="mb-3 text-sm leading-6 text-[var(--ui-muted)] md:col-span-2">
                  If synchronization removes members, the owner cannot complete it while affected
                  group-linked assignments are active or suspended.
                </Text>
                <FloatingInput
                  label="Local group ID"
                  required
                  value={group}
                  onChange={(e) => setGroup(e.target.value)}
                />
                <FloatingInput
                  label="External group ID"
                  required
                  value={externalGroup}
                  onChange={(e) => setExternalGroup(e.target.value)}
                />
              </>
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
                label="Reason"
                required
                rows={3}
                maxLength={1024}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
          </div>
          {(profiles.isError || checkers.isError) && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Profiles or eligible checkers could not be loaded.
            </Text>
          )}
          <Flex className="mt-5 justify-end">
            <Button
              type="submit"
              className="primary cursor-pointer"
              disabled={busy || !checkers.data || (change === 'CREATE' && !profiles.data)}
            >
              Review directory change
            </Button>
          </Flex>
        </form>
      )}
      {saved.state === 'saved' && (
        <Box className="mt-6">
          <h2>Saved original</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {saved.value.pending === 'PREPARE'
              ? 'The original preparation outcome is unresolved. Its input is preserved; do not submit a replacement.'
              : saved.value.pending
                ? 'The original outcome must be checked before another action.'
                : 'The exact reviewed original is retained in this workspace.'}
          </Text>
          {saved.value.saved && (
            <Flex className="mt-4 justify-end">
              <Button
                className="secondary cursor-pointer"
                disabled={busy}
                onClick={() => void readOriginal()}
              >
                Check original
              </Button>
            </Flex>
          )}
        </Box>
      )}
      {review && (
        <Box className="mt-6">
          <h2>Directory change review</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Resource" help="The exact directory resource.">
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
            <DetailRow label="Reason" help="The recorded reason for the change.">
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
              !saved.value.saved?.approvalRequestId && (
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
                  Verify and commit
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
