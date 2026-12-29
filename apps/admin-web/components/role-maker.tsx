'use client';
import { BackLink } from './back-link';
import { Box, Button, Checkbox, Fieldset, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { participantPermissionChoices } from '../lib/workbench-shared/lib/participant-administration-permissions';
import { participantRoleActionIntents } from '../../../packages/security-kernel/src/participant-administration-permissions';
import { runtimeInvocationCapabilities } from '../../../packages/security-kernel/src/runtime-invocation-capabilities';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { loadRole, roleRecord } from '../lib/roles';
import {
  readRoleReview,
  archiveRoleReview,
  roleCommand,
  roleMakerPending,
  roleMakerPendingKey,
  roleReview,
  proposedRole,
  saveRoleReview,
  type RoleMakerPending,
  type RoleReview,
} from '../lib/role-maker';
import { useRoleApprovalLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailsSkeleton } from './details-skeleton';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { BoundedReferences } from './bounded-references';
import { actorKey, useSession } from './session';

const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  state: z.string(),
  proposal: z.object({
    candidateDigest: z.string(),
    state: z.string(),
    resourceId: z.uuid(),
    mutation: z.enum(['CREATE', 'ARCHIVE']),
    expectedRevision: z.string(),
    expiresAt: z.string().datetime(),
    proposedRole,
    consumption: z.object({ operationId: z.uuid(), effect: roleRecord }).nullable(),
  }),
});
type Effect = z.infer<typeof roleRecord>;
const equalStrings = (a: readonly string[] | undefined, b: readonly string[] | undefined) =>
  a === undefined || b === undefined
    ? a === b
    : JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
function sameRole(effect: Effect, original: RoleReview, actor: SimulationActor) {
  const expected = original.review.proposedRole;
  return (
    effect.id === expected.id &&
    effect.participantId === actor.participantId &&
    effect.roleId === expected.roleId &&
    effect.displayName === expected.displayName &&
    effect.state === expected.state &&
    equalStrings(effect.actionIntentIds, expected.actionIntentIds) &&
    equalStrings(effect.permissionOperationIds, expected.permissionOperationIds) &&
    effect.roleClass === expected.roleClass &&
    equalStrings(effect.runtimeCapabilityIds, expected.runtimeCapabilityIds)
  );
}
export function RoleMaker() {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data),
    params = useSearchParams(),
    archive = params.get('archive');
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Role workflow']} status="Loading workspace…" />;
  if (session.isError)
    return (
      <Box className="state">
        <h2>Workspace unavailable</h2>
        <p>The authenticated context could not be read.</p>
        <Button onClick={() => void session.refetch()}>Try again</Button>
      </Box>
    );
  if (!parsed.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace before preparing a role.</p>
      </Box>
    );
  if (archive && !z.uuid().safeParse(archive).success)
    return (
      <Box className="state">
        <h2>Role unavailable</h2>
        <p>Open a valid role before preparing an archive.</p>
      </Box>
    );
  return (
    <RoleMakerScoped
      key={actorKey(session.data).join(':') + archive}
      actor={parsed.data}
      archive={archive ?? undefined}
    />
  );
}
function RoleMakerScoped({ actor, archive }: { actor: SimulationActor; archive?: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useRoleApprovalLease(),
    scope = [
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ];
  const [name, setName] = useState(''),
    [kind, setKind] = useState('ADMIN'),
    [reason, setReason] = useState(''),
    [permissions, setPermissions] = useState<string[]>([]),
    [capabilities, setCapabilities] = useState<string[]>([]);
  const [review, setReview] = useState<RoleReview>(),
    [pending, setPending] = useState<RoleMakerPending>(),
    [conflict, setConflict] = useState(false),
    [loaded, setLoaded] = useState(false),
    [completed, setCompleted] = useState(false),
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
  const originalRole = useQuery({
    queryKey: ['role-archive-source', ...scope, archive],
    enabled: !!archive,
    queryFn: ({ signal }) => loadRole(actor, archive!, signal),
    retry: false,
  });
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const saved = readRoleReview(actor),
        raw = localStorage.getItem(roleMakerPendingKey(actor));
      if (saved.state === 'conflict') {
        setConflict(true);
        setLoaded(true);
        return;
      }
      const original = raw !== null ? roleMakerPending.parse(JSON.parse(raw)) : undefined;
      if (
        original &&
        (saved.state !== 'saved' ||
          original.candidateDigest !== saved.value.review.candidateDigest ||
          original.roleId !== saved.value.review.proposedRole.id)
      )
        throw Error('Saved original mismatch');
      setReview(saved.state === 'saved' ? saved.value : undefined);
      setPending(original);
      setConflict(false);
      setLoaded(true);
    } catch {
      setConflict(true);
      setLoaded(true);
    }
  }, [
    lease.state,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  function lockOriginal(phase: 'SUBMIT' | 'COMMIT', selected: RoleReview) {
    const key = roleMakerPendingKey(actor);
    if (localStorage.getItem(key) !== null) throw Error('A role request is already pending.');
    const value: RoleMakerPending = {
      phase,
      candidateDigest: selected.review.candidateDigest,
      roleId: selected.review.proposedRole.id,
      ...(selected.approvalRequestId ? { approvalRequestId: selected.approvalRequestId } : {}),
    };
    localStorage.setItem(key, JSON.stringify(value));
    if (localStorage.getItem(key) !== JSON.stringify(value))
      throw Error('The original could not be retained.');
    setPending(value);
    return value;
  }
  function clearOriginal(original: RoleMakerPending) {
    const key = roleMakerPendingKey(actor);
    if (localStorage.getItem(key) !== JSON.stringify(original))
      throw Error('The saved original changed.');
    localStorage.removeItem(key);
    setPending(undefined);
  }
  async function current() {
    if (!active.current || !lease.isHeld()) throw Error('The workspace changed.');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!active.current || !lease.isHeld()) throw Error('The workspace changed.');
  }
  async function readApproval(id: string) {
    const response = await fetch(
      `/api/v1/ui/role-workbench?${new URLSearchParams({ detailApprovalId: id })}`,
      { cache: 'no-store' },
    );
    const value = z
      .object({ actor: simulationActor, approval })
      .parse(response.ok ? await response.json() : undefined);
    if (!sameSimulationActor(value.actor, actor)) throw Error('Approval context changed.');
    return value.approval;
  }
  function matchesApproval(detail: z.infer<typeof approval>, selected: RoleReview) {
    const p = detail.proposal,
      r = selected.review;
    return (
      detail.candidateDigest === r.candidateDigest &&
      p.candidateDigest === r.candidateDigest &&
      p.resourceId === r.proposedRole.id &&
      p.mutation === r.mutation &&
      p.expectedRevision === r.expectedRevision &&
      JSON.stringify(p.proposedRole) === JSON.stringify(r.proposedRole) &&
      detail.makerSubjectRef === `urn:openpc:resource:${actor.principalId}`
    );
  }
  async function verifyConsumed(selected: RoleReview, detail: z.infer<typeof approval>) {
    if (
      detail.state !== 'APPROVED' ||
      !detail.checkerSubjectRef ||
      detail.checkerSubjectRef === detail.makerSubjectRef ||
      !matchesApproval(detail, selected) ||
      detail.proposal.state !== 'CONSUMED' ||
      !detail.proposal.consumption
    )
      throw Error('Consumed original unavailable.');
    const effect = await loadRole(
      actor,
      selected.review.proposedRole.id,
      AbortSignal.timeout(15000),
    );
    if (
      detail.proposal.consumption.effect.id !== selected.review.proposedRole.id ||
      detail.proposal.consumption.effect.participantId !== actor.participantId ||
      !sameRole(detail.proposal.consumption.effect, selected, actor) ||
      BigInt(detail.proposal.consumption.effect.revision) !==
        BigInt(selected.review.expectedRevision) + 1n ||
      (selected.review.mutation === 'CREATE' &&
        detail.proposal.consumption.effect.origin !== 'GOVERNED') ||
      effect.origin !== detail.proposal.consumption.effect.origin ||
      BigInt(effect.revision) < BigInt(detail.proposal.consumption.effect.revision) ||
      !sameRole(effect, selected, actor)
    )
      throw Error('The recorded role does not match the original review.');
    await current();
  }
  async function reconcile(selected: RoleReview, original: RoleMakerPending) {
    await current();
    let approvalId = original.approvalRequestId;
    if (original.phase === 'SUBMIT' && !approvalId) {
      let cursor: string | undefined;
      const matches: string[] = [];
      let exhausted = false;
      for (let i = 0; i < 20; i++) {
        const params = new URLSearchParams({
          read: 'approvals',
          limit: '25',
          ...(cursor ? { cursor } : {}),
        });
        const response = await fetch(`/api/v1/ui/role-workbench?${params}`, {
          cache: 'no-store',
        });
        const page = z
          .object({
            actor: simulationActor,
            approvals: z.array(
              z.object({
                approvalRequestId: z.string(),
                candidateDigest: z.string(),
                makerSubjectRef: z.string(),
              }),
            ),
            nextCursor: z.string().nullable(),
          })
          .parse(response.ok ? await response.json() : undefined);
        if (!sameSimulationActor(page.actor, actor)) throw Error('Approval context changed.');
        matches.push(
          ...page.approvals
            .filter(
              (x) =>
                x.candidateDigest === original.candidateDigest &&
                x.makerSubjectRef === `urn:openpc:resource:${actor.principalId}`,
            )
            .map((x) => x.approvalRequestId),
        );
        if (matches.length > 1) throw Error('More than one matching approval needs review.');
        if (!page.nextCursor) {
          exhausted = true;
          break;
        }
        cursor = page.nextCursor;
      }
      if (!exhausted) throw Error('Approval pagination is incomplete.');
      if (matches.length !== 1) {
        setStatus(
          'The original submission is not yet confirmed. It remains saved; no replacement was sent.',
        );
        return;
      }
      approvalId = matches[0]!.slice(-36);
    }
    if (!approvalId) throw Error('Original approval reference unavailable.');
    const detail = await readApproval(approvalId);
    if (
      detail.approvalRequestId !== `urn:openpc:resource:${approvalId}` ||
      detail.candidateDigest !== original.candidateDigest ||
      !matchesApproval(detail, selected)
    )
      throw Error('Original approval does not match the review.');
    if (original.phase === 'SUBMIT') {
      const next = { ...selected, approvalRequestId: approvalId };
      await current();
      if (!saveRoleReview(actor, next, selected)) throw Error('The saved review changed.');
      clearOriginal(original);
      setReview(next);
      setStatus('The original review was submitted. An independent checker must decide it.');
      return;
    }
    if (
      detail.state !== 'APPROVED' ||
      !detail.checkerSubjectRef ||
      detail.checkerSubjectRef === detail.makerSubjectRef
    )
      throw Error('Independent approval cannot be confirmed.');
    if (detail.proposal.state !== 'CONSUMED' || !detail.proposal.consumption) {
      setStatus(
        'The original commit is not yet confirmed. It remains saved; no replacement was sent.',
      );
      return;
    }
    await verifyConsumed(selected, detail);
    clearOriginal(original);
    setCompleted(true);
    if (archive) void originalRole.refetch();
    setStatus('The role change was committed and the owner record was confirmed.');
  }
  async function runCheck() {
    if (!review || !pending || running.current) return;
    running.current = true;
    setBusy(true);
    try {
      await reconcile(review, pending);
    } catch {
      setStatus('The original role request could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function preview() {
    if (running.current || review || pending || conflict || !lease.isHeld()) return;
    const trimmed = reason.trim(),
      display = name.trim(),
      actions = participantRoleActionIntents(permissions);
    if (
      trimmed.length < 10 ||
      trimmed.length > 1024 ||
      (!archive && (!display || display.length > 160)) ||
      (!archive && kind === 'ADMIN' && !actions)
    ) {
      setStatus('Enter the required role details and a reason of at least 10 characters.');
      return;
    }
    const selected = originalRole.data;
    if (archive && (!selected || selected.state !== 'ACTIVE')) {
      setStatus('The active role could not be confirmed.');
      return;
    }
    const body = archive
      ? { command: 'PREVIEW_ARCHIVE', roleId: archive, reason: trimmed }
      : kind === 'RUNTIME'
        ? {
            command: 'PREVIEW_CREATE_RUNTIME',
            displayName: display,
            runtimeCapabilityIds: capabilities,
            reason: trimmed,
          }
        : {
            command: 'PREVIEW_CREATE',
            displayName: display,
            actionIntentIds: actions,
            permissionOperationIds: permissions,
            reason: trimmed,
          };
    running.current = true;
    setBusy(true);
    setStatus('Preparing the exact review…');
    try {
      await current();
      const result = roleReview.parse(await roleCommand(body));
      await current();
      const p = result.review.proposedRole;
      if (
        result.review.reason !== trimmed ||
        result.review.mutation !== (archive ? 'ARCHIVE' : 'CREATE') ||
        p.roleId !== `urn:openpc:role:${p.id}` ||
        p.participantId !== actor.participantId ||
        (archive
          ? !selected ||
            p.id !== selected.id ||
            p.displayName !== selected.displayName ||
            result.review.expectedRevision !== selected.revision ||
            p.state !== 'ARCHIVED' ||
            !equalStrings(p.actionIntentIds, selected.actionIntentIds) ||
            !equalStrings(p.permissionOperationIds, selected.permissionOperationIds) ||
            p.roleClass !== selected.roleClass ||
            !equalStrings(p.runtimeCapabilityIds, selected.runtimeCapabilityIds)
          : p.displayName !== display ||
            p.state !== 'ACTIVE' ||
            !equalStrings(p.actionIntentIds, kind === 'RUNTIME' ? [] : actions) ||
            !equalStrings(p.permissionOperationIds, kind === 'RUNTIME' ? [] : permissions) ||
            (kind === 'RUNTIME'
              ? p.roleClass !== 'RUNTIME' || !equalStrings(p.runtimeCapabilityIds, capabilities)
              : p.roleClass !== undefined))
      )
        throw Error('Review does not match inputs.');
      if (!saveRoleReview(actor, result)) throw Error('Saved role review unavailable.');
      setReview(result);
      setStatus('Review the exact role change before requesting approval.');
    } catch {
      setStatus('The role review could not be confirmed. Saved work has not been replaced.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function submit() {
    if (!review || pending || running.current) return;
    running.current = true;
    setBusy(true);
    let original: RoleMakerPending | undefined;
    try {
      await current();
      original = lockOriginal('SUBMIT', review);
      const result = await roleCommand({
        command: 'SUBMIT',
        reviewToken: review.reviewToken,
      });
      const next = roleReview.parse(result),
        a = z
          .object({
            approvalRequestId: z.string(),
            candidateDigest: z.string(),
            makerSubjectRef: z.string(),
          })
          .parse(result.approval);
      if (
        JSON.stringify(next.review) !== JSON.stringify(review.review) ||
        a.candidateDigest !== review.review.candidateDigest ||
        a.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        a.approvalRequestId !== `urn:openpc:resource:${a.approvalRequestId.slice(-36)}`
      )
        throw Error('Submission mismatch');
      const saved = {
        ...review,
        approvalRequestId: z.uuid().parse(a.approvalRequestId.slice(-36)),
      };
      const key = roleMakerPendingKey(actor);
      if (localStorage.getItem(key) !== JSON.stringify(original))
        throw Error('The saved original changed.');
      const retained = roleMakerPending.parse({
        ...original,
        approvalRequestId: saved.approvalRequestId,
      });
      localStorage.setItem(key, JSON.stringify(retained));
      if (localStorage.getItem(key) !== JSON.stringify(retained))
        throw Error('The original could not be retained.');
      original = retained;
      setPending(retained);
      await current();
      if (!saveRoleReview(actor, saved, review)) throw Error('Saved review changed');
      clearOriginal(original);
      setReview(saved);
      setStatus('The review was submitted. An independent checker must decide it.');
    } catch {
      setStatus(
        original
          ? 'The original submission may still be running. Check its owner record before another request.'
          : 'The submission could not be prepared. No request was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function commit() {
    if (!review?.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()) return;
    if (!review?.approvalRequestId || pending || running.current) return;
    running.current = true;
    setBusy(true);
    let original: RoleMakerPending | undefined;
    try {
      await current();
      let checked = await readApproval(review.approvalRequestId);
      if (checked.proposal.state === 'CONSUMED') {
        await verifyConsumed(review, checked);
        setCompleted(true);
        setStatus('The role change was already committed and the owner record was confirmed.');
        return;
      }
      if (
        checked.state !== 'APPROVED' ||
        checked.proposal.state !== 'APPROVED' ||
        checked.proposal.consumption !== null ||
        !matchesApproval(checked, review) ||
        !checked.checkerSubjectRef ||
        checked.checkerSubjectRef === checked.makerSubjectRef ||
        Date.parse(checked.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval is not ready');
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.approvalRequestId,
        candidateDigest: review.review.candidateDigest,
        step: review.review.stepUp,
        isCurrent: () => {
          const savedReview = readRoleReview(actor);
          return (
            active.current &&
            lease.isHeld() &&
            savedReview.state === 'saved' &&
            JSON.stringify(savedReview.value) === JSON.stringify(roleReview.parse(review))
          );
        },
        verifyCurrent: current,
      });
      await current();
      if (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now())
        throw Error('Review expired');
      checked = await readApproval(review.approvalRequestId);
      if (
        checked.state !== 'APPROVED' ||
        checked.proposal.state !== 'APPROVED' ||
        checked.proposal.consumption !== null ||
        !matchesApproval(checked, review) ||
        !checked.checkerSubjectRef ||
        checked.checkerSubjectRef === checked.makerSubjectRef ||
        Date.parse(checked.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval changed');
      original = lockOriginal('COMMIT', review);
      await roleCommand({
        command: 'COMMIT',
        reviewToken: review.reviewToken,
        approvalRequestId: review.approvalRequestId,
      });
      await reconcile(review, original);
    } catch {
      setStatus(
        original
          ? 'The original commit may still be running. Check its owner record before another request.'
          : 'The approved review or authenticator could not be confirmed. No commit was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  if (
    lease.state === 'checking' ||
    (lease.state === 'held' && (!loaded || (archive && originalRole.isLoading)))
  )
    return (
      <DetailsSkeleton
        labels={['Workspace', 'Role', 'Saved review']}
        status="Checking role workflow…"
      />
    );
  if (lease.state !== 'held')
    return (
      <Box className="state">
        <h2>Role workflow unavailable in this tab</h2>
        <p>
          Close another new-UI role review tab or check browser coordination. Older Workbench tabs
          do not share this lock.
        </p>
        <Button onClick={lease.retry}>Check again</Button>
      </Box>
    );
  if (conflict)
    return (
      <Box className="state">
        <h2>Saved role work needs attention</h2>
        <p>The saved review belongs to another context or cannot be read. It remains unchanged.</p>
      </Box>
    );
  if (
    review &&
    (archive
      ? review.review.mutation !== 'ARCHIVE' || review.review.proposedRole.id !== archive
      : review.review.mutation !== 'CREATE')
  ) {
    const href =
      review.review.mutation === 'ARCHIVE'
        ? `/roles/manage?archive=${review.review.proposedRole.id}`
        : '/roles/manage';
    return (
      <Box className="state">
        <h2>Another role review is saved</h2>
        <p>
          Continue the original review before preparing a different role change. Its saved request
          has not been changed.
        </p>
        <Link className="secondary" href={href}>
          Open saved role review
        </Link>
      </Box>
    );
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={archive ? `/roles/${archive}` : '/roles'}>
        {archive ? 'Role' : 'Roles'}
      </BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>{archive ? 'Archive role' : 'Create role'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Prepare a role change, request independent approval, then commit and confirm the owner
            record.
          </Text>
        </Box>
        {review && (
          <Flex className="flex-wrap justify-end gap-2">
            {completed ? (
              <Button
                className="secondary"
                disabled={busy}
                onClick={() => {
                  if (!review || !lease.isHeld() || !archiveRoleReview(actor, review)) {
                    setStatus('The saved review could not be preserved. It remains unchanged.');
                    return;
                  }
                  setReview(undefined);
                  setCompleted(false);
                  setStatus(
                    'The completed review was preserved. You can prepare another role change.',
                  );
                }}
              >
                Finish review
              </Button>
            ) : pending ? (
              <Button className="secondary" disabled={busy} onClick={() => void runCheck()}>
                Check original request
              </Button>
            ) : review.approvalRequestId ? (
              <Button
                className="primary"
                disabled={
                  busy ||
                  verificationBlocked ||
                  !review.review.reviewExpiresAt ||
                  review.review.reviewExpiresAt <= Date.now()
                }
                onClick={() => void commit()}
              >
                Commit approved role change
              </Button>
            ) : (
              <Button className="primary" disabled={busy} onClick={() => void submit()}>
                Request approval
              </Button>
            )}
          </Flex>
        )}
      </Flex>
      <Text className="my-5 text-sm text-[var(--ui-muted)]">
        Keep the original request until its outcome is confirmed.
      </Text>
      {!review ? (
        <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2 className="text-base font-semibold">Role details</h2>
          {archive ? (
            <Text className="mt-4 text-sm">
              {originalRole.data?.displayName ?? 'Role details unavailable'}
            </Text>
          ) : (
            <>
              <div className="grid gap-x-4 md:grid-cols-2">
                <FloatingInput
                  label="Role name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  maxLength={160}
                />
                <Box className="my-4 min-w-0">
                  <FloatingChakraSelect
                    label="Role type"
                    required
                    placeholder="Choose a type"
                    value={kind}
                    options={[
                      { value: 'ADMIN', label: 'Administration' },
                      { value: 'RUNTIME', label: 'Runtime access' },
                    ]}
                    onChange={setKind}
                  />
                </Box>
              </div>
              <Fieldset.Root className="mt-2">
                <Fieldset.Legend className="mb-3 text-sm font-semibold">
                  {kind === 'ADMIN'
                    ? 'Administrative permissions'
                    : 'Allowed invocation capabilities'}
                </Fieldset.Legend>
                <Fieldset.Content className="grid gap-3 md:grid-cols-2">
                  {(kind === 'ADMIN'
                    ? participantPermissionChoices
                    : runtimeInvocationCapabilities.map(
                        (x) => [x, x.toLowerCase().replaceAll('_', ' ')] as const,
                      )
                  ).map(([id, label]) => {
                    const selected = kind === 'ADMIN' ? permissions : capabilities,
                      set = kind === 'ADMIN' ? setPermissions : setCapabilities;
                    return (
                      <Checkbox.Root
                        key={id}
                        colorPalette="blue"
                        checked={selected.includes(id)}
                        onCheckedChange={({ checked }) =>
                          set((v) => (checked === true ? [...v, id] : v.filter((x) => x !== id)))
                        }
                      >
                        <Checkbox.HiddenInput />
                        <Checkbox.Control className="border-[var(--ui-border)]">
                          <Checkbox.Indicator />
                        </Checkbox.Control>
                        <Checkbox.Label className="ml-2 cursor-pointer text-sm">
                          {label}
                        </Checkbox.Label>
                      </Checkbox.Root>
                    );
                  })}
                </Fieldset.Content>
                <Text className="mt-3 text-sm text-[var(--ui-muted)]">
                  {kind === 'ADMIN'
                    ? 'Select at least one administrative permission.'
                    : 'Leave capabilities empty for visibility-only access. An assignment and applicable policies are still required.'}
                </Text>
              </Fieldset.Root>
            </>
          )}
          <FloatingTextarea
            label="Reason"
            required
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={1024}
          />
          <Flex className="mt-5 justify-end">
            <Button
              className="primary"
              disabled={busy || (!!archive && originalRole.data?.state !== 'ACTIVE')}
              onClick={() => void preview()}
            >
              Review {archive ? 'archive' : 'role creation'}
            </Button>
          </Flex>
        </Box>
      ) : (
        <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2>Review role change</h2>
          <dl className="mt-4 max-w-[900px]">
            <DetailRow label="Change" help="The proposed role operation.">
              {review.review.mutation === 'CREATE' ? 'Create role' : 'Archive role'}
            </DetailRow>
            <DetailRow label="Role" help="The exact role in the review.">
              {review.review.proposedRole.displayName}
            </DetailRow>
            <DetailRow label="Role type" help="The reviewed role class.">
              {review.review.proposedRole.roleClass === 'RUNTIME'
                ? 'Runtime access'
                : 'Administration'}
            </DetailRow>
            {review.review.proposedRole.roleClass === 'RUNTIME' ? (
              <DetailRow
                label="Invocation capabilities"
                help="The exact capabilities included in the reviewed runtime role."
              >
                {review.review.proposedRole.runtimeCapabilityIds?.length ? (
                  <BoundedReferences
                    values={review.review.proposedRole.runtimeCapabilityIds}
                    label="runtime capabilities"
                  />
                ) : (
                  'None · visibility only'
                )}
              </DetailRow>
            ) : (
              <DetailRow
                label="Administrative permissions"
                help="The exact management permissions included in the reviewed role."
              >
                {review.review.proposedRole.permissionOperationIds?.length ? (
                  <ul className="m-0 list-none p-0">
                    {review.review.proposedRole.permissionOperationIds.map((id) => (
                      <li key={id} className="py-1">
                        {participantPermissionChoices.find(([value]) => value === id)?.[1] ?? id}
                      </li>
                    ))}
                  </ul>
                ) : (
                  'None recorded'
                )}
              </DetailRow>
            )}
            <DetailRow label="Reason" help="The reason recorded in the review.">
              {review.review.reason}
            </DetailRow>
            <DetailRow
              label="Candidate digest"
              help="The digest bound to the independent approval."
            >
              <CopyValue value={review.review.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow label="Approval" help="The independently reviewed request.">
              {review.approvalRequestId ? (
                <Link href={`/roles/reviews/${review.approvalRequestId}`}>View approval</Link>
              ) : pending?.phase === 'SUBMIT' ? (
                'Awaiting owner confirmation'
              ) : (
                'Not yet submitted'
              )}
            </DetailRow>
          </dl>
          <details className="mt-5 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4 max-w-[900px]">
              <DetailRow label="Role ID" help="The exact role identifier in the review.">
                <CopyValue value={review.review.proposedRole.roleId} label="role ID" />
              </DetailRow>
              <DetailRow label="Expected revision" help="The role revision bound to this review.">
                {review.review.expectedRevision}
              </DetailRow>
              <DetailRow
                label="Action intents"
                help="The exact technical actions bound to this role."
              >
                {review.review.proposedRole.actionIntentIds.length ? (
                  <BoundedReferences
                    values={review.review.proposedRole.actionIntentIds}
                    label="action intents"
                  />
                ) : (
                  'None recorded'
                )}
              </DetailRow>
            </dl>
          </details>
          {review.approvalRequestId &&
          !completed &&
          !pending &&
          (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()) ? (
            <Text role="status" className="mt-4 rounded-md bg-[var(--ui-subtle)] p-4 text-sm">
              This review has expired or has no verified expiry. The original remains saved.
            </Text>
          ) : null}
        </Box>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {status ? (
        <Text role="status" className="mt-4 rounded-md bg-[var(--ui-subtle)] p-4 text-sm">
          {status}
        </Text>
      ) : null}
    </Box>
  );
}
