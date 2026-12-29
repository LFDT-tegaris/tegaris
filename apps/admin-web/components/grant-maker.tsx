'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  grantReadback,
  grantRecord,
  grantProposal,
  savedGrantReview,
  type GrantReview,
} from '../lib/workbench-shared/components/grant-workflow-contract';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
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
import {
  archiveGrantReview,
  grantCommand,
  readGrantReview,
  saveGrantReview,
  validGrantReview,
} from '../lib/grant-maker';
import {
  grantOriginalSelector,
  originalCustodyKey,
  originalQuery,
  readOriginalCustody,
  retainGrantOriginal,
  type GrantOriginalSelector,
} from '../lib/grant-original-custody';
import { loadRoles } from '../lib/roles';
import { useGrantWorkflowLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { platformHandoffAssignmentKey } from '../lib/platform-bootstrap-custody';
import { actorKey, useSession } from './session';
import { BoundedReferences } from './bounded-references';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { SearchCombobox } from './search-combobox';
import { ScopedAssignmentFields, type ScopedGrant } from './scoped-assignment-fields';
import { FloatingTextarea } from './floating-field';

const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  state: z.string(),
  proposal: grantProposal,
});
const principalRecord = z.object({
  principalId: z.uuidv7(),
  participantId: z.uuid(),
  displayLabel: z.string(),
  state: z.string(),
  kind: z.string(),
});
const principalPage = z.object({
  actor: simulationActor,
  items: z.array(z.object({ effect: principalRecord })).max(10),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
});
const originalObservation = z.object({
  actor: simulationActor,
  original: z.object({
    selector: grantOriginalSelector,
    outcome: z.enum(['CONSUMED', 'APPROVED', 'UNRESOLVED']),
    candidateState: z.string(),
    approvalState: z.string().optional(),
    currentGrant: grantReadback.optional(),
    restoredReview: savedGrantReview.optional(),
  }),
});
function comparableGrant(value: z.infer<typeof grantRecord>) {
  const { delegationEpoch: _epoch, ...rest } = value;
  return canonicalJson(rest);
}
export function GrantMaker() {
  const session = useSession(),
    params = useSearchParams(),
    parsed = simulationActor.safeParse(session.data),
    principal = params.get('principal'),
    narrowing = params.get('mode') === 'narrow-scope',
    revoke = params.get('revoke'),
    kind = params.get('kind') ?? 'assignment',
    delegating = params.get('mode') === 'delegate' || (kind === 'delegation' && !revoke),
    scoped = params.get('mode') === 'scoped' || delegating;
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Assignment workflow']} status="Loading workspace…" />
    );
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
        <p>Select a Participant workspace before preparing an assignment.</p>
      </Box>
    );
  if (
    (principal && !z.uuidv7().safeParse(principal).success) ||
    (revoke && !z.uuid().safeParse(revoke).success) ||
    !['assignment', 'delegation'].includes(kind) ||
    (principal && revoke) ||
    (narrowing && (!revoke || kind !== 'assignment')) ||
    (delegating && (principal || revoke))
  )
    return (
      <Box className="state">
        <h2>Grant context unavailable</h2>
        <p>Open a valid principal or grant and try again.</p>
      </Box>
    );
  return (
    <GrantMakerScoped
      key={
        actorKey(session.data).join(':') +
        principal +
        revoke +
        kind +
        scoped +
        delegating +
        narrowing
      }
      actor={parsed.data}
      initialPrincipal={principal ?? undefined}
      narrowing={narrowing}
      revoke={revoke ?? undefined}
      kind={kind as 'assignment' | 'delegation'}
      scoped={scoped && !revoke}
      delegating={delegating}
    />
  );
}
function GrantMakerScoped({
  actor,
  initialPrincipal,
  narrowing,
  revoke,
  kind,
  scoped,
  delegating,
}: {
  actor: SimulationActor;
  initialPrincipal?: string;
  narrowing: boolean;
  revoke?: string;
  kind: 'assignment' | 'delegation';
  scoped: boolean;
  delegating: boolean;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useGrantWorkflowLease(),
    scope = [
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ];
  const [principal, setPrincipal] = useState(initialPrincipal ?? ''),
    [role, setRole] = useState(''),
    [principalInput, setPrincipalInput] = useState(''),
    [roleInput, setRoleInput] = useState(''),
    [principalSearch, setPrincipalSearch] = useState(''),
    [roleSearch, setRoleSearch] = useState(''),
    [reason, setReason] = useState('');
  const [removedBindings, setRemovedBindings] = useState<string[]>([]);
  const [review, setReview] = useState<GrantReview>(),
    [pending, setPending] = useState<GrantOriginalSelector>(),
    [loaded, setLoaded] = useState(false),
    [conflict, setConflict] = useState(false),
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
  useEffect(() => {
    const timer = setTimeout(() => {
      setPrincipalSearch(principalInput);
      setRoleSearch(roleInput);
    }, 250);
    return () => clearTimeout(timer);
  }, [principalInput, roleInput]);
  const principals = useQuery({
    queryKey: ['grant-maker-principals', ...scope, scoped, principalSearch],
    enabled: !revoke && (!scoped || (lease.state === 'held' && !review)),
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search: principalSearch,
        state: 'ACTIVE',
        kind: scoped ? 'ALL' : 'USER',
        view: 'summary',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const page = principalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.authorizedEmpty !== (page.items.length === 0) ||
        page.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            (!scoped && x.effect.kind !== 'USER'),
        )
      )
        throw Error('Principal context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  const chosenPrincipal = useQuery({
    queryKey: ['grant-maker-selected-principal', ...scope, scoped, initialPrincipal],
    enabled: !!initialPrincipal && !revoke && (!scoped || (lease.state === 'held' && !review)),
    staleTime: 60000,
    retry: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        read: 'resource',
        principalId: initialPrincipal!,
      });
      const response = await fetch(`/api/v1/ui/principal-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = z
        .object({
          actor: simulationActor,
          effect: z.object({ effect: principalRecord }),
        })
        .parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.effect.effect.principalId !== initialPrincipal ||
        value.effect.effect.participantId !== actor.participantId ||
        value.effect.effect.state !== 'ACTIVE' ||
        (!scoped && value.effect.effect.kind !== 'USER')
      )
        throw Error('Principal unavailable');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.effect.effect;
    },
  });
  const roles = useQuery({
    queryKey: ['grant-maker-roles', ...scope, roleSearch],
    enabled: !revoke && (!scoped || (!delegating && lease.state === 'held' && !review)),
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => loadRoles(actor, roleSearch, 'ACTIVE', null, signal),
  });
  const source = useQuery({
    queryKey: ['grant-revoke-source', ...scope, kind, revoke],
    enabled: !!revoke,
    retry: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        read: 'resource',
        kind,
        grantId: revoke!,
      });
      const response = await fetch(`/api/v1/ui/grant-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const data = z
        .object({ actor: simulationActor, effect: grantReadback })
        .parse(response.ok ? await response.json() : undefined);
      const grant = data.effect.effect;
      if (
        !sameSimulationActor(data.actor, actor) ||
        grant.id !== revoke ||
        grant.participantId !== actor.participantId ||
        grant.privacyDomainIds[0] !== actor.privacyDomainId ||
        (kind === 'assignment') !== 'principalId' in grant
      )
        throw Error('Grant context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return data.effect;
    },
  });
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const saved = readGrantReview(actor),
        original = readOriginalCustody(actor);
      if (
        localStorage.getItem(platformHandoffAssignmentKey) !== null ||
        saved.state === 'conflict' ||
        (original &&
          (saved.state !== 'saved' ||
            original.candidateDigest !== saved.value.review.candidateDigest ||
            original.grantId !== saved.value.review.resourceId))
      )
        throw Error('Saved grant conflict');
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
  async function current() {
    if (
      !active.current ||
      !lease.isHeld() ||
      localStorage.getItem(platformHandoffAssignmentKey) !== null
    )
      throw Error('Workspace changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!active.current || !lease.isHeld()) throw Error('Workspace changed');
  }
  function makeOriginal(phase: 'SUBMIT' | 'COMMIT', selected: GrantReview): GrantOriginalSelector {
    return {
      principalId: actor.principalId,
      participantId: actor.participantId,
      privacyDomainId: actor.privacyDomainId,
      phase,
      kind: selected.review.kind,
      mutation: selected.review.mutation,
      grantId: selected.review.resourceId,
      candidateDigest: selected.review.candidateDigest,
      expectedRevision: selected.review.expectedRevision,
      ...(selected.approvalRequestId ? { approvalRequestId: selected.approvalRequestId } : {}),
    };
  }
  function holdOriginal(phase: 'SUBMIT' | 'COMMIT', selected: GrantReview) {
    const original = makeOriginal(phase, selected);
    if (!retainGrantOriginal(actor, original)) throw Error('Could not retain original');
    setPending(original);
    return original;
  }
  function clearOriginal(original: GrantOriginalSelector) {
    const key = originalCustodyKey(actor),
      raw = localStorage.getItem(key);
    if (
      !raw ||
      JSON.stringify(grantOriginalSelector.parse(JSON.parse(raw))) !== JSON.stringify(original)
    )
      throw Error('Saved original changed');
    localStorage.removeItem(key);
    if (localStorage.getItem(key) !== null) throw Error('Original could not be cleared');
    setPending(undefined);
  }
  async function readApproval(id: string) {
    const response = await fetch(
      `/api/v1/ui/grant-workbench?${new URLSearchParams({ detailApprovalId: id })}`,
      { cache: 'no-store' },
    );
    const value = z
      .object({ actor: simulationActor, approval })
      .parse(response.ok ? await response.json() : undefined);
    if (!sameSimulationActor(value.actor, actor)) throw Error('Approval context changed');
    return value.approval;
  }
  function matchesApproval(detail: z.infer<typeof approval>, selected: GrantReview) {
    const p = detail.proposal,
      r = selected.review;
    return (
      detail.candidateDigest === r.candidateDigest &&
      p.candidateDigest === r.candidateDigest &&
      p.resourceId === r.resourceId &&
      p.kind === r.kind &&
      p.mutation === r.mutation &&
      p.expectedRevision === r.expectedRevision &&
      JSON.stringify(p.proposedGrant) === JSON.stringify(r.proposedGrant) &&
      detail.makerSubjectRef === `urn:openpc:resource:${actor.principalId}`
    );
  }
  async function confirmConsumed(selected: GrantReview, original: GrantOriginalSelector) {
    if (!selected.approvalRequestId) throw Error('Approval unavailable');
    const detail = await readApproval(selected.approvalRequestId);
    if (
      detail.state !== 'APPROVED' ||
      !detail.checkerSubjectRef ||
      detail.checkerSubjectRef === detail.makerSubjectRef ||
      !matchesApproval(detail, selected)
    )
      throw Error('Approval changed');
    const response = await fetch(
      `/api/v1/ui/grant-workbench?${new URLSearchParams(originalQuery(original))}`,
      { cache: 'no-store' },
    );
    const observed = originalObservation.parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(observed.actor, actor) ||
      JSON.stringify(observed.original.selector) !== JSON.stringify(original)
    )
      throw Error('Original changed');
    if (
      observed.original.outcome !== 'CONSUMED' ||
      observed.original.candidateState !== 'CONSUMED' ||
      !observed.original.currentGrant
    ) {
      setStatus(
        'The original grant commit is not yet confirmed. It remains saved; no replacement was sent.',
      );
      return false;
    }
    const head = observed.original.currentGrant,
      expected = selected.review.proposedGrant;
    if (
      head.effect.id !== expected.id ||
      head.effect.participantId !== actor.participantId ||
      head.effect.privacyDomainIds[0] !== actor.privacyDomainId ||
      head.effect.state !== expected.state ||
      BigInt(head.revision) < BigInt(selected.review.expectedRevision) + 1n ||
      comparableGrant(head.effect) !== comparableGrant(expected)
    )
      throw Error('Current grant differs from original');
    await current();
    return true;
  }
  async function reconcile(selected: GrantReview, original: GrantOriginalSelector) {
    await current();
    let approvalId = original.approvalRequestId ?? selected.approvalRequestId;
    if (original.phase === 'SUBMIT' && !approvalId) {
      let cursor: string | undefined,
        exhausted = false;
      const matches: string[] = [];
      for (let i = 0; i < 20; i++) {
        const params = new URLSearchParams({
          limit: '25',
          ...(cursor ? { cursor } : {}),
        });
        const response = await fetch(`/api/v1/ui/grant-workbench?${params}`, {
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
        if (!sameSimulationActor(page.actor, actor)) throw Error('Approval context changed');
        matches.push(
          ...page.approvals
            .filter(
              (x) =>
                x.candidateDigest === original.candidateDigest &&
                x.makerSubjectRef === `urn:openpc:resource:${actor.principalId}`,
            )
            .map((x) => x.approvalRequestId),
        );
        if (matches.length > 1) throw Error('More than one approval matches');
        if (!page.nextCursor) {
          exhausted = true;
          break;
        }
        cursor = page.nextCursor;
      }
      if (!exhausted) throw Error('Approval pagination incomplete');
      if (matches.length !== 1) {
        setStatus(
          'The original submission is not yet confirmed. It remains saved; no replacement was sent.',
        );
        return;
      }
      approvalId = z.uuid().parse(matches[0]!.slice(-36));
    }
    if (!approvalId) throw Error('Approval unavailable');
    const detail = await readApproval(approvalId);
    if (
      detail.approvalRequestId !== `urn:openpc:resource:${approvalId}` ||
      !matchesApproval(detail, selected)
    )
      throw Error('Original approval changed');
    if (original.phase === 'SUBMIT') {
      // A second withdrawal or scope edit can have the same digest but a
      // different business key. Only the original submitted review can commit.
      if (original.mutation !== 'CREATE' && !selected.approvalRequestId) {
        setStatus(
          'A matching grant change exists. Continue from its original submitted review. This request remains saved.',
        );
        return;
      }
      const next = { ...selected, approvalRequestId: approvalId };
      await current();
      if (!saveGrantReview(actor, next, selected)) throw Error('Saved review changed');
      clearOriginal(original);
      setReview(next);
      setStatus('The original grant review was submitted. An independent checker must decide it.');
      return;
    }
    if (await confirmConsumed(selected, original)) {
      clearOriginal(original);
      setCompleted(true);
      if (revoke) void source.refetch();
      setStatus('The grant change was committed and its owner record was confirmed.');
    }
  }
  async function checkOriginal() {
    if (!review || !pending || running.current) return;
    running.current = true;
    setBusy(true);
    try {
      await reconcile(review, pending);
    } catch {
      setStatus('The original grant request could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function preview(scopedInput?: ScopedGrant) {
    if (running.current || review || pending || conflict || !lease.isHeld()) return;
    const explanation = scopedInput?.reason ?? reason.trim();
    if (
      explanation.length < 10 ||
      explanation.length > 1024 ||
      (!revoke &&
        !scopedInput &&
        (!z.uuidv7().safeParse(principal).success || !z.uuidv7().safeParse(role).success))
    ) {
      setStatus('Choose the required records and enter a reason of at least 10 characters.');
      return;
    }
    const old = source.data;
    if (revoke && (!old || !['ACTIVE', 'SUSPENDED'].includes(old.effect.state))) {
      setStatus('The current grant could not be confirmed.');
      return;
    }
    const input =
      scopedInput ??
      (revoke
        ? {
            command: narrowing ? 'PREVIEW_NARROW_SCOPE' : 'PREVIEW_REVOKE',
            ...(narrowing && old
              ? {
                  resourceIds: old.effect.resourceIds.filter((id) => !removedBindings.includes(id)),
                }
              : { kind }),
            grantId: revoke,
            reason: explanation,
          }
        : {
            command: 'PREVIEW_MEMBER_ROLE',
            principalId: principal,
            roleId: role,
            reason: explanation,
          });
    running.current = true;
    setBusy(true);
    setStatus('Preparing the exact grant review…');
    try {
      await current();
      const next = savedGrantReview.parse(await grantCommand(input));
      await current();
      const r = next.review,
        g = r.proposedGrant;
      if (
        !validGrantReview(next, actor) ||
        r.reason !== explanation ||
        (revoke
          ? !old ||
            r.kind !== kind ||
            r.mutation !== (narrowing ? 'NARROW_SCOPE' : 'REVOKE') ||
            r.resourceId !== revoke ||
            r.expectedRevision !== old.revision ||
            (narrowing && r.previousScopeDigest !== old.effect.scopeDigest) ||
            canonicalJson(g) !==
              canonicalJson(
                narrowing
                  ? {
                      ...old.effect,
                      resourceIds: old.effect.resourceIds.filter(
                        (id) => !removedBindings.includes(id),
                      ),
                      scopeDigest: g.scopeDigest,
                    }
                  : { ...old.effect, state: 'REVOKED' },
              )
          : r.mutation !== 'CREATE' ||
            (scopedInput
              ? (scopedInput.command === 'PREVIEW_ASSIGN'
                  ? r.kind !== 'assignment' ||
                    !('principalId' in g) ||
                    g.principalId !== scopedInput.principalId ||
                    g.authorityEnvelopeId !== scopedInput.authorityEnvelopeId ||
                    g.roleId !== scopedInput.roleId ||
                    g.groupId !== scopedInput.groupId
                  : r.kind !== 'delegation' ||
                    !('granteeId' in g) ||
                    g.granteeId !== scopedInput.granteeId ||
                    g.grantorId !== actor.principalId ||
                    g.parentId !== scopedInput.parentId) ||
                canonicalJson({
                  actionIntentIds: g.actionIntentIds,
                  capabilityIds: g.capabilityIds,
                  resourceIds: g.resourceIds,
                  riskClasses: g.riskClasses,
                  validFrom: g.validFrom,
                  validUntil: g.validUntil,
                  makerCheckerRequired: g.makerCheckerRequired,
                  stepUpRequired: g.stepUpRequired,
                  onwardDelegationDepth: g.onwardDelegationDepth,
                }) !==
                  canonicalJson({
                    actionIntentIds: [...scopedInput.actionIntentIds].sort(),
                    capabilityIds: [...scopedInput.capabilityIds].sort(),
                    resourceIds: [...scopedInput.resourceIds].sort(),
                    riskClasses: [...scopedInput.riskClasses].sort(),
                    validFrom: scopedInput.validFrom,
                    validUntil: scopedInput.validUntil,
                    makerCheckerRequired: scopedInput.makerCheckerRequired,
                    stepUpRequired: scopedInput.stepUpRequired,
                    onwardDelegationDepth: scopedInput.onwardDelegationDepth,
                  })
              : r.kind !== 'assignment' ||
                !('principalId' in g) ||
                g.principalId !== principal ||
                g.roleId !== `urn:openpc:role:${role}`))
      )
        throw Error('Review does not match inputs');
      if (!saveGrantReview(actor, next)) throw Error('Saved review unavailable');
      setReview(next);
      setStatus(
        r.kind === 'delegation'
          ? 'Review the exact delegation and limits before requesting approval.'
          : 'Review the exact assignment and limits before requesting approval.',
      );
    } catch {
      setStatus('The grant review could not be confirmed. Saved work has not been replaced.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function submit() {
    if (!review || pending || running.current) return;
    if (
      review.review.kind === 'delegation' &&
      (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now())
    ) {
      setStatus(
        review.review.reviewExpiresAt
          ? 'This delegation review has expired. Preserve the original and contact an administrator.'
          : 'This delegation review expiry could not be verified. Preserve the original and contact an administrator.',
      );
      return;
    }
    running.current = true;
    setBusy(true);
    let original: GrantOriginalSelector | undefined;
    try {
      await current();
      if (
        review.review.mutation === 'CREATE' &&
        review.review.proposedGrant.validUntil &&
        Date.parse(review.review.proposedGrant.validUntil) <= Date.now()
      )
        throw Error('Grant validity expired');
      original = holdOriginal('SUBMIT', review);
      const result = await grantCommand({
          command: 'SUBMIT',
          reviewToken: review.reviewToken,
        }),
        next = savedGrantReview.parse(result),
        a = z
          .object({
            approvalRequestId: z.string(),
            candidateDigest: z.string(),
            makerSubjectRef: z.string(),
            state: z.string(),
          })
          .parse(result.approval);
      if (
        JSON.stringify(next.review) !== JSON.stringify(review.review) ||
        a.candidateDigest !== review.review.candidateDigest ||
        a.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        !['REQUESTED', 'APPROVED'].includes(a.state)
      )
        throw Error('Approval mismatch');
      const saved = {
        ...review,
        approvalRequestId: z.uuid().parse(a.approvalRequestId.slice(-36)),
      };
      if (
        a.approvalRequestId !== `urn:openpc:resource:${saved.approvalRequestId}` ||
        !active.current ||
        !lease.isHeld()
      )
        throw Error('Approval reference or workspace changed');
      if (!saveGrantReview(actor, saved, review)) throw Error('Saved review changed');
      setReview(saved);
      await current();
      clearOriginal(original);
      setStatus('The grant review was submitted. An independent checker must decide it.');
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
    if (!review?.approvalRequestId || pending || running.current) return;
    const renewable =
      review.review.kind === 'assignment' &&
      review.review.mutation === 'CREATE' &&
      (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now());
    if (
      !renewable &&
      (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now())
    )
      return;
    running.current = true;
    setBusy(true);
    let original: GrantOriginalSelector | undefined;
    try {
      await current();
      let checked = await readApproval(review.approvalRequestId);
      if (checked.proposal.state === 'CONSUMED') {
        const already = makeOriginal('COMMIT', review);
        if (await confirmConsumed(review, already)) {
          setCompleted(true);
          setStatus('The grant change was already committed and the owner record was confirmed.');
        }
        return;
      }
      if (
        review.review.mutation === 'CREATE' &&
        review.review.proposedGrant.validUntil &&
        Date.parse(review.review.proposedGrant.validUntil) <= Date.now()
      )
        throw Error('Grant validity expired');
      if (
        checked.state !== 'APPROVED' ||
        checked.proposal.state !== 'APPROVED' ||
        !checked.checkerSubjectRef ||
        checked.checkerSubjectRef === checked.makerSubjectRef ||
        !matchesApproval(checked, review) ||
        Date.parse(checked.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval unavailable');
      const restoreReview = async () => {
        const selector = makeOriginal('COMMIT', review);
        const response = await fetch(
          `/api/v1/ui/grant-workbench?${new URLSearchParams(originalQuery(selector))}`,
          { cache: 'no-store', credentials: 'same-origin', signal: AbortSignal.timeout(15000) },
        );
        const observed = originalObservation.parse(response.ok ? await response.json() : undefined);
        const fresh = observed.original.restoredReview;
        if (
          !sameSimulationActor(observed.actor, actor) ||
          JSON.stringify(observed.original.selector) !== JSON.stringify(selector) ||
          observed.original.candidateState !== 'APPROVED' ||
          observed.original.approvalState !== 'APPROVED' ||
          !fresh ||
          !validGrantReview(fresh, actor) ||
          fresh.approvalRequestId !== review.approvalRequestId ||
          fresh.review.candidateDigest !== review.review.candidateDigest ||
          fresh.review.resourceId !== review.review.resourceId ||
          fresh.review.expectedRevision !== review.review.expectedRevision ||
          fresh.review.kind !== review.review.kind ||
          fresh.review.mutation !== review.review.mutation ||
          canonicalJson(fresh.review.proposedGrant) !==
            canonicalJson(review.review.proposedGrant) ||
          canonicalJson(fresh.review.stepUp) !== canonicalJson(review.review.stepUp)
        )
          throw Error('Current review unavailable');
        return fresh;
      };
      if (renewable) await restoreReview();
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.approvalRequestId,
        candidateDigest: review.review.candidateDigest,
        step: review.review.stepUp,
        isCurrent: () => {
          const savedReview = readGrantReview(actor);
          return (
            active.current &&
            lease.isHeld() &&
            savedReview.state === 'saved' &&
            JSON.stringify(savedReview.value) === JSON.stringify(savedGrantReview.parse(review))
          );
        },
        verifyCurrent: current,
      });
      await current();
      checked = await readApproval(review.approvalRequestId);
      if (
        review.review.mutation === 'CREATE' &&
        review.review.proposedGrant.validUntil &&
        Date.parse(review.review.proposedGrant.validUntil) <= Date.now()
      )
        throw Error('Grant validity expired');
      if (
        checked.state !== 'APPROVED' ||
        checked.proposal.state !== 'APPROVED' ||
        !checked.checkerSubjectRef ||
        checked.checkerSubjectRef === checked.makerSubjectRef ||
        !matchesApproval(checked, review) ||
        Date.parse(checked.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval changed');
      const freshReview = renewable ? await restoreReview() : review;
      if (
        !renewable &&
        (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now())
      )
        throw Error('Review expired');
      await current();
      original = holdOriginal('COMMIT', review);
      await grantCommand({
        command: 'COMMIT',
        reviewToken: freshReview.reviewToken,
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
    (lease.state === 'held' && (!loaded || (!!revoke && source.isLoading)))
  )
    return (
      <DetailsSkeleton
        labels={['Workspace', 'Grant', 'Saved review']}
        status="Checking grant workflow…"
      />
    );
  if (lease.state !== 'held')
    return (
      <Box className="state">
        <h2>Grant workflow unavailable in this tab</h2>
        <p>
          Close another new-UI grant workflow tab or check browser coordination. Older Workbench
          tabs do not share this lock.
        </p>
        <Button onClick={lease.retry}>Check again</Button>
      </Box>
    );
  if (conflict)
    return (
      <Box className="state">
        <h2>Saved grant work needs attention</h2>
        <p>
          The saved review or original belongs to another context or cannot be read. It remains
          unchanged.
        </p>
      </Box>
    );
  if (
    review &&
    (revoke
      ? review.review.mutation !== (narrowing ? 'NARROW_SCOPE' : 'REVOKE') ||
        review.review.resourceId !== revoke ||
        review.review.kind !== kind
      : review.review.mutation !== 'CREATE' ||
        review.review.kind !== (delegating ? 'delegation' : 'assignment') ||
        (!!initialPrincipal &&
          (!('principalId' in review.review.proposedGrant) ||
            review.review.proposedGrant.principalId !== initialPrincipal)))
  ) {
    const g = review.review.proposedGrant;
    const href =
      review.review.mutation !== 'CREATE'
        ? `/assignments/manage?revoke=${review.review.resourceId}&kind=${review.review.kind}${review.review.mutation === 'NARROW_SCOPE' ? '&mode=narrow-scope' : ''}`
        : 'principalId' in g
          ? `/assignments/manage?principal=${g.principalId}`
          : '/assignments/manage?mode=delegate';
    return (
      <Box className="state">
        <h2>Another grant review is saved</h2>
        <p>
          Continue the original review before preparing a different grant change. Its saved request
          has not been changed.
        </p>
        <Link className="secondary" href={href}>
          Open saved grant review
        </Link>
      </Box>
    );
  }
  const principalItems = (principals.data?.items ?? []).slice(0, 10).map(({ effect }) => ({
    value: effect.principalId,
    label: scoped ? `${effect.displayLabel} · ${effect.kind.toLowerCase()}` : effect.displayLabel,
  }));
  if (
    initialPrincipal &&
    (chosenPrincipal.data || scoped) &&
    !principalItems.some((x) => x.value === initialPrincipal)
  )
    principalItems.unshift({
      value: initialPrincipal,
      label: chosenPrincipal.data
        ? scoped
          ? `${chosenPrincipal.data.displayLabel} · ${chosenPrincipal.data.kind.toLowerCase()}`
          : chosenPrincipal.data.displayLabel
        : `Principal …${initialPrincipal.slice(-6)}`,
    });
  const roleItems = (roles.data?.items ?? [])
    .slice(0, 10)
    .map(({ effect }) => ({ value: effect.id, label: effect.displayName }));
  return (
    <Box className="max-w-[1100px]">
      <BackLink
        href={
          revoke
            ? `/${kind === 'assignment' ? 'assignments' : 'delegations'}/${revoke}`
            : delegating
              ? '/assignments'
              : initialPrincipal
                ? `/principals/${initialPrincipal}/roles`
                : '/principals'
        }
      >
        {revoke ? 'Grant details' : delegating ? 'Permission assignments' : 'Principals'}
      </BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            {narrowing
              ? 'Edit assignment scope'
              : revoke
                ? kind === 'delegation'
                  ? 'Revoke delegation'
                  : 'Revoke assignment'
                : delegating
                  ? 'Create delegation'
                  : scoped
                    ? 'Assign scoped permission'
                    : 'Assign role'}
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Prepare the exact grant, request independent approval, then commit and confirm the owner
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
                  if (!review || !lease.isHeld() || !archiveGrantReview(actor, review)) {
                    setStatus('The saved review could not be preserved. It remains unchanged.');
                    return;
                  }
                  setReview(undefined);
                  setCompleted(false);
                  setStatus(
                    'The completed review was preserved. You can prepare another grant change.',
                  );
                }}
              >
                Finish review
              </Button>
            ) : pending ? (
              <Button className="secondary" disabled={busy} onClick={() => void checkOriginal()}>
                Check original request
              </Button>
            ) : review.approvalRequestId ? (
              <Button
                className="primary"
                disabled={
                  busy ||
                  verificationBlocked ||
                  ((review.review.kind !== 'assignment' || review.review.mutation !== 'CREATE') &&
                    (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()))
                }
                onClick={() => void commit()}
              >
                Commit approved grant change
              </Button>
            ) : (
              <Button
                className="primary"
                disabled={
                  busy ||
                  (review.review.kind === 'delegation' &&
                    (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()))
                }
                onClick={() => void submit()}
              >
                Request approval
              </Button>
            )}
          </Flex>
        )}
      </Flex>
      <Text className="my-5 text-sm text-[var(--ui-muted)]">
        Keep the original request until its outcome is confirmed.
      </Text>
      {review?.review.kind === 'delegation' &&
        (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()) &&
        !completed && (
          <Text role="status" className="mb-5 text-sm text-[var(--ui-warning)]">
            {review.review.reviewExpiresAt
              ? 'This delegation review has expired.'
              : 'This delegation review expiry could not be verified.'}{' '}
            A fresh review is not available here. Preserve the original and contact an
            administrator.
          </Text>
        )}
      {!review && !revoke && !delegating ? (
        <Link
          className="mb-4 inline-flex text-sm"
          href={
            scoped
              ? `/assignments/manage${initialPrincipal ? `?principal=${initialPrincipal}` : ''}`
              : `/assignments/manage?mode=scoped${initialPrincipal ? `&principal=${initialPrincipal}` : ''}`
          }
        >
          {scoped ? 'Assign a role instead' : 'Assign scoped permission instead'}
        </Link>
      ) : null}
      {!review ? (
        scoped && !revoke ? (
          <ScopedAssignmentFields
            busy={busy}
            actor={actor}
            onVerified={() => void roles.refetch()}
            kind={delegating ? 'delegation' : 'assignment'}
            principalPicker={{
              value: principal,
              items: principalItems,
              loading: principals.isFetching || principalInput !== principalSearch,
              unavailable: principals.isError || chosenPrincipal.isError,
              onSearch: (value) => {
                setPrincipalInput(value);
                setPrincipal('');
              },
              onSelect: setPrincipal,
            }}
            rolePicker={{
              value: role,
              items: roleItems.map((item) => ({
                ...item,
                value: `urn:openpc:role:${item.value}`,
              })),
              loading: roles.isFetching || roleInput !== roleSearch,
              unavailable: roles.isError,
              onSearch: (value) => {
                setRoleInput(value);
                setRole('');
              },
              onSelect: setRole,
            }}
            onReview={(input) => void preview(input)}
          />
        ) : (
          <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
            <h2>
              {narrowing
                ? 'Remove bindings from assignment'
                : revoke
                  ? 'Grant to revoke'
                  : 'Assignment details'}
            </h2>
            {narrowing && source.data && (
              <fieldset>
                <legend>Bindings to remove</legend>
                {source.data.effect.resourceIds.map((id) => (
                  <label className="block" key={id}>
                    <input
                      type="checkbox"
                      checked={removedBindings.includes(id)}
                      onChange={(event) =>
                        setRemovedBindings((ids) =>
                          event.target.checked ? [...ids, id] : ids.filter((value) => value !== id),
                        )
                      }
                    />
                    {id}
                  </label>
                ))}
              </fieldset>
            )}
            {revoke ? (
              <Text className="mt-4 text-sm">
                {source.data
                  ? `${kind} · ${source.data.effect.state}`
                  : 'Grant details unavailable'}
              </Text>
            ) : (
              <>
                <div className="grid gap-x-4 md:grid-cols-2">
                  <SearchCombobox
                    label="Principal"
                    placeholder="Search active users"
                    value={principal}
                    items={principalItems}
                    loading={principals.isFetching || principalInput !== principalSearch}
                    onSearch={(value) => {
                      setPrincipalInput(value);
                      setPrincipal('');
                    }}
                    onSelect={setPrincipal}
                  />
                  <SearchCombobox
                    label="Role"
                    placeholder="Search active roles"
                    value={role}
                    items={roleItems}
                    loading={roles.isFetching || roleInput !== roleSearch}
                    onSearch={(value) => {
                      setRoleInput(value);
                      setRole('');
                    }}
                    onSelect={setRole}
                  />
                </div>
                <Text className="text-sm text-[var(--ui-muted)]">
                  Showing the first 10 matches. Search to narrow the owner catalogue.
                </Text>
                {principals.isError || roles.isError || chosenPrincipal.isError ? (
                  <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
                    Some choices could not be read.{' '}
                    <Button
                      className="secondary"
                      onClick={() => {
                        if (principals.isError) void principals.refetch();
                        if (roles.isError) void roles.refetch();
                        if (chosenPrincipal.isError) void chosenPrincipal.refetch();
                      }}
                    >
                      Try again
                    </Button>
                  </Text>
                ) : null}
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
                disabled={
                  busy ||
                  (narrowing &&
                    (!removedBindings.length ||
                      removedBindings.length >= (source.data?.effect.resourceIds.length ?? 0))) ||
                  (!!revoke &&
                    (!source.data || !['ACTIVE', 'SUSPENDED'].includes(source.data.effect.state)))
                }
                onClick={() => void preview()}
              >
                Review {narrowing ? 'scope edit' : revoke ? 'revocation' : 'assignment'}
              </Button>
            </Flex>
          </Box>
        )
      ) : (
        <Box className="mt-6">
          <h2 className="text-base font-semibold">Review grant change</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Change" help="The proposed grant operation.">
              {review.review.mutation === 'CREATE'
                ? `Create ${review.review.kind}`
                : 'Revoke grant'}
            </DetailRow>
            <DetailRow label="Grant type" help="Whether the grant is an assignment or delegation.">
              {review.review.kind}
            </DetailRow>
            <DetailRow
              label="Principal"
              help="The principal receiving the assignment or delegation."
            >
              <CopyValue
                value={
                  'principalId' in review.review.proposedGrant
                    ? review.review.proposedGrant.principalId
                    : review.review.proposedGrant.granteeId
                }
                label="principal ID"
              />
            </DetailRow>
            {'parentId' in review.review.proposedGrant && (
              <>
                <DetailRow label="Parent grant" help="The exact parent grant for this delegation.">
                  <CopyValue value={review.review.proposedGrant.parentId} label="parent grant ID" />
                </DetailRow>
                <DetailRow label="Grantor" help="The principal delegating its own authority.">
                  <CopyValue value={review.review.proposedGrant.grantorId} label="grantor ID" />
                </DetailRow>
              </>
            )}
            {'roleId' in review.review.proposedGrant && review.review.proposedGrant.roleId ? (
              <DetailRow label="Role" help="The role bound to this assignment.">
                <CopyValue value={review.review.proposedGrant.roleId} label="role ID" />
              </DetailRow>
            ) : null}
            <DetailRow label="Valid from" help="The start of the proposed grant.">
              {review.review.proposedGrant.validFrom}
            </DetailRow>
            <DetailRow label="Valid until" help="The end of the proposed grant.">
              {review.review.proposedGrant.validUntil ?? 'No end reported'}
            </DetailRow>
            <DetailRow
              label="Administrative actions"
              help="The administrative actions allowed by this grant."
            >
              {review.review.proposedGrant.actionIntentIds.length ? (
                <BoundedReferences
                  values={review.review.proposedGrant.actionIntentIds}
                  label="action intents"
                />
              ) : (
                'None recorded'
              )}
            </DetailRow>
            <DetailRow label="Capabilities" help="The exact runtime capabilities in this grant.">
              {review.review.proposedGrant.capabilityIds.length ? (
                <BoundedReferences
                  values={review.review.proposedGrant.capabilityIds}
                  label="capabilities"
                />
              ) : (
                'None recorded'
              )}
            </DetailRow>
            <DetailRow label="Resources" help="The bounded resources in this grant.">
              <BoundedReferences
                values={review.review.proposedGrant.resourceIds}
                label="resources"
              />
            </DetailRow>
            <DetailRow label="Risk classes" help="The risk classes allowed by this grant.">
              <BoundedReferences
                values={review.review.proposedGrant.riskClasses}
                label="risk classes"
              />
            </DetailRow>
            <DetailRow
              label="Maker/checker for use"
              help="Whether requests using the grant require maker/checker review. Creating the grant separately requires approval."
            >
              {review.review.proposedGrant.makerCheckerRequired
                ? 'Required'
                : 'Not required by scope'}
            </DetailRow>
            <DetailRow
              label="Step-up for use"
              help="Whether requests using the grant require step-up verification."
            >
              {review.review.proposedGrant.stepUpRequired ? 'Required' : 'Not required by scope'}
            </DetailRow>
            <DetailRow label="Delegation depth" help="The maximum onward delegation depth.">
              {review.review.proposedGrant.onwardDelegationDepth}
            </DetailRow>
            <DetailRow label="Reason" help="The reason recorded in the review.">
              {review.review.reason}
            </DetailRow>
            <DetailRow label="Candidate digest" help="The digest bound to independent approval.">
              <CopyValue value={review.review.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow label="Approval" help="The independently reviewed request.">
              {review.approvalRequestId ? (
                <Link href={`/assignments/reviews/${review.approvalRequestId}`}>View approval</Link>
              ) : (
                'Not yet submitted'
              )}
            </DetailRow>
          </dl>
          <details className="mt-5 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-3 max-w-[1000px]">
              <DetailRow label="Grant ID" help="The exact resource identifier in the review.">
                <CopyValue value={review.review.resourceId} label="grant ID" />
              </DetailRow>
              <DetailRow label="Expected revision" help="The grant revision bound to the review.">
                {review.review.expectedRevision}
              </DetailRow>
              {'authorityEnvelopeId' in review.review.proposedGrant ? (
                <DetailRow
                  label="Authority envelope ID"
                  help="The source authority bounding this assignment."
                >
                  <CopyValue
                    value={review.review.proposedGrant.authorityEnvelopeId}
                    label="authority envelope ID"
                  />
                </DetailRow>
              ) : null}
              {'groupId' in review.review.proposedGrant && review.review.proposedGrant.groupId ? (
                <DetailRow
                  label="Group ID"
                  help="The group membership on which this assignment depends."
                >
                  <CopyValue value={review.review.proposedGrant.groupId} label="group ID" />
                </DetailRow>
              ) : null}
            </dl>
          </details>
          {review.approvalRequestId &&
          !completed &&
          !pending &&
          review.review.kind === 'assignment' &&
          review.review.mutation !== 'CREATE' &&
          (!review.review.reviewExpiresAt || review.review.reviewExpiresAt <= Date.now()) ? (
            <Text role="status" className="mt-4 rounded-md bg-[var(--ui-subtle)] p-4 text-sm">
              This review has expired or has no verified expiry. Your original remains saved.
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
