'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { performWebAuthnStepUp } from '../../../packages/ui-shell/src/bff-client';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  governedMakerVerificationPresent,
  notifyGovernedVerificationChange,
  sessionChangePending,
  withGovernedVerificationLease,
} from '../lib/governed-step-up';
import { simulationActor } from '../lib/event-simulation';
import { grantReviewKey, validGrantReview } from '../lib/grant-maker';
import {
  grantOriginalSelector,
  originalCustodyKey,
  originalQuery,
} from '../lib/grant-original-custody';
import {
  assignmentGrant,
  savedGrantReview,
  grantProposal,
  grantReadback,
} from '../lib/workbench-shared/components/grant-workflow-contract';
import {
  handoffPreparation,
  declaredAssignment,
  validateDeclaredGrant,
} from '../lib/platform-handoff-assignment';
import {
  otherPlatformBootstrapOriginalPresent,
  platformHandoffAssignmentKey,
  platformHandoffVerificationKey,
} from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import { useGrantWorkflowLease, usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { useSession, actorKey } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { PlatformHandoffAssignmentSummary } from './platform-handoff-assignment-summary';
import { BackLink } from './back-link';

const uuid = z.uuidv7();
const selection = z.object({ preparationId: uuid, principalId: uuid });
const ownerActor = simulationActor.extend({ role: z.literal('operator') });
const approvalBase = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string(),
  state: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
});
const approval = approvalBase.extend({ proposal: grantProposal });
const original = z.object({
  actor: simulationActor,
  selection,
  review: savedGrantReview,
  phase: z.enum(['REVIEWED', 'SUBMITTING', 'REQUESTED', 'COMMITTING', 'COMPLETE']),
  approvalId: uuid.optional(),
});
type Original = z.infer<typeof original>;
const endpoint = '/api/v1/ui/grant-workbench?mode=platform-handoff';
async function command(body: object) {
  const operation = z.object({ command: z.string() }).parse(body).command;
  const response = await fetch(endpoint, {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok || response.status !== (operation.startsWith('PREVIEW_') ? 201 : 202))
    throw Error('Grant owner unavailable');
  return response.json() as Promise<unknown>;
}
export function PlatformHandoffGrantMaker(props: z.infer<typeof selection>) {
  const session = useSession(),
    selected = selection.safeParse(props);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Assignment']} status="Loading workspace…" />;
  if (!selected.success || !session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <p>Open an exact successor administrator from the Platform handoff.</p>
      </Box>
    );
  return (
    <Scoped
      key={[...actorKey(session.data), ...Object.values(selected.data)].join(':')}
      session={actorKey(session.data)}
      selection={selected.data}
    />
  );
}
function Scoped({
  session,
  selection: selected,
}: {
  session: (string | null | undefined)[];
  selection: z.infer<typeof selection>;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const grantLease = useGrantWorkflowLease(),
    platformLease = usePlatformBootstrapMakerLease();
  const [saved, setSaved] = useState<Original | null>(),
    [reason, setReason] = useState(''),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState(''),
    [approvalState, setApprovalState] = useState('');
  const running = useRef(false),
    active = useRef(true);
  const held = () => grantLease.isHeld() && platformLease.isHeld();
  async function current() {
    if (
      !held() ||
      !active.current ||
      localStorage.getItem('openpc:session-change-attempt:v1') !== null
    )
      throw Error('Workspace changed');
    await verifyPlatformSession(session, AbortSignal.timeout(15000));
    if (!held() || !active.current) throw Error('Workspace changed');
  }
  const query = useQuery({
    queryKey: [
      'platform-handoff-assignment',
      ...session,
      selected.preparationId,
      selected.principalId,
    ],
    enabled: grantLease.state === 'held' && platformLease.state === 'held',
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const [contextResponse, prepResponse] = await Promise.all([
        fetch(`${endpoint}&read=context`, { cache: 'no-store', signal }),
        fetch(
          `/api/v1/ui/platform-ceiling-workbench?${new URLSearchParams({ approvalRequestId: selected.preparationId })}`,
          { cache: 'no-store', signal },
        ),
      ]);
      const context = z
          .object({ actor: ownerActor })
          .parse(contextResponse.ok ? await contextResponse.json() : undefined),
        preparation = handoffPreparation.parse(
          prepResponse.ok ? await prepResponse.json() : undefined,
        );
      await verifyPlatformSession(session, signal);
      if (
        context.actor.sessionId !== session[0] ||
        context.actor.principalId !== session[2] ||
        context.actor.participantId !== session[3] ||
        (session[4] && context.actor.privacyDomainId !== session[4]) ||
        context.actor.contextEpoch !== session[5]
      )
        throw Error('Platform actor changed');
      const declaration = await declaredAssignment(
        preparation,
        context.actor,
        selected.preparationId,
        selected.principalId,
      );
      if (declaration.checker === `urn:openpc:resource:${context.actor.principalId}`)
        throw Error('Independent checker required');
      return { actor: context.actor, declaration };
    },
  });
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    if (!held()) return;
    try {
      const raw = localStorage.getItem(platformHandoffAssignmentKey);
      setSaved(raw !== null ? original.parse(JSON.parse(raw)) : null);
    } catch {
      setSaved(undefined);
      setMessage('Saved assignment work cannot be read and has been preserved.');
    }
  }, [grantLease.state, platformLease.state]);
  function matches(value: Original) {
    const raw = localStorage.getItem(platformHandoffAssignmentKey);
    return raw !== null && canonicalJson(original.parse(JSON.parse(raw))) === canonicalJson(value);
  }
  function save(value: Original, previous: Original | null) {
    if (previous ? !matches(previous) : localStorage.getItem(platformHandoffAssignmentKey) !== null)
      throw Error('Original changed');
    const raw = JSON.stringify(original.parse(value));
    localStorage.setItem(platformHandoffAssignmentKey, raw);
    if (localStorage.getItem(platformHandoffAssignmentKey) !== raw)
      throw Error('Original not retained');
    setSaved(value);
  }
  function conflicts(actor: z.infer<typeof simulationActor>) {
    return (
      otherPlatformBootstrapOriginalPresent(platformHandoffAssignmentKey) ||
      platformEnvelopeWorkPresent() ||
      localStorage.getItem(grantReviewKey) !== null ||
      localStorage.getItem(originalCustodyKey(actor)) !== null
    );
  }
  async function validated(value: Original) {
    if (
      !query.data ||
      canonicalJson(value.actor) !== canonicalJson(simulationActor.parse(query.data.actor)) ||
      canonicalJson(value.selection) !== canonicalJson(selected) ||
      !matches(value) ||
      !validGrantReview(value.review, query.data.actor)
    )
      throw Error('Saved assignment changed');
    const fresh = await query.refetch();
    if (fresh.isError || !fresh.data) throw Error('Preparation unavailable');
    const checked = await validateDeclaredGrant(
      value.review.review.proposedGrant,
      fresh.data.actor,
      fresh.data.declaration,
    );
    const r = value.review.review;
    if (
      r.kind !== 'assignment' ||
      r.mutation !== 'CREATE' ||
      r.expectedRevision !== '0' ||
      r.resourceId !== checked.grant.id ||
      r.candidateDigest !== checked.candidateDigest
    )
      throw Error('Assignment changed');
    await current();
    if (!matches(value)) throw Error('Saved assignment changed');
    return fresh.data;
  }
  async function run(action: () => Promise<void>) {
    if (running.current || !held()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await current();
      await action();
    } catch {
      setMessage('The owner response could not be confirmed. Saved work remains unchanged.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function preview() {
    await run(async () => {
      if (
        saved !== null ||
        !query.data ||
        conflicts(query.data.actor) ||
        reason.trim().length < 10 ||
        reason.trim().length > 1024
      )
        throw Error('Workspace unavailable');
      const fresh = await query.refetch();
      if (fresh.isError || !fresh.data) throw Error('Preparation unavailable');
      const result = savedGrantReview.parse(
        await command({
          command: 'PREVIEW_PENDING_ASSIGNMENT',
          approvalRequestId: selected.preparationId,
          principalId: selected.principalId,
          reason: reason.trim(),
        }),
      );
      const checked = await validateDeclaredGrant(
        result.review.proposedGrant,
        fresh.data.actor,
        fresh.data.declaration,
      );
      if (
        !validGrantReview(result, fresh.data.actor) ||
        result.approvalRequestId ||
        result.review.reason !== reason.trim() ||
        result.review.kind !== 'assignment' ||
        result.review.mutation !== 'CREATE' ||
        result.review.expectedRevision !== '0' ||
        result.review.resourceId !== checked.grant.id ||
        result.review.candidateDigest !== checked.candidateDigest
      )
        throw Error('Review changed');
      await current();
      if (conflicts(fresh.data.actor)) throw Error('Other original exists');
      save(
        {
          actor: simulationActor.parse(fresh.data.actor),
          selection: selected,
          review: result,
          phase: 'REVIEWED',
        },
        null,
      );
      setMessage('Review the declared assignment before requesting approval.');
    });
  }
  async function submit() {
    if (!saved || saved.phase !== 'REVIEWED') return;
    await run(async () => {
      const state = await validated(saved);
      if (
        conflicts(state.actor) ||
        !saved.review.review.reviewExpiresAt ||
        saved.review.review.reviewExpiresAt <= Date.now()
      )
        throw Error('Other original exists or review expired');
      const pending: Original = { ...saved, phase: 'SUBMITTING' };
      save(pending, saved);
      const result = z
        .object({ approval: approvalBase })
        .passthrough()
        .parse(await command({ command: 'SUBMIT', reviewToken: saved.review.reviewToken }));
      const next = savedGrantReview.parse(result),
        a = result.approval;
      if (
        canonicalJson(next.review) !== canonicalJson(saved.review.review) ||
        a.candidateDigest !== saved.review.review.candidateDigest ||
        a.makerSubjectRef !== `urn:openpc:resource:${state.actor.principalId}` ||
        a.checkerSubjectRef !== state.declaration.checker ||
        !['REQUESTED', 'APPROVED'].includes(a.state)
      )
        throw Error('Approval changed');
      const approvalId = uuid.parse(a.approvalRequestId.slice(-36));
      if (a.approvalRequestId !== `urn:openpc:resource:${approvalId}`)
        throw Error('Approval reference changed');
      save({ ...pending, phase: 'REQUESTED', approvalId }, pending);
      await current();
      setApprovalState(a.state);
      setMessage('Sent for independent approval.');
    });
  }
  async function readApproval(value: Original) {
    if (!value.approvalId) throw Error('Approval unavailable');
    const response = await fetch(
      `/api/v1/ui/grant-workbench?${new URLSearchParams({ mode: 'platform-handoff', detailApprovalId: value.approvalId })}`,
      { cache: 'no-store' },
    );
    const checked = z
        .object({ actor: ownerActor, approval })
        .parse(response.ok ? await response.json() : undefined),
      r = value.review.review,
      p = checked.approval.proposal;
    if (
      canonicalJson(simulationActor.parse(checked.actor)) !== canonicalJson(value.actor) ||
      checked.approval.approvalRequestId !== `urn:openpc:resource:${value.approvalId}` ||
      checked.approval.candidateDigest !== r.candidateDigest ||
      checked.approval.makerSubjectRef !== `urn:openpc:resource:${value.actor.principalId}` ||
      p.candidateDigest !== r.candidateDigest ||
      p.resourceId !== r.resourceId ||
      p.kind !== r.kind ||
      p.mutation !== r.mutation ||
      p.expectedRevision !== r.expectedRevision ||
      canonicalJson(p.proposedGrant) !== canonicalJson(r.proposedGrant)
    )
      throw Error('Approval changed');
    return checked.approval;
  }
  async function confirmConsumed(value: Original, checked: z.infer<typeof approval>) {
    const selector = grantOriginalSelector.parse({
      principalId: value.actor.principalId,
      participantId: value.actor.participantId,
      privacyDomainId: value.actor.privacyDomainId,
      phase: 'COMMIT',
      kind: 'assignment',
      mutation: 'CREATE',
      grantId: value.review.review.resourceId,
      candidateDigest: value.review.review.candidateDigest,
      expectedRevision: value.review.review.expectedRevision,
      approvalRequestId: value.approvalId,
    });
    const response = await fetch(
      `/api/v1/ui/grant-workbench?${new URLSearchParams({ mode: 'platform-handoff', ...originalQuery(selector) })}`,
      { cache: 'no-store' },
    );
    const observed = z
      .object({
        actor: ownerActor,
        original: z.object({
          selector: grantOriginalSelector,
          outcome: z.string(),
          candidateState: z.string(),
          currentGrant: grantReadback.optional(),
        }),
      })
      .parse(response.ok ? await response.json() : undefined);
    if (
      canonicalJson(simulationActor.parse(observed.actor)) !== canonicalJson(value.actor) ||
      canonicalJson(observed.original.selector) !== canonicalJson(selector) ||
      observed.original.outcome !== 'CONSUMED' ||
      observed.original.candidateState !== 'CONSUMED' ||
      !observed.original.currentGrant ||
      checked.state !== 'APPROVED'
    )
      throw Error('Original not confirmed');
    const currentGrant = observed.original.currentGrant,
      expected = value.review.review.proposedGrant;
    const { delegationEpoch: _a, ...actual } = currentGrant.effect,
      { delegationEpoch: _b, ...planned } = expected;
    if (BigInt(currentGrant.revision) < 1n || canonicalJson(actual) !== canonicalJson(planned))
      throw Error('Grant head changed');
    await current();
    if (!matches(value)) throw Error('Saved original changed');
  }
  async function check() {
    if (!saved) return;
    await run(async () => {
      const state = await validated(saved);
      if (saved.phase === 'SUBMITTING') {
        setMessage(
          'The submission outcome is unknown and its approval ID was not returned. The original remains saved.',
        );
        return;
      }
      const checked = await readApproval(saved);
      if (checked.checkerSubjectRef !== state.declaration.checker) throw Error('Checker changed');
      if (saved.phase === 'COMMITTING') {
        await confirmConsumed(saved, checked);
        save({ ...saved, phase: 'COMPLETE' }, saved);
        setMessage('The owner confirmed the committed assignment.');
        return;
      }
      await current();
      setApprovalState(checked.state);
      setMessage(`Owner approval status: ${checked.state}.`);
    });
  }
  async function commit() {
    if (!saved || saved.phase !== 'REQUESTED') return;
    await run(async () => {
      const state = await validated(saved);
      if (conflicts(state.actor)) throw Error('Other original exists');
      let checked = await readApproval(saved);
      if (
        checked.state !== 'APPROVED' ||
        checked.proposal.state !== 'APPROVED' ||
        checked.checkerSubjectRef !== state.declaration.checker ||
        Date.parse(checked.proposal.expiresAt) <= Date.now() ||
        !saved.review.review.reviewExpiresAt ||
        saved.review.review.reviewExpiresAt <= Date.now()
      )
        throw Error('Approved review unavailable');
      const binding = saved.review.review.stepUp;
      let marker: string | undefined;
      if (localStorage.getItem(platformHandoffVerificationKey) !== null)
        throw Error('Verification unresolved');
      await withGovernedVerificationLease(async () => {
        if (
          governedMakerVerificationPresent(platformHandoffAssignmentKey) ||
          sessionChangePending() ||
          !matches(saved)
        )
          throw Error('Original verification exists');
        await performWebAuthnStepUp({ ...binding, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, binding, {
          isCurrent: held,
          beforeVerification: async (challenge) => {
            if (
              governedMakerVerificationPresent(platformHandoffAssignmentKey) ||
              sessionChangePending() ||
              !held() ||
              !matches(saved)
            )
              throw Error('Original verification exists');
            const bytes = await crypto.subtle.digest(
              'SHA-256',
              new TextEncoder().encode(challenge),
            );
            marker = JSON.stringify({
              actor: saved.actor,
              binding,
              challengeDigest: `sha256:${Array.from(new Uint8Array(bytes))
                .map((byte) => byte.toString(16).padStart(2, '0'))
                .join('')}`,
            });
            if (
              governedMakerVerificationPresent(platformHandoffAssignmentKey) ||
              sessionChangePending() ||
              !held() ||
              !matches(saved)
            )
              throw Error('Verification unresolved');
            localStorage.setItem(platformHandoffVerificationKey, marker);
            if (localStorage.getItem(platformHandoffVerificationKey) !== marker)
              throw Error('Verification not retained');
            notifyGovernedVerificationChange();
          },
        });
        await current();
        if (!marker || localStorage.getItem(platformHandoffVerificationKey) !== marker)
          throw Error('Verification changed');
        localStorage.removeItem(platformHandoffVerificationKey);
        if (localStorage.getItem(platformHandoffVerificationKey) !== null)
          throw Error('Verification not cleared');
        notifyGovernedVerificationChange();
      });
      await validated(saved);
      checked = await readApproval(saved);
      if (
        checked.state !== 'APPROVED' ||
        checked.proposal.state !== 'APPROVED' ||
        checked.checkerSubjectRef !== state.declaration.checker ||
        Date.parse(checked.proposal.expiresAt) <= Date.now() ||
        saved.review.review.reviewExpiresAt! <= Date.now() ||
        conflicts(state.actor)
      )
        throw Error('Approval changed');
      const pending: Original = { ...saved, phase: 'COMMITTING' };
      save(pending, saved);
      await command({
        command: 'COMMIT',
        reviewToken: saved.review.reviewToken,
        approvalRequestId: saved.approvalId,
      });
      setMessage('Commit sent. Check the original owner record to confirm it.');
    });
  }
  async function finish() {
    if (!saved || saved.phase !== 'COMPLETE') return;
    await run(async () => {
      const state = await validated(saved);
      const checked = await readApproval(saved);
      if (checked.checkerSubjectRef !== state.declaration.checker) throw Error('Checker changed');
      await confirmConsumed(saved, checked);
      const raw = JSON.stringify(saved),
        key = `openpc:platform-handoff-assignment-history:v1:${saved.review.review.candidateDigest}`;
      if (localStorage.getItem(key) !== null && localStorage.getItem(key) !== raw)
        throw Error('History differs');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || !matches(saved)) throw Error('History unavailable');
      localStorage.removeItem(platformHandoffAssignmentKey);
      if (localStorage.getItem(platformHandoffAssignmentKey) !== null)
        throw Error('Original not cleared');
      setSaved(null);
      setMessage('Completed assignment review retained.');
    });
  }
  async function discardReview() {
    if (!saved || saved.phase !== 'REVIEWED') return;
    await run(async () => {
      if (
        governedMakerVerificationPresent(platformHandoffAssignmentKey) ||
        saved.actor.sessionId !== session[0] ||
        saved.actor.principalId !== session[2] ||
        saved.actor.participantId !== session[3] ||
        (session[4] && saved.actor.privacyDomainId !== session[4]) ||
        saved.actor.contextEpoch !== session[5] ||
        canonicalJson(saved.selection) !== canonicalJson(selected) ||
        !matches(saved)
      )
        throw Error('Saved review changed');
      const raw = JSON.stringify(saved),
        key = `openpc:platform-handoff-assignment-draft:v1:${saved.review.review.candidateDigest}`;
      if (localStorage.getItem(key) !== null && localStorage.getItem(key) !== raw)
        throw Error('Draft history differs');
      localStorage.setItem(key, raw);
      if (
        localStorage.getItem(key) !== raw ||
        !matches(saved) ||
        governedMakerVerificationPresent(platformHandoffAssignmentKey)
      )
        throw Error('Draft not retained');
      localStorage.removeItem(platformHandoffAssignmentKey);
      if (localStorage.getItem(platformHandoffAssignmentKey) !== null)
        throw Error('Draft not cleared');
      setSaved(null);
      setMessage('The unsubmitted review was retained.');
    });
  }
  if (
    grantLease.state === 'checking' ||
    platformLease.state === 'checking' ||
    query.isLoading ||
    (saved === undefined && held() && !message)
  )
    return (
      <DetailsSkeleton
        labels={['Preparation', 'Administrator', 'Assignment']}
        status="Loading successor assignment…"
      />
    );
  if (!held())
    return (
      <Box className="state">
        <h2>Assignment workflow unavailable in this tab</h2>
        <p>Close the other Platform or grant workflow tab and try again.</p>
        <Button
          onClick={() => {
            grantLease.retry();
            platformLease.retry();
          }}
        >
          Check again
        </Button>
      </Box>
    );
  if (query.isError || !query.data || saved === undefined)
    return (
      <Box className="state">
        <h2>Successor assignment unavailable</h2>
        <p>
          The owner could not verify the exact preparation in this Platform scope. Saved work
          remains unchanged.
        </p>
        <Button onClick={() => void query.refetch()}>Try again</Button>
        {saved?.phase === 'REVIEWED' && (
          <Button disabled={busy} onClick={() => void discardReview()}>
            Retain and discard unsubmitted review
          </Button>
        )}
      </Box>
    );
  const own =
    !saved ||
    (canonicalJson(saved.actor) === canonicalJson(simulationActor.parse(query.data.actor)) &&
      canonicalJson(saved.selection) === canonicalJson(selected));
  const savedGrant = saved ? assignmentGrant.safeParse(saved.review.review.proposedGrant) : null;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/platform/handoff">Platform authority handoff</BackLink>
      <h1>Prepare successor assignment</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        The consumed preparation fixes the administrator, role, envelope and permission bounds.
        Approval and effective access remain separate.
      </Text>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {!saved && (
        <dl className="mt-6">
          <DetailRow label="Administrator" help="The nominated successor administrator.">
            <CopyValue label="principal ID" value={selected.principalId} />
          </DetailRow>
          <DetailRow label="Assignment" help="The exact assignment from the preparation.">
            <CopyValue label="assignment ID" value={query.data.declaration.admin.assignmentId} />
          </DetailRow>
          <DetailRow label="Envelope" help="The declared administrator envelope.">
            <CopyValue label="envelope ID" value={query.data.declaration.admin.envelopeId} />
          </DetailRow>
        </dl>
      )}
      {!own ? (
        <Text role="alert">
          Another saved assignment belongs to a different Platform context or preparation.
        </Text>
      ) : !saved ? (
        <Box className="mt-6">
          <FloatingTextarea
            label="Reason"
            value={reason}
            maxLength={1024}
            onChange={(event) => setReason(event.target.value)}
          />
          <Flex className="mt-4 justify-end">
            <Button disabled={busy || reason.trim().length < 10} onClick={() => void preview()}>
              Review assignment
            </Button>
          </Flex>
        </Box>
      ) : !savedGrant?.success ? (
        <Text role="alert">The saved assignment cannot be read and remains unchanged.</Text>
      ) : (
        <Box className="mt-6">
          <PlatformHandoffAssignmentSummary grant={savedGrant.data} />
          <DetailRow label="Request" help="The retained local request phase.">
            {saved.phase}
          </DetailRow>
          <DetailRow label="Candidate digest" help="The exact candidate returned by the owner.">
            <CopyValue label="candidate digest" value={saved.review.review.candidateDigest} />
          </DetailRow>
          {saved.approvalId && (
            <Link
              className="mt-3 inline-flex text-[var(--ui-link)]"
              href={`/platform/handoff/assignments/reviews/${saved.approvalId}?${new URLSearchParams({ preparation: selected.preparationId, principal: selected.principalId })}`}
            >
              Open independent approval
            </Link>
          )}
          <Flex className="mt-4 flex-wrap justify-end gap-2">
            {saved.phase === 'REVIEWED' && (
              <>
                <Button
                  className="secondary"
                  disabled={busy || verificationBlocked}
                  onClick={() => void discardReview()}
                >
                  Discard unsubmitted review
                </Button>
                <Button
                  disabled={
                    busy ||
                    !saved.review.review.reviewExpiresAt ||
                    saved.review.review.reviewExpiresAt <= Date.now()
                  }
                  onClick={() => void submit()}
                >
                  Request approval
                </Button>
              </>
            )}
            {saved.phase === 'REQUESTED' && (
              <Button
                disabled={busy || verificationBlocked || approvalState !== 'APPROVED'}
                onClick={() => void commit()}
              >
                Commit approved assignment
              </Button>
            )}
            {saved.phase !== 'REVIEWED' && saved.phase !== 'COMPLETE' && (
              <Button disabled={busy} onClick={() => void check()}>
                Check original
              </Button>
            )}
            {saved.phase === 'COMPLETE' && (
              <Button disabled={busy} onClick={() => void finish()}>
                Retain completed request
              </Button>
            )}
          </Flex>
          <Text className="mt-3 text-sm text-[var(--ui-muted)]">
            If the review expires, this Platform owner does not provide a renewed sealed review. An
            unknown submission remains saved until its exact approval can be identified.
          </Text>
        </Box>
      )}
      {message && (
        <Text role="status" className="mt-3 text-sm">
          {message}
        </Text>
      )}
    </Box>
  );
}
