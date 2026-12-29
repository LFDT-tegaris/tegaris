'use client';
import { IdentityVerificationPanel } from './identity-verification-panel';
import Link from 'next/link';
import { BackLink } from './back-link';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useState } from 'react';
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
import { digestJson } from '../lib/deployment-transaction';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useParticipantEnvelopeLease } from '../lib/use-workflow-lease';
import {
  participantEnvelopeSnapshotSchema,
  participantEnvelopeApprovalSnapshotSchema,
  participantEnvelopeDetailSchema,
  readParticipantEnvelopeState,
  saveParticipantEnvelopeAttempt,
  clearParticipantEnvelopeAttempt,
  type ParticipantEnvelopeAttempt,
} from '../lib/participant-runtime-envelope';
import { CopyValue } from './copy-value';
import { BoundedReferences } from './bounded-references';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { actorKey, useSession } from './session';
const endpoint = '/api/v1/ui/rpc-access-workbench';
type Snapshot = z.infer<typeof participantEnvelopeApprovalSnapshotSchema>;
const exactReview = z.object({
  actor: simulationActor,
  approval: participantEnvelopeSnapshotSchema.shape.approvals.element,
  detail: participantEnvelopeDetailSchema,
});
const scope = z.object({
  runtime: z.object({
    participantIds: z.array(z.string()),
    privacyDomainIds: z.array(z.string()),
    resourceIds: z.array(z.string()),
    capabilityIds: z.array(z.string()),
    riskClasses: z.array(z.string()),
  }),
  administration: z.object({
    participantIds: z.array(z.string()),
    privacyDomainIds: z.array(z.string()),
    resourceIds: z.array(z.string()),
    actionIntentIds: z.array(z.string()),
    riskClasses: z.array(z.string()),
  }),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
  validFromNs: z.string().regex(/^\d+$/u),
  validUntilNs: z.string().regex(/^\d+$/u),
});

export function ParticipantEnvelopeReviews({ id }: { id?: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <Box aria-busy="true" className="h-40 animate-pulse rounded bg-[var(--ui-subtle)]" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return <Box className="state">Participant context is unavailable.</Box>;
  return (
    <ParticipantEnvelopeDecision
      key={JSON.stringify([...actorKey(session.data), id])}
      actor={actor.data}
      id={id}
    />
  );
}

/** Independently inspect and decide an exact Participant envelope candidate. */
function ParticipantEnvelopeDecision({ actor, id }: { actor: SimulationActor; id?: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useParticipantEnvelopeLease();
  const [page, setPage] = useState<Snapshot>(),
    [cursor, setCursor] = useState<string>(),
    [history, setHistory] = useState<(string | undefined)[]>([]);
  const [review, setReview] = useState<z.infer<typeof exactReview>>();
  const { approval: selected, detail } = review ?? {};
  const [reviewStepUp, setReviewStepUp] = useState<Snapshot['requiresStepUp']>();
  const readStep = id ? reviewStepUp : page?.requiresStepUp;
  const [pending, setPending] = useState<ParticipantEnvelopeAttempt | null>(null),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  async function current() {
    if (!lease.isHeld()) throw Error('Workflow lease unavailable');
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
  }
  async function read(after?: string) {
    await current();
    const params = new URLSearchParams({
      mode: 'participant-envelopes',
      section: 'approvals',
      ...(after ? { approvalCursor: after } : {}),
    });
    const response = await fetch(`${endpoint}?${params}`, { cache: 'no-store' });
    const value = participantEnvelopeApprovalSnapshotSchema.parse(
      response.ok ? await response.json() : undefined,
    );
    if (!sameSimulationActor(actor, value.actor)) throw Error('Approval context changed');
    await current();
    return value;
  }
  async function refresh(after?: string) {
    const value = await read(after);
    setPage(value);
    return value;
  }
  useEffect(() => {
    if (lease.state !== 'held') return;
    const state = readParticipantEnvelopeState(actor);
    if (
      state.kind !== 'available' ||
      state.review ||
      (state.attempt && state.attempt.command !== 'APPROVE')
    ) {
      setMessage('Saved envelope work needs reconciliation in its original workflow.');
      return;
    }
    setPending(state.attempt);
    const controller = new AbortController();
    if (id) {
      void readReview(controller.signal)
        .then((value) => {
          if (controller.signal.aborted) return;
          if ('requiresStepUp' in value) setReviewStepUp(value.requiresStepUp);
          else setReview(value);
        })
        .catch(() => {
          if (!controller.signal.aborted)
            setMessage('This envelope approval is unavailable in the current workspace.');
        });
    } else {
      void refresh(cursor).catch(() => setMessage('Approval records are unavailable.'));
    }
    return () => controller.abort();
  }, [
    lease.state,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
    cursor,
    id,
  ]);
  async function verifyCatalogue() {
    if (!readStep || busy) return;
    setBusy(true);
    try {
      await current();
      const step = readStep;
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
      if (id) {
        setReview(await requireReview());
        setReviewStepUp(undefined);
      } else await refresh(cursor);
    } catch {
      setMessage('Identity verification could not be confirmed.');
    } finally {
      setBusy(false);
    }
  }
  async function readReview(signal?: AbortSignal) {
    await current();
    const approvalId = z.uuidv7().parse(id);
    const ref = `urn:openpc:resource:${approvalId}`;
    const params = new URLSearchParams({
      mode: 'participant-envelopes',
      approvalRequestId: approvalId,
    });
    const response = await fetch(`${endpoint}?${params}`, { cache: 'no-store', signal });
    if (!response.ok) throw Error('Approval unavailable');
    const payload: unknown = await response.json();
    const gated = participantEnvelopeSnapshotSchema.safeParse(payload);
    if (gated.success && gated.data.requiresStepUp) {
      if (!sameSimulationActor(actor, gated.data.actor)) throw Error('Approval context changed');
      return { requiresStepUp: gated.data.requiresStepUp };
    }
    const value = exactReview.parse({
      ...exactReview.pick({ actor: true, approval: true }).parse(payload),
      detail: participantEnvelopeDetailSchema.parse(payload),
    });
    if (
      !sameSimulationActor(actor, value.actor) ||
      value.approval.approvalRequestId !== ref ||
      value.detail.approvalRequestId !== ref ||
      value.detail.candidateDigest !== value.approval.candidateDigest ||
      value.detail.resourceRef !==
        `urn:openpc:resource:${String(value.detail.candidate.envelopeId ?? '')}`
    )
      throw Error('Candidate differs');
    const bounds = scope.safeParse(value.detail.candidate.usable);
    if (bounds.success) {
      const facets = [bounds.data.runtime, bounds.data.administration].filter(
        (facet) => facet.resourceIds.length,
      );
      if (
        !facets.length ||
        facets.some(
          (facet) =>
            !facet.participantIds.includes(actor.participantId) ||
            !facet.privacyDomainIds.includes(actor.privacyDomainId),
        )
      )
        throw Error('Candidate scope differs');
    } else if (!value.detail.envelope?.privacyDomainIds.includes(actor.privacyDomainId)) {
      throw Error('Candidate scope unavailable');
    }
    await current();
    return value;
  }
  async function requireReview() {
    const value = await readReview();
    if ('requiresStepUp' in value) {
      setReviewStepUp(value.requiresStepUp);
      throw Error('Fresh verification required');
    }
    return value;
  }
  async function reconcile(original: ParticipantEnvelopeAttempt) {
    if (original.approvalRequestId !== id) throw Error('Original approval differs');
    const exact = await requireReview();
    const found = exact.approval;
    if (
      found.candidateDigest !== original.candidateDigest ||
      exact.detail.resourceRef !== `urn:openpc:resource:${original.resourceId}` ||
      found.makerSubjectRef !== original.makerSubjectRef ||
      !original.expectedRevision ||
      BigInt(found.revision) <= BigInt(original.expectedRevision) ||
      found.state !== 'APPROVED' ||
      found.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}`
    )
      throw Error('Original decision not confirmed');
    clearParticipantEnvelopeAttempt(original);
    setPending(null);
    setReview(exact);
    setMessage(
      'The independent decision is approved. Maker execution and runtime adoption remain separate.',
    );
  }
  async function approve() {
    if (!id || !selected || !detail || pending || busy) return;
    setBusy(true);
    setMessage('');
    try {
      const currentReview = await requireReview();
      const fresh = currentReview.approval;
      if (currentReview.detail.resourceRef !== detail.resourceRef) throw Error('Candidate differs');
      const step = fresh?.stepUp;
      if (
        !fresh ||
        fresh.state !== 'REQUESTED' ||
        fresh.candidateDigest !== detail.candidateDigest ||
        fresh.revision !== selected.revision ||
        fresh.makerSubjectRef === `urn:openpc:resource:${actor.principalId}` ||
        ![null, `urn:openpc:resource:${actor.principalId}`].includes(fresh.checkerSubjectRef) ||
        !step ||
        step.actionIntentId !== onboardingActions.approveRequest ||
        step.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        step.resourceId !== id ||
        step.resourceDigest !==
          (await digestJson({
            actionIntentId: onboardingActions.approveRequest,
            approvalRequestId: fresh.approvalRequestId,
            candidateDigest: fresh.candidateDigest,
            expectedRevision: fresh.revision,
            decision: 'APPROVE',
          }))
      )
        throw Error('Decision binding changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: id,
        candidateDigest: fresh.candidateDigest,
        step,
        isCurrent: lease.isHeld,
        verifyCurrent: async () => {
          await current();
        },
      });
      await current();
      const reread = await requireReview();
      const after = reread.approval;
      if (
        reread.detail.resourceRef !== detail.resourceRef ||
        after.state !== 'REQUESTED' ||
        after.revision !== fresh.revision ||
        after.candidateDigest !== fresh.candidateDigest ||
        JSON.stringify(after.stepUp) !== JSON.stringify(step)
      )
        throw Error('Decision changed');
      const original: ParticipantEnvelopeAttempt = {
        actor,
        command: 'APPROVE',
        resourceId: z.uuid().parse(detail.resourceRef.slice(-36)),
        approvalRequestId: id,
        candidateDigest: fresh.candidateDigest,
        expectedRevision: fresh.revision,
        makerSubjectRef: fresh.makerSubjectRef,
      };
      saveParticipantEnvelopeAttempt(original);
      setPending(original);
      const response = await fetch(endpoint, {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'APPROVE',
          approvalRequestId: id,
          candidateDigest: fresh.candidateDigest,
        }),
      });
      if (!response.ok) throw Error('Original decision unconfirmed');
      await reconcile(original);
    } catch {
      setMessage('The original decision could not be confirmed. Check it before retrying.');
    } finally {
      setBusy(false);
    }
  }
  const bounds = detail ? scope.safeParse(detail.candidate.usable) : undefined;
  const reviewed = bounds?.success ? bounds.data : undefined;
  const resourceRefs = reviewed
    ? [...reviewed.runtime.resourceIds, ...reviewed.administration.resourceIds]
    : (detail?.envelope?.resourceIds ?? []);
  return (
    <Box className="w-full min-w-0">
      <BackLink href={id ? '/envelopes/reviews' : '/envelopes'}>
        {id ? 'Envelope approvals' : 'Permission envelopes'}
      </BackLink>
      <h1>{id ? 'Envelope approval' : 'Envelope approvals'}</h1>
      {readStep ? (
        <IdentityVerificationPanel
          description="Verify your authenticator to view envelope approvals."
          busy={busy}
          disabled={verificationBlocked}
          onVerify={() => void verifyCatalogue()}
        >
          <GovernedMakerVerificationNotice blocked={verificationBlocked} />
        </IdentityVerificationPanel>
      ) : !id ? (
        <>
          <Flex className="mt-4 items-center">
            <CursorPagination
              busy={busy}
              canPrevious={history.length > 0}
              canNext={Boolean(page?.approvalNextCursor)}
              onPrevious={() => {
                setCursor(history.at(-1));
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(page?.approvalNextCursor ?? undefined);
              }}
            />
          </Flex>
          <DataTable busy={!page || busy}>
            <thead>
              <tr>
                <th>Approval</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            {!page ? (
              <TableSkeleton columns={3} />
            ) : (
              <tbody>
                {page.approvals.map((row) => (
                  <tr key={row.approvalRequestId}>
                    <td>Approval …{row.approvalRequestId.slice(-8)}</td>
                    <td>
                      <StatusBadge label={row.state} />
                    </td>
                    <td>
                      {(!pending ||
                        row.approvalRequestId ===
                          `urn:openpc:resource:${pending.approvalRequestId}`) && (
                        <Button asChild size="sm" variant="outline">
                          <Link href={`/envelopes/reviews/${row.approvalRequestId.slice(-36)}`}>
                            Review
                          </Link>
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
        </>
      ) : !review && !message ? (
        <Text role="status">Loading envelope approval…</Text>
      ) : null}
      {selected && detail && !readStep && (
        <Box className="mt-6">
          <h2 className="font-semibold">Review details</h2>
          {!reviewed && detail.envelope && selected.state === 'APPROVED' && (
            <Text className="mt-2 text-sm text-[var(--ui-muted)]">
              Permission bounds below come from the current envelope record.
            </Text>
          )}
          <dl className="mt-3">
            <DetailRow label="Status" help="The approval owner's recorded state.">
              <StatusBadge label={selected.state} />
            </DetailRow>
            <DetailRow label="Approval ID" help="The original approval.">
              <CopyValue label="approval ID" value={selected.approvalRequestId} />
            </DetailRow>
            <DetailRow label="Candidate digest" help="The exact reviewed candidate.">
              <CopyValue label="candidate digest" value={detail.candidateDigest} />
            </DetailRow>
            <DetailRow label="Resources" help="The recorded resource bounds.">
              {resourceRefs.length ? (
                <BoundedReferences label="resource reference" values={resourceRefs} />
              ) : (
                'None'
              )}
            </DetailRow>
            <DetailRow label="Capabilities" help="The permitted runtime operations.">
              {reviewed?.runtime.capabilityIds.join(', ') ||
                detail.envelope?.capabilityIds?.join(', ') ||
                'None'}
            </DetailRow>
            <DetailRow label="Risk classes" help="The bounded risk classes.">
              {reviewed
                ? [...reviewed.runtime.riskClasses, ...reviewed.administration.riskClasses].join(
                    ', ',
                  )
                : detail.envelope?.riskClasses?.join(', ')}
            </DetailRow>
            <DetailRow label="Valid until" help="The end of the envelope validity.">
              {reviewed
                ? new Date(Number(BigInt(reviewed.validUntilNs) / 1_000_000n)).toLocaleString()
                : detail.envelope?.validUntil
                  ? new Date(detail.envelope.validUntil).toLocaleString()
                  : 'Not recorded'}
            </DetailRow>
            <DetailRow
              label="Approval per request"
              help="Whether each request requires independent approval."
            >
              {(reviewed?.makerCheckerRequired ?? detail.envelope?.makerCheckerRequired)
                ? 'Required'
                : 'Not required'}
            </DetailRow>
            <DetailRow
              label="WebAuthn per request"
              help="Whether each request requires authentication."
            >
              {(reviewed?.stepUpRequired ?? detail.envelope?.stepUpRequired)
                ? 'Required'
                : 'Not required'}
            </DetailRow>
          </dl>
          {selected.state === 'REQUESTED' && selected.stepUp && (
            <Flex className="mt-4 justify-end">
              <Button
                className="primary cursor-pointer"
                disabled={busy || !!pending || verificationBlocked}
                onClick={() => void approve()}
              >
                Verify and approve
              </Button>
            </Flex>
          )}
        </Box>
      )}
      {pending && pending.approvalRequestId !== id && (
        <Box className="mt-5">
          <Link
            href={`/envelopes/reviews/${pending.approvalRequestId}`}
            className="text-[var(--ui-link)]"
          >
            Open the saved decision
          </Link>
        </Box>
      )}
      {pending && pending.approvalRequestId === id && (
        <Box className="mt-5">
          <Text role="alert">The original decision remains saved until the owner confirms it.</Text>
          <Button
            className="mt-3"
            variant="outline"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              void reconcile(pending)
                .catch(() => setMessage('The original decision is not yet confirmed.'))
                .finally(() => setBusy(false));
            }}
          >
            Check original decision
          </Button>
        </Box>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && (
        <Text role="status" className="mt-4 text-sm">
          {message}
        </Text>
      )}
    </Box>
  );
}
