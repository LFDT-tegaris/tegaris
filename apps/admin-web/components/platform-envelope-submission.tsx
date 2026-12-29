'use client';
import { BackLink } from './back-link';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  platformMakerActor,
  platformMakerStep,
  platformMakerLegacyKey,
  platformMakerOriginalKey,
  platformMakerReviewKey,
  samePlatformMakerActor,
  type PlatformMakerActor,
} from '../lib/platform-envelope-maker';
import {
  originalSubmission,
  savedSubmission,
  submissionHistoryKey,
  submissionOriginalKey,
  submissionReview,
  submissionReviewKey,
  type OriginalSubmission,
  type SavedSubmission,
} from '../lib/platform-envelope-submission';
import { usePlatformEnvelopeMakerLease } from '../lib/use-workflow-lease';
import { hasPlatformBootstrapOriginal } from '../lib/platform-bootstrap-custody';
import { actorKey, useSession } from './session';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';

const owner = z.object({
  actor: platformMakerActor.extend({
    contextMode: z.literal('PLATFORM'),
    privacyDomainId: z.uuid(),
  }),
  requiresStepUp: platformMakerStep.optional(),
  checkers: z
    .array(z.object({ principalId: z.uuid(), displayName: z.string() }))
    .max(50)
    .optional(),
  items: z
    .array(
      z.object({
        participant: z.object({ participantId: z.uuid() }),
        envelopes: z.array(
          z.object({
            effect: z.object({
              id: z.uuid(),
              participantId: z.uuid(),
              state: z.string(),
              revision: z.string().optional(),
              privacyDomainIds: z.array(z.uuid()),
              semanticDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/u),
              validUntil: z.iso.datetime().nullable(),
            }),
          }),
        ),
      }),
    )
    .optional(),
});
const approval = z.object({
  actor: platformMakerActor.extend({
    contextMode: z.literal('PLATFORM'),
    privacyDomainId: z.uuid(),
  }),
  approvalsLoaded: z.literal(true),
  approvals: z
    .array(
      z.object({
        approvalRequestId: z.string(),
        actionIntentId: z.string(),
        candidateDigest: z.string(),
        state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
        makerSubjectRef: z.string(),
        checkerSubjectRef: z.string().nullable(),
      }),
    )
    .length(1),
});
const conflictingKeys = [
  platformMakerLegacyKey,
  platformMakerOriginalKey,
  platformMakerReviewKey,
  'openpc:platform-bootstrap-decision-original:v1',
  'openpc:platform-bootstrap-maker-original:v1',
  'openpc:platform-envelope-decision-original:v1',
  'openpc:platform-authority-proof-original:v1',
];
async function hash(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((item) => item.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function command(value: unknown) {
  const response = await fetch('/api/v1/ui/rpc-access-workbench', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(value),
  });
  if (!response.ok) throw Error('Owner response unavailable');
  return response.json() as Promise<unknown>;
}
export function PlatformEnvelopeSubmission({
  participantId,
  envelopeId,
  after,
}: {
  participantId: string;
  envelopeId: string;
  after?: string;
}) {
  const session = useSession();
  const actor = platformMakerActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton
        labels={['Workspace', 'Envelope', 'Independent checker']}
        status="Loading submission…"
      />
    );
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context unavailable</h2>
        <p>Select an authorized Platform session.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${participantId}:${envelopeId}`}
      actor={actor.data}
      participantId={participantId}
      envelopeId={envelopeId}
      after={after}
    />
  );
}
function Scoped({
  actor,
  participantId,
  envelopeId,
  after,
}: {
  actor: PlatformMakerActor;
  participantId: string;
  envelopeId: string;
  after?: string;
}) {
  const lease = usePlatformEnvelopeMakerLease(),
    active = useRef(false),
    running = useRef(false);
  const verificationBlocked = useGovernedMakerVerification();
  const [loaded, setLoaded] = useState(false),
    [saved, setSaved] = useState<SavedSubmission | null | undefined>(),
    [pending, setPending] = useState<OriginalSubmission | null | undefined>(),
    [message, setMessage] = useState(''),
    [busy, setBusy] = useState(false);
  const [checker, setChecker] = useState(''),
    [reason, setReason] = useState(
      'Submit the Platform-root RPC envelope for independent approval.',
    );
  const query = useQuery({
    queryKey: [
      'platform-envelope-submission-owner',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      actor.role,
      participantId,
      envelopeId,
      after,
    ],
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => readOwner(signal),
  });
  useEffect(() => {
    active.current = true;
    try {
      setSaved(readSaved());
      setPending(readPending());
    } catch {
      setSaved(undefined);
      setPending(undefined);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  function readSaved() {
    const raw = localStorage.getItem(submissionReviewKey);
    return raw !== null ? savedSubmission.parse(JSON.parse(raw)) : null;
  }
  function readPending() {
    const raw = localStorage.getItem(submissionOriginalKey);
    return raw !== null ? originalSubmission.parse(JSON.parse(raw)) : null;
  }
  function exact(value: unknown, actual: unknown) {
    return canonicalJson(value) === canonicalJson(actual);
  }
  function ensureSaved(value: SavedSubmission) {
    if (!lease.isHeld() || !exact(readSaved(), value)) throw Error('Review changed');
  }
  function ensurePending(value: OriginalSubmission) {
    if (!lease.isHeld() || !exact(readPending(), value)) throw Error('Original changed');
  }
  function conflicts() {
    return (
      hasPlatformBootstrapOriginal() ||
      conflictingKeys.some((key) => localStorage.getItem(key) !== null)
    );
  }
  async function current(signal?: AbortSignal) {
    const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
    const value = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(platformMakerActor)
      .parse(response.ok ? await response.json() : undefined);
    if (!samePlatformMakerActor(actor, value)) throw Error('Session changed');
  }
  async function readOwner(signal?: AbortSignal) {
    const params = new URLSearchParams({
      mode: 'platform',
      participantId,
      ...(after ? { envelopeAfter: after } : {}),
    });
    const response = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
      cache: 'no-store',
      signal,
    });
    const value = owner.parse(response.ok ? await response.json() : undefined);
    if (
      !samePlatformMakerActor(actor, { ...value.actor, privacyDomainId: actor.privacyDomainId }) ||
      (actor.privacyDomainId && actor.privacyDomainId !== value.actor.privacyDomainId)
    )
      throw Error('Owner context changed');
    if (
      !value.requiresStepUp &&
      (value.items?.length !== 1 ||
        value.items[0]!.participant.participantId !== participantId ||
        value.items[0]!.envelopes.some(({ effect }) => effect.participantId !== participantId))
    )
      throw Error('Target changed');
    await current(signal);
    return value;
  }
  function target(value: z.infer<typeof owner>) {
    const rows = value.items?.[0]?.envelopes.filter(({ effect }) => effect.id === envelopeId) ?? [];
    if (
      value.requiresStepUp ||
      rows.length !== 1 ||
      rows[0]!.effect.state !== 'DRAFT' ||
      rows[0]!.effect.revision !== '1' ||
      rows[0]!.effect.privacyDomainIds.length !== 1
    )
      throw Error('Draft unavailable');
    const item = rows[0]!.effect;
    if (item.validUntil && Date.parse(item.validUntil) <= Date.now() + 5 * 60_000)
      throw Error('Envelope validity is too short');
    return item;
  }
  async function valid(value: SavedSubmission, ownerValue: z.infer<typeof owner>) {
    if (value.reservationId) throw Error('Previous reservation needs attention');
    if (
      !samePlatformMakerActor(value.actor, actor) ||
      ownerValue.actor.privacyDomainId !== value.ownerPrivacyDomainId
    )
      throw Error('Review context changed');
    const item = target(ownerValue),
      r = value.value.review;
    if (
      r.resourceId !== envelopeId ||
      r.targetParticipantId !== participantId ||
      r.targetPrivacyDomainId !== item.privacyDomainIds[0] ||
      r.candidateDigest !== item.semanticDigest ||
      r.checkerPrincipalId === actor.principalId ||
      !ownerValue.checkers?.some((x) => x.principalId === r.checkerPrincipalId) ||
      r.stepUp.actionIntentId !== onboardingActions.createApproval ||
      r.stepUp.actionIntentDigest !== onboardingActionDigests.createApproval ||
      r.stepUp.resourceId !== envelopeId
    )
      throw Error('Review changed');
    const body = {
      actionIntentId: onboardingActions.createApproval,
      actionIntentDigest: onboardingActionDigests.createApproval,
      candidateDigest: r.candidateDigest,
      makerSubjectRef: `urn:openpc:resource:${actor.principalId}`,
      checkerSubjectRef: `urn:openpc:resource:${r.checkerPrincipalId}`,
      reason: r.reason,
    };
    if (r.stepUp.resourceDigest !== (await hash(body))) throw Error('Approval intent changed');
  }
  async function readApproval(id: string, value: SavedSubmission) {
    const params = new URLSearchParams({ mode: 'platform-handoff', approvalRequestId: id });
    const response = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
      cache: 'no-store',
    });
    const result = approval.parse(response.ok ? await response.json() : undefined),
      record = result.approvals[0]!;
    if (
      !samePlatformMakerActor(actor, { ...result.actor, privacyDomainId: actor.privacyDomainId }) ||
      result.actor.privacyDomainId !== value.ownerPrivacyDomainId ||
      record.approvalRequestId !== `urn:openpc:resource:${id}` ||
      record.actionIntentId !== onboardingActions.updateParticipant ||
      record.candidateDigest !== value.value.review.candidateDigest ||
      record.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      record.checkerSubjectRef !== `urn:openpc:resource:${value.value.review.checkerPrincipalId}`
    )
      throw Error('Approval mismatch');
    await current();
    return record;
  }
  async function prepare() {
    if (running.current || !loaded || saved !== null || pending !== null || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      if (conflicts() || readSaved() || readPending() || actor.role !== 'operator')
        throw Error('Saved work exists');
      const fresh = await readOwner(),
        item = target(fresh),
        selected = checker;
      if (
        !fresh.checkers?.some(
          (entry) => entry.principalId === selected && selected !== actor.principalId,
        ) ||
        reason.trim().length < 10
      )
        throw Error('Checker or reason unavailable');
      const result = submissionReview.parse(
        await command({
          command: 'PREVIEW_SUBMIT',
          targetParticipantId: participantId,
          targetPrivacyDomainId: item.privacyDomainIds[0],
          checkerPrincipalId: selected,
          envelopeId,
          reason: reason.trim(),
        }),
      );
      const next = savedSubmission.parse({
        actor,
        ownerPrivacyDomainId: fresh.actor.privacyDomainId,
        ...(after ? { after } : {}),
        value: result,
      });
      if (
        result.approvalRequestId ||
        result.review.reason !== reason.trim() ||
        result.review.checkerPrincipalId !== selected
      )
        throw Error('Unexpected review');
      await valid(next, await readOwner());
      if (!active.current || !lease.isHeld() || conflicts() || readSaved() || readPending())
        throw Error('Saved work changed');
      localStorage.setItem(submissionReviewKey, JSON.stringify(next));
      ensureSaved(next);
      setSaved(next);
      setMessage('Review the exact request. No approval has been requested yet.');
    } catch {
      setMessage(
        'The exact submission review could not be confirmed. Existing work remains unchanged.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function adopt(id: string, value: SavedSubmission, original: OriginalSubmission) {
    if (original.approvalId !== id) throw Error('Original approval changed');
    await readApproval(id, value);
    await current();
    ensurePending(original);
    ensureSaved(value);
    const next = { ...value, value: { ...value.value, approvalRequestId: id } };
    localStorage.setItem(submissionReviewKey, JSON.stringify(next));
    ensureSaved(next);
    localStorage.removeItem(submissionOriginalKey);
    if (readPending()) throw Error('Original retained');
    setSaved(next);
    setPending(null);
    setMessage('The exact approval request was found. Check its current status in approvals.');
  }
  async function submit() {
    if (running.current || !saved || pending || saved.value.approvalRequestId || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    let original: OriginalSubmission | undefined;
    try {
      ensureSaved(saved);
      if (conflicts() || readPending()) throw Error('Other work exists');
      await valid(saved, await readOwner());
      original = {
        actor,
        ownerPrivacyDomainId: saved.ownerPrivacyDomainId,
        targetParticipantId: participantId,
        envelopeId,
        candidateDigest: saved.value.review.candidateDigest,
        phase: 'ASSERTING',
      };
      localStorage.setItem(submissionOriginalKey, JSON.stringify(original));
      ensurePending(original);
      setPending(original);
      const step = saved.value.review.stepUp;
      await performGovernedMakerStepUp({
        actor: [
          actor.sessionId,
          actor.principalId,
          actor.participantId,
          actor.privacyDomainId ?? null,
          actor.contextEpoch,
          actor.role,
        ],
        originalRef: envelopeId,
        candidateDigest: original.candidateDigest,
        scope: { participantId, ownerPrivacyDomainId: original.ownerPrivacyDomainId },
        step,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          !!original &&
          exact(readPending(), original) &&
          exact(readSaved(), saved),
        verifyCurrent: async () => {
          await current();
          ensurePending(original!);
          ensureSaved(saved);
        },
      });
      await valid(saved, await readOwner());
      ensureSaved(saved);
      ensurePending(original);
      if (conflicts()) throw Error('Other work exists');
      original = { ...original, phase: 'DISPATCHING' };
      localStorage.setItem(submissionOriginalKey, JSON.stringify(original));
      ensurePending(original);
      setPending(original);
      const response = submissionReview.parse(
        await command({ command: 'SUBMIT', reviewToken: saved.value.reviewToken }),
      );
      if (!response.approvalRequestId || !exact(response.review, saved.value.review))
        throw Error('Approval response changed');
      ensurePending(original);
      ensureSaved(saved);
      original = { ...original, approvalId: response.approvalRequestId };
      localStorage.setItem(submissionOriginalKey, JSON.stringify(original));
      ensurePending(original);
      setPending(original);
      await adopt(response.approvalRequestId, saved, original);
    } catch {
      if (original?.phase === 'ASSERTING' && !governedMakerVerificationPresent()) {
        try {
          ensurePending(original);
          localStorage.removeItem(submissionOriginalKey);
          setPending(null);
        } catch {}
      }
      if (active.current)
        setMessage(
          original?.phase === 'DISPATCHING'
            ? 'The original submission is unconfirmed. Check it before another attempt.'
            : 'The approval request was not dispatched. Check the review and authentication.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function clearUndispatched() {
    if (
      running.current ||
      !saved ||
      !pending ||
      pending.phase !== 'ASSERTING' ||
      !lease.isHeld() ||
      governedMakerVerificationPresent()
    )
      return;
    running.current = true;
    setBusy(true);
    try {
      ensureSaved(saved);
      ensurePending(pending);
      if (
        !samePlatformMakerActor(pending.actor, actor) ||
        pending.ownerPrivacyDomainId !== saved.ownerPrivacyDomainId ||
        pending.reservationId !== saved.reservationId ||
        pending.targetParticipantId !== participantId ||
        pending.envelopeId !== envelopeId ||
        pending.candidateDigest !== saved.value.review.candidateDigest
      )
        throw Error('Original changed');
      await current();
      ensurePending(pending);
      ensureSaved(saved);
      localStorage.removeItem(submissionOriginalKey);
      if (readPending()) throw Error('Original retained');
      setPending(null);
      setMessage('The approval request was not dispatched. The review remains saved.');
    } catch {
      if (active.current) setMessage('The original could not be checked. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function check() {
    if (running.current || !saved || !pending || pending.phase !== 'DISPATCHING' || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    try {
      ensureSaved(saved);
      ensurePending(pending);
      if (
        !samePlatformMakerActor(pending.actor, actor) ||
        pending.ownerPrivacyDomainId !== saved.ownerPrivacyDomainId ||
        pending.reservationId !== saved.reservationId ||
        pending.targetParticipantId !== participantId ||
        pending.envelopeId !== envelopeId ||
        pending.candidateDigest !== saved.value.review.candidateDigest
      )
        throw Error('Original changed');
      if (!pending.approvalId) throw Error('Original approval ID unavailable');
      await adopt(pending.approvalId, saved, pending);
    } catch {
      if (active.current)
        setMessage(
          'The original approval could not be confirmed. It remains saved; a missing record does not prove failure.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function retain() {
    if (running.current || !saved || pending || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      ensureSaved(saved);
      if (saved.value.approvalRequestId) await readApproval(saved.value.approvalRequestId, saved);
      else await current();
      ensureSaved(saved);
      if (readPending()) throw Error('Original pending');
      const raw = localStorage.getItem(submissionHistoryKey),
        history = raw !== null ? z.array(savedSubmission).max(1000).parse(JSON.parse(raw)) : [];
      if (!history.some((item) => exact(item, saved)))
        localStorage.setItem(submissionHistoryKey, JSON.stringify([...history, saved]));
      const retained = z
        .array(savedSubmission)
        .max(1001)
        .parse(JSON.parse(localStorage.getItem(submissionHistoryKey) ?? 'null'));
      if (!retained.some((item) => exact(item, saved))) throw Error('History unavailable');
      ensureSaved(saved);
      if (readPending()) throw Error('Original pending');
      localStorage.removeItem(submissionReviewKey);
      if (readSaved()) throw Error('Review retained');
      setSaved(null);
      setMessage(
        saved.value.approvalRequestId
          ? 'The approval request was retained. Follow its status in the approvals tab.'
          : 'The review was retained. No approval was requested.',
      );
    } catch {
      if (active.current)
        setMessage('The original could not be retained safely. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  const own =
    !!saved &&
    samePlatformMakerActor(saved.actor, actor) &&
    saved.value.review.targetParticipantId === participantId &&
    saved.value.review.resourceId === envelopeId;
  const row = query.data?.items?.[0]?.envelopes.find(
    ({ effect }) => effect.id === envelopeId,
  )?.effect;
  const nearExpiry = Boolean(
    row?.validUntil && Date.parse(row.validUntil) <= Date.now() + 5 * 60_000,
  );
  const checkers =
    query.data?.checkers
      ?.filter((entry) => entry.principalId !== actor.principalId)
      .map((entry) => ({ value: entry.principalId, label: entry.displayName })) ?? [];
  return (
    <Box className="max-w-[1000px]">
      <BackLink href={`/platform/participants/${participantId}/authority`}>
        Permission envelopes
      </BackLink>
      <h1>Request envelope approval</h1>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Request independent review of this draft. Approval and activation are separate steps.
      </Text>
      {(lease.state === 'busy' || lease.state === 'unavailable') && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Envelope work is open elsewhere or browser coordination is unavailable.
        </Text>
      )}
      {(!loaded || (saved === null && query.isLoading)) && (
        <DetailsSkeleton
          labels={['Envelope', 'Recorded state', 'Independent checker']}
          status="Checking envelope…"
        />
      )}
      {loaded && (saved === undefined || pending === undefined) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Saved envelope work could not be read. It remains preserved.
        </Text>
      )}
      {loaded && !saved && pending && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved submission cannot be matched to its review. It remains preserved.
        </Text>
      )}
      {loaded && saved && !own && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved submission belongs to another session or envelope. Return to its original
          workspace.
        </Text>
      )}
      {query.isError && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
          Envelope details are unavailable. Return to permission envelopes and check the owner
          record.
        </Text>
      )}
      {query.data?.requiresStepUp && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Verify your Platform session on the permission envelopes page before requesting approval.
        </Text>
      )}
      {loaded && own && saved && (
        <Box className="mt-6">
          {saved.reservationId && (
            <Text role="alert" className="mb-4 text-sm text-[var(--ui-warning)]">
              This earlier review used an unverified reservation. Retain it without submitting and
              prepare a new review. If a request was dispatched, preserve the original and check its
              owner state.
            </Text>
          )}
          <h2>Exact submission</h2>
          <dl className="mt-3">
            <DetailRow label="Envelope" help="The draft envelope being reviewed.">
              <CopyValue value={envelopeId} label="envelope ID" />
            </DetailRow>
            <DetailRow label="Candidate digest" help="The exact owner-recorded envelope digest.">
              <CopyValue value={saved.value.review.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow label="Independent checker" help="The checker selected for this approval.">
              <CopyValue value={saved.value.review.checkerPrincipalId} label="checker ID" />
            </DetailRow>
            <DetailRow label="Reason" help="Included in the approval request.">
              {saved.value.review.reason}
            </DetailRow>
            <DetailRow label="Approval" help="A request is distinct from activation.">
              {saved.value.approvalRequestId ? (
                <CopyValue value={saved.value.approvalRequestId} label="approval ID" />
              ) : (
                'Not yet confirmed'
              )}
            </DetailRow>
          </dl>
          <Flex className="mt-5 flex-wrap justify-end gap-2">
            {!pending && !saved.value.approvalRequestId && (
              <Button
                variant="outline"
                disabled={busy || lease.state !== 'held'}
                onClick={() => void retain()}
              >
                Retain review
              </Button>
            )}
            {pending?.phase === 'ASSERTING' ? (
              <Button
                variant="outline"
                disabled={busy || verificationBlocked || lease.state !== 'held'}
                onClick={() => void clearUndispatched()}
              >
                Check undispatched request
              </Button>
            ) : pending?.phase === 'DISPATCHING' && pending.approvalId ? (
              <Button
                variant="outline"
                disabled={busy || lease.state !== 'held'}
                onClick={() => void check()}
              >
                Check original request
              </Button>
            ) : !pending && !saved.value.approvalRequestId ? (
              <Button
                className="primary"
                disabled={
                  busy ||
                  verificationBlocked ||
                  lease.state !== 'held' ||
                  Boolean(saved.reservationId)
                }
                onClick={() => void submit()}
              >
                Authenticate and request approval
              </Button>
            ) : null}
            {!pending && saved.value.approvalRequestId && (
              <Button
                className="primary"
                disabled={busy || lease.state !== 'held'}
                onClick={() => void retain()}
              >
                Retain and continue
              </Button>
            )}
          </Flex>
          {pending?.phase === 'DISPATCHING' && !pending.approvalId && (
            <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
              The owner did not return an approval ID. The original remains saved and cannot be
              uniquely reconciled through the current interface. Do not submit again.{' '}
              <Link
                href={`/platform/participants/${participantId}/authority/reviews`}
                className="text-[var(--ui-link)] underline"
              >
                View approval records
              </Link>
              .
            </Text>
          )}
        </Box>
      )}
      {loaded && saved === null && pending === null && row && !query.data?.requiresStepUp && (
        <Box className="mt-6">
          <dl>
            <DetailRow label="Envelope" help="The owner-recorded draft.">
              <CopyValue value={row.id} label="envelope ID" />
            </DetailRow>
            <DetailRow label="Recorded state" help="Owner state, separate from runtime adoption.">
              {row.state}
            </DetailRow>
            <DetailRow label="Candidate digest" help="The exact envelope digest.">
              <CopyValue value={row.semanticDigest} label="candidate digest" />
            </DetailRow>
          </dl>
          {nearExpiry && (
            <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
              This envelope has expired or has less than five minutes of validity remaining. Check
              its owner record before requesting approval.
            </Text>
          )}
          <Box className="mt-5 max-w-[650px]">
            <FloatingChakraSelect
              label="Independent checker"
              placeholder="Select a checker"
              required
              value={checker}
              onChange={setChecker}
              options={checkers}
            />
            <FloatingTextarea
              label="Reason"
              required
              maxLength={1024}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
          </Box>
          <Flex className="mt-5 justify-end">
            <Button
              className="primary"
              disabled={
                busy ||
                lease.state !== 'held' ||
                actor.role !== 'operator' ||
                row.state !== 'DRAFT' ||
                row.revision !== '1' ||
                nearExpiry ||
                !checker ||
                reason.trim().length < 10
              }
              onClick={() => void prepare()}
            >
              Review exact request
            </Button>
          </Flex>
        </Box>
      )}
      {loaded &&
        saved === null &&
        pending === null &&
        !query.isLoading &&
        !query.isError &&
        !query.data?.requiresStepUp &&
        !row && (
          <Text className="mt-4 text-sm text-[var(--ui-warning)]">
            This envelope is not present on the selected owner page. Return to the list and select
            it again.
          </Text>
        )}
      {message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
    </Box>
  );
}
