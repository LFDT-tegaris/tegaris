'use client';
import { IdentityVerificationPanel } from './identity-verification-panel';
import { BackLink } from './back-link';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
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
  samePlatformMakerActor,
  type PlatformMakerActor,
} from '../lib/platform-envelope-maker';
import { usePlatformEnvelopeMakerLease } from '../lib/use-workflow-lease';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingTextarea } from './floating-field';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { useSession } from './session';

const actionId = 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1';
const actionDigest = 'sha256:a3de751c7a68380154458c737a54b0d7de5328e33f83b8e37bd5ef610b2304c4';
const reviewSchema = z.object({
  reviewToken: z.string().min(80),
  approvalRequestId: z.uuid().optional(),
  review: z.object({
    kind: z.literal('ACTIVATE_ENVELOPE'),
    targetParticipantId: z.uuid(),
    targetPrivacyDomainId: z.uuid(),
    checkerPrincipalId: z.uuid(),
    resourceId: z.uuid(),
    candidateDigest: z.string(),
    expectedRevision: z.literal('3'),
    reason: z.string(),
    reviewExpiresAt: z.number().int(),
    stepUp: platformMakerStep,
  }),
});
const savedSchema = z.object({ actor: platformMakerActor, value: reviewSchema });
const ownerSchema = z.object({
  actor: platformMakerActor.extend({ privacyDomainId: z.uuid() }),
  requiresStepUp: platformMakerStep.optional(),
  checkers: z.array(z.object({ principalId: z.uuid(), displayName: z.string() })).optional(),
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
              validUntil: z.iso.datetime().nullable(),
            }),
          }),
        ),
      }),
    )
    .optional(),
});
const approvalSchema = z.object({
  actor: platformMakerActor.extend({ privacyDomainId: z.uuid() }),
  approvalsLoaded: z.literal(true),
  approvals: z
    .array(
      z.object({
        approvalRequestId: z.string(),
        actionIntentId: z.string(),
        candidateDigest: z.string(),
        state: z.string(),
        makerSubjectRef: z.string(),
        checkerSubjectRef: z.string().nullable(),
      }),
    )
    .length(1),
});
async function digest(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((v) => v.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function post(body: unknown) {
  const r = await fetch('/api/v1/ui/rpc-access-workbench', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    cache: 'no-store',
  });
  if (!r.ok) throw Error('Owner response unavailable');
  return r.json() as Promise<unknown>;
}

export function PlatformEnvelopeActivation({
  participantId,
  envelopeId,
}: {
  participantId: string;
  envelopeId: string;
}) {
  const session = useSession();
  const actor = platformMakerActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Envelope']} status="Loading envelope…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
      </Box>
    );
  return (
    <Activation
      key={`${actor.data.sessionId}:${actor.data.contextEpoch}:${envelopeId}`}
      actor={actor.data}
      participantId={participantId}
      envelopeId={envelopeId}
    />
  );
}
function Activation({
  actor,
  participantId,
  envelopeId,
}: {
  actor: PlatformMakerActor;
  participantId: string;
  envelopeId: string;
}) {
  const key = `openpc:platform-envelope-activation:v1:${envelopeId}`,
    attemptKey = `${key}:original`;
  const lease = usePlatformEnvelopeMakerLease();
  const active = useRef(true);
  const verificationBlocked = useGovernedMakerVerification();
  const [saved, setSaved] = useState<z.infer<typeof savedSchema> | null>();
  const [pending, setPending] = useState(true),
    [busy, setBusy] = useState(false),
    [completed, setCompleted] = useState(false),
    [checker, setChecker] = useState(''),
    [reason, setReason] = useState('Activate the independently approved permission envelope.'),
    [message, setMessage] = useState('');
  useEffect(() => {
    active.current = true;
    try {
      const raw = localStorage.getItem(key);
      setSaved(raw !== null ? savedSchema.parse(JSON.parse(raw)) : null);
      setPending(localStorage.getItem(attemptKey) !== null);
    } catch {
      setSaved(undefined);
      setPending(true);
    }
    return () => {
      active.current = false;
    };
  }, [key, attemptKey]);
  async function current() {
    const r = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
    const v = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(platformMakerActor)
      .parse(r.ok ? await r.json() : undefined);
    if (!samePlatformMakerActor(v, actor) || !lease.isHeld()) throw Error('Session changed');
  }
  async function owner() {
    await current();
    const q = new URLSearchParams({ mode: 'platform', participantId });
    const r = await fetch(`/api/v1/ui/rpc-access-workbench?${q}`, { cache: 'no-store' });
    const v = ownerSchema.parse(r.ok ? await r.json() : undefined);
    if (
      !samePlatformMakerActor(actor, { ...v.actor, privacyDomainId: actor.privacyDomainId }) ||
      (actor.privacyDomainId && actor.privacyDomainId !== v.actor.privacyDomainId) ||
      (!v.requiresStepUp &&
        (v.items?.length !== 1 || v.items[0]?.participant.participantId !== participantId))
    )
      throw Error('Owner unavailable');
    return v;
  }
  const query = useQuery({
    queryKey: ['activation-owner', actor.sessionId, actor.contextEpoch, participantId, envelopeId],
    queryFn: owner,
    enabled: lease.state === 'held',
    retry: false,
  });
  async function approval(value: z.infer<typeof reviewSchema>) {
    if (!value.approvalRequestId) throw Error('Approval missing');
    const q = new URLSearchParams({
      mode: 'platform-handoff',
      approvalRequestId: value.approvalRequestId,
    });
    const r = await fetch(`/api/v1/ui/rpc-access-workbench?${q}`, { cache: 'no-store' });
    const result = approvalSchema.parse(r.ok ? await r.json() : undefined);
    const a = result.approvals[0]!;
    if (
      !samePlatformMakerActor(actor, { ...result.actor, privacyDomainId: actor.privacyDomainId }) ||
      a.approvalRequestId !== `urn:openpc:resource:${value.approvalRequestId}` ||
      a.actionIntentId !== actionId ||
      a.candidateDigest !== value.review.candidateDigest ||
      a.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      a.checkerSubjectRef !== `urn:openpc:resource:${value.review.checkerPrincipalId}`
    )
      throw Error('Approval changed');
    return a;
  }
  async function requireAwaitingActivation() {
    const latest = await owner();
    const effects = latest.items?.[0]?.envelopes.filter((item) => item.effect.id === envelopeId);
    if (latest.requiresStepUp || effects?.length !== 1 || effects[0]?.effect.state !== 'APPROVED')
      throw Error('Envelope is no longer awaiting activation');
  }
  function hold(phase: string) {
    if (!active.current || !lease.isHeld() || localStorage.getItem(attemptKey) !== null)
      throw Error('Original exists or coordination unavailable');
    const value = JSON.stringify({ actor, participantId, envelopeId, phase, saved });
    localStorage.setItem(attemptKey, value);
    if (localStorage.getItem(attemptKey) !== value) throw Error('Original not saved');
    setPending(true);
    return value;
  }
  function release(value: string) {
    if (localStorage.getItem(attemptKey) !== value) throw Error('Original changed');
    localStorage.removeItem(attemptKey);
    setPending(false);
  }
  async function prepare() {
    if (busy || pending || saved !== null || !lease.isHeld() || governedMakerVerificationPresent())
      return;
    setBusy(true);
    try {
      const o = await owner();
      if (o.requiresStepUp) throw Error('Authenticator verification required');
      const rows = o.items![0]!.envelopes.filter((v) => v.effect.id === envelopeId);
      const effect = rows[0]?.effect;
      if (
        rows.length !== 1 ||
        !effect ||
        effect.participantId !== participantId ||
        effect.state !== 'APPROVED' ||
        effect.revision !== '3' ||
        effect.privacyDomainIds.length !== 1 ||
        (effect.validUntil && Date.parse(effect.validUntil) <= Date.now() + 300000) ||
        !o.checkers?.some((v) => v.principalId === checker && checker !== actor.principalId) ||
        reason.trim().length < 10
      )
        throw Error('Target unavailable');
      const marker = hold('PREVIEW');
      const value = reviewSchema.parse(
        await post({
          command: 'PREVIEW_ACTIVATE',
          targetParticipantId: participantId,
          targetPrivacyDomainId: effect.privacyDomainIds[0],
          checkerPrincipalId: checker,
          envelopeId,
          reason: reason.trim(),
        }),
      );
      const v = value.review;
      if (
        value.approvalRequestId ||
        v.resourceId !== envelopeId ||
        v.targetParticipantId !== participantId ||
        v.targetPrivacyDomainId !== effect.privacyDomainIds[0] ||
        v.checkerPrincipalId !== checker ||
        v.reason !== reason.trim() ||
        v.candidateDigest !== (await digest({ envelopeId })) ||
        v.stepUp.actionIntentId !== actionId ||
        v.stepUp.actionIntentDigest !== actionDigest ||
        v.stepUp.resourceId !== envelopeId ||
        v.stepUp.resourceDigest !== v.candidateDigest ||
        v.reviewExpiresAt <= Date.now()
      )
        throw Error('Review mismatch');
      await current();
      const next = savedSchema.parse({ actor, value });
      if (localStorage.getItem(key) !== null || localStorage.getItem(attemptKey) !== marker)
        throw Error('Saved review changed');
      localStorage.setItem(key, JSON.stringify(next));
      release(marker);
      setSaved(next);
      setMessage('Review the exact request, then request independent approval.');
    } catch {
      setMessage(
        'Preparation is unconfirmed. Check the original owner operation before another attempt.',
      );
    } finally {
      setBusy(false);
    }
  }
  async function run(command: 'SUBMIT' | 'COMMIT') {
    if (
      busy ||
      pending ||
      !saved ||
      completed ||
      !samePlatformMakerActor(saved.actor, actor) ||
      !lease.isHeld() ||
      governedMakerVerificationPresent()
    )
      return;
    setBusy(true);
    let dispatched = false;
    try {
      const v = saved.value;
      if (v.review.reviewExpiresAt <= Date.now()) throw Error('Review expired');
      await current();
      if (command === 'COMMIT' && (await approval(v)).state !== 'APPROVED')
        throw Error('Approval not ready');
      if (command === 'COMMIT') await requireAwaitingActivation();
      const reviewRaw = localStorage.getItem(key);
      if (
        !reviewRaw ||
        canonicalJson(savedSchema.parse(JSON.parse(reviewRaw))) !== canonicalJson(saved)
      )
        throw Error('Review changed');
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
        candidateDigest: v.review.candidateDigest,
        scope: { participantId, command, targetPrivacyDomainId: v.review.targetPrivacyDomainId },
        step: v.review.stepUp,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          localStorage.getItem(key) === reviewRaw &&
          localStorage.getItem(attemptKey) === null,
        verifyCurrent: current,
      });
      await current();
      if (v.review.reviewExpiresAt <= Date.now()) throw Error('Review expired');
      if (command === 'COMMIT' && (await approval(v)).state !== 'APPROVED')
        throw Error('Approval changed');
      if (command === 'COMMIT') await requireAwaitingActivation();
      await current();
      if (localStorage.getItem(key) !== reviewRaw) throw Error('Review changed');
      const marker = hold(command);
      dispatched = true;
      const raw = await post({
        command,
        reviewToken: v.reviewToken,
        ...(command === 'COMMIT' ? { approvalRequestId: v.approvalRequestId } : {}),
      });
      if (command === 'SUBMIT') {
        const next = reviewSchema.parse(raw);
        if (!next.approvalRequestId || canonicalJson(next.review) !== canonicalJson(v.review))
          throw Error('Approval changed');
        const updated = { actor, value: { ...v, approvalRequestId: next.approvalRequestId } };
        await approval(updated.value);
        await current();
        if (localStorage.getItem(key) !== reviewRaw || localStorage.getItem(attemptKey) !== marker)
          throw Error('Original changed');
        localStorage.setItem(key, JSON.stringify(updated));
        setSaved(updated);
        setMessage('Approval requested. Ask the assigned checker to review it.');
      } else {
        const result = z
          .object({
            effect: z.object({
              effect: z.object({
                id: z.uuid(),
                participantId: z.uuid(),
                state: z.literal('ACTIVE'),
              }),
            }),
          })
          .parse(raw);
        if (
          result.effect.effect.id !== envelopeId ||
          result.effect.effect.participantId !== participantId
        )
          throw Error('Effect mismatch');
      }
      await current();
      release(marker);
      if (command === 'COMMIT') {
        setCompleted(true);
        setMessage('The owner confirmed activation. Runtime adoption is separate.');
      }
    } catch {
      setMessage(
        dispatched
          ? 'The action is unconfirmed. Check the original owner operation before another attempt.'
          : 'The request was not sent. Check the review and authentication before continuing.',
      );
    } finally {
      setBusy(false);
    }
  }
  const row = query.data?.items?.[0]?.envelopes.find((v) => v.effect.id === envelopeId)?.effect;
  return (
    <Box className="max-w-[1000px]">
      <BackLink href={`/platform/participants/${participantId}/authority`}>
        Permission envelopes
      </BackLink>
      <h1>Activate envelope</h1>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {query.data?.requiresStepUp && (
        <IdentityVerificationPanel
          description="Verify your identity to load the envelope and its eligible reviewers."
          busy={busy}
          disabled={verificationBlocked}
          onVerify={() => {
            const step = query.data?.requiresStepUp;
            if (!step) return;
            setBusy(true);
            void performGovernedMakerStepUp({
              actor: [
                actor.sessionId,
                actor.principalId,
                actor.participantId,
                actor.privacyDomainId ?? null,
                actor.contextEpoch,
                actor.role,
              ],
              originalRef: step.resourceId,
              candidateDigest: step.resourceDigest,
              scope: { participantId, envelopeId },
              step,
              isCurrent: () => active.current && lease.isHeld(),
              verifyCurrent: current,
            })
              .then(() => query.refetch())
              .catch(() => setMessage('Authenticator verification was not completed.'))
              .finally(() => setBusy(false));
          }}
        />
      )}
      <Box hidden={Boolean(query.data?.requiresStepUp) || query.isLoading}>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Activation follows independent approval and is separate from runtime adoption.
        </Text>
        <dl className="mt-6">
          <DetailRow label="Envelope" help="Exact target envelope.">
            <CopyValue value={envelopeId} label="envelope ID" />
          </DetailRow>
          <DetailRow label="Owner state" help="The recorded envelope state.">
            {completed ? 'ACTIVE' : (row?.state ?? 'Unavailable')}
          </DetailRow>
          {saved && (
            <>
              <DetailRow label="Candidate" help="Digest bound to approval.">
                <CopyValue value={saved.value.review.candidateDigest} label="candidate digest" />
              </DetailRow>
              <DetailRow label="Reason" help="Reason in the original review.">
                {saved.value.review.reason}
              </DetailRow>
            </>
          )}
        </dl>
        {!saved && !pending && (
          <Box className="mt-6 max-w-[650px]">
            <FloatingChakraSelect
              label="Independent checker"
              required
              placeholder="Select a checker"
              value={checker}
              onChange={setChecker}
              options={(query.data?.checkers ?? [])
                .filter((v) => v.principalId !== actor.principalId)
                .map((v) => ({ label: v.displayName, value: v.principalId }))}
            />
            <FloatingTextarea
              label="Reason"
              required
              value={reason}
              maxLength={1024}
              onChange={(e) => setReason(e.target.value)}
            />
          </Box>
        )}
        {pending && (
          <Text role="status" className="mt-4">
            An original action is unconfirmed. Check the owner before retrying.
          </Text>
        )}
        {!completed && row?.state === 'ACTIVE' && (
          <Text role="status" className="mt-4">
            This envelope is already active. Runtime adoption is separate.
          </Text>
        )}
        <Flex className="mt-6 justify-end">
          {!saved ? (
            <Button
              disabled={
                busy ||
                verificationBlocked ||
                pending ||
                completed ||
                row?.state === 'ACTIVE' ||
                !checker ||
                reason.trim().length < 10 ||
                lease.state !== 'held'
              }
              onClick={() => void prepare()}
            >
              Review activation
            </Button>
          ) : (
            <Button
              disabled={
                busy ||
                verificationBlocked ||
                pending ||
                completed ||
                row?.state === 'ACTIVE' ||
                lease.state !== 'held' ||
                saved.value.review.reviewExpiresAt <= Date.now()
              }
              onClick={() => void run(saved.value.approvalRequestId ? 'COMMIT' : 'SUBMIT')}
            >
              {saved.value.approvalRequestId
                ? 'Verify and activate'
                : 'Verify and request approval'}
            </Button>
          )}
        </Flex>
      </Box>
      {message && (
        <Text role="status" className="mt-4">
          {message}
        </Text>
      )}
    </Box>
  );
}
