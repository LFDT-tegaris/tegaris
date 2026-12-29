'use client';

import { Box, Button, Flex, Skeleton, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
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
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  firstAdministratorChange,
  firstAdministratorCustody,
} from '../lib/workbench-shared/lib/first-administrator-contract';
import {
  hasPlatformBootstrapOriginal,
  otherPlatformBootstrapOriginalPresent,
  platformInvitationCustodyKey,
  platformInvitationVerificationKey,
} from '../lib/platform-bootstrap-custody';
import { usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import { FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const step = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: digest,
  resourceId: z.uuid(),
  resourceDigest: digest,
});
const review = z.object({
  candidate: firstAdministratorChange,
  candidateDigest: digest,
  reviewToken: z.string().min(80),
  stepUp: step,
});
const original = z.object({
  actor: z.array(z.string().nullable()).length(6),
  participantId: z.uuid(),
  mutation: z.enum(['ROTATE', 'REVOKE']),
  reason: z.string(),
  checkerPrincipalId: z.uuid(),
  phase: z.enum([
    'PREPARING',
    'REVIEWED',
    'SUBMITTING',
    'REQUESTED',
    'COMMITTING',
    'COMPLETE',
    'CLOSED',
  ]),
  review: review.optional(),
  approvalId: z.uuid().optional(),
  closedState: z.enum(['CANCELLED', 'EXPIRED']).optional(),
});
type Original = z.infer<typeof original>;
const normalized = (actor: readonly (string | null | undefined)[]) =>
  actor.map((value) => value ?? null);
async function command(body: object) {
  const response = await fetch('/api/v1/ui/participant-bootstrap', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    cache: 'no-store',
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Owner unavailable');
  return response.json() as Promise<unknown>;
}
async function hash(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')}`;
}
export function PlatformInvitationCustody({
  participantId,
  actor,
}: {
  participantId: string;
  actor: readonly (string | null | undefined)[];
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = usePlatformBootstrapMakerLease();
  const queryClient = useQueryClient();
  const custodyKey = ['platform-first-administrator-custody', ...actor, participantId];
  const { data: custody } = useQuery<z.infer<typeof firstAdministratorCustody>>({
    queryKey: custodyKey,
    queryFn: () => {
      throw Error('Use the authorized custody read');
    },
    enabled: false,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const [saved, setSaved] = useState<Original | null>();
  const [custodyLoaded, setCustodyLoaded] = useState(false);
  const [mutation, setMutation] = useState<'ROTATE' | 'REVOKE'>('ROTATE');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [link, setLink] = useState('');
  const [ownerStatus, setOwnerStatus] = useState('');
  const running = useRef(false);
  useEffect(() => {
    if (lease.state !== 'held') return;
    try {
      const raw = localStorage.getItem(platformInvitationCustodyKey);
      setSaved(raw !== null ? original.parse(JSON.parse(raw)) : null);
      if (localStorage.getItem(platformInvitationVerificationKey) !== null)
        setMessage('An authenticator verification is unresolved and retained. Do not repeat it.');
    } catch {
      setSaved(undefined);
      setMessage('Saved invitation custody is unavailable and has been preserved.');
    } finally {
      setCustodyLoaded(true);
    }
  }, [lease.state, actor.join(':')]);
  async function current() {
    if (!lease.isHeld()) throw Error('Workspace changed');
    if (localStorage.getItem('openpc:session-change-attempt:v1') !== null)
      throw Error('Session change unresolved');
    await verifyPlatformSession(actor, AbortSignal.timeout(15000));
    if (!lease.isHeld()) throw Error('Workspace changed');
  }
  async function verifyIdentity() {
    const result = z
      .object({
        actor: z.object({ sessionId: z.uuid(), principalId: z.uuid(), participantId: z.uuid() }),
        verificationRequired: z.boolean(),
        stepUp: step,
      })
      .parse(await command({ command: 'SESSION' }));
    await current();
    if (
      result.actor.sessionId !== actor[0] ||
      result.actor.principalId !== actor[2] ||
      result.actor.participantId !== actor[3] ||
      result.stepUp.actionIntentId !== 'ACT-IDENTITY_UPDATE_STEP_UP-V1' ||
      result.stepUp.resourceId !== actor[0] ||
      result.stepUp.resourceDigest !==
        (await hash({ purpose: 'participant-bootstrap-session', sessionId: actor[0] }))
    )
      throw Error('Session verification changed');
    if (result.verificationRequired) {
      await verifyStep(result.stepUp);
    }
  }
  async function verifyStep(binding: z.infer<typeof step>) {
    return withGovernedVerificationLease(async () => {
      if (governedMakerVerificationPresent() || sessionChangePending())
        throw Error('Original verification exists');
      if (localStorage.getItem(platformInvitationVerificationKey) !== null)
        throw Error('Original verification is unresolved');
      let retained: string | undefined;
      await performWebAuthnStepUp({ ...binding, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, binding, {
        isCurrent: lease.isHeld,
        beforeVerification: async (challenge) => {
          if (governedMakerVerificationPresent() || sessionChangePending() || !lease.isHeld())
            throw Error('Original verification is unresolved');
          retained = JSON.stringify({
            actor: normalized(actor),
            binding,
            challengeDigest: await hash(challenge),
          });
          if (governedMakerVerificationPresent() || sessionChangePending() || !lease.isHeld())
            throw Error('Original verification exists');
          localStorage.setItem(platformInvitationVerificationKey, retained);
          if (localStorage.getItem(platformInvitationVerificationKey) !== retained)
            throw Error('Verification original not retained');
          notifyGovernedVerificationChange();
        },
      });
      await current();
      if (!retained || localStorage.getItem(platformInvitationVerificationKey) !== retained)
        throw Error('Verification original changed');
      localStorage.removeItem(platformInvitationVerificationKey);
      if (localStorage.getItem(platformInvitationVerificationKey) !== null)
        throw Error('Verification original not cleared');
      notifyGovernedVerificationChange();
    });
  }
  async function validateSaved(value: Original) {
    if (
      JSON.stringify(value.actor) !== JSON.stringify(normalized(actor)) ||
      value.participantId !== participantId ||
      !value.review ||
      value.review.candidate.participantId !== participantId ||
      value.review.candidate.change.mutation !== value.mutation ||
      value.review.candidateDigest !== (await hash(value.review.candidate)) ||
      value.review.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
      value.review.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
      value.review.stepUp.resourceId !== participantId ||
      value.review.stepUp.resourceDigest !== value.review.candidateDigest ||
      !matches(value)
    )
      throw Error('Saved request changed');
  }
  async function checkCustody(value: Original) {
    if (!value.review) throw Error('Review unavailable');
    const latest = firstAdministratorCustody.parse(
      await command({ command: 'READ_CUSTODY', participantId }),
    );
    if (
      latest.participantId !== participantId ||
      latest.makerPrincipalId !== actor[2] ||
      latest.checkerPrincipalId !== value.checkerPrincipalId ||
      latest.revision !== value.review.candidate.expectedRevision ||
      latest.mandateId !== value.review.candidate.mandateId ||
      latest.invitationId !== value.review.candidate.invitationId ||
      latest.custodyGeneration !== value.review.candidate.custodyGeneration ||
      latest.tokenVersion !== value.review.candidate.tokenVersion ||
      !['ACTIVE', 'CLAIM_PENDING'].includes(latest.state) ||
      Date.parse(latest.expiresAt) <= Date.now()
    )
      throw Error('Invitation custody changed');
    await current();
    if (!matches(value)) throw Error('Original changed');
  }
  function matches(value: Original) {
    const raw = localStorage.getItem(platformInvitationCustodyKey);
    return (
      raw !== null && JSON.stringify(original.parse(JSON.parse(raw))) === JSON.stringify(value)
    );
  }
  function save(value: Original, previous: Original | null) {
    if (previous ? !matches(previous) : localStorage.getItem(platformInvitationCustodyKey) !== null)
      throw Error('Original changed');
    const raw = JSON.stringify(original.parse(value));
    localStorage.setItem(platformInvitationCustodyKey, raw);
    if (localStorage.getItem(platformInvitationCustodyKey) !== raw)
      throw Error('Original not retained');
    setSaved(value);
    if (value.phase === 'COMPLETE')
      queryClient.removeQueries({ queryKey: custodyKey, exact: true });
  }
  async function run(action: () => Promise<void>) {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await current();
      await action();
    } catch {
      let verificationPending = true;
      try {
        verificationPending = localStorage.getItem(platformInvitationVerificationKey) !== null;
      } catch {
        // Treat unavailable custody as pending.
      }
      setMessage(
        verificationPending
          ? 'The authenticator verification could not be confirmed. Its original is retained; do not repeat it.'
          : 'The action could not be confirmed. Any saved original remains available for owner readback.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  async function read() {
    await run(async () => {
      await verifyIdentity();
      const value = firstAdministratorCustody.parse(
        await command({ command: 'READ_CUSTODY', participantId }),
      );
      await current();
      if (value.participantId !== participantId) throw Error('Participant changed');
      queryClient.setQueryData(custodyKey, value);
    });
  }
  async function prepare() {
    await run(async () => {
      if (
        saved !== null ||
        !custody ||
        custody.makerPrincipalId !== actor[2] ||
        !['ACTIVE', 'CLAIM_PENDING'].includes(custody.state) ||
        Date.parse(custody.expiresAt) <= Date.now() ||
        reason.trim().length < 10 ||
        reason.trim().length > 1024 ||
        platformEnvelopeWorkPresent() ||
        hasPlatformBootstrapOriginal()
      )
        throw Error('Custody unavailable');
      await verifyIdentity();
      const before = firstAdministratorCustody.parse(
        await command({ command: 'READ_CUSTODY', participantId }),
      );
      await current();
      if (JSON.stringify(before) !== JSON.stringify(custody)) throw Error('Custody changed');
      const pending: Original = {
        actor: normalized(actor),
        participantId,
        mutation,
        reason: reason.trim(),
        checkerPrincipalId: before.checkerPrincipalId,
        phase: 'PREPARING',
      };
      save(pending, null);
      setOwnerStatus('');
      const result = review.parse(
        await command({
          command: 'PREPARE_CHANGE',
          participantId,
          mutation,
          reason: pending.reason,
        }),
      );
      if (
        result.candidate.participantId !== participantId ||
        result.candidate.mandateId !== before.mandateId ||
        result.candidate.invitationId !== before.invitationId ||
        result.candidate.expectedRevision !== before.revision ||
        result.candidate.custodyGeneration !== before.custodyGeneration ||
        result.candidate.tokenVersion !== before.tokenVersion ||
        result.candidate.change.mutation !== mutation ||
        result.candidateDigest !== (await hash(result.candidate)) ||
        result.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
        result.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
        result.stepUp.resourceId !== participantId ||
        result.stepUp.resourceDigest !== result.candidateDigest
      )
        throw Error('Candidate changed');
      save({ ...pending, phase: 'REVIEWED', review: result }, pending);
      await current();
    });
  }
  async function submit() {
    if (!saved?.review || saved.phase !== 'REVIEWED') return;
    await run(async () => {
      await validateSaved(saved);
      if (
        otherPlatformBootstrapOriginalPresent(platformInvitationCustodyKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      await verifyIdentity();
      await checkCustody(saved);
      const observed = z
        .object({
          state: z.literal('NOT_CONSUMED'),
          proposalState: z.string(),
          participantId: z.uuid(),
          candidateDigest: digest,
        })
        .parse(await command({ command: 'READ_ORIGINAL', reviewToken: saved.review!.reviewToken }));
      if (
        observed.participantId !== participantId ||
        observed.candidateDigest !== saved.review!.candidateDigest ||
        observed.proposalState !== 'PROPOSED'
      )
        throw Error('Proposal changed');
      await current();
      if (
        otherPlatformBootstrapOriginalPresent(platformInvitationCustodyKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      const pending: Original = { ...saved, phase: 'SUBMITTING' };
      save(pending, saved);
      const result = z
        .object({ approvalRequestId: z.uuid() })
        .parse(await command({ command: 'SUBMIT', reviewToken: saved.review!.reviewToken }));
      if (!matches(pending)) throw Error('Original changed');
      save({ ...pending, phase: 'REQUESTED', approvalId: result.approvalRequestId }, pending);
      setOwnerStatus('');
      await current();
      setMessage('Sent for independent approval.');
    });
  }
  async function check() {
    if (!saved?.review) return;
    await run(async () => {
      await validateSaved(saved);
      await verifyIdentity();
      const result = z
        .object({
          state: z.string(),
          operationId: z.uuid().optional(),
          proposalState: z.string().optional(),
          participantId: z.uuid(),
          candidateDigest: digest.optional(),
          invitationLink: z.url().optional(),
        })
        .parse(await command({ command: 'READ_ORIGINAL', reviewToken: saved.review!.reviewToken }));
      await current();
      if (!matches(saved) || result.participantId !== participantId)
        throw Error('Original changed');
      if (result.state !== 'NOT_CONSUMED') {
        if (
          !result.operationId ||
          result.state !== (saved.mutation === 'ROTATE' ? 'ACTIVE' : 'CANCELLED') ||
          (saved.mutation === 'ROTATE' && !result.invitationLink)
        )
          throw Error('Original receipt differs');
        if (result.invitationLink) setLink(result.invitationLink);
        save({ ...saved, phase: 'COMPLETE' }, saved);
        setMessage('The owner completed this request.');
        return;
      }
      if (result.candidateDigest !== saved.review!.candidateDigest)
        throw Error('Candidate changed');
      if (result.proposalState === 'CANCELLED' || result.proposalState === 'EXPIRED') {
        save({ ...saved, phase: 'CLOSED', closedState: result.proposalState }, saved);
        setMessage('The owner reports this request is closed.');
        return;
      }
      if (saved.phase === 'SUBMITTING') {
        setMessage(
          'The owner reports this proposal, but the original approval ID is unavailable. The request remains saved.',
        );
        return;
      }
      setOwnerStatus(result.proposalState ?? '');
      setMessage(`Owner request status: ${result.proposalState ?? 'unavailable'}.`);
    });
  }
  async function commit() {
    if (!saved?.review || !saved.approvalId || saved.phase !== 'REQUESTED') return;
    await run(async () => {
      await validateSaved(saved);
      if (
        otherPlatformBootstrapOriginalPresent(platformInvitationCustodyKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      await verifyIdentity();
      await checkCustody(saved);
      const observed = z
        .object({
          state: z.literal('NOT_CONSUMED'),
          proposalState: z.literal('APPROVED'),
          participantId: z.uuid(),
          candidateDigest: digest,
        })
        .parse(await command({ command: 'READ_ORIGINAL', reviewToken: saved.review!.reviewToken }));
      if (
        observed.participantId !== participantId ||
        observed.candidateDigest !== saved.review!.candidateDigest
      )
        throw Error('Original changed');
      await verifyStep(saved.review!.stepUp);
      await checkCustody(saved);
      const refreshed = z
        .object({
          state: z.literal('NOT_CONSUMED'),
          proposalState: z.literal('APPROVED'),
          participantId: z.uuid(),
          candidateDigest: digest,
        })
        .parse(await command({ command: 'READ_ORIGINAL', reviewToken: saved.review!.reviewToken }));
      if (
        refreshed.participantId !== participantId ||
        refreshed.candidateDigest !== saved.review!.candidateDigest
      )
        throw Error('Original changed');
      await current();
      if (
        otherPlatformBootstrapOriginalPresent(platformInvitationCustodyKey) ||
        platformEnvelopeWorkPresent()
      )
        throw Error('Other Platform work is retained');
      const pending: Original = { ...saved, phase: 'COMMITTING' };
      save(pending, saved);
      const result = z
        .object({
          state: z.string(),
          operationId: z.uuid(),
          participantId: z.uuid(),
          invitationLink: z.url().optional(),
        })
        .parse(
          await command({
            command: 'COMMIT',
            reviewToken: saved.review!.reviewToken,
            approvalRequestId: saved.approvalId,
          }),
        );
      if (
        result.participantId !== participantId ||
        result.state !== (saved.mutation === 'ROTATE' ? 'ACTIVE' : 'CANCELLED') ||
        (saved.mutation === 'ROTATE' && !result.invitationLink) ||
        !matches(pending)
      )
        throw Error('Result changed');
      save({ ...pending, phase: 'COMPLETE' }, pending);
      await current();
      if (result.invitationLink) setLink(result.invitationLink);
      setMessage('The owner completed this request.');
    });
  }
  async function finish() {
    if (!saved?.review || !['COMPLETE', 'CLOSED'].includes(saved.phase)) return;
    await run(async () => {
      await validateSaved(saved);
      await verifyIdentity();
      const result = z
        .object({
          state: z.string(),
          operationId: z.uuid().optional(),
          participantId: z.uuid(),
          proposalState: z.string().optional(),
          candidateDigest: digest.optional(),
        })
        .parse(await command({ command: 'READ_ORIGINAL', reviewToken: saved.review!.reviewToken }));
      if (
        (saved.phase === 'COMPLETE'
          ? !result.operationId ||
            result.state !== (saved.mutation === 'ROTATE' ? 'ACTIVE' : 'CANCELLED')
          : result.state !== 'NOT_CONSUMED' ||
            result.proposalState !== saved.closedState ||
            result.candidateDigest !== saved.review!.candidateDigest) ||
        result.participantId !== participantId ||
        !matches(saved)
      )
        throw Error('Original not complete');
      const raw = JSON.stringify(saved),
        history = `openpc:platform-invitation-history:v1:${saved.review!.candidateDigest}`;
      if (localStorage.getItem(history) && localStorage.getItem(history) !== raw)
        throw Error('History differs');
      localStorage.setItem(history, raw);
      if (localStorage.getItem(history) !== raw || !matches(saved))
        throw Error('History unavailable');
      localStorage.removeItem(platformInvitationCustodyKey);
      if (localStorage.getItem(platformInvitationCustodyKey) !== null)
        throw Error('Original could not be cleared');
      setSaved(null);
      setLink('');
      setOwnerStatus('');
      setMessage('Completed request retained.');
    });
  }
  const own =
    saved &&
    saved.participantId === participantId &&
    JSON.stringify(saved.actor) === JSON.stringify(normalized(actor));
  return (
    <Box>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {lease.state !== 'held' && lease.state !== 'checking' && (
        <Text role="status" className="mb-3 text-center text-sm text-[var(--ui-warning)]">
          {lease.state === 'busy'
            ? 'This Platform workflow is open in another tab.'
            : 'Platform workflow coordination is unavailable.'}
        </Text>
      )}
      {!custody &&
      (lease.state === 'checking' || (lease.state === 'held' && !custodyLoaded) || busy) ? (
        <Flex className="justify-center" aria-busy="true" aria-label="Loading invitation custody">
          <Skeleton className="h-10 w-48 rounded-md" />
        </Flex>
      ) : (
        !custody && (
          <Flex className="justify-center">
            <Button
              disabled={
                busy || lease.state !== 'held' || verificationBlocked || saved === undefined
              }
              onClick={() => void read()}
            >
              Read invitation custody
            </Button>
          </Flex>
        )
      )}
      {custody && (
        <>
          <dl>
            <DetailRow
              label="Status"
              help="The invitation state recorded by the Participant owner."
            >
              <StatusBadge label={custody.state} />
            </DetailRow>
            <DetailRow label="Expires" help="The original invitation deadline.">
              {new Date(custody.expiresAt).toLocaleString()}
            </DetailRow>
            <DetailRow
              label="Independent checker"
              help="The checker recorded for the original invitation."
            >
              <CopyValue label="checker ID" value={custody.checkerPrincipalId} />
            </DetailRow>
          </dl>
          <Button
            variant="ghost"
            size="sm"
            disabled={busy || lease.state !== 'held'}
            onClick={() => void read()}
          >
            Refresh invitation
          </Button>
        </>
      )}
      {saved && !own && (
        <Text role="alert">Another session or Participant has a saved invitation request.</Text>
      )}
      {custody &&
        saved === null &&
        (custody.makerPrincipalId !== actor[2] ||
          !['ACTIVE', 'CLAIM_PENDING'].includes(custody.state) ||
          Date.parse(custody.expiresAt) <= Date.now()) && (
          <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
            {custody.makerPrincipalId !== actor[2]
              ? 'Only the original maker can change this invitation.'
              : Date.parse(custody.expiresAt) <= Date.now()
                ? 'This invitation has expired and cannot be changed.'
                : 'This invitation is not in a state that can be changed.'}
          </Text>
        )}
      {custody &&
        saved === null &&
        custody.makerPrincipalId === actor[2] &&
        ['ACTIVE', 'CLAIM_PENDING'].includes(custody.state) &&
        Date.parse(custody.expiresAt) > Date.now() && (
          <>
            <Text className="mt-3 mb-3 text-sm text-[var(--ui-muted)]">
              Reissuing invalidates the previous link. Revocation closes the invitation.
            </Text>
            <FloatingChakraSelect
              label="Action"
              placeholder="Select action"
              value={mutation}
              options={[
                { value: 'ROTATE', label: 'Reissue invitation' },
                { value: 'REVOKE', label: 'Revoke invitation' },
              ]}
              onChange={(value) => setMutation(value as 'ROTATE' | 'REVOKE')}
            />
            <FloatingTextarea
              label="Reason"
              required
              maxLength={1024}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
            <Flex className="justify-end">
              <Button
                disabled={
                  busy ||
                  verificationBlocked ||
                  lease.state !== 'held' ||
                  reason.trim().length < 10 ||
                  reason.trim().length > 1024
                }
                onClick={() => void prepare()}
              >
                Prepare request
              </Button>
            </Flex>
          </>
        )}
      {own && saved?.review && (
        <Box className="mt-4">
          <DetailRow label="Action" help="The exact proposed invitation change.">
            {saved.mutation === 'ROTATE' ? 'Reissue invitation' : 'Revoke invitation'}
          </DetailRow>
          <DetailRow label="Reason" help="The reason retained in this browser for the request.">
            {saved.reason}
          </DetailRow>
          <DetailRow
            label="Independent checker"
            help="The checker recorded when the request was prepared."
          >
            <CopyValue label="checker ID" value={saved.checkerPrincipalId} />
          </DetailRow>
          <DetailRow label="Request" help="The saved request phase.">
            {saved.phase}
          </DetailRow>
          {saved.approvalId && (
            <>
              <DetailRow
                label="Approval ID"
                help="The independent checker can use this ID to find the request."
              >
                <CopyValue label="approval ID" value={saved.approvalId} />
              </DetailRow>
              <Link
                className="mt-3 inline-flex text-sm text-[var(--ui-link)]"
                href={`/platform/reviews/${saved.approvalId}?${new URLSearchParams({ participant: participantId, digest: saved.review.candidateDigest })}`}
              >
                Open independent approval
              </Link>
            </>
          )}
          <Flex className="mt-4 flex-wrap justify-end gap-2">
            {saved.phase === 'REVIEWED' && (
              <Button disabled={busy || verificationBlocked} onClick={() => void submit()}>
                Request approval
              </Button>
            )}
            {saved.phase === 'REQUESTED' && (
              <Button
                disabled={busy || verificationBlocked || ownerStatus !== 'APPROVED'}
                onClick={() => void commit()}
              >
                Execute approved request
              </Button>
            )}
            <Button disabled={busy} onClick={() => void check()}>
              {saved.phase === 'COMPLETE' ? 'Read completed request' : 'Check original'}
            </Button>
            {(saved.phase === 'COMPLETE' || saved.phase === 'CLOSED') && (
              <Button disabled={busy} onClick={() => void finish()}>
                Retain {saved.phase === 'COMPLETE' ? 'completed' : 'closed'} request
              </Button>
            )}
          </Flex>
        </Box>
      )}
      {own && saved?.phase === 'PREPARING' && (
        <Text role="status" className="mt-3">
          The preparation outcome is unknown. The original is retained and requires owner
          reconciliation.
        </Text>
      )}
      {link && (
        <Box className="mt-4">
          <Text>Copy the reissued invitation link securely.</Text>
          <Button
            onClick={() =>
              void navigator.clipboard.writeText(link).then(
                () => setMessage('Invitation link copied.'),
                () => setMessage('The invitation link could not be copied.'),
              )
            }
          >
            Copy invitation link
          </Button>
        </Box>
      )}
      {message && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          {message}
        </Text>
      )}
    </Box>
  );
}
