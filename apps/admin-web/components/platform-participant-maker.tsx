'use client';

import { Box, Button, Collapsible, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { createRequestId } from '../../../packages/ui-shell/src/bff-client';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { onboardingActions } from '../../../packages/security-kernel/src/onboarding-identifiers';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { firstAdministratorCreate } from '../lib/workbench-shared/lib/first-administrator-contract';
import {
  foundationConfirmationKey,
  foundationPolicyOriginalKey,
  platformScopeHandoffKey,
  platformScopeHandoffDecisionKey,
  platformHandoffAssignmentKey,
  platformHandoffVerificationKey,
  legacyPlatformCeilingKey,
  platformInvitationCustodyKey,
  platformInvitationVerificationKey,
  platformBootstrapDecisionKey,
  platformBootstrapMakerKey,
  runtimeCeilingOriginalKey,
  runtimeCeilingDecisionKey,
} from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import { usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { platformParticipantActions } from '../lib/platform-participant-actions';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { usePlatformCustodyBlocked } from '../lib/use-platform-custody-block';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { PageActionsMenu, PageActionItem } from './page-actions';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const step = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: digest,
  resourceId: z.uuid(),
  resourceDigest: digest,
});
const review = z.object({
  candidate: firstAdministratorCreate,
  candidateDigest: digest,
  reviewToken: z.string().min(80).max(65536),
  stepUp: step,
});
const input = z.object({
  requestId: z.uuidv7(),
  displayName: z.string().trim().min(1).max(160),
  administratorName: z.string().trim().min(1).max(160),
  secondAdministratorName: z.string().trim().min(1).max(160),
  recipientEmail: z.email().max(254),
  secondRecipientEmail: z.email().max(254),
  ttlMinutes: z.number().int().min(15).max(10080),
  checkerPrincipalId: z.uuid(),
  reason: z.string().trim().min(10).max(1024),
});
const retainedInput = input.extend({
  checkerPrincipalId: z.uuid().nullable(),
  reason: z.string().nullable(),
  source: z.enum(['FORM', 'OWNER']).optional(),
});
const original = z.object({
  actor: z.array(z.string().nullable()).length(6),
  input: retainedInput,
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
  ownerState: z.string().optional(),
  ownerExpiresAt: z.iso.datetime().optional(),
});
type Original = z.infer<typeof original>;
const actions = platformParticipantActions;
const actionLabels: Record<string, string> = Object.fromEntries(
  actions.map((action, index) => [
    action,
    [
      'Read Participant administration',
      'List Participants',
      'Govern roles, envelopes and lifecycle changes',
      'Govern memberships and assignments',
      'Activate approved resources',
      'Inspect effective access',
      'Enter Participant context',
      'End a session',
      'Verify authenticators',
      'Request independent approval',
      'List approval requests',
      'Read approval requests',
      'Update approval requests',
      'Approve governed changes',
    ][index] ?? action,
  ]),
);
async function command(body: object) {
  const response = await fetch('/api/v1/ui/participant-bootstrap', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    cache: 'no-store',
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('The owner response was not confirmed.');
  return response.json();
}
async function validateReview(
  value: z.infer<typeof review>,
  expected: z.infer<typeof retainedInput>,
) {
  const hash = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value.candidate)),
  );
  const actual = `sha256:${Array.from(new Uint8Array(hash))
    .map((v) => v.toString(16).padStart(2, '0'))
    .join('')}`;
  if (
    value.candidate.participantId !== expected.requestId ||
    value.candidate.displayName !== expected.displayName ||
    value.candidate.firstAdministrator.displayName !== expected.administratorName ||
    value.candidate.firstAdministrator.recipientEmail !== expected.recipientEmail ||
    value.candidate.firstAdministrator.secondAdministrator?.displayName !==
      expected.secondAdministratorName ||
    value.candidate.firstAdministrator.secondAdministrator?.recipientEmail !==
      expected.secondRecipientEmail ||
    (expected.source !== 'OWNER' &&
      JSON.stringify(value.candidate.firstAdministrator.actionIntentIds) !==
        JSON.stringify(actions)) ||
    value.candidate.firstAdministrator.configuration['participant.first_admin_invite_ttl'] !==
      expected.ttlMinutes * 60000 ||
    value.candidateDigest !== actual ||
    value.stepUp.actionIntentId !== onboardingActions.createParticipant ||
    value.stepUp.resourceId !== expected.requestId ||
    value.stepUp.resourceDigest !== actual
  )
    throw Error('Original candidate differs.');
}
function persist(value: Original) {
  const serialized = JSON.stringify(original.parse(value));
  localStorage.setItem(platformBootstrapMakerKey, serialized);
  if (localStorage.getItem(platformBootstrapMakerKey) !== serialized)
    throw Error('Original request could not be retained.');
}

export function PlatformParticipantMaker({
  selection,
}: {
  selection?: { participantId: string; candidateDigest: string };
}) {
  const session = useSession();
  if (session.isLoading) return <Box className="state">Loading Platform session…</Box>;
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <Link href="/session">Open session settings</Link>
      </Box>
    );
  return (
    <Maker
      key={`${actorKey(session.data).join(':')}:${selection?.participantId ?? ''}:${selection?.candidateDigest ?? ''}`}
      actor={actorKey(session.data).map((v) => v ?? null)}
      selection={selection}
    />
  );
}
function Maker({
  actor,
  selection,
}: {
  actor: (string | null)[];
  selection?: { participantId: string; candidateDigest: string };
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const custodyBlocked = usePlatformCustodyBlocked(platformBootstrapMakerKey);
  const lease = usePlatformBootstrapMakerLease();
  const [saved, setSaved] = useState<Original>();
  const originalRef = useRef<Original | undefined>(undefined);
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(true);
  const running = useRef(false);
  const [message, setMessage] = useState('');
  const [form, setForm] = useState({
    displayName: '',
    administratorName: '',
    secondAdministratorName: '',
    recipientEmail: '',
    secondRecipientEmail: '',
    ttlMinutes: '1440',
    checkerPrincipalId: '',
    reason: '',
  });
  const [receipt, setReceipt] = useState<{
    state: string;
    invitationLinks?: { name: string; url: string }[];
  }>();
  const checkers = useQuery({
    queryKey: ['platform-bootstrap-checkers', ...actor],
    enabled: lease.state === 'held',
    queryFn: async () => {
      await verifyPlatformSession(actor, AbortSignal.timeout(15000));
      const data = z
        .object({ items: z.array(z.object({ principalId: z.uuid(), displayName: z.string() })) })
        .parse(await command({ command: 'CHECKERS' }));
      await verifyPlatformSession(actor, AbortSignal.timeout(15000));
      return data.items.filter((c) => c.principalId !== actor[2]);
    },
    retry: false,
    refetchOnWindowFocus: false,
  });
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const raw = localStorage.getItem(platformBootstrapMakerKey);
      if (raw) {
        const value = original.parse(JSON.parse(raw));
        if (value.actor[2] !== actor[2] || value.actor[3] !== actor[3])
          throw Error('Another Platform actor owns this request.');
        if (
          selection &&
          (value.input.requestId !== selection.participantId ||
            (value.review && value.review.candidateDigest !== selection.candidateDigest))
        )
          throw Error('Another creation request is retained.');
        originalRef.current = value;
        setSaved(value);
      } else {
        originalRef.current = undefined;
        setSaved(undefined);
      }
      setLoaded(true);
    } catch {
      setMessage('A saved request belongs to another context or needs reconciliation.');
      setLoaded(false);
    }
  }, [lease.state, actor.join(':')]);
  async function current() {
    if (!lease.isHeld()) throw Error('Another tab owns this request.');
    if (
      localStorage.getItem(foundationConfirmationKey) !== null ||
      localStorage.getItem(foundationPolicyOriginalKey) !== null ||
      localStorage.getItem(platformScopeHandoffKey) !== null ||
      localStorage.getItem(platformScopeHandoffDecisionKey) !== null ||
      localStorage.getItem(platformHandoffAssignmentKey) !== null ||
      localStorage.getItem(platformHandoffVerificationKey) !== null ||
      localStorage.getItem(legacyPlatformCeilingKey) !== null ||
      localStorage.getItem(platformInvitationCustodyKey) !== null ||
      localStorage.getItem(platformInvitationVerificationKey) !== null ||
      localStorage.getItem(platformBootstrapDecisionKey) !== null ||
      platformEnvelopeWorkPresent()
    )
      throw Error('Another Platform request is still pending.');
    await verifyPlatformSession(actor, AbortSignal.timeout(15000));
    if (!lease.isHeld()) throw Error('Workspace changed.');
  }
  function ceilingWorkPresent() {
    try {
      return (
        localStorage.getItem(runtimeCeilingOriginalKey) !== null ||
        localStorage.getItem(runtimeCeilingDecisionKey) !== null
      );
    } catch {
      return true;
    }
  }
  function mayStartChange() {
    if (!ceilingWorkPresent()) return true;
    setMessage(
      'A runtime ceiling request remains saved. Reconcile it before starting another change.',
    );
    return false;
  }
  async function verifyIdentity() {
    await current();
    const session = z
      .object({ verificationRequired: z.boolean().default(true), stepUp: step })
      .parse(await command({ command: 'SESSION' }));
    await current();
    if (session.verificationRequired) {
      if (ceilingWorkPresent()) throw Error('A runtime ceiling request remains saved');
      const raw = localStorage.getItem(platformBootstrapMakerKey);
      await performGovernedMakerStepUp({
        actor,
        originalRef: session.stepUp.resourceId,
        candidateDigest: session.stepUp.resourceDigest,
        step: session.stepUp,
        isCurrent: () => lease.isHeld() && localStorage.getItem(platformBootstrapMakerKey) === raw,
        verifyCurrent: current,
      });
    }
  }
  async function run(work: () => Promise<void>) {
    if (running.current || governedMakerVerificationPresent()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await current();
      await work();
    } catch {
      setMessage(
        governedMakerVerificationPresent()
          ? 'The authenticator verification is unconfirmed.'
          : 'The original request could not be confirmed. Check its owner record before another attempt.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  function save(value: Original) {
    const currentRaw = localStorage.getItem(platformBootstrapMakerKey);
    const expected = originalRef.current;
    if (
      expected
        ? !currentRaw ||
          JSON.stringify(original.parse(JSON.parse(currentRaw))) !== JSON.stringify(expected)
        : currentRaw !== null
    )
      throw Error('The original request changed.');
    const normalized = original.parse(value);
    persist(normalized);
    originalRef.current = normalized;
    setSaved(normalized);
  }
  async function prepare() {
    if (!mayStartChange()) return;
    await run(async () => {
      const data = input.parse({
        ...form,
        recipientEmail: form.recipientEmail.trim().toLowerCase(),
        secondRecipientEmail: form.secondRecipientEmail.trim().toLowerCase(),
        ttlMinutes: Number(form.ttlMinutes),
        requestId: createRequestId(),
      });
      if (data.checkerPrincipalId === actor[2] || data.recipientEmail === data.secondRecipientEmail)
        throw Error('Independent people required.');
      await verifyIdentity();
      await current();
      let value: Original = { actor, input: data, phase: 'PREPARING' };
      save(value);
      const result = review.parse(
        await command({ command: 'PREPARE', ...data, actionIntentIds: actions }),
      );
      await validateReview(result, data);
      await current();
      value = { ...value, phase: 'REVIEWED', review: result };
      save(value);
    });
  }
  async function submit() {
    if (!mayStartChange()) return;
    if (
      !saved?.review ||
      saved.phase !== 'REVIEWED' ||
      JSON.stringify(saved.actor) !== JSON.stringify(actor)
    )
      return;
    await run(async () => {
      await verifyIdentity();
      const fresh = z
        .object({
          review,
          approvalRequestId: z.uuid().nullable(),
          proposalState: z.string(),
          expiresAt: z.iso.datetime(),
        })
        .parse(
          await command({
            command: 'RESUME',
            resourceId: saved.input.requestId,
            candidateDigest: saved.review!.candidateDigest,
          }),
        );
      await validateReview(fresh.review, saved.input);
      if (
        fresh.review.candidateDigest !== saved.review!.candidateDigest ||
        fresh.proposalState !== 'PROPOSED' ||
        fresh.approvalRequestId ||
        Date.parse(fresh.expiresAt) <= Date.now()
      )
        throw Error('The original proposal is not ready for approval.');
      await current();
      if (Date.parse(fresh.expiresAt) <= Date.now()) throw Error('Original proposal expired.');
      const value = {
        ...saved,
        review: fresh.review,
        ownerExpiresAt: fresh.expiresAt,
        phase: 'SUBMITTING' as const,
      };
      save(value);
      const result = z
        .object({ approvalRequestId: z.uuid() })
        .parse(await command({ command: 'SUBMIT', reviewToken: fresh.review.reviewToken }));
      await current();
      save({
        ...value,
        phase: 'REQUESTED',
        approvalId: result.approvalRequestId,
        ownerState: 'APPROVAL_REQUESTED',
      });
    });
  }
  async function recoverSelection() {
    if (!selection || saved) return;
    await run(async () => {
      const selected = z
        .object({ participantId: z.uuidv7(), candidateDigest: digest })
        .parse(selection);
      await verifyIdentity();
      const result = z
        .object({
          review,
          approvalRequestId: z.uuid().nullable(),
          proposalState: z.string(),
          expiresAt: z.iso.datetime(),
        })
        .parse(
          await command({
            command: 'RESUME',
            resourceId: selected.participantId,
            candidateDigest: selected.candidateDigest,
          }),
        );
      const candidate = result.review.candidate;
      const first = candidate.firstAdministrator;
      const second = first.secondAdministrator;
      if (
        !second ||
        !first.recipientEmail ||
        result.review.candidateDigest !== selected.candidateDigest
      )
        throw Error('Original candidate cannot be presented.');
      const recovered = retainedInput.parse({
        requestId: selected.participantId,
        displayName: candidate.displayName,
        administratorName: first.displayName,
        secondAdministratorName: second.displayName,
        recipientEmail: first.recipientEmail,
        secondRecipientEmail: second.recipientEmail,
        ttlMinutes: first.configuration['participant.first_admin_invite_ttl'] / 60000,
        checkerPrincipalId: null,
        reason: null,
        source: 'OWNER',
      });
      await validateReview(result.review, recovered);
      if (
        !['PROPOSED', 'APPROVAL_REQUESTED', 'APPROVED', 'CONSUMED'].includes(
          result.proposalState,
        ) ||
        (['APPROVAL_REQUESTED', 'APPROVED'].includes(result.proposalState) &&
          !result.approvalRequestId)
      )
        throw Error('Original state is unavailable.');
      await current();
      save({
        actor,
        input: recovered,
        review: result.review,
        phase:
          result.proposalState === 'CONSUMED'
            ? 'COMPLETE'
            : result.approvalRequestId
              ? 'REQUESTED'
              : 'REVIEWED',
        ...(result.approvalRequestId ? { approvalId: result.approvalRequestId } : {}),
        ownerState: result.proposalState,
        ownerExpiresAt: result.expiresAt,
      });
      setMessage('The owner returned the original proposal. Check its details before continuing.');
    });
  }
  async function check() {
    if (!saved) return;
    await run(async () => {
      await verifyIdentity();
      let candidateDigest = saved.review?.candidateDigest;
      if (!candidateDigest) {
        const query = new URLSearchParams({
          kind: 'requests',
          limit: '25',
          search: saved.input.requestId,
        });
        const response = await fetch(`/api/v1/ui/platform-participants?${query}`, {
          cache: 'no-store',
        });
        const page = z
          .object({
            items: z.array(
              z.object({
                participantId: z.uuid(),
                candidateDigest: digest,
                relationship: z.string(),
              }),
            ),
            nextCursor: z.string().nullable(),
          })
          .parse(response.ok ? await response.json() : undefined);
        const matches = page.items.filter(
          (item) => item.participantId === saved.input.requestId && item.relationship === 'MAKER',
        );
        if (matches.length !== 1 || page.nextCursor) {
          setMessage('The original proposal is not yet confirmed. No new request was sent.');
          return;
        }
        candidateDigest = matches[0]!.candidateDigest;
      }
      if (
        selection &&
        (selection.participantId !== saved.input.requestId ||
          selection.candidateDigest !== candidateDigest)
      )
        throw Error('Selected request differs from the original.');
      const result = z
        .object({
          review,
          approvalRequestId: z.uuid().nullable(),
          proposalState: z.string(),
          expiresAt: z.iso.datetime(),
        })
        .parse(
          await command({
            command: 'RESUME',
            resourceId: saved.input.requestId,
            candidateDigest,
          }),
        );
      await validateReview(result.review, saved.input);
      await current();
      if (saved.approvalId && result.approvalRequestId !== saved.approvalId)
        throw Error('Original approval changed.');
      if (['CANCELLED', 'EXPIRED'].includes(result.proposalState)) {
        save({
          ...saved,
          actor,
          review: result.review,
          phase: 'CLOSED',
          ownerState: result.proposalState,
          ownerExpiresAt: result.expiresAt,
        });
        setMessage('The original request is closed and cannot be submitted.');
        return;
      }
      if (result.proposalState === 'CONSUMED') {
        const outcome = z
          .object({
            state: z.string(),
            participantId: z.uuid(),
            invitationLinks: z.array(z.object({ name: z.string(), url: z.url() })).optional(),
          })
          .parse(
            await command({ command: 'READ_ORIGINAL', reviewToken: result.review.reviewToken }),
          );
        if (outcome.participantId !== saved.input.requestId)
          throw Error('Original receipt differs.');
        await current();
        setReceipt(outcome);
        save({
          ...saved,
          actor,
          review: result.review,
          phase: 'COMPLETE',
          ownerState: result.proposalState,
          ownerExpiresAt: result.expiresAt,
        });
        return;
      }
      if (result.approvalRequestId) {
        save({
          ...saved,
          actor,
          review: result.review,
          approvalId: result.approvalRequestId,
          ownerState: result.proposalState,
          ownerExpiresAt: result.expiresAt,
          phase: saved.phase === 'COMMITTING' ? 'COMMITTING' : 'REQUESTED',
        });
        setMessage(`Original request status: ${result.proposalState}.`);
      } else if (saved.phase === 'PREPARING' && result.proposalState === 'PROPOSED') {
        save({
          ...saved,
          actor,
          review: result.review,
          phase: 'REVIEWED',
          ownerExpiresAt: result.expiresAt,
        });
        setMessage('The original proposal was recovered. Review it before requesting approval.');
      } else
        setMessage(
          `Original request status: ${result.proposalState}. No second submission was sent.`,
        );
    });
  }
  async function commit() {
    if (!mayStartChange()) return;
    if (
      !saved?.review ||
      !saved.approvalId ||
      saved.ownerState !== 'APPROVED' ||
      !saved.ownerExpiresAt ||
      Date.parse(saved.ownerExpiresAt) <= Date.now() ||
      saved.phase !== 'REQUESTED' ||
      JSON.stringify(saved.actor) !== JSON.stringify(actor)
    )
      return;
    await run(async () => {
      await verifyIdentity();
      const before = z
        .object({
          state: z.string(),
          proposalState: z.string().optional(),
          participantId: z.uuid(),
          candidateDigest: digest.optional(),
        })
        .parse(await command({ command: 'READ_ORIGINAL', reviewToken: saved.review!.reviewToken }));
      if (
        before.state !== 'NOT_CONSUMED' ||
        before.proposalState !== 'APPROVED' ||
        before.participantId !== saved.input.requestId ||
        before.candidateDigest !== saved.review!.candidateDigest
      )
        throw Error('Original approval is not ready.');
      const raw = localStorage.getItem(platformBootstrapMakerKey);
      await performGovernedMakerStepUp({
        actor,
        originalRef: saved.approvalId!,
        candidateDigest: saved.review!.candidateDigest,
        step: saved.review!.stepUp,
        isCurrent: () =>
          lease.isHeld() && !!raw && localStorage.getItem(platformBootstrapMakerKey) === raw,
        verifyCurrent: current,
      });
      await current();
      if (!saved.ownerExpiresAt || Date.parse(saved.ownerExpiresAt) <= Date.now())
        throw Error('Original approval expired.');
      const value = { ...saved, phase: 'COMMITTING' as const };
      save(value);
      const result = z
        .object({
          state: z.string(),
          participantId: z.uuid(),
          invitationLinks: z.array(z.object({ name: z.string(), url: z.url() })).optional(),
        })
        .parse(
          await command({
            command: 'COMMIT',
            reviewToken: saved.review!.reviewToken,
            approvalRequestId: saved.approvalId,
          }),
        );
      if (result.participantId !== saved.input.requestId) throw Error('Original receipt differs.');
      await current();
      setReceipt(result);
      save({ ...value, phase: 'COMPLETE', ownerState: result.state });
    });
  }
  async function finish() {
    if (!saved?.review || !['COMPLETE', 'CLOSED'].includes(saved.phase)) return;
    await run(async () => {
      const result = z
        .object({
          state: z.string(),
          participantId: z.uuid(),
          proposalState: z.string().optional(),
          candidateDigest: digest.optional(),
        })
        .parse(await command({ command: 'READ_ORIGINAL', reviewToken: saved.review!.reviewToken }));
      if (
        (saved.phase === 'COMPLETE'
          ? result.state === 'NOT_CONSUMED'
          : result.state !== 'NOT_CONSUMED' ||
            result.proposalState !== saved.ownerState ||
            result.candidateDigest !== saved.review!.candidateDigest) ||
        result.participantId !== saved.input.requestId
      )
        throw Error('Original receipt is not confirmed.');
      await current();
      const raw = localStorage.getItem(platformBootstrapMakerKey);
      if (!raw || JSON.stringify(original.parse(JSON.parse(raw))) !== JSON.stringify(saved))
        throw Error('Original changed.');
      const primaryHistoryKey = `openpc:platform-bootstrap-maker-history:v1:${saved.input.requestId}`;
      const existing = localStorage.getItem(primaryHistoryKey);
      let historyKey = primaryHistoryKey;
      if (existing !== null && existing !== raw) {
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
        const fingerprint = Array.from(new Uint8Array(digest))
          .map((byte) => byte.toString(16).padStart(2, '0'))
          .join('');
        await current();
        if (localStorage.getItem(platformBootstrapMakerKey) !== raw)
          throw Error('Original changed.');
        historyKey = `${primaryHistoryKey}:sha256:${fingerprint}`;
        const prior = localStorage.getItem(historyKey);
        if (prior !== null && prior !== raw) throw Error('Retained history differs.');
      }
      if (localStorage.getItem(historyKey) === null) localStorage.setItem(historyKey, raw);
      if (localStorage.getItem(historyKey) !== raw) throw Error('History was not retained.');
      if (localStorage.getItem(platformBootstrapMakerKey) !== raw) throw Error('Original changed.');
      localStorage.removeItem(platformBootstrapMakerKey);
      if (localStorage.getItem(platformBootstrapMakerKey) !== null)
        throw Error('Original was not cleared.');
      originalRef.current = undefined;
      setSaved(undefined);
      setReceipt(undefined);
      setMessage('The original request was retained.');
    });
  }
  if (lease.state !== 'held' || !loaded)
    return (
      <Box className="state">
        <h2>Creation request unavailable</h2>
        <p>{message || 'Checking request custody…'}</p>
      </Box>
    );
  return (
    <Box className="max-w-[1000px]">
      <BackLink href={selection || saved ? '/platform/requests' : '/platform/participants'}>
        {selection || saved ? 'Participant requests' : 'Participants'}
      </BackLink>
      <Flex className="page-head mt-4 justify-between">
        <div>
          <h1>{selection || saved ? 'Participant request' : 'Create Participant'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            A different Platform operator approves the request. Both nominated administrators must
            accept their invitations.
          </Text>
        </div>
        {saved && (
          <PageActionsMenu>
            <PageActionItem value="check-original" disabled={busy || verificationBlocked}>
              <button
                type="button"
                disabled={busy || verificationBlocked}
                onClick={() => void check()}
              >
                Check original request
              </button>
            </PageActionItem>
          </PageActionsMenu>
        )}
      </Flex>
      {!saved && selection ? (
        <Box className="mt-6">
          <h2>Resume original request</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            The owner verifies that this request belongs to your Platform account before returning
            it.
          </Text>
          <Flex className="mt-5 justify-end">
            <Button
              className="primary"
              disabled={busy || verificationBlocked}
              onClick={() => void recoverSelection()}
            >
              Open original request
            </Button>
          </Flex>
        </Box>
      ) : !saved ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void prepare();
          }}
        >
          <h2 className="mt-6 text-base">Participant and administrators</h2>
          <FloatingInput
            label="Participant name"
            required
            value={form.displayName}
            onChange={(e) => setForm({ ...form, displayName: e.target.value })}
          />
          <div className="grid gap-x-4 md:grid-cols-2">
            <FloatingInput
              label="First administrator name"
              required
              value={form.administratorName}
              onChange={(e) => setForm({ ...form, administratorName: e.target.value })}
            />
            <FloatingInput
              label="First administrator email"
              type="email"
              required
              value={form.recipientEmail}
              onChange={(e) => setForm({ ...form, recipientEmail: e.target.value })}
            />
            <FloatingInput
              label="Second administrator name"
              required
              value={form.secondAdministratorName}
              onChange={(e) => setForm({ ...form, secondAdministratorName: e.target.value })}
            />
            <FloatingInput
              label="Second administrator email"
              type="email"
              required
              value={form.secondRecipientEmail}
              onChange={(e) => setForm({ ...form, secondRecipientEmail: e.target.value })}
            />
            <FloatingInput
              label="Invitation lifetime in minutes"
              type="number"
              required
              min={15}
              max={10080}
              value={form.ttlMinutes}
              onChange={(e) => setForm({ ...form, ttlMinutes: e.target.value })}
            />
            <div className="my-4">
              <FloatingChakraSelect
                label="Independent Platform checker"
                placeholder={checkers.isLoading ? 'Loading operators' : 'Choose an operator'}
                required
                value={form.checkerPrincipalId}
                disabled={checkers.isLoading || checkers.isError}
                options={(checkers.data ?? []).map((c) => ({
                  value: c.principalId,
                  label: c.displayName,
                }))}
                onChange={(checkerPrincipalId) => setForm({ ...form, checkerPrincipalId })}
              />
            </div>
          </div>
          <FloatingTextarea
            label="Reason"
            required
            minLength={10}
            maxLength={1024}
            value={form.reason}
            onChange={(e) => setForm({ ...form, reason: e.target.value })}
          />
          {checkers.isError && (
            <Text role="alert">
              Checker choices are unavailable.{' '}
              <Button
                type="button"
                disabled={busy || verificationBlocked}
                onClick={() =>
                  void run(async () => {
                    await verifyIdentity();
                    await checkers.refetch();
                  })
                }
              >
                Verify and retry
              </Button>
            </Text>
          )}
          <Flex className="justify-end">
            <Button
              className="primary"
              type="submit"
              disabled={busy || verificationBlocked || custodyBlocked || !form.checkerPrincipalId}
            >
              Review request
            </Button>
          </Flex>
        </form>
      ) : (
        <Box className="mt-6">
          <h2>Original creation request</h2>
          <dl className="mt-4">
            <DetailRow label="Participant" help="The exact proposed Participant.">
              {saved.input.displayName}
            </DetailRow>
            <DetailRow
              label="Request status"
              help="The saved request stage, separate from effective access."
            >
              {saved.ownerState ?? saved.phase}
            </DetailRow>
          </dl>
          <Collapsible.Root
            open={detailsOpen}
            onOpenChange={({ open }) => setDetailsOpen(open)}
            className="mt-4"
          >
            <Collapsible.Trigger asChild>
              <Button
                variant="plain"
                size="sm"
                className="cursor-pointer px-0 text-[var(--ui-link)] underline decoration-dashed underline-offset-4"
              >
                {detailsOpen ? 'Hide details' : 'View details'}
              </Button>
            </Collapsible.Trigger>
            <Collapsible.Content>
              <dl className="mt-4">
                <DetailRow
                  label="First administrator"
                  help="The first nominated administrator and verified email."
                >
                  {saved.input.administratorName} · {saved.input.recipientEmail}
                </DetailRow>
                <DetailRow
                  label="Second administrator"
                  help="The second nominated administrator and verified email."
                >
                  {saved.input.secondAdministratorName} · {saved.input.secondRecipientEmail}
                </DetailRow>
                <DetailRow
                  label="Independent checker"
                  help="A different Platform operator must approve the candidate."
                >
                  {saved.input.checkerPrincipalId ?? 'Bound by the original owner request'}
                </DetailRow>
                <DetailRow
                  label="Invitation lifetime"
                  help="The maximum invitation lifetime requested for both administrators."
                >
                  {saved.input.ttlMinutes} minutes
                </DetailRow>
                <DetailRow label="Reason" help="The reason saved with the original request.">
                  {saved.input.reason ?? 'See the original approval request'}
                </DetailRow>
                {saved.ownerExpiresAt && (
                  <DetailRow label="Request expires" help="The owner deadline for this proposal.">
                    {new Date(saved.ownerExpiresAt).toLocaleString()}
                  </DetailRow>
                )}
                <DetailRow label="Request ID" help="The original Participant request identifier.">
                  {saved.input.requestId}
                </DetailRow>
              </dl>
              <Text className="mt-4 text-sm text-[var(--ui-muted)]">
                {saved.review
                  ? 'The owner proposal is retained. Approval and administrator acceptance are separate steps.'
                  : 'The original preparation is not yet confirmed. Check the owner record before continuing.'}
              </Text>
              {saved.review && (
                <Box className="mt-5">
                  <h3 className="text-sm font-semibold">Initial administrator actions</h3>
                  <Text className="mt-2 text-sm text-[var(--ui-muted)]">
                    Actions included for both administrators.
                  </Text>
                  <ul className="mt-3 grid list-none grid-cols-1 gap-x-8 p-0 text-sm sm:grid-cols-2">
                    {saved.review.candidate.firstAdministrator.actionIntentIds.map((action) => (
                      <li
                        key={action}
                        title={action}
                        className="border-b border-[var(--ui-border)] py-2"
                      >
                        {actionLabels[action] ?? action}
                      </li>
                    ))}
                  </ul>
                </Box>
              )}
            </Collapsible.Content>
          </Collapsible.Root>
          {JSON.stringify(saved.actor) !== JSON.stringify(actor) && (
            <Text className="mt-3 text-sm text-[var(--ui-warning)]">
              Use More actions to check the original request before continuing in this session.
            </Text>
          )}
          <Flex className="mt-5 flex-wrap justify-end gap-2">
            {saved.phase === 'REVIEWED' && (
              <Button
                className="primary"
                disabled={
                  busy ||
                  verificationBlocked ||
                  custodyBlocked ||
                  JSON.stringify(saved.actor) !== JSON.stringify(actor)
                }
                onClick={() => void submit()}
              >
                Request approval
              </Button>
            )}
            {saved.phase === 'REQUESTED' && (
              <Button
                className="primary"
                disabled={
                  busy ||
                  verificationBlocked ||
                  custodyBlocked ||
                  saved.ownerState !== 'APPROVED' ||
                  !saved.ownerExpiresAt ||
                  Date.parse(saved.ownerExpiresAt) <= Date.now() ||
                  JSON.stringify(saved.actor) !== JSON.stringify(actor)
                }
                onClick={() => void commit()}
              >
                Authenticate and create
              </Button>
            )}
            {['COMPLETE', 'CLOSED'].includes(saved.phase) && (
              <Button
                className="secondary"
                disabled={busy || verificationBlocked || (saved.phase === 'COMPLETE' && !receipt)}
                onClick={() => void finish()}
              >
                Retain and finish
              </Button>
            )}
          </Flex>
          {receipt && (
            <Box className="mt-5">
              <h3>Invitation links</h3>
              <Text>Share each link only with its named administrator.</Text>
              {receipt.invitationLinks?.map((link) => (
                <p key={link.name}>
                  <strong>{link.name}:</strong> {link.url}
                </p>
              ))}
            </Box>
          )}
        </Box>
      )}
      {custodyBlocked && !verificationBlocked && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another Platform request remains saved. Reconcile it before starting another change.
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && !verificationBlocked && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          {message}
        </Text>
      )}
    </Box>
  );
}
