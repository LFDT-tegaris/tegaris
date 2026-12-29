'use client';
import { BackLink } from './back-link';

import { Box, Button, Collapsible, Flex, Heading, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { firstAdministratorGovernanceProposal } from '../lib/workbench-shared/lib/first-administrator-contract';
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
import { DateTime } from '../lib/workbench-shared/components/date-time';
import {
  platformMakerActor,
  samePlatformMakerActor,
  type PlatformMakerActor,
} from '../lib/platform-envelope-maker';
import { usePlatformBootstrapDecisionLease } from '../lib/use-workflow-lease';
import {
  otherPlatformBootstrapOriginalPresent,
  platformBootstrapDecisionKey as key,
} from '../lib/platform-bootstrap-custody';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { useSession } from './session';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const selectionSchema = z.strictObject({
  resourceId: z.uuid(),
  approvalRequestId: z.uuid(),
  candidateDigest: digest,
});
const checkedSchema = z.object({
  proposal: firstAdministratorGovernanceProposal,
  approval: z.object({
    approvalRequestId: z.string(),
    actionIntentId: z.string(),
    candidateDigest: digest,
    makerSubjectRef: z.string(),
    checkerSubjectRef: z.string().nullable(),
    revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
    state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
  }),
  stepUp: z.object({
    actionIntentId: z.string(),
    actionIntentDigest: digest,
    resourceId: z.uuid(),
    resourceDigest: digest,
  }),
});
const originalSchema = z.strictObject({
  actor: platformMakerActor,
  selection: selectionSchema,
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  makerSubjectRef: z.string(),
  actionIntentId: z.string(),
});
type Selection = z.infer<typeof selectionSchema>;
type Original = z.infer<typeof originalSchema>;
type Checked = z.infer<typeof checkedSchema>;

async function hash(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')}`;
}
async function current(actor: PlatformMakerActor, signal?: AbortSignal) {
  const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
  const value = z
    .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
    .and(platformMakerActor)
    .parse(response.ok ? await response.json() : undefined);
  if (!samePlatformMakerActor(actor, value)) throw Error('Platform session changed');
}
async function review(selection: Selection, actor: PlatformMakerActor, signal?: AbortSignal) {
  const response = await fetch('/api/v1/ui/participant-bootstrap', {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ command: 'REVIEW', ...selection }),
  });
  const value = checkedSchema.parse(response.ok ? await response.json() : undefined);
  if (
    value.proposal.candidate.participantId !== selection.resourceId ||
    value.proposal.candidateDigest !== selection.candidateDigest ||
    value.approval.approvalRequestId !== `urn:openpc:resource:${selection.approvalRequestId}` ||
    value.approval.candidateDigest !== selection.candidateDigest ||
    value.approval.actionIntentId !==
      ('firstAdministrator' in value.proposal.candidate
        ? onboardingActions.createParticipant
        : onboardingActions.updateParticipant) ||
    value.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
    value.approval.makerSubjectRef === value.approval.checkerSubjectRef ||
    value.stepUp.resourceId !== selection.approvalRequestId ||
    (await hash(value.proposal.candidate)) !== selection.candidateDigest
  )
    throw Error('Approval binding changed');
  await current(actor, signal);
  return value;
}
function readOriginal() {
  const raw = localStorage.getItem(key);
  return raw !== null ? { raw, value: originalSchema.parse(JSON.parse(raw)) } : null;
}

export function PlatformBootstrapReview({
  approvalId,
  participantId,
  candidateDigest,
}: {
  approvalId: string;
  participantId: string;
  candidateDigest: string;
}) {
  const session = useSession();
  const actor = platformMakerActor.safeParse(session.data);
  const selected = selectionSchema.safeParse({
    approvalRequestId: approvalId,
    resourceId: participantId,
    candidateDigest,
  });
  if (session.isLoading)
    return (
      <DetailsSkeleton
        labels={['Participant', 'Approval', 'Candidate']}
        status="Loading Platform session…"
      />
    );
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM' || !actor.success)
    return (
      <Box className="max-w-[900px]">
        <Heading as="h1">Platform context required</Heading>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Select an authorized Platform context to review this request.
        </Text>
      </Box>
    );
  if (!selected.success)
    return (
      <Box className="max-w-[900px]">
        <Heading as="h1">Request unavailable</Heading>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          The request reference is incomplete. Open it from Participant approvals.
        </Text>
        <Link className="mt-4 inline-flex text-[var(--ui-link)]" href="/platform/reviews">
          Participant approvals
        </Link>
      </Box>
    );
  return (
    <Scoped
      key={`${actor.data.sessionId}:${actor.data.contextEpoch}:${approvalId}:${participantId}:${candidateDigest}`}
      actor={actor.data}
      selection={selected.data}
    />
  );
}

function Scoped({ actor, selection }: { actor: PlatformMakerActor; selection: Selection }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = usePlatformBootstrapDecisionLease();
  const alive = useRef(false),
    running = useRef(false);
  const [original, setOriginal] = useState<Original | null | undefined>(undefined);
  const [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    alive.current = true;
    try {
      setOriginal(readOriginal()?.value ?? null);
    } catch {
      setOriginal(undefined);
    }
    return () => {
      alive.current = false;
    };
  }, []);
  const query = useQuery({
    queryKey: [
      'platform-bootstrap-review',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.contextEpoch,
      selection.resourceId,
      selection.approvalRequestId,
      selection.candidateDigest,
    ],
    queryFn: ({ signal }) => review(selection, actor, signal),
    retry: false,
    refetchOnWindowFocus: false,
  });
  const selected = query.isError ? undefined : query.data;
  const foreign = !!original && !samePlatformMakerActor(original.actor, actor);
  const currentSelection =
    !!original && canonicalJson(original.selection) === canonicalJson(selection);
  function exact(value: Original) {
    const stored = readOriginal();
    return !!stored && canonicalJson(stored.value) === canonicalJson(value);
  }
  async function reconcile(value: Original) {
    if (!lease.isHeld() || !samePlatformMakerActor(actor, value.actor) || !exact(value))
      throw Error('Original unavailable');
    const checked = await review(value.selection, actor);
    if (
      !lease.isHeld() ||
      !exact(value) ||
      checked.approval.makerSubjectRef !== value.makerSubjectRef ||
      checked.approval.actionIntentId !== value.actionIntentId ||
      BigInt(checked.approval.revision) < BigInt(value.revision)
    )
      throw Error('Original changed');
    if (checked.approval.state === 'REQUESTED') return false;
    if (BigInt(checked.approval.revision) <= BigInt(value.revision))
      throw Error('Approval revision unchanged');
    localStorage.removeItem(key);
    if (localStorage.getItem(key) !== null) throw Error('Original not cleared');
    if (alive.current) {
      setOriginal(null);
      setMessage(
        `The original decision is recorded as ${checked.approval.state}. The maker's commit and installation remain separate.`,
      );
    }
    await query.refetch();
    return true;
  }
  async function checkOriginal() {
    if (running.current || !lease.isHeld() || governedMakerVerificationPresent()) return;
    running.current = true;
    setBusy(true);
    try {
      const saved = readOriginal();
      if (!saved || !(await reconcile(saved.value)))
        setMessage('The original decision is not yet confirmed. Check it again later.');
    } catch {
      setMessage(
        'The original decision could not be verified. Its saved record remains unchanged.',
      );
    } finally {
      running.current = false;
      if (alive.current) setBusy(false);
    }
  }
  function otherPending() {
    return (
      otherPlatformBootstrapOriginalPresent(key) ||
      [
        'openpc:platform-envelope-decision-original:v1',
        'openpc:platform-envelope-maker-original:v1',
        'openpc:platform-envelope-submission-original:v1',
        'openpc:platform-envelope-submission-review:v1',
        'openpc:platform-authority-proof-original:v1',
      ].some((name) => localStorage.getItem(name) !== null)
    );
  }
  async function approve() {
    if (!selected || running.current || !lease.isHeld() || original !== null) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let saved: Original | undefined;
    let dispatched = false;
    try {
      if (readOriginal() || otherPending()) throw Error('Another original is pending');
      await current(actor);
      const found = await review(selection, actor),
        step = found.stepUp;
      if (
        found.approval.state !== 'REQUESTED' ||
        found.approval.revision !== selected.approval.revision ||
        found.approval.makerSubjectRef !== selected.approval.makerSubjectRef ||
        Date.parse(found.proposal.expiresAt) <= Date.now() ||
        step.actionIntentId !== onboardingActions.approveRequest ||
        step.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        step.resourceDigest !==
          (await hash({
            actionIntentId: onboardingActions.approveRequest,
            approvalRequestId: found.approval.approvalRequestId,
            candidateDigest: selection.candidateDigest,
            expectedRevision: found.approval.revision,
            decision: 'APPROVE',
          }))
      )
        throw Error('Approval changed');
      if (!alive.current || !lease.isHeld() || readOriginal()) throw Error('Context changed');
      saved = {
        actor,
        selection,
        revision: found.approval.revision,
        makerSubjectRef: found.approval.makerSubjectRef,
        actionIntentId: found.approval.actionIntentId,
      };
      localStorage.setItem(key, JSON.stringify(saved));
      if (!exact(saved) || !lease.isHeld()) throw Error('Original not saved');
      setOriginal(saved);
      const originalDecision = saved;
      await performGovernedMakerStepUp({
        actor: [
          actor.sessionId,
          'PLATFORM',
          actor.principalId,
          actor.participantId,
          actor.privacyDomainId ?? null,
          actor.contextEpoch,
        ],
        originalRef: selection.approvalRequestId,
        candidateDigest: selection.candidateDigest,
        step,
        isCurrent: () => alive.current && lease.isHeld() && exact(originalDecision),
        verifyCurrent: () => current(actor),
      });
      const updated = await review(selection, actor);
      if (
        !alive.current ||
        !lease.isHeld() ||
        !exact(saved) ||
        otherPending() ||
        Date.parse(updated.proposal.expiresAt) <= Date.now() ||
        updated.approval.state !== 'REQUESTED' ||
        updated.approval.revision !== saved.revision ||
        updated.approval.makerSubjectRef !== saved.makerSubjectRef ||
        updated.stepUp.actionIntentId !== step.actionIntentId ||
        updated.stepUp.actionIntentDigest !== step.actionIntentDigest ||
        updated.stepUp.resourceId !== step.resourceId ||
        updated.stepUp.resourceDigest !== step.resourceDigest
      )
        throw Error('Approval changed');
      dispatched = true;
      const response = await fetch('/api/v1/ui/participant-bootstrap', {
        method: 'POST',
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'APPROVE', ...selection }),
      });
      if (!response.ok || !(await reconcile(saved))) throw Error('Decision unconfirmed');
    } catch {
      if (
        saved &&
        !dispatched &&
        !governedMakerVerificationPresent() &&
        lease.isHeld() &&
        exact(saved)
      ) {
        localStorage.removeItem(key);
        if (localStorage.getItem(key) === null) {
          if (alive.current) {
            setOriginal(null);
            setMessage('The decision was not sent. Refresh the approval before continuing.');
          }
        } else if (alive.current) setMessage('The saved decision could not be cleared safely.');
      } else if (alive.current)
        setMessage(
          saved
            ? 'The original decision is unconfirmed. Check it before another attempt.'
            : 'The approval could not be prepared for this Platform session.',
        );
    } finally {
      running.current = false;
      if (alive.current) setBusy(false);
    }
  }
  const candidate = selected?.proposal.candidate;
  const allow =
    selected &&
    selected.approval.state === 'REQUESTED' &&
    Date.parse(selected.proposal.expiresAt) > Date.now() &&
    original === null &&
    lease.state === 'held' &&
    !busy &&
    !verificationBlocked;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/platform/reviews">Participant approvals</BackLink>
      <Flex className="flex-wrap items-start justify-between gap-4">
        <Box>
          <Heading as="h1" className="text-[32px] leading-10 font-medium">
            Participant approval
          </Heading>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Review the exact candidate before making an independent decision.
          </Text>
        </Box>
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Participant', 'Approval', 'Candidate']}
          status="Loading approval…"
        />
      ) : query.isError ? (
        <Box className="mt-6">
          <Heading as="h2" className="text-lg font-medium">
            Approval unavailable
          </Heading>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            The owner could not confirm this exact review in the current Platform context.
          </Text>
          <Button
            variant="outline"
            className="mt-4 cursor-pointer"
            onClick={() => void query.refetch()}
          >
            Try again
          </Button>
        </Box>
      ) : candidate && selected ? (
        <Box className="mt-6">
          <Heading as="h2" className="mb-3 text-lg font-medium">
            Request overview
          </Heading>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Participant"
              help="The Participant referenced by the exact candidate."
            >
              <CopyValue value={candidate.participantId} label="Participant ID" />
            </DetailRow>
            {'displayName' in candidate && (
              <DetailRow label="Name" help="The proposed Participant name.">
                {candidate.displayName}
              </DetailRow>
            )}
            <DetailRow label="Change" help="The change covered by this approval.">
              {'change' in candidate
                ? candidate.change.mutation === 'ROTATE'
                  ? 'Reissue administrator invitation'
                  : 'Revoke administrator invitation'
                : 'Create Participant'}
            </DetailRow>
            <DetailRow label="Approval" help="The decision recorded by the approval owner.">
              <StatusBadge label={selected.approval.state} />
            </DetailRow>
            <DetailRow label="Expires" help="The candidate must remain valid at decision time.">
              <DateTime value={selected.proposal.expiresAt} />
            </DetailRow>
            {'firstAdministrator' in candidate && (
              <>
                <DetailRow
                  label="First administrator"
                  help="The first nominated Participant administrator."
                >
                  {candidate.firstAdministrator.displayName} (
                  {candidate.firstAdministrator.recipientEmail ??
                    candidate.firstAdministrator.recipientSubject}
                  )
                </DetailRow>
                <DetailRow
                  label="Invitation lifetime"
                  help="The proposed lifetime of the administrator invitations."
                >
                  {candidate.firstAdministrator.configuration[
                    'participant.first_admin_invite_ttl'
                  ] / 60000}{' '}
                  minutes
                </DetailRow>
                {candidate.firstAdministrator.administrationRoot && (
                  <DetailRow
                    label="Administration valid until"
                    help="The proposed Participant administration authority expiry."
                  >
                    <DateTime value={candidate.firstAdministrator.administrationRoot.validUntil} />
                  </DetailRow>
                )}
                {candidate.firstAdministrator.secondAdministrator && (
                  <DetailRow
                    label="Second administrator"
                    help="The second nominated Participant administrator."
                  >
                    {candidate.firstAdministrator.secondAdministrator.displayName} (
                    {candidate.firstAdministrator.secondAdministrator.recipientEmail})
                  </DetailRow>
                )}
              </>
            )}
            {'change' in candidate && (
              <>
                <DetailRow label="Invitation" help="The original administrator invitation.">
                  <CopyValue value={candidate.invitationId} label="invitation ID" />
                </DetailRow>
                <DetailRow
                  label="Custody generation"
                  help="The invitation custody generation covered by this change."
                >
                  {candidate.custodyGeneration}
                </DetailRow>
                <DetailRow
                  label="Token version"
                  help="The invitation version covered by this request."
                >
                  {candidate.tokenVersion}
                </DetailRow>
              </>
            )}
          </dl>
          {'firstAdministrator' in candidate && (
            <Collapsible.Root className="mt-5">
              <Collapsible.Trigger asChild>
                <Button variant="ghost" size="sm" className="cursor-pointer text-[var(--ui-link)]">
                  View administrator capabilities <ChevronDown size={15} aria-hidden="true" />
                </Button>
              </Collapsible.Trigger>
              <Collapsible.Content className="-mx-1.5 px-1.5">
                <ul className="my-3 grid list-disc gap-1 pl-6 text-sm text-[var(--ui-muted)]">
                  {candidate.firstAdministrator.actionIntentIds.map((id) => (
                    <li key={id}>{id}</li>
                  ))}
                </ul>
              </Collapsible.Content>
            </Collapsible.Root>
          )}
          <Collapsible.Root className="mt-4">
            <Collapsible.Trigger asChild>
              <Button variant="ghost" size="sm" className="cursor-pointer text-[var(--ui-link)]">
                View technical details <ChevronDown size={15} aria-hidden="true" />
              </Button>
            </Collapsible.Trigger>
            <Collapsible.Content className="-mx-1.5 px-1.5">
              <dl className="m-0 max-w-[1000px]">
                {'firstAdministrator' in candidate && (
                  <>
                    <DetailRow
                      label="Provider issuer"
                      help="The identity-provider issuer for the nominated administrator."
                    >
                      <CopyValue
                        value={candidate.firstAdministrator.recipientIssuer}
                        label="provider issuer"
                      />
                    </DetailRow>
                    <DetailRow
                      label="Provider audience"
                      help="The identity-provider audience for this proposal."
                    >
                      <CopyValue
                        value={candidate.firstAdministrator.recipientAudience}
                        label="provider audience"
                      />
                    </DetailRow>
                    {candidate.firstAdministrator.administrationRoot && (
                      <DetailRow
                        label="Administration root ID"
                        help="The proposed administration envelope reference."
                      >
                        <CopyValue
                          value={candidate.firstAdministrator.administrationRoot.envelopeId}
                          label="administration root ID"
                        />
                      </DetailRow>
                    )}
                  </>
                )}
                <DetailRow label="Approval ID" help="The exact independent approval request.">
                  <CopyValue value={selection.approvalRequestId} label="approval ID" />
                </DetailRow>
                <DetailRow
                  label="Candidate digest"
                  help="The digest of the candidate reviewed by the owner."
                >
                  <CopyValue value={selection.candidateDigest} label="candidate digest" />
                </DetailRow>
              </dl>
            </Collapsible.Content>
          </Collapsible.Root>
          <Text className="mt-5 text-sm text-[var(--ui-muted)]">
            Approval records a decision. The maker must still commit the request; authority and
            installation are separate.
          </Text>
        </Box>
      ) : null}
      {original && (!verificationBlocked || foreign) && (
        <Box
          role="status"
          className="mt-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
        >
          {foreign
            ? 'Saved approval work belongs to another session and remains preserved.'
            : currentSelection
              ? 'The original decision is unconfirmed. Check it before another attempt.'
              : 'An original decision for another request remains saved.'}
          {!foreign && (
            <Button
              variant="outline"
              size="sm"
              className="ml-3 cursor-pointer"
              disabled={busy || verificationBlocked || lease.state !== 'held'}
              onClick={() => void checkOriginal()}
            >
              Check original decision
            </Button>
          )}
        </Box>
      )}
      {original === undefined && (
        <Text className="mt-4 text-sm text-[var(--ui-warning)]">
          Saved approval work could not be read safely. Preserve it and return to the original
          workspace.
        </Text>
      )}
      {lease.state !== 'held' && (
        <Text className="mt-4 text-sm text-[var(--ui-warning)]">
          {lease.state === 'busy'
            ? 'This decision is open in another new-UI tab.'
            : lease.state === 'unavailable'
              ? 'This browser cannot safely coordinate the decision.'
              : 'Checking decision coordination…'}
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && !verificationBlocked && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      <Text className="mt-4 text-sm text-[var(--ui-muted)]">
        Close older Workbench tabs for this decision before continuing; they do not share this
        screen’s coordination.
      </Text>
      {selected?.approval.state === 'REQUESTED' && (
        <Flex className="mt-5 justify-end border-t border-[var(--ui-border)] pt-4">
          <Button
            className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
            disabled={!allow}
            onClick={() => void approve()}
          >
            {busy ? 'Working…' : 'Approve request'}
          </Button>
        </Flex>
      )}
    </Box>
  );
}
