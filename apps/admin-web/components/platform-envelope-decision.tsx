'use client';
import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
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
import { usePlatformEnvelopeDecisionLease } from '../lib/use-workflow-lease';
import { hasPlatformBootstrapOriginal } from '../lib/platform-bootstrap-custody';
import { scope } from '../lib/platform-scope-handoff-review';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { BoundedReferences } from './bounded-references';
import { DetailsSkeleton } from './details-skeleton';

const key = 'openpc:platform-envelope-decision-original:v1';
const actorSchema = z.object({
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  privacyDomainId: z.uuid().nullish(),
  contextEpoch: z.string(),
  role: z.enum(['operator', 'viewer']),
});
const stepSchema = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  resourceId: z.uuid(),
  resourceDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
});
export const platformEnvelopeApprovalSchema = z.object({
  approvalRequestId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
  actionIntentId: z.string(),
  candidateDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  revision: z.string().regex(/^(0|[1-9][0-9]*)$/),
  stepUp: stepSchema.optional(),
});
const savedSchema = z.object({
  actor: actorSchema,
  ownerPrivacyDomainId: z.uuid(),
  approvalId: z.uuid(),
  actionIntentId: z.string(),
  candidateDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  revision: z.string().regex(/^(0|[1-9][0-9]*)$/),
  maker: z.string(),
});
const envelopeCandidate = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('CREATE'),
    state: z.string(),
    body: z.strictObject({
      schema: z.literal('pc.identity.authority-envelope-proposal'),
      schemaVersion: z.literal(1),
      envelopeId: z.uuidv7(),
      issuance: z.enum(['PLATFORM_ROOT', 'CHILD', 'PARTICIPANT_ROOT']),
      platformScopeReplacementId: z.uuidv7().optional(),
      usable: scope,
      grantable: scope,
      id: z.uuid(),
      participantId: z.uuid(),
      state: z.literal('DRAFT'),
    }),
  }),
  z.object({
    kind: z.literal('ACTIVATE'),
    state: z.string(),
    body: z.strictObject({ envelopeId: z.uuid() }),
  }),
]);
export type PlatformEnvelopeActor = z.infer<typeof actorSchema>;
type Actor = PlatformEnvelopeActor;
type Approval = z.infer<typeof platformEnvelopeApprovalSchema>;
type Saved = z.infer<typeof savedSchema>;
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    (a.privacyDomainId ?? null) === (b.privacyDomainId ?? null) &&
    a.contextEpoch === b.contextEpoch &&
    a.role === b.role
  );
}
async function hash(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((item) => item.toString(16).padStart(2, '0'))
    .join('')}`;
}
export function PlatformEnvelopeDecision({
  actor,
  selected,
  refresh,
  ownerPrivacyDomainId,
}: {
  actor: Actor;
  ownerPrivacyDomainId: string;
  selected?: Approval;
  refresh: () => void;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = usePlatformEnvelopeDecisionLease(),
    active = useRef(true),
    running = useRef(false),
    [loaded, setLoaded] = useState(false),
    [pending, setPending] = useState<Saved | null | undefined>(),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  const candidate = useQuery({
    queryKey: [
      'platform-envelope-candidate',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      actor.role,
      ownerPrivacyDomainId,
      selected?.approvalRequestId,
      selected?.candidateDigest,
    ],
    enabled:
      !!selected &&
      selected.state === 'REQUESTED' &&
      selected.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}`,
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => readCandidate(selected!, signal),
  });
  useEffect(() => {
    active.current = true;
    try {
      const raw = localStorage.getItem(key);
      setPending(raw !== null ? savedSchema.parse(JSON.parse(raw)) : null);
    } catch {
      setPending(undefined);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  function saved() {
    const raw = localStorage.getItem(key);
    return raw !== null ? savedSchema.parse(JSON.parse(raw)) : null;
  }
  function exact(expected: Saved) {
    const value = saved();
    return (
      !!value &&
      same(value.actor, expected.actor) &&
      value.ownerPrivacyDomainId === expected.ownerPrivacyDomainId &&
      value.approvalId === expected.approvalId &&
      value.actionIntentId === expected.actionIntentId &&
      value.candidateDigest === expected.candidateDigest &&
      value.revision === expected.revision &&
      value.maker === expected.maker
    );
  }
  async function current() {
    const r = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
    if (!r.ok) throw Error('Session unavailable');
    const value = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(actorSchema)
      .parse(await r.json());
    if (!same(actor, value)) throw Error('Session changed');
  }
  async function read(id: string) {
    const params = new URLSearchParams({ mode: 'platform-handoff', approvalRequestId: id });
    const r = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, { cache: 'no-store' });
    if (!r.ok) throw Error('Approval unavailable');
    const value = z
      .object({
        actor: actorSchema.extend({
          contextMode: z.literal('PLATFORM'),
          privacyDomainId: z.uuid(),
        }),
        approvals: z.array(platformEnvelopeApprovalSchema).length(1),
        approvalsLoaded: z.literal(true),
      })
      .parse(await r.json());
    if (
      !same(actor, { ...value.actor, privacyDomainId: actor.privacyDomainId }) ||
      value.approvals[0]!.approvalRequestId !== `urn:openpc:resource:${id}` ||
      value.actor.privacyDomainId !== ownerPrivacyDomainId
    )
      throw Error('Approval context changed');
    await current();
    return value.approvals[0]!;
  }
  async function readCandidate(expected: Approval, signal?: AbortSignal) {
    const id = z.uuidv7().parse(expected.approvalRequestId.slice(-36));
    const params = new URLSearchParams({
      mode: 'platform-handoff',
      approvalRequestId: id,
      includeCandidate: '1',
    });
    const response = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
      cache: 'no-store',
      signal,
    });
    const value = z
      .object({
        actor: actorSchema.extend({
          contextMode: z.literal('PLATFORM'),
          privacyDomainId: z.uuid(),
        }),
        approvals: z.array(platformEnvelopeApprovalSchema).length(1),
        approvalsLoaded: z.literal(true),
        reviewCandidate: envelopeCandidate,
      })
      .parse(response.ok ? await response.json() : undefined);
    const checked = value.approvals[0]!,
      body = value.reviewCandidate.body;
    if (
      !same(actor, { ...value.actor, privacyDomainId: actor.privacyDomainId }) ||
      value.actor.privacyDomainId !== ownerPrivacyDomainId ||
      checked.approvalRequestId !== expected.approvalRequestId ||
      checked.candidateDigest !== expected.candidateDigest ||
      checked.actionIntentId !== expected.actionIntentId ||
      checked.makerSubjectRef !== expected.makerSubjectRef ||
      checked.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      checked.revision !== expected.revision ||
      checked.state !== 'REQUESTED' ||
      value.reviewCandidate.state !== 'APPROVAL_REQUESTED' ||
      (await hash(body)) !== expected.candidateDigest ||
      (value.reviewCandidate.kind === 'CREATE' &&
        (value.reviewCandidate.body.id !== value.reviewCandidate.body.envelopeId ||
          BigInt(value.reviewCandidate.body.usable.validUntilNs) <= BigInt(Date.now()) * 1000000n))
    )
      throw Error('Candidate changed');
    await current();
    return value.reviewCandidate;
  }
  async function reconcile(expected: Saved) {
    if (
      !same(actor, expected.actor) ||
      expected.ownerPrivacyDomainId !== ownerPrivacyDomainId ||
      !lease.isHeld() ||
      !exact(expected)
    )
      throw Error('Original changed');
    const found = await read(expected.approvalId);
    if (
      !lease.isHeld() ||
      !exact(expected) ||
      found.actionIntentId !== expected.actionIntentId ||
      found.candidateDigest !== expected.candidateDigest ||
      found.makerSubjectRef !== expected.maker ||
      BigInt(found.revision) < BigInt(expected.revision)
    )
      throw Error('Original mismatch');
    if (found.state === 'REQUESTED') return false;
    if (BigInt(found.revision) <= BigInt(expected.revision))
      throw Error('Revision did not advance');
    if (
      found.state === 'APPROVED' &&
      found.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}`
    )
      throw Error('Other checker');
    localStorage.removeItem(key);
    setPending(null);
    setMessage(
      `The original approval is recorded as ${found.state}. Maker commit and runtime adoption remain separate.`,
    );
    refresh();
    return true;
  }
  async function check() {
    if (running.current || !lease.isHeld() || governedMakerVerificationPresent()) return;
    running.current = true;
    setBusy(true);
    try {
      const value = saved();
      if (!value || !(await reconcile(value)))
        setMessage('The original decision is not yet confirmed. Check it again later.');
    } catch {
      setMessage(
        'The original decision could not be reconciled. Its saved record remains unchanged.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function approve() {
    if (!selected || running.current || !lease.isHeld() || pending !== null) return;
    running.current = true;
    setBusy(true);
    let value: Saved | undefined;
    try {
      if (
        hasPlatformBootstrapOriginal() ||
        localStorage.getItem('openpc:platform-authority-proof-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-maker-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-submission-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-submission-review:v1') !== null ||
        saved()
      )
        throw Error('Original pending');
      await current();
      const id = selected.approvalRequestId.slice(-36),
        found = await read(id),
        step = found.stepUp;
      const before = await readCandidate(selected);
      if (!candidate.data || canonicalJson(before) !== canonicalJson(candidate.data))
        throw Error('Candidate changed');
      if (
        !z.uuidv7().safeParse(id).success ||
        found.state !== 'REQUESTED' ||
        found.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        found.makerSubjectRef === found.checkerSubjectRef ||
        found.makerSubjectRef !== selected.makerSubjectRef ||
        found.actionIntentId !== selected.actionIntentId ||
        found.candidateDigest !== selected.candidateDigest ||
        found.revision !== selected.revision ||
        !step ||
        step.actionIntentId !== onboardingActions.approveRequest ||
        step.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        step.resourceId !== id ||
        step.resourceDigest !==
          (await hash({
            actionIntentId: onboardingActions.approveRequest,
            approvalRequestId: found.approvalRequestId,
            candidateDigest: found.candidateDigest,
            expectedRevision: found.revision,
            decision: 'APPROVE',
          }))
      )
        throw Error('Approval binding changed');
      if (
        !active.current ||
        !lease.isHeld() ||
        saved() ||
        hasPlatformBootstrapOriginal() ||
        localStorage.getItem('openpc:platform-authority-proof-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-maker-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-submission-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-submission-review:v1') !== null
      )
        throw Error('Context changed');
      value = {
        actor,
        ownerPrivacyDomainId,
        approvalId: id,
        actionIntentId: found.actionIntentId,
        candidateDigest: found.candidateDigest,
        revision: found.revision,
        maker: found.makerSubjectRef,
      };
      localStorage.setItem(key, JSON.stringify(value));
      if (!exact(value)) throw Error('Original not saved');
      setPending(value);
      await performGovernedMakerStepUp({
        actor: [
          actor.sessionId,
          actor.principalId,
          actor.participantId,
          actor.privacyDomainId ?? null,
          actor.contextEpoch,
          actor.role,
        ],
        originalRef: id,
        candidateDigest: value.candidateDigest,
        scope: { ownerPrivacyDomainId },
        step,
        isCurrent: () => active.current && lease.isHeld() && !!value && exact(value),
        verifyCurrent: current,
      });
      const refreshed = await read(id);
      const freshCandidate = await readCandidate(selected);
      if (
        refreshed.state !== 'REQUESTED' ||
        refreshed.actionIntentId !== value.actionIntentId ||
        refreshed.makerSubjectRef !== value.maker ||
        refreshed.revision !== value.revision ||
        refreshed.candidateDigest !== value.candidateDigest ||
        refreshed.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        canonicalJson(freshCandidate) !== canonicalJson(before) ||
        !lease.isHeld() ||
        hasPlatformBootstrapOriginal() ||
        localStorage.getItem('openpc:platform-authority-proof-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-maker-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-submission-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-submission-review:v1') !== null ||
        !exact(value)
      )
        throw Error('Approval changed');
      const response = await fetch('/api/v1/ui/rpc-access-workbench', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          command: 'APPROVE',
          approvalRequestId: id,
          candidateDigest: value.candidateDigest,
        }),
      });
      if (!response.ok) throw Error('Decision unconfirmed');
      if (!(await reconcile(value))) throw Error('Decision unconfirmed');
    } catch {
      setMessage(
        value
          ? 'The original decision is unconfirmed. Check it before another attempt.'
          : 'The approval could not be prepared for the current Platform session.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  if (!loaded) return null;
  if (!selected && pending === null && !message) return null;
  const eligible =
    selected?.state === 'REQUESTED' &&
    selected.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
    selected.makerSubjectRef !== selected.checkerSubjectRef &&
    !!selected.stepUp;
  return (
    <Box className="mt-5 border-t border-[var(--ui-border)] pt-4">
      <Text className="text-sm text-[var(--ui-muted)]">
        Review the exact owner candidate before recording an independent decision.
      </Text>
      {eligible && candidate.isLoading && (
        <DetailsSkeleton labels={['Envelope', 'Scope']} status="Loading candidate…" />
      )}
      {eligible && candidate.isError && (
        <Box role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          The exact candidate is unavailable. The approval remains unchanged.{' '}
          <Button onClick={() => void candidate.refetch()}>Try again</Button>
        </Box>
      )}
      {eligible && candidate.data && (
        <Box className="mt-4">
          <dl>
            <DetailRow label="Envelope" help="The exact envelope in this candidate.">
              <CopyValue label="envelope ID" value={candidate.data.body.envelopeId} />
            </DetailRow>
            {candidate.data.kind === 'CREATE' && (
              <>
                <DetailRow label="Participant" help="The Participant receiving this envelope.">
                  <CopyValue label="Participant ID" value={candidate.data.body.participantId} />
                </DetailRow>
                <DetailRow label="Administration actions" help="Actions in the usable scope.">
                  <BoundedReferences
                    values={candidate.data.body.usable.administration.actionIntentIds}
                    label="administrative actions"
                  />
                </DetailRow>
                <DetailRow label="Runtime capabilities" help="Capabilities in the usable scope.">
                  {candidate.data.body.usable.runtime.capabilityIds.length ? (
                    <BoundedReferences
                      values={candidate.data.body.usable.runtime.capabilityIds}
                      label="runtime capabilities"
                    />
                  ) : (
                    'None'
                  )}
                </DetailRow>
              </>
            )}
          </dl>
          <details className="mt-3">
            <summary className="cursor-pointer text-sm text-[var(--ui-link)]">
              View complete candidate
            </summary>
            <pre className="mt-3 max-h-80 overflow-auto rounded border border-[var(--ui-border)] p-3 text-xs">
              {JSON.stringify(candidate.data.body, null, 2)}
            </pre>
          </details>
        </Box>
      )}
      {pending === undefined && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          Original decision custody is unavailable.
        </Text>
      )}
      {pending && (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          Original approval {pending.approvalId} requires reconciliation.
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {pending ? (
        <Button
          type="button"
          className="secondary mt-4 cursor-pointer"
          disabled={
            busy || verificationBlocked || !same(actor, pending.actor) || lease.state !== 'held'
          }
          onClick={() => void check()}
        >
          Check original decision
        </Button>
      ) : (
        eligible && (
          <Button
            type="button"
            className="primary mt-4 cursor-pointer"
            disabled={
              busy ||
              verificationBlocked ||
              pending !== null ||
              lease.state !== 'held' ||
              !candidate.data ||
              candidate.isError ||
              candidate.isFetching
            }
            onClick={() => void approve()}
          >
            Approve request
          </Button>
        )
      )}
    </Box>
  );
}
