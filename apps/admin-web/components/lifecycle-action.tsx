'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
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
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { activation, approval, release, type LifecycleKind } from '../lib/lifecycle';
import {
  lifecyclePending,
  lifecyclePendingKey,
  releasePendingKey,
  type LifecyclePending,
} from '../lib/release-maker';
import { usePolicyReleaseLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { activationGovernanceOriginalPresent } from '../lib/activation-governance';
import { administrationReservationPresent } from '../lib/administration-reservation-custody';
import { occurrenceStagePresent } from '../lib/occurrence-stage-custody';
const binding = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: z.string(),
  resourceId: z.uuid(),
  resourceDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
});
const actionIds = {
  APPROVE: {
    id: 'ACT-POLICY_APPROVE_REQUEST-V1',
    digest: 'sha256:460403d23ce1c8fb48362b045fb558200fb3ea7ab73469546730b067c1d63cd8',
  },
  PUBLISH: {
    id: 'ACT-POLICY_ACTIVATE_PUBLISH-V1',
    digest: 'sha256:69027f899349c765077f9a9dfdc7868bb92c653a071347251d22c8bcf87c4edb',
  },
  ACTIVATE: {
    id: 'ACT-POLICY_ACTIVATE_RELEASE-V1',
    digest: 'sha256:6dd0e7edc1933d43beb79a0156559f9fc56f729fbc761cfb7770dd50bce8734c',
  },
  ROLLBACK: {
    id: 'ACT-POLICY_ROLLBACK_RELEASE-V1',
    digest: 'sha256:d5bc5ec3e43562a072ee107859df6803c0394add98d9e1837bf5b8074689914d',
  },
  RECOVER: {
    id: 'ACT-FLEET_RECOVER_OCCURRENCE-V1',
    digest: 'sha256:4dac3f1679a92c185899c5142e16f23d465b043112781f1686853a8e7679ab1d',
  },
} as const;
const dataSchema = z.object({
  actor: simulationActor,
  approval: approval.optional(),
  release: release.optional(),
  occurrence: activation.optional(),
  approvalStepUp: binding.optional(),
  publishStepUp: binding.optional(),
  occurrenceStepUp: binding.optional(),
});
type Snapshot = z.infer<typeof dataSchema>;
type Command = LifecyclePending['command'];
function available(
  kind: LifecycleKind,
  actor: SimulationActor,
  value: Snapshot,
): { command: Command; binding?: z.infer<typeof binding> } | undefined {
  if (
    kind === 'approvals' &&
    value.approval?.state === 'REQUESTED' &&
    value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` &&
    value.approval.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
    value.approvalStepUp
  )
    return { command: 'APPROVE', binding: value.approvalStepUp };
  if (kind === 'releases' && value.release?.state === 'DRAFT' && value.publishStepUp)
    return { command: 'PUBLISH', binding: value.publishStepUp };
  if (kind === 'releases' && value.release?.state === 'ROLLED_BACK') return { command: 'RETIRE' };
  if (kind === 'activations' && value.occurrenceStepUp) {
    const state = value.occurrence?.state;
    if (state === 'REQUESTED') return { command: 'ACTIVATE', binding: value.occurrenceStepUp };
    if (state === 'ACTIVE_MATCHED') return { command: 'ROLLBACK', binding: value.occurrenceStepUp };
    if (state === 'FAILED' || state === 'PARTIAL')
      return { command: 'RECOVER', binding: value.occurrenceStepUp };
  }
  return undefined;
}
async function expectedDigest(command: Exclude<Command, 'RETIRE'>, value: Snapshot) {
  const action = actionIds[command];
  let body: Record<string, unknown>;
  if (command === 'APPROVE') {
    const a = value.approval!;
    body = {
      actionIntentId: action.id,
      approvalRequestId: a.approvalRequestId,
      candidateDigest: a.candidateDigest,
      expectedRevision: a.revision,
      decision: 'APPROVE',
    };
  } else if (command === 'PUBLISH') {
    const r = value.release!;
    body = {
      actionIntentId: action.id,
      targetRef: r.releaseBundleId,
      manifestDigest: r.manifestDigest,
      dependencyClosureDigest: r.dependencyClosureDigest,
      expectedRevision: r.revision,
    };
  } else {
    const o = value.occurrence!;
    body = {
      actionIntentId: action.id,
      targetRef: o.activationOccurrenceId,
      targetGenerationDigest: o.targetGenerationDigest,
      exactCohortDigest: o.exactCohortDigest,
      expectedRevision: o.revision,
    };
  }
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(body)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('')}`;
}
export function LifecycleAction({
  actor,
  kind,
  id,
  refresh,
}: {
  actor: SimulationActor;
  kind: LifecycleKind;
  id: string;
  refresh: () => Promise<unknown>;
}) {
  const lease = usePolicyReleaseLease(),
    scope = [
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ];
  const [pending, setPending] = useState<LifecyclePending>(),
    [blocked, setBlocked] = useState(false),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState('');
  const active = useRef(true),
    running = useRef(false);
  const verificationBlocked = useGovernedMakerVerification();
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  const query = useQuery({
    queryKey: ['lifecycle-action', ...scope, kind, id],
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams(
        kind === 'approvals'
          ? { approvalId: id }
          : kind === 'releases'
            ? { releaseId: id }
            : { occurrenceId: id },
      );
      const response = await fetch(`/api/v1/ui/policy-release-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = dataSchema.parse(response.ok ? await response.json() : undefined);
      const record =
        kind === 'approvals'
          ? value.approval
          : kind === 'releases'
            ? value.release
            : value.occurrence;
      const reference =
        kind === 'approvals'
          ? value.approval?.approvalRequestId
          : kind === 'releases'
            ? value.release?.releaseBundleId
            : value.occurrence?.activationOccurrenceId;
      if (
        !sameSimulationActor(value.actor, actor) ||
        !record ||
        reference !== `urn:openpc:resource:${id}` ||
        !/^\d+$/.test(record.revision)
      )
        throw Error('Lifecycle context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const raw = localStorage.getItem(lifecyclePendingKey(actor)),
        original = raw !== null ? lifecyclePending.parse(JSON.parse(raw)) : undefined;
      setBlocked(
        localStorage.getItem(releasePendingKey(actor)) !== null ||
          activationGovernanceOriginalPresent() ||
          administrationReservationPresent() ||
          occurrenceStagePresent(),
      );
      setPending(original);
      setLoaded(true);
    } catch {
      setBlocked(true);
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
    if (!active.current || !lease.isHeld()) throw Error('Workspace changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!active.current || !lease.isHeld()) throw Error('Workspace changed');
  }
  function record(value: Snapshot) {
    return kind === 'approvals'
      ? value.approval
      : kind === 'releases'
        ? value.release
        : value.occurrence;
  }
  async function observe(original: LifecyclePending) {
    await current();
    const response = await query.refetch();
    if (response.isError || !response.data) throw Error('Owner read unavailable');
    const state = record(response.data);
    if (!state || !/^\d+$/.test(state.revision)) throw Error('Owner state unavailable');
    const target =
      original.command === 'APPROVE'
        ? state.state === 'APPROVED'
        : original.command === 'PUBLISH'
          ? state.state === 'PUBLISHED'
          : original.command === 'RETIRE'
            ? state.state === 'RETIRED'
            : original.command === 'ROLLBACK'
              ? state.state === 'ROLLED_BACK'
              : original.command === 'ACTIVATE'
                ? ['ACTIVE_MATCHED', 'FAILED', 'PARTIAL'].includes(state.state)
                : ['ACTIVE_MATCHED', 'FAILED', 'PARTIAL'].includes(state.state) &&
                  state.state !== undefined;
    if (!target || BigInt(state.revision) <= BigInt(original.revision)) {
      setStatus(
        `The original ${original.command.toLowerCase()} request is not yet confirmed. Current owner state: ${state.state}.`,
      );
      return;
    }
    if (
      original.command === 'APPROVE' &&
      response.data.approval?.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}`
    )
      throw Error('Checker changed');
    if (!original.accepted) {
      setStatus(
        `The owner now reports ${state.state}, but this service cannot identify the lost response as this exact request. The original remains saved.`,
      );
      return;
    }
    await current();
    const key = lifecyclePendingKey(actor),
      raw = localStorage.getItem(key);
    if (
      !raw ||
      JSON.stringify(lifecyclePending.parse(JSON.parse(raw))) !== JSON.stringify(original)
    )
      throw Error('Original changed');
    localStorage.removeItem(key);
    setPending(undefined);
    await refresh();
    setStatus(
      `The owner recorded ${state.state}. Runtime installation and effective access remain separate.`,
    );
  }
  async function check() {
    if (!pending || running.current) return;
    running.current = true;
    setBusy(true);
    try {
      await observe(pending);
    } catch {
      setStatus('The original lifecycle request could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function send() {
    if (
      blocked ||
      activationGovernanceOriginalPresent() ||
      administrationReservationPresent() ||
      occurrenceStagePresent() ||
      pending ||
      governedMakerVerificationPresent() ||
      running.current ||
      !query.data ||
      !lease.isHeld()
    )
      return;
    const chosen = available(kind, actor, query.data);
    if (!chosen) return;
    running.current = true;
    setBusy(true);
    let original: LifecyclePending | undefined;
    try {
      await current();
      let fresh = await query.refetch();
      if (fresh.isError || !fresh.data) throw Error('Owner unavailable');
      let actual = available(kind, actor, fresh.data),
        old = record(query.data),
        now = record(fresh.data);
      if (
        !actual ||
        actual.command !== chosen.command ||
        !old ||
        !now ||
        old.revision !== now.revision
      )
        throw Error('Owner state changed');
      if (actual.command !== 'RETIRE') {
        const expected = actionIds[actual.command],
          step = actual.binding;
        if (
          !step ||
          step.resourceId !== id ||
          step.actionIntentId !== expected.id ||
          step.actionIntentDigest !== expected.digest ||
          step.resourceDigest !== (await expectedDigest(actual.command, fresh.data))
        )
          throw Error('Step-up binding changed');
        await performGovernedMakerStepUp({
          actor,
          originalRef: id,
          candidateDigest: step.resourceDigest,
          step,
          scope: { kind, command: actual.command, revision: now.revision },
          isCurrent: () => active.current && lease.isHeld(),
          verifyCurrent: current,
        });
        await current();
        fresh = await query.refetch();
        if (fresh.isError || !fresh.data) throw Error('Owner unavailable');
        const after = available(kind, actor, fresh.data);
        if (
          !after ||
          after.command !== actual.command ||
          JSON.stringify(after.binding) !== JSON.stringify(actual.binding) ||
          record(fresh.data)?.revision !== now.revision
        )
          throw Error('Owner state changed');
      }
      const key = lifecyclePendingKey(actor);
      if (
        localStorage.getItem(key) !== null ||
        localStorage.getItem(releasePendingKey(actor)) !== null ||
        activationGovernanceOriginalPresent() ||
        administrationReservationPresent() ||
        occurrenceStagePresent()
      )
        throw Error('Original already saved');
      original = {
        kind,
        id,
        command: actual.command,
        revision: now.revision,
        accepted: false,
      };
      localStorage.setItem(key, JSON.stringify(original));
      setPending(original);
      const body =
        actual.command === 'APPROVE'
          ? { command: actual.command, approvalId: id }
          : actual.command === 'PUBLISH' || actual.command === 'RETIRE'
            ? { command: actual.command, releaseId: id }
            : { command: actual.command, occurrenceId: id };
      const response = await fetch('/api/v1/ui/policy-release-workbench', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!response.ok || response.status !== 202) throw Error('Original response unknown');
      await response.json();
      await current();
      if (localStorage.getItem(key) !== JSON.stringify(original)) throw Error('Original changed');
      original = { ...original, accepted: true };
      localStorage.setItem(key, JSON.stringify(original));
      setPending(original);
      await observe(original);
    } catch {
      setStatus(
        original
          ? 'The original lifecycle request may still be running. Check its owner record before another request.'
          : 'The exact owner state or authenticator could not be confirmed. No request was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  if (lease.state === 'checking' || (lease.state === 'held' && (!loaded || query.isLoading)))
    return (
      <Box aria-busy="true" className="mt-6 h-20 animate-pulse rounded bg-[var(--ui-subtle)]" />
    );
  if (lease.state !== 'held')
    return (
      <Box className="mt-6 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm">
        <p>Another new-UI lifecycle workflow is open, or browser coordination is unavailable.</p>
        <Button className="secondary mt-3" onClick={lease.retry}>
          Check again
        </Button>
      </Box>
    );
  if (blocked && !pending)
    return (
      <Box className="mt-6 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm">
        A saved release, activation, staging or reservation request needs attention before another
        lifecycle action.
      </Box>
    );
  if (pending && (pending.kind !== kind || pending.id !== id))
    return (
      <Box className="mt-6 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm">
        Another lifecycle request is saved.{' '}
        <Link href={`/lifecycle/${pending.kind}/${pending.id}`}>Open original request</Link>
      </Box>
    );
  const chosen = query.data ? available(kind, actor, query.data) : undefined,
    labels: Record<Command, string> = {
      APPROVE: 'Approve policy',
      PUBLISH: 'Publish release',
      ACTIVATE: 'Activate release',
      ROLLBACK: 'Roll back activation',
      RECOVER: 'Recover activation',
      RETIRE: 'Retire release',
    };
  if (!pending && !chosen && !query.isError && !status) return null;
  return (
    <Box className="mt-6 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5">
      <h2>Lifecycle action</h2>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        The owner checks this exact resource and revision. Older Workbench tabs do not share this
        browser coordination.
      </Text>
      {query.isError ? (
        <Text className="mt-3 text-sm text-[var(--ui-warning)]">
          The owner state could not be read.
        </Text>
      ) : null}
      {pending && !status && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          A previous {pending.command.toLowerCase().replaceAll('_', ' ')} request is awaiting
          confirmation. Check the original before attempting another action.
        </Text>
      )}
      {status ? (
        <Text role="status" className="mt-3 text-sm">
          {status}
        </Text>
      ) : null}
      <Flex className="mt-4 justify-end gap-2">
        {query.isError ? (
          <Button className="secondary" onClick={() => void query.refetch()}>
            Try again
          </Button>
        ) : pending ? (
          <Button className="secondary" disabled={busy} onClick={() => void check()}>
            Check original request
          </Button>
        ) : chosen ? (
          <Button
            className="primary"
            disabled={busy || verificationBlocked}
            onClick={() => void send()}
          >
            {labels[chosen.command]}
          </Button>
        ) : null}
      </Flex>
    </Box>
  );
}
