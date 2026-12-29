'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Heading, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import { activationSourceCurrent, isActivationGovernance } from '../lib/activation-governance';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActionDigests,
  onboardingActions,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useDeploymentAndPolicyLease } from '../lib/use-workflow-lease';
import { lifecycleOriginalPresent } from '../lib/release-maker';
import {
  assertSnapshot,
  checkerOriginal,
  deploymentCustodyKey,
  deploymentEndpoint,
  deploymentSnapshot,
  digestJson,
  originalMatches,
  readDeploymentOriginal,
  validateSnapshotBody,
  type CheckerOriginal,
  type Snapshot,
} from '../lib/deployment-transaction';
import { CopyValue } from './copy-value';
import { DateTime } from '../lib/workbench-shared/components/date-time';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { actorKey, useSession } from './session';

const fieldLabels: Record<string, string> = {
  deploymentPolicyId: 'Deployment policy',
  runtimeTargetId: 'Runtime target',
  walletBindingId: 'Wallet binding',
  executionWorkloadId: 'Execution workload',
  nativeValueAuthorizationId: 'Native Value authorization',
  deploymentIntentId: 'Deployment intent',
  predecessorOperationId: 'Predecessor operation',
  chainId: 'Chain ID',
  networkId: 'Network ID',
  genesisDigest: 'Genesis digest',
  amountMode: 'Amount mode',
  maxAmountWei: 'Amount in wei',
  validUntil: 'Valid until',
  targetRef: 'Activation occurrence',
  expectedRevision: 'Expected revision',
};
async function read(actor: SimulationActor, id: string, signal?: AbortSignal) {
  const response = await fetch(`${deploymentEndpoint}?${new URLSearchParams({ approvalId: id })}`, {
    cache: 'no-store',
    signal,
  });
  const value = deploymentSnapshot.parse(response.ok ? await response.json() : undefined);
  assertSnapshot(value, actor, id);
  if (!(await validateSnapshotBody(value))) throw Error('Deployment projection changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal ?? new AbortController().signal);
  return value;
}
async function validStep(value: Snapshot, actor: SimulationActor, id: string) {
  const a = value.approval,
    c = value.candidate,
    step = value.stepUp;
  return (
    a.state === 'REQUESTED' &&
    c.state === 'APPROVAL_REQUESTED' &&
    a.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}` &&
    a.makerSubjectRef !== a.checkerSubjectRef &&
    (value.kind !== 'native-value' ||
      (typeof c.candidate.validUntil === 'string' &&
        Date.parse(c.candidate.validUntil) > Date.now())) &&
    (!isActivationGovernance(value.kind) || activationSourceCurrent(value.kind, c.candidate)) &&
    (!c.reviewStatus || c.reviewStatus.state === 'CURRENT') &&
    Date.parse(c.expiresAt) > Date.now() &&
    !!step &&
    step.actionIntentId === onboardingActions.approveRequest &&
    step.actionIntentDigest === onboardingActionDigests.approveRequest &&
    step.resourceId === id &&
    step.resourceDigest ===
      (await digestJson({
        actionIntentId: onboardingActions.approveRequest,
        approvalRequestId: a.approvalRequestId,
        candidateDigest: a.candidateDigest,
        expectedRevision: a.revision,
        decision: 'APPROVE',
      }))
  );
}
export function DeploymentReviews({
  id,
  family = 'deployment',
}: {
  id?: string;
  family?: 'deployment' | 'activation';
}) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Approval', 'Candidate']} status="Loading workspace…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <Heading as="h1">Participant context required</Heading>
        <Text>Select a Participant context to inspect a deployment request.</Text>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${id ?? ''}:${family}`}
      actor={actor.data}
      id={id}
      family={family}
    />
  );
}
function Scoped({
  actor,
  id,
  family,
}: {
  actor: SimulationActor;
  id?: string;
  family: 'deployment' | 'activation';
}) {
  const router = useRouter(),
    lease = useDeploymentAndPolicyLease(family === 'activation'),
    active = useRef(false),
    running = useRef(false);
  const verificationBlocked = useGovernedMakerVerification();
  const [input, setInput] = useState(''),
    [invalid, setInvalid] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState(''),
    [loaded, setLoaded] = useState(false),
    [saved, setSaved] = useState<CheckerOriginal | null | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    try {
      const found = readDeploymentOriginal();
      const parsed = checkerOriginal.safeParse(found);
      setSaved(found === null ? null : parsed.success ? parsed.data : undefined);
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  const query = useQuery({
    queryKey: [
      'deployment-approval',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    enabled: !!id,
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const value = await read(actor, id!, signal);
      if (isActivationGovernance(value.kind) !== (family === 'activation'))
        throw Error('Request family changed');
      return value;
    },
  });
  const value = query.isError ? undefined : query.data;
  const own = !!saved && sameSimulationActor(saved.actor, actor) && saved.approvalId === id;
  function save(original: CheckerOriginal) {
    localStorage.setItem(deploymentCustodyKey, JSON.stringify(original));
    if (!originalMatches(original)) throw Error('Original not saved');
    if (active.current) setSaved(original);
  }
  async function reconcile(original: CheckerOriginal) {
    if (governedMakerVerificationPresent())
      throw Error('Original verification remains unconfirmed');
    if (
      !lease.isHeld() ||
      !sameSimulationActor(actor, original.actor) ||
      !originalMatches(original)
    )
      throw Error('Original changed');
    const current = await read(actor, original.approvalId);
    if (
      !lease.isHeld() ||
      !originalMatches(original) ||
      current.candidate.candidateDigest !== original.candidateDigest ||
      current.approval.makerSubjectRef !== original.makerSubjectRef ||
      current.approval.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      BigInt(current.approval.revision) < BigInt(original.revision)
    )
      throw Error('Approval changed');
    if (current.approval.state !== 'APPROVED') {
      setMessage('The original decision is not yet confirmed. Check it again later.');
      return;
    }
    if (BigInt(current.approval.revision) <= BigInt(original.revision))
      throw Error('Revision unchanged');
    localStorage.removeItem(deploymentCustodyKey);
    if (localStorage.getItem(deploymentCustodyKey) !== null) throw Error('Original not cleared');
    if (active.current) {
      setSaved(null);
      setMessage('The original approval decision was recorded. Execution remains separate.');
    }
    await query.refetch();
  }
  async function check() {
    if (!saved || !own || running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      await reconcile(saved);
    } catch {
      if (active.current)
        setMessage(
          'The original decision could not be confirmed. Its saved record remains unchanged.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function approve() {
    if (
      !id ||
      !value ||
      !loaded ||
      saved !== null ||
      running.current ||
      !lease.isHeld() ||
      governedMakerVerificationPresent()
    )
      return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original: CheckerOriginal | undefined;
    let dispatched = false;
    try {
      if (readDeploymentOriginal() || (family === 'activation' && lifecycleOriginalPresent(actor)))
        throw Error('Original exists');
      const before = await read(actor, id);
      if (
        !(await validStep(before, actor, id)) ||
        before.approval.revision !== value.approval.revision ||
        before.candidate.candidateDigest !== value.candidate.candidateDigest ||
        !active.current ||
        !lease.isHeld() ||
        readDeploymentOriginal() ||
        (family === 'activation' && lifecycleOriginalPresent(actor))
      )
        throw Error('Approval changed');
      const step = before.stepUp!;
      original = {
        actor,
        phase: 'APPROVING',
        approvalId: id,
        candidateDigest: before.candidate.candidateDigest,
        revision: before.approval.revision,
        makerSubjectRef: before.approval.makerSubjectRef,
      };
      save(original);
      await performGovernedMakerStepUp({
        actor,
        originalRef: id,
        candidateDigest: original.candidateDigest,
        step,
        isCurrent: () =>
          active.current && lease.isHeld() && !!original && originalMatches(original),
        verifyCurrent: async () => {
          await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
        },
      });
      const after = await read(actor, id);
      if (
        !active.current ||
        !lease.isHeld() ||
        !originalMatches(original) ||
        !(await validStep(after, actor, id)) ||
        after.approval.revision !== original.revision ||
        after.candidate.candidateDigest !== original.candidateDigest ||
        JSON.stringify(after.stepUp) !== JSON.stringify(step) ||
        (family === 'activation' && lifecycleOriginalPresent(actor))
      )
        throw Error('Approval changed');
      dispatched = true;
      const response = await fetch(deploymentEndpoint, {
        method: 'POST',
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'APPROVE', approvalId: id }),
      });
      if (!response.ok) throw Error('Decision unconfirmed');
      await reconcile(original);
    } catch {
      if (
        original &&
        !dispatched &&
        lease.isHeld() &&
        originalMatches(original) &&
        !governedMakerVerificationPresent()
      ) {
        try {
          localStorage.removeItem(deploymentCustodyKey);
          if (localStorage.getItem(deploymentCustodyKey) !== null) throw Error('Original retained');
          if (active.current) {
            setSaved(null);
            setMessage('The decision was not sent. Refresh the request before trying again.');
          }
        } catch {
          if (active.current) setMessage('The saved decision could not be cleared safely.');
        }
      } else if (original) {
        try {
          await reconcile(original);
        } catch {
          if (active.current)
            setMessage('The original decision is unconfirmed. Check it before another attempt.');
        }
      } else if (active.current) setMessage('The approval could not be prepared in this context.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  function find(event: FormEvent) {
    event.preventDefault();
    const parsed = z.uuidv7().safeParse(input.trim());
    if (!parsed.success) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    router.push(
      `${family === 'activation' ? '/lifecycle/govern/reviews' : '/deployments/reviews'}/${parsed.data}`,
    );
  }
  const lifecycleConflict = loaded && family === 'activation' && lifecycleOriginalPresent(actor);
  return (
    <Box className="max-w-[1100px]">
      <BackLink
        href={
          family === 'activation'
            ? id
              ? '/lifecycle/govern/reviews'
              : '/lifecycle/activations'
            : id
              ? '/deployments/reviews'
              : '/deployments'
        }
      >
        {' '}
        {family === 'activation'
          ? id
            ? 'Find activation request'
            : 'Policy activations'
          : id
            ? 'Find deployment request'
            : 'Contract deployments'}
      </BackLink>
      <Flex className="page-head">
        <Box>
          <Heading as="h1" className="text-[32px] font-medium">
            {family === 'activation'
              ? id
                ? 'Activation request'
                : 'Find activation request'
              : id
                ? 'Deployment request'
                : 'Find deployment request'}
          </Heading>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Inspect the exact approval and candidate; approval and runtime execution are separate.
          </Text>
        </Box>
      </Flex>
      {!id ? (
        <form className="mt-6 max-w-[760px]" onSubmit={find}>
          <FloatingInput
            label="Approval ID"
            required
            value={input}
            aria-invalid={invalid}
            onChange={(event) => {
              setInput(event.target.value);
              setInvalid(false);
            }}
          />
          {invalid && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Enter a valid UUIDv7 approval ID.
            </Text>
          )}
          <Flex className="justify-end">
            <Button
              type="submit"
              className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
            >
              Find request
            </Button>
          </Flex>
        </form>
      ) : query.isLoading ? (
        <DetailsSkeleton
          labels={['Approval', 'Candidate', 'Expires']}
          status="Loading deployment request…"
        />
      ) : query.isError ? (
        <Box className="state">
          <Heading as="h2">Request unavailable</Heading>
          <Text>The owner could not confirm this exact request in the current workspace.</Text>
          <Button variant="outline" className="cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : value ? (
        <Box className="mt-6">
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Request"
              help="Intent preparation and signed submission use separate approvals."
            >
              {value.kind === 'explorer-profile'
                ? 'Register Explorer reader or export profile'
                : value.kind === 'deployment-policy'
                  ? 'Publish deployment policy'
                  : value.kind === 'deployment-intent'
                    ? 'Prepare deployment intent'
                    : value.kind === 'native-value'
                      ? 'Authorize native value'
                      : value.kind === 'policy-activation-recovery'
                        ? 'Recover policy activation'
                        : value.kind === 'policy-activation-renewal'
                          ? 'Renew policy activation'
                          : 'Submit signed deployment'}
            </DetailRow>
            <DetailRow
              label="Approval"
              help="The independent decision recorded by the approval owner."
            >
              <StatusBadge label={value.approval.state} />
            </DetailRow>
            <DetailRow label="Candidate" help="The candidate owner’s separate state.">
              <StatusBadge label={value.candidate.state} />
            </DetailRow>
            <DetailRow label="Maker" help="The requesting principal.">
              <CopyValue value={value.approval.makerSubjectRef} label="maker" />
            </DetailRow>
            <DetailRow label="Checker" help="The assigned independent checker.">
              {value.approval.checkerSubjectRef ? (
                <CopyValue value={value.approval.checkerSubjectRef} label="checker" />
              ) : (
                'Not assigned'
              )}
            </DetailRow>
            <DetailRow label="Expires" help="The candidate must remain valid at decision time.">
              <DateTime value={value.candidate.expiresAt} />
            </DetailRow>
            {Object.entries(value.candidate.candidate)
              .filter(([name, val]) => name in fieldLabels && typeof val === 'string')
              .map(([name, val]) => (
                <DetailRow
                  key={name}
                  label={fieldLabels[name]!}
                  help="A reference in the exact owner candidate."
                >
                  {name === 'maxAmountWei' ? (
                    <span className="break-all">
                      {String(val)}{' '}
                      <CopyValue value={String(val)} label="amount in wei" showValue={false} />
                    </span>
                  ) : (
                    <CopyValue value={String(val)} label={fieldLabels[name]!} />
                  )}
                </DetailRow>
              ))}
            {typeof value.candidate.candidate.reason === 'string' && (
              <DetailRow label="Reason" help="The reason bound to the candidate.">
                {value.candidate.candidate.reason}
              </DetailRow>
            )}
            {value.candidate.redactedFields.map((field) => (
              <DetailRow
                key={field.field}
                label="Signed transaction digest"
                help="Signed bytes remain redacted in the owner review."
              >
                <CopyValue value={field.digest} label="signed transaction digest" />{' '}
                <span className="text-[var(--ui-muted)]">({field.byteLength} bytes)</span>
              </DetailRow>
            ))}
            <DetailRow label="Candidate digest" help="The exact candidate bound to this approval.">
              <CopyValue value={value.candidate.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow label="Operation" help="Admission does not establish a mined result.">
              {value.operation ? (
                <StatusBadge label={value.operation.state} />
              ) : value.operationUnavailable ? (
                'Unavailable'
              ) : (
                'Not returned'
              )}
            </DetailRow>
            {value.result && typeof value.result.state === 'string' && (
              <DetailRow
                label="Result state"
                help="The owning service's current result; it is separate from approval and operation admission."
              >
                <StatusBadge label={value.result.state} />
              </DetailRow>
            )}
            {value.kind === 'native-value' &&
              value.result &&
              typeof value.result.nativeValueAuthorizationId === 'string' && (
                <DetailRow
                  label="Native value authorization"
                  help="The exact one-use authorization recorded by the owner."
                >
                  <CopyValue
                    value={value.result.nativeValueAuthorizationId}
                    label="native value authorization"
                  />
                </DetailRow>
              )}
            {value.result && typeof value.result.truthState === 'string' && (
              <DetailRow label="Result truth" help="The owning service's reported outcome.">
                <StatusBadge label={value.result.truthState} />
              </DetailRow>
            )}
            {value.resultUnavailable && (
              <DetailRow
                label="Result"
                help="The owning service could not provide the current result."
              >
                Unavailable
              </DetailRow>
            )}
            {value.operation && (
              <DetailRow label="Operation truth" help="The current owner-reported outcome.">
                <StatusBadge label={value.operation.truthState} />
              </DetailRow>
            )}
          </dl>
          {value.kind === 'explorer-profile' && (
            <Box as="pre" overflow="auto" maxH="96" whiteSpace="pre-wrap">
              {JSON.stringify(value.candidate.candidate.profile, null, 2)}
            </Box>
          )}
          {value.kind === 'deployment-policy' && (
            <details className="mt-5 text-sm">
              <summary className="cursor-pointer text-[var(--ui-link)]">
                Review exact policy definition
              </summary>
              <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                {JSON.stringify(value.candidate.candidate.definition, null, 2)}
              </pre>
            </details>
          )}
          {isActivationGovernance(value.kind) && (
            <details className="mt-5 text-sm" open>
              <summary className="cursor-pointer text-[var(--ui-link)]">
                Review exact activation source and target cohort
              </summary>
              <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                {JSON.stringify(value.candidate.candidate, null, 2)}
              </pre>
            </details>
          )}
          <Text className="mt-5 text-sm text-[var(--ui-muted)]">
            The assigned checker decides independently. The maker must execute separately; runtime
            admission and mining remain separate observations.
          </Text>
        </Box>
      ) : null}
      {id && loaded && saved === undefined && (
        <Text className="mt-4 text-sm text-[var(--ui-warning)]">
          Another deployment original remains saved. Return to that work before making a decision.
        </Text>
      )}
      {id && saved && (
        <Box
          role="status"
          className="mt-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
        >
          {own
            ? 'The original decision is unconfirmed. Check it before another attempt.'
            : 'A decision for another context or request remains saved.'}
          {own && (
            <Button
              variant="outline"
              size="sm"
              className="ml-3 cursor-pointer"
              disabled={busy || lease.state !== 'held'}
              onClick={() => void check()}
            >
              Check original decision
            </Button>
          )}
        </Box>
      )}
      {message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {lifecycleConflict && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Resolve the saved policy lifecycle request before deciding another activation.
        </Text>
      )}
      {id &&
        value &&
        value.approval.state === 'REQUESTED' &&
        value.approval.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}` && (
          <Flex className="mt-5 justify-end border-t border-[var(--ui-border)] pt-4">
            <Button
              className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
              disabled={
                !loaded ||
                saved !== null ||
                busy ||
                verificationBlocked ||
                lifecycleConflict ||
                lease.state !== 'held' ||
                value.candidate.state !== 'APPROVAL_REQUESTED' ||
                (value.candidate.reviewStatus !== undefined &&
                  value.candidate.reviewStatus.state !== 'CURRENT') ||
                !value.stepUp ||
                (isActivationGovernance(value.kind) &&
                  !activationSourceCurrent(value.kind, value.candidate.candidate)) ||
                Date.parse(value.candidate.expiresAt) <= Date.now()
              }
              onClick={() => void approve()}
            >
              Approve request
            </Button>
          </Flex>
        )}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        Close older Workbench tabs for this deployment before continuing; they do not share this
        screen’s coordination.
      </Text>
    </Box>
  );
}
