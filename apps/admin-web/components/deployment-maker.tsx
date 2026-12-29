'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Heading, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import { isActivationGovernance } from '../lib/activation-governance';
import {
  transactionFields,
  transactionForms,
} from '../lib/workbench-shared/lib/transaction-workflow';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useDeploymentAndPolicyLease } from '../lib/use-workflow-lease';
import { lifecycleOriginalPresent } from '../lib/release-maker';
import {
  actionDigest,
  assertSnapshot,
  deploymentCustodyKey,
  deploymentEndpoint,
  deploymentHistoryKey,
  deploymentOriginal,
  deploymentPreview,
  deploymentSnapshot,
  legacyDeploymentPresent,
  originalMatches,
  readDeploymentOriginal,
  validatePreview,
  validateSnapshotBody,
  verifySavedPolicy,
  type DeploymentKind,
  type DeploymentOriginal,
  type Snapshot,
} from '../lib/deployment-transaction';
import { CopyValue } from './copy-value';
import { DeploymentPolicyFields } from './deployment-policy-fields';
import {
  readStructuredDeploymentDraft,
  editableBaseDeployment,
} from '../lib/deployment-policy-draft';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { SearchCombobox } from './search-combobox';
import { StatusBadge } from './status-badge';
import { actorKey, useSession } from './session';

const checkerPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuid(),
          participantId: z.uuid(),
          displayLabel: z.string(),
          state: z.string(),
          kind: z.string(),
        }),
      }),
    )
    .max(10),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
});
const previewResponse = z.object({
  reviewToken: z.string().min(80).max(1_000_000),
  preview: deploymentPreview,
});
const approvalResponse = z.object({ approvalId: z.uuidv7() });
const labels: Record<DeploymentKind, string> = {
  'explorer-profile': transactionForms['explorer-profile'].label,
  'deployment-policy': 'Publish deployment policy',
  'deployment-intent': 'Prepare deployment intent',
  'deployment-submission': 'Submit signed deployment',
  'native-value': 'Authorize native value',
  'policy-activation-recovery': 'Recover policy activation',
  'policy-activation-renewal': 'Renew policy activation',
};
function summary(fields: Record<string, unknown>) {
  const output: Record<string, string> = {};
  for (const [name, value] of Object.entries(fields))
    if (name !== 'signingPayload' && name !== 'signedTransaction' && typeof value === 'string')
      output[name] = value;
  return output;
}
const fieldLabels: Record<string, string> = {
  deploymentPolicyId: 'Deployment policy',
  runtimeTargetId: 'Runtime target',
  walletBindingId: 'Wallet binding',
  executionWorkloadId: 'Execution workload',
  resourceId: 'Planned resource ID',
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
export function DeploymentMaker({
  kind,
  initialValues,
}: {
  kind: DeploymentKind;
  initialValues?: Record<string, string>;
}) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Request']} status="Loading workspace…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <Heading as="h1">Participant context required</Heading>
        <Text>Select a Participant context before preparing deployment work.</Text>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${kind}`}
      actor={actor.data}
      kind={kind}
      initialValues={initialValues}
    />
  );
}
function Scoped({
  actor,
  kind,
  initialValues,
}: {
  actor: SimulationActor;
  kind: DeploymentKind;
  initialValues?: Record<string, string>;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useDeploymentAndPolicyLease(isActivationGovernance(kind)),
    active = useRef(false),
    running = useRef(false),
    timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const [saved, setSaved] = useState<DeploymentOriginal | null | undefined>(undefined),
    [loaded, setLoaded] = useState(false),
    [legacySaved, setLegacySaved] = useState(false),
    [busy, setBusy] = useState(false),
    [busyNotice, setBusyNotice] = useState(false),
    [message, setMessage] = useState('');
  const [values, setValues] = useState<Record<string, string>>(initialValues ?? {}),
    [reason, setReason] = useState(''),
    [checker, setChecker] = useState(''),
    [input, setInput] = useState(''),
    [search, setSearch] = useState('');
  useEffect(() => {
    active.current = true;
    try {
      const value = readDeploymentOriginal();
      setSaved(value && 'kind' in value ? value : value ? undefined : null);
      setLegacySaved(legacyDeploymentPresent());
    } catch {
      setSaved(undefined);
      setLegacySaved(true);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    const id = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(id);
  }, [input]);
  useEffect(() => {
    if (lease.state === 'held' || lease.state === 'unavailable') {
      if (timer.current) clearTimeout(timer.current);
      timer.current = undefined;
      setBusyNotice(false);
    } else if (lease.state === 'busy' && !timer.current)
      timer.current = setTimeout(() => setBusyNotice(true), 1500);
  }, [lease.state]);
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );
  const own = !!saved && sameSimulationActor(saved.actor, actor) && saved.kind === kind;
  const checkerQuery = useQuery({
    queryKey: [
      'deployment-checkers',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      search,
    ],
    enabled: !!saved && own && saved.phase === 'PREPARED',
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/principal-catalogue?${new URLSearchParams({ search, state: 'ACTIVE', kind: 'USER', limit: '10' })}`,
        { cache: 'no-store', signal },
      );
      const page = checkerPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.items.some(
          ({ effect }) =>
            effect.participantId !== actor.participantId ||
            effect.state !== 'ACTIVE' ||
            effect.kind !== 'USER',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  async function snapshot(id: string, original: DeploymentOriginal) {
    const response = await fetch(
      `${deploymentEndpoint}?${new URLSearchParams({ approvalId: id })}`,
      { cache: 'no-store' },
    );
    const value = deploymentSnapshot.parse(response.ok ? await response.json() : undefined);
    assertSnapshot(value, actor, id, original.kind, original.candidateDigest);
    if (!(await validateSnapshotBody(value))) throw Error('Deployment projection changed');
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    if (
      value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      value.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}` ||
      value.candidate.candidate.reason !== original.reason ||
      Object.entries(original.summary).some(
        ([name, item]) => value.candidate.candidate[name] !== item,
      ) ||
      JSON.stringify(value.candidate.redactedFields) !== JSON.stringify(original.redactedFields)
    )
      throw Error('Approval binding changed');
    return value;
  }
  const query = useQuery({
    queryKey: [
      'deployment-original',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      saved?.approvalId,
      saved?.candidateDigest,
    ],
    enabled: !!saved && own && !!saved.approvalId,
    refetchOnWindowFocus: false,
    retry: false,
    queryFn: () => snapshot(saved!.approvalId!, saved!),
  });
  async function post(input: unknown) {
    const response = await fetch(deploymentEndpoint, {
      method: 'POST',
      cache: 'no-store',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
    if (!response.ok) throw Error('Request unconfirmed');
    return response.json();
  }
  function save(value: DeploymentOriginal) {
    localStorage.setItem(deploymentCustodyKey, JSON.stringify(value));
    if (!originalMatches(value)) throw Error('Original not saved');
    if (active.current) setSaved(value);
  }
  async function prepare(event: FormEvent) {
    event.preventDefault();
    if (running.current || saved !== null || !lease.isHeld()) return;
    const why = reason.trim();
    if (!why) {
      setMessage('Provide a reason for this exact request.');
      return;
    }
    let fields: Record<string, unknown>;
    try {
      if (kind === 'deployment-policy') {
        const definition = readStructuredDeploymentDraft(values.definition ?? '');
        if (!definition || !editableBaseDeployment(definition))
          throw Error('Review the supported deployment definition.');
        const resourceId = values.resourceId?.trim();
        if (resourceId && !z.uuidv7().safeParse(resourceId).success)
          throw Error('Enter a valid planned resource ID.');
        fields = { definition, ...(resourceId ? { resourceId } : {}) };
      } else fields = transactionFields(kind, values);
      if (
        kind === 'native-value' &&
        (typeof fields.validUntil !== 'string' || Date.parse(fields.validUntil) <= Date.now())
      )
        throw Error('Choose a future authorization expiry.');
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Check the required inputs.');
      return;
    }
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      if (
        readDeploymentOriginal() ||
        legacyDeploymentPresent() ||
        (isActivationGovernance(kind) && lifecycleOriginalPresent(actor))
      )
        throw Error('Original exists');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      const requestKey = crypto.randomUUID();
      const response = previewResponse.parse(
        await post({
          command: 'PREVIEW',
          kind,
          fields,
          reason: why,
          requestKey,
        }),
      );
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !active.current ||
        !lease.isHeld() ||
        readDeploymentOriginal() ||
        legacyDeploymentPresent() ||
        (isActivationGovernance(kind) && lifecycleOriginalPresent(actor)) ||
        !(await validatePreview(kind, fields, why, response.preview))
      )
        throw Error('Preview changed');
      save({
        actor,
        kind,
        phase: 'PREPARED',
        requestKey,
        reviewToken: response.reviewToken,
        candidateDigest: response.preview.candidateDigest,
        reason: why,
        summary: summary(fields),
        ...(kind === 'explorer-profile'
          ? {
              explorerProfile: z
                .record(z.string(), z.unknown())
                .parse(response.preview.candidate.profile),
            }
          : {}),
        ...(kind === 'deployment-policy'
          ? {
              policyDefinition: z
                .record(z.string(), z.unknown())
                .parse(response.preview.candidate.definition),
            }
          : {}),
        ...(isActivationGovernance(kind) ? { activationSource: response.preview.candidate } : {}),
        redactedFields: response.preview.redactedFields,
      });
      setValues({});
      setReason('');
      setMessage(
        'Review the exact candidate and select an independent checker. Preparation does not submit a transaction.',
      );
    } catch {
      if (active.current)
        setMessage(
          'The exact deployment preview could not be confirmed. Existing work remains unchanged.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function checkActivationSource(original: DeploymentOriginal) {
    if (!isActivationGovernance(original.kind)) return;
    const fields = {
      targetRef: original.summary.targetRef,
      expectedRevision: original.summary.expectedRevision,
    };
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    const response = previewResponse.parse(
      await post({
        command: 'PREVIEW',
        kind: original.kind,
        fields,
        reason: original.reason,
        requestKey: crypto.randomUUID(),
      }),
    );
    if (
      !(await validatePreview(original.kind, fields, original.reason, response.preview)) ||
      response.preview.candidateDigest !== original.candidateDigest
    )
      throw Error('Activation source changed');
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
  }
  async function reconcile(original: DeploymentOriginal, id: string) {
    if (
      !lease.isHeld() ||
      !originalMatches(original) ||
      !sameSimulationActor(original.actor, actor)
    )
      throw Error('Original changed');
    const value = await snapshot(id, original);
    if (!lease.isHeld() || !originalMatches(original)) throw Error('Original changed');
    if (value.candidate.state === 'CONSUMED') {
      if (
        !value.candidate.operationRef ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation?.operationId}`
      )
        throw Error('Operation not confirmed');
      save({ ...original, approvalId: id, phase: 'COMPLETE' });
      setMessage(
        'The original governed command was admitted. Check the operation and runtime result separately.',
      );
      return;
    }
    if (
      ['EXPIRED', 'CANCELLED'].includes(value.candidate.state) ||
      ['EXPIRED', 'CANCELLED', 'REJECTED'].includes(value.approval.state)
    ) {
      if (original.phase === 'REQUESTING') save({ ...original, approvalId: id, phase: 'APPROVAL' });
      setMessage(
        'This approval is no longer usable. The existing interface does not support resuming this deployment request; the original remains saved.',
      );
      return;
    }
    if (original.phase === 'EXECUTING') {
      setMessage(
        'The original execution is not yet confirmed. Check the same request again later.',
      );
      return;
    }
    if (!['APPROVAL_REQUESTED', 'APPROVED'].includes(value.candidate.state))
      throw Error('Candidate not confirmed');
    save({ ...original, approvalId: id, phase: 'APPROVAL' });
    setMessage('The original approval was read. Approval and execution are separate.');
  }
  async function requestApproval() {
    if (
      !saved ||
      !own ||
      saved.phase !== 'PREPARED' ||
      Boolean(saved.reservationId) ||
      running.current ||
      !lease.isHeld() ||
      !z.uuidv7().safeParse(checker).success ||
      checker === actor.principalId
    )
      return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original = saved;
    try {
      if (
        !originalMatches(original) ||
        legacyDeploymentPresent() ||
        (isActivationGovernance(kind) && lifecycleOriginalPresent(actor)) ||
        (kind === 'native-value' &&
          (!original.summary.validUntil ||
            Date.parse(original.summary.validUntil) <= Date.now())) ||
        !(await verifySavedPolicy(original))
      )
        throw Error('Original changed');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      await checkActivationSource(original);
      if (
        !lease.isHeld() ||
        !originalMatches(original) ||
        (isActivationGovernance(kind) && lifecycleOriginalPresent(actor))
      )
        throw Error('Context changed');
      original = { ...original, checkerId: checker, phase: 'REQUESTING' };
      save(original);
      const result = approvalResponse.parse(
        await post({
          command: 'REQUEST_APPROVAL',
          reviewToken: original.reviewToken,
          checkerId: checker,
        }),
      );
      if (!lease.isHeld() || !originalMatches(original)) throw Error('Original changed');
      original = { ...original, approvalId: result.approvalId };
      save(original);
      await reconcile(original, result.approvalId);
    } catch {
      if (original.phase === 'REQUESTING') {
        try {
          if (!original.approvalId) throw Error('Approval ID unavailable');
          await reconcile(original, original.approvalId);
        } catch {
          if (active.current)
            setMessage(
              'The original approval request is unconfirmed. If no approval ID was returned, the current interface cannot uniquely identify it. Preserve it and do not submit again.',
            );
        }
      } else if (active.current) setMessage('The approval request could not be prepared.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function checkOriginal() {
    if (!saved || !own || !saved.checkerId || running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    try {
      if (!saved.approvalId) throw Error('Approval ID unavailable');
      await reconcile(saved, saved.approvalId);
      await query.refetch();
    } catch {
      if (active.current)
        setMessage(
          'The original request could not yet be confirmed. Its saved record remains unchanged.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function execute() {
    if (
      !saved ||
      !own ||
      saved.phase !== 'APPROVAL' ||
      !saved.approvalId ||
      running.current ||
      !lease.isHeld()
    )
      return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original = saved,
      dispatched = false;
    try {
      if (
        !originalMatches(original) ||
        legacyDeploymentPresent() ||
        (isActivationGovernance(kind) && lifecycleOriginalPresent(actor)) ||
        (kind === 'native-value' &&
          (!original.summary.validUntil ||
            Date.parse(original.summary.validUntil) <= Date.now())) ||
        !(await verifySavedPolicy(original))
      )
        throw Error('Original changed');
      await checkActivationSource(original);
      const before = await snapshot(original.approvalId!, original);
      const step = before.stepUp;
      if (
        before.approval.state !== 'APPROVED' ||
        before.candidate.state !== 'APPROVED' ||
        before.candidate.approvalUsable === false ||
        before.candidate.makerSessionMatches === false ||
        Date.parse(before.candidate.expiresAt) <= Date.now() ||
        !before.reviewToken ||
        !before.candidate.attemptId ||
        !before.candidate.businessIdempotencyKey ||
        !step ||
        step.actionIntentId !== before.candidate.actionIntentId ||
        step.actionIntentDigest !== (await actionDigest(kind)) ||
        step.resourceId !== before.candidate.resourceRef.slice(-36) ||
        step.resourceDigest !== original.candidateDigest
      )
        throw Error('Execution unavailable');
      if (!lease.isHeld() || !originalMatches(original)) throw Error('Original changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: original.approvalId!,
        candidateDigest: original.candidateDigest,
        step,
        isCurrent: () => active.current && lease.isHeld() && originalMatches(original),
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000)),
      });
      await checkActivationSource(original);
      const after = await snapshot(original.approvalId!, original);
      if (
        !active.current ||
        !lease.isHeld() ||
        !originalMatches(original) ||
        legacyDeploymentPresent() ||
        (isActivationGovernance(kind) && lifecycleOriginalPresent(actor)) ||
        (kind === 'native-value' &&
          (!original.summary.validUntil ||
            Date.parse(original.summary.validUntil) <= Date.now())) ||
        after.approval.state !== 'APPROVED' ||
        after.approval.revision !== before.approval.revision ||
        after.candidate.state !== 'APPROVED' ||
        after.candidate.approvalUsable === false ||
        after.candidate.makerSessionMatches === false ||
        Date.parse(after.candidate.expiresAt) <= Date.now() ||
        !after.reviewToken ||
        after.candidate.attemptId !== before.candidate.attemptId ||
        after.candidate.businessIdempotencyKey !== before.candidate.businessIdempotencyKey ||
        JSON.stringify(after.stepUp) !== JSON.stringify(step)
      )
        throw Error('Execution changed');
      const executionOriginal: DeploymentOriginal = {
        ...original,
        phase: 'EXECUTING',
        executionReviewToken: after.reviewToken,
        executionAttemptId: after.candidate.attemptId,
        executionBusinessKey: after.candidate.businessIdempotencyKey!,
      };
      save(executionOriginal);
      original = executionOriginal;
      dispatched = true;
      await post({
        command: 'EXECUTE',
        reviewToken: original.executionReviewToken,
        approvalId: original.approvalId,
      });
      await reconcile(original, original.approvalId!);
      await query.refetch();
    } catch {
      if (!dispatched) {
        if (active.current)
          setMessage('Execution was not sent. Refresh the request before trying again.');
      } else if (original.phase === 'EXECUTING' && original.approvalId) {
        try {
          await reconcile(original, original.approvalId);
          await query.refetch();
        } catch {
          if (active.current)
            setMessage('The original execution is unconfirmed. Check it before another attempt.');
        }
      } else if (active.current) setMessage('The approved execution could not be prepared.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function archive() {
    if (
      !saved ||
      !own ||
      !lease.isHeld() ||
      busy ||
      running.current ||
      !['PREPARED', 'APPROVAL', 'COMPLETE'].includes(saved.phase)
    )
      return;
    const original = saved;
    running.current = true;
    setBusy(true);
    try {
      if (!originalMatches(original) || legacyDeploymentPresent()) throw Error('Original changed');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (original.phase === 'APPROVAL') {
        if (!original.approvalId) throw Error('Approval unavailable');
        const current = await snapshot(original.approvalId, original);
        if (
          !['EXPIRED', 'CANCELLED'].includes(current.candidate.state) ||
          !['EXPIRED', 'CANCELLED', 'REJECTED'].includes(current.approval.state) ||
          current.candidate.operationRef !== null
        )
          throw Error('Original not terminal');
      }
      if (!active.current || !lease.isHeld() || !originalMatches(original))
        throw Error('Original changed');
      const raw = localStorage.getItem(deploymentHistoryKey);
      const existing = raw !== null ? z.array(deploymentOriginal).parse(JSON.parse(raw)) : [];
      const prior = existing.find((item) => item.requestKey === original.requestKey);
      if (prior && JSON.stringify(prior) !== JSON.stringify(original))
        throw Error('History mismatch');
      if (!prior)
        localStorage.setItem(deploymentHistoryKey, JSON.stringify([...existing, original]));
      const verified = z
        .array(deploymentOriginal)
        .parse(JSON.parse(localStorage.getItem(deploymentHistoryKey) ?? 'null'));
      if (
        !verified.some((item) => JSON.stringify(item) === JSON.stringify(original)) ||
        !originalMatches(original) ||
        !lease.isHeld()
      )
        throw Error('History not retained');
      localStorage.removeItem(deploymentCustodyKey);
      if (localStorage.getItem(deploymentCustodyKey) !== null) throw Error('Original not cleared');
      if (active.current) {
        setSaved(null);
        setMessage('The original was retained. A new request can now be prepared.');
      }
    } catch {
      if (active.current)
        setMessage('The original could not be retained safely. It remains unchanged.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  const lifecycleConflict =
    loaded && isActivationGovernance(kind) && lifecycleOriginalPresent(actor);
  const disabled =
    !loaded || saved !== null || legacySaved || lifecycleConflict || busy || lease.state !== 'held';
  const value = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={isActivationGovernance(kind) ? '/lifecycle/activations' : '/deployments'}>
        {isActivationGovernance(kind) ? 'Policy activations' : 'Contract deployments'}
      </BackLink>
      <Flex className="mb-[30px] w-full flex-nowrap items-start justify-between gap-4">
        <Box className="min-w-0 flex-1">
          <Heading as="h1" className="text-[32px] font-medium">
            {labels[kind]}
          </Heading>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">{transactionForms[kind].help}</Text>
        </Box>
        <Link
          href={isActivationGovernance(kind) ? '/lifecycle/govern/reviews' : '/deployments/reviews'}
          className="secondary inline-flex shrink-0 items-center gap-1"
        >
          Find request <ArrowRight size={15} />
        </Link>
      </Flex>
      {lifecycleConflict && (
        <Text role="alert" className="mb-4 text-sm text-[var(--ui-warning)]">
          Resolve the saved policy lifecycle request before preparing or executing another
          activation.
        </Text>
      )}
      {loaded && legacySaved && (
        <Box role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Existing governed work is saved in the older Workbench. Preserve it and return to its
          original browser session before preparing another.
        </Box>
      )}
      {loaded && saved === undefined && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Saved governed work could not be read in this context. Preserve the original and return to
          its workspace.
        </Text>
      )}
      {saved && !own && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A governed original belongs to another context or stage. Return to that original before
          preparing another.
        </Text>
      )}
      {(lease.state === 'unavailable' || (lease.state !== 'held' && busyNotice)) && (
        <Text className="mt-4 text-sm text-[var(--ui-warning)]">
          {lease.state === 'unavailable'
            ? 'This browser cannot safely coordinate deployment work.'
            : 'Deployment work is open in another new-UI tab.'}
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {saved && own ? (
        <Box className="mt-6">
          <Heading as="h2" className="mb-3 text-lg font-medium">
            Original request
          </Heading>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Candidate digest" help="The exact owner preview bound to approval.">
              <CopyValue value={saved.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow label="Reason" help="The reason included in the exact request.">
              {saved.reason}
            </DetailRow>
            {Object.entries(saved.summary).map(([key, val]) => (
              <DetailRow
                key={key}
                label={fieldLabels[key] ?? key}
                help="A reference included in this exact request."
              >
                {key === 'maxAmountWei' ? (
                  <span className="break-all">
                    {val} <CopyValue value={val} label="amount in wei" showValue={false} />
                  </span>
                ) : (
                  <CopyValue value={val} label={fieldLabels[key] ?? key} />
                )}
              </DetailRow>
            ))}
            {saved.redactedFields.map((field) => (
              <DetailRow
                key={field.field}
                label="Signed transaction digest"
                help="The owner projection hides signed bytes and exposes only their digest and size."
              >
                <CopyValue value={field.digest} label="signed transaction digest" />{' '}
                <span className="text-[var(--ui-muted)]">({field.byteLength} bytes)</span>
              </DetailRow>
            ))}
            <DetailRow label="Approval" help="Independent review is separate from execution.">
              {value ? (
                <StatusBadge label={value.approval.state} />
              ) : saved.approvalId ? (
                'Read pending'
              ) : saved.phase === 'REQUESTING' ? (
                'Outcome unconfirmed'
              ) : (
                'Not yet requested'
              )}
            </DetailRow>
            {value && (
              <>
                <DetailRow label="Candidate" help="The candidate owner’s current state.">
                  <StatusBadge label={value.candidate.state} />
                </DetailRow>
                <DetailRow
                  label="Operation"
                  help="An admitted operation does not establish a mined result."
                >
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
                {kind === 'native-value' &&
                  value.result &&
                  typeof value.result.nativeValueAuthorizationId === 'string' && (
                    <DetailRow
                      label="Native value authorization"
                      help="Use this exact one-use authorization when preparing an eligible deployment."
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
                  <DetailRow label="Operation truth" help="The owner’s recorded operation outcome.">
                    <StatusBadge label={value.operation.truthState} />
                  </DetailRow>
                )}
              </>
            )}
          </dl>
          {saved.explorerProfile && (
            <Box as="pre" overflow="auto" maxH="96" whiteSpace="pre-wrap">
              {JSON.stringify(saved.explorerProfile, null, 2)}
            </Box>
          )}
          {saved.policyDefinition && (
            <details className="mt-5 text-sm">
              <summary className="cursor-pointer text-[var(--ui-link)]">
                View exact policy definition
              </summary>
              <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                {JSON.stringify(saved.policyDefinition, null, 2)}
              </pre>
            </details>
          )}
          {saved.activationSource && (
            <details className="mt-5 text-sm" open>
              <summary className="cursor-pointer text-[var(--ui-link)]">
                Review exact activation source and target cohort
              </summary>
              <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                {JSON.stringify(saved.activationSource, null, 2)}
              </pre>
            </details>
          )}
          {saved.phase === 'PREPARED' && (
            <Box className="mt-5">
              <div className="max-w-[650px]">
                {saved.reservationId && (
                  <Text role="alert" className="mb-3 text-sm text-[var(--ui-warning)]">
                    This earlier review used an unverified reservation. Retain it and prepare a new
                    review before requesting approval.
                  </Text>
                )}
                <SearchCombobox
                  label="Independent checker"
                  placeholder="Search active users"
                  items={(checkerQuery.data?.items ?? [])
                    .filter(({ effect }) => effect.principalId !== actor.principalId)
                    .map(({ effect }) => ({
                      value: effect.principalId,
                      label: effect.displayLabel,
                    }))}
                  value={checker}
                  loading={checkerQuery.isFetching || input !== search}
                  onSearch={(value) => {
                    setInput(value);
                    setChecker('');
                  }}
                  onSelect={setChecker}
                />
                {checkerQuery.isError && (
                  <Text className="text-sm text-[var(--ui-warning)]">
                    Checker catalogue unavailable. Refresh this view to try again.
                  </Text>
                )}
              </div>
              <Flex className="mt-4 justify-end gap-2">
                <Button
                  variant="outline"
                  className="cursor-pointer"
                  disabled={busy || lease.state !== 'held'}
                  onClick={() => void archive()}
                >
                  Retain and start over
                </Button>
                <Button
                  className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                  disabled={
                    busy ||
                    lifecycleConflict ||
                    lease.state !== 'held' ||
                    Boolean(saved.reservationId) ||
                    !z.uuidv7().safeParse(checker).success ||
                    checker === actor.principalId
                  }
                  onClick={() => void requestApproval()}
                >
                  Request approval
                </Button>
              </Flex>
            </Box>
          )}
          {saved.approvalId && (
            <Link
              href={`${isActivationGovernance(kind) ? '/lifecycle/govern/reviews' : '/deployments/reviews'}/${saved.approvalId}`}
              className="mt-4 inline-flex items-center gap-1 text-sm text-[var(--ui-link)]"
            >
              Open exact approval <ArrowRight size={15} />
            </Link>
          )}
          {saved.phase !== 'PREPARED' && (
            <>
              {saved.phase === 'REQUESTING' && !saved.approvalId && (
                <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
                  The owner did not return an approval ID. The original remains saved and cannot be
                  uniquely identified through the current interface. Do not submit again.{' '}
                  <Link
                    href={
                      isActivationGovernance(kind)
                        ? '/lifecycle/govern/reviews'
                        : '/deployments/reviews'
                    }
                    className="text-[var(--ui-link)] underline"
                  >
                    View approval records
                  </Link>
                  .
                </Text>
              )}
              {saved.phase === 'APPROVAL' &&
                value?.approval.state === 'APPROVED' &&
                value.candidate.state === 'APPROVED' &&
                (!value.reviewToken ||
                  !value.candidate.attemptId ||
                  !value.candidate.businessIdempotencyKey) && (
                  <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
                    {kind === 'deployment-submission' && value.candidate.redactedFields.length > 0
                      ? 'This signed submission cannot be refreshed safely by the current owner interface. The original remains saved; execution is unavailable.'
                      : 'A current owner-bound execution review is unavailable. The original remains saved; check it again before submission.'}
                  </Text>
                )}
              <Flex className="mt-5 flex-wrap justify-end gap-2">
                {!(saved.phase === 'REQUESTING' && !saved.approvalId) && (
                  <Button
                    variant="outline"
                    className="cursor-pointer"
                    disabled={busy || lease.state !== 'held' || !saved.checkerId}
                    onClick={() => void checkOriginal()}
                  >
                    Check original request
                  </Button>
                )}
                {saved.phase === 'APPROVAL' && (
                  <Button
                    className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                    disabled={
                      busy ||
                      verificationBlocked ||
                      lifecycleConflict ||
                      lease.state !== 'held' ||
                      !value ||
                      value.approval.state !== 'APPROVED' ||
                      value.candidate.state !== 'APPROVED' ||
                      !value.stepUp ||
                      !value.reviewToken ||
                      !value.candidate.attemptId ||
                      !value.candidate.businessIdempotencyKey ||
                      value.candidate.approvalUsable === false ||
                      value.candidate.makerSessionMatches === false ||
                      Date.parse(value.candidate.expiresAt) <= Date.now()
                    }
                    onClick={() => void execute()}
                  >
                    Authenticate and execute
                  </Button>
                )}
                {(saved.phase === 'COMPLETE' ||
                  (saved.phase === 'APPROVAL' &&
                    value &&
                    ['EXPIRED', 'CANCELLED'].includes(value.candidate.state) &&
                    ['EXPIRED', 'CANCELLED', 'REJECTED'].includes(value.approval.state) &&
                    value.candidate.operationRef === null)) && (
                  <Button
                    className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                    disabled={busy || lease.state !== 'held'}
                    onClick={() => void archive()}
                  >
                    Retain and start another
                  </Button>
                )}
              </Flex>
            </>
          )}
        </Box>
      ) : !saved && loaded ? (
        <form className="mt-6" onSubmit={(event) => void prepare(event)}>
          <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
            {transactionForms[kind].fields
              .filter(
                (field) =>
                  !field.multiline &&
                  !(kind === 'deployment-policy' && field.name === 'definition'),
              )
              .map((field) =>
                field.choices ? (
                  <div key={field.name} className="my-4">
                    <FloatingChakraSelect
                      label={field.label}
                      required={!field.optional}
                      placeholder="Choose a value"
                      value={values[field.name] ?? ''}
                      options={field.choices.map((value) => ({ value, label: value }))}
                      onChange={(value) =>
                        setValues((current) => ({ ...current, [field.name]: value }))
                      }
                    />
                  </div>
                ) : (
                  <FloatingInput
                    key={field.name}
                    label={field.label}
                    required={!field.optional}
                    value={values[field.name] ?? ''}
                    onChange={(event) =>
                      setValues((current) => ({ ...current, [field.name]: event.target.value }))
                    }
                  />
                ),
              )}
          </div>
          {kind === 'deployment-policy' && (
            <DeploymentPolicyFields
              value={values.definition ?? ''}
              disabled={disabled}
              onChange={(definition) => setValues((current) => ({ ...current, definition }))}
            />
          )}
          {transactionForms[kind].fields
            .filter(
              (field) =>
                field.multiline && !(kind === 'deployment-policy' && field.name === 'definition'),
            )
            .map((field) => (
              <FloatingTextarea
                key={field.name}
                label={field.label}
                required={!field.optional}
                value={values[field.name] ?? ''}
                onChange={(event) =>
                  setValues((current) => ({ ...current, [field.name]: event.target.value }))
                }
              />
            ))}
          <FloatingTextarea
            label="Reason"
            required
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
          <Flex className="justify-end">
            <Button
              type="submit"
              className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
              disabled={disabled}
            >
              Review exact request
            </Button>
          </Flex>
        </form>
      ) : null}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        Close older Workbench tabs for this deployment before continuing; they do not share this
        screen’s coordination.
      </Text>
    </Box>
  );
}
