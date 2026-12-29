'use client';

import { Box, Button, Checkbox, Collapsible, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  administrativeOperations,
  participantAdministrativeReads,
} from '../../../packages/security-kernel/src/administrative-operations';
import { contractReadActions } from '../../../packages/security-kernel/src/contract-read-actions';
import { foundationPolicyAdministration } from '../../../packages/security-kernel/src/foundation-policy-contract';
import { runtimePublicationReadAction } from '../../../packages/security-kernel/src/runtime-publication-contract';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import { usePlatformCustodyBlocked } from '../lib/use-platform-custody-block';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { administrationCapabilityLabel } from '../lib/workbench-shared/lib/administration-capability-label';
import { usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { digestJson } from '../lib/deployment-transaction';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import {
  foundationPolicyOriginalKey,
  hasPlatformBootstrapOriginal,
  notifyPlatformCustodyChange,
} from '../lib/platform-bootstrap-custody';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const step = z.object({
  actionIntentId: z.string(),
  actionIntentDigest: digest,
  resourceId: z.uuid(),
  resourceDigest: digest,
});
const reviewSchema = z.object({
  approval: z.object({
    approvalRequestId: z.string(),
    candidateDigest: digest,
    state: z.string(),
    makerSubjectRef: z.string(),
    checkerSubjectRef: z.string().nullable(),
    revision: z.string(),
  }),
  candidate: z.object({
    candidateDigest: digest,
    expectedRevision: z.string(),
    state: z.string(),
    resourceRef: z.string(),
    businessIdempotencyKey: z.string().nullish(),
  }),
  actorId: z.uuid(),
  approvalStepUp: step,
});
const policySchema = z.object({
  policyId: z.uuid(),
  revision: z.number().int().positive(),
  intentDigest: digest,
  updateActionDigest: digest,
  readActions: z.array(z.string()),
  approvalActions: z.array(z.string()),
  mutations: z.array(z.object({ operation: z.string(), action: z.string() })),
});
type Policy = z.infer<typeof policySchema>;
type Review = z.infer<typeof reviewSchema>;
type Actor = readonly (string | null | undefined)[];
const key = foundationPolicyOriginalKey;
const decisionOriginal = z.object({
  actor: z.array(z.string().nullable()).length(6),
  phase: z.literal('SUBMITTED'),
  action: z.enum(['approve', 'activate']),
  approvalId: z.uuidv7(),
  candidateDigest: digest,
  approvalRevision: z.string().regex(/^(0|[1-9][0-9]*)$/),
  expectedRevision: z.string().regex(/^[1-9][0-9]*$/),
  maker: z.string(),
  policyId: z.uuidv7(),
  businessIdempotencyKey: z.string().nullable(),
  input: z.unknown(),
});
type DecisionOriginal = z.infer<typeof decisionOriginal>;
const reads = [
  { action: runtimePublicationReadAction, label: 'Read runtime target authority' },
  { action: contractReadActions.bindings, label: 'List deployed contract bindings' },
  { action: contractReadActions.abis, label: 'List authorized ABI imports' },
  { action: contractReadActions.logicalContracts, label: 'List registered logical contracts' },
  { action: contractReadActions.methods, label: 'List registered method permissions' },
];
async function command(body: object, actor: Actor, isCurrent: () => boolean) {
  await verifyPlatformSession(actor, AbortSignal.timeout(15000));
  if (!isCurrent()) throw Error('Policy workspace changed');
  const response = await fetch('/api/v1/ui/foundation-policy', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    cache: 'no-store',
  });
  if (!response.ok) throw Error('Owner response unavailable');
  const result: unknown = await response.json();
  await verifyPlatformSession(actor, AbortSignal.timeout(15000));
  if (!isCurrent()) throw Error('Policy workspace changed');
  return result;
}

export function FoundationProposal({
  actor,
  policy: raw,
  refresh,
}: {
  actor: Actor;
  policy: Policy;
  refresh(): void;
}) {
  const custodyBlocked = usePlatformCustodyBlocked('');
  const policy = policySchema.parse(raw),
    lease = usePlatformBootstrapMakerLease();
  const [selected, setSelected] = useState<string[]>([]),
    [selectedReads, setSelectedReads] = useState<string[]>([]);
  const [pending, setPending] = useState<boolean>(),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  const running = useRef(false);
  useEffect(() => {
    try {
      setPending(localStorage.getItem(key) !== null);
    } catch {
      setPending(true);
    }
  }, []);
  const available = administrativeOperations.filter(
    (entry) =>
      (entry.context === 'PARTICIPANT' || entry.target === 'RUNTIME_CEILING') &&
      !policy.mutations.some(
        (item) =>
          item.operation === entry.catalogOperationId && item.action === entry.actionIntentId,
      ),
  );
  const availableReads = reads.filter((item) => !policy.readActions.includes(item.action));
  async function propose() {
    if (running.current || pending !== false || !lease.isHeld()) return;
    const additions = available.filter((entry) => selected.includes(entry.catalogOperationId));
    const readAdditions = availableReads.filter((entry) => selectedReads.includes(entry.action));
    if (!additions.length && !readAdditions.length) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      const current = policySchema.parse(await command({ command: 'READ' }, actor, lease.isHeld));
      if (
        current.policyId !== policy.policyId ||
        current.revision !== policy.revision ||
        current.intentDigest !== policy.intentDigest ||
        !lease.isHeld()
      )
        throw Error('Policy changed');
      const readActions = [
        ...new Set([
          ...policy.readActions,
          ...readAdditions.map((entry) => entry.action),
          ...participantAdministrativeReads
            .filter((entry) =>
              additions.some((operation) =>
                entry.resourceType === 'modules'
                  ? operation.target === 'MODULE_RESOURCE'
                  : operation.resourceType === entry.resourceType,
              ),
            )
            .map((entry) => entry.actionIntentId),
        ]),
      ];
      const mutations = [
        ...policy.mutations.map((item) => [item.operation, item.action]),
        ...additions.map((item) => [item.catalogOperationId, item.actionIntentId]),
      ];
      const input = {
        command: 'PROPOSE_UPDATE',
        predecessorDigest: policy.intentDigest,
        readActions,
        approvalActions: policy.approvalActions,
        mutations,
        idempotencyKey: `foundation-policy-${crypto.randomUUID()}`,
      };
      if (hasPlatformBootstrapOriginal() || platformEnvelopeWorkPresent() || !lease.isHeld())
        throw Error('Original already exists');
      const initial = JSON.stringify({ actor, input, phase: 'PROPOSING' });
      localStorage.setItem(key, initial);
      if (localStorage.getItem(key) !== initial) throw Error('Original not retained');
      notifyPlatformCustodyChange();
      setPending(true);
      const proposed = z
        .object({
          policyId: z.uuid(),
          candidateDigest: digest,
          expectedRevision: z.string(),
          actionIntentDigest: digest,
          candidate: z
            .object({
              predecessorDigest: digest,
              revision: z.number(),
              readActions: z.array(z.string()),
              approvalActions: z.array(z.string()),
              mutations: z.array(z.tuple([z.string(), z.string()])),
            })
            .passthrough(),
        })
        .parse(await command(input, actor, lease.isHeld));
      if (
        proposed.policyId !== policy.policyId ||
        proposed.expectedRevision !== String(policy.revision) ||
        proposed.actionIntentDigest !== policy.updateActionDigest ||
        proposed.candidate.predecessorDigest !== policy.intentDigest ||
        proposed.candidate.revision !== policy.revision + 1 ||
        JSON.stringify(proposed.candidate.readActions) !== JSON.stringify(readActions) ||
        JSON.stringify(proposed.candidate.approvalActions) !==
          JSON.stringify(policy.approvalActions) ||
        JSON.stringify(proposed.candidate.mutations) !== JSON.stringify(mutations) ||
        (await digestJson(proposed.candidate)) !== proposed.candidateDigest ||
        localStorage.getItem(key) !== initial ||
        !lease.isHeld()
      )
        throw Error('Candidate changed');
      const prepared = JSON.stringify({
        actor,
        input,
        candidateDigest: proposed.candidateDigest,
        phase: 'REQUESTING',
      });
      localStorage.setItem(key, prepared);
      const requested = z.object({ approvalId: z.string() }).parse(
        await command(
          {
            command: 'REQUEST_UPDATE_APPROVAL',
            candidateDigest: proposed.candidateDigest,
            idempotencyKey: input.idempotencyKey,
          },
          actor,
          lease.isHeld,
        ),
      );
      if (
        !z.uuidv7().safeParse(requested.approvalId.slice(-36)).success ||
        localStorage.getItem(key) !== prepared ||
        !lease.isHeld()
      )
        throw Error('Approval not confirmed');
      const history = `openpc:foundation-policy-history:v1:${requested.approvalId.slice(-36)}`;
      const value = JSON.stringify({
        actor,
        input,
        candidateDigest: proposed.candidateDigest,
        approvalId: requested.approvalId,
      });
      if (localStorage.getItem(history) !== null) throw Error('History already exists');
      localStorage.setItem(history, value);
      if (localStorage.getItem(history) !== value || localStorage.getItem(key) !== prepared)
        throw Error('History not saved');
      localStorage.removeItem(key);
      if (localStorage.getItem(key) !== null) throw Error('Original retained');
      notifyPlatformCustodyChange();
      setPending(false);
      setSelected([]);
      setSelectedReads([]);
      setMessage('The original policy update was sent for independent review.');
      refresh();
    } catch {
      setMessage(
        'The original request was not confirmed. Check its owner record before another attempt.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <Collapsible.Root>
        <Collapsible.Trigger asChild>
          <Button
            variant="outline"
            disabled={
              busy ||
              pending !== false ||
              lease.state !== 'held' ||
              (!available.length && !availableReads.length)
            }
          >
            Propose policy update
          </Button>
        </Collapsible.Trigger>
        <Collapsible.Content>
          <Text className="mt-4 text-sm text-[var(--ui-muted)]">
            Choose the registered capabilities to add. A different Platform operator must approve
            the exact update.
          </Text>
          <div className="mt-4 grid gap-3">
            {available.map((entry) => (
              <Checkbox.Root
                key={entry.catalogOperationId}
                checked={selected.includes(entry.catalogOperationId)}
                onCheckedChange={({ checked }) =>
                  setSelected((current) =>
                    checked === true
                      ? [...current, entry.catalogOperationId]
                      : current.filter((id) => id !== entry.catalogOperationId),
                  )
                }
              >
                <Checkbox.HiddenInput />
                <Checkbox.Control />
                <Checkbox.Label>
                  {administrationCapabilityLabel(entry.catalogOperationId)} ({entry.actionIntentId})
                </Checkbox.Label>
              </Checkbox.Root>
            ))}
            {availableReads.map((entry) => (
              <Checkbox.Root
                key={entry.action}
                checked={selectedReads.includes(entry.action)}
                onCheckedChange={({ checked }) =>
                  setSelectedReads((current) =>
                    checked === true
                      ? [...current, entry.action]
                      : current.filter((id) => id !== entry.action),
                  )
                }
              >
                <Checkbox.HiddenInput />
                <Checkbox.Control />
                <Checkbox.Label>{entry.label}</Checkbox.Label>
              </Checkbox.Root>
            ))}
          </div>
          <Flex className="mt-5 justify-end">
            <Button
              className="primary"
              disabled={
                busy ||
                custodyBlocked ||
                pending !== false ||
                lease.state !== 'held' ||
                (!selected.length && !selectedReads.length)
              }
              onClick={() => void propose()}
            >
              Propose selected capabilities
            </Button>
          </Flex>
        </Collapsible.Content>
      </Collapsible.Root>
      {pending && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          A previous policy request needs its owner record checked before another is created.
        </Text>
      )}
      {message && (
        <Text role="status" className="mt-3 text-sm">
          {message}
        </Text>
      )}
    </Box>
  );
}

export function FoundationDecision({
  actor,
  policy: raw,
  review: rawReview,
  refresh,
}: {
  actor: Actor;
  policy: Policy;
  review: Review;
  refresh(): void;
}) {
  const custodyBlocked = usePlatformCustodyBlocked('');
  const verificationBlocked = useGovernedMakerVerification();
  const policy = policySchema.parse(raw),
    selected = reviewSchema.parse(rawReview),
    lease = usePlatformBootstrapMakerLease();
  const [busy, setBusy] = useState(false),
    [message, setMessage] = useState(''),
    [original, setOriginal] = useState<DecisionOriginal | null | undefined>();
  const running = useRef(false);
  const maker = selected.approval.makerSubjectRef === `urn:openpc:resource:${actor[2]}`;
  const id = selected.approval.approvalRequestId.slice(-36);
  useEffect(() => {
    try {
      const raw = localStorage.getItem(key);
      setOriginal(raw === null ? null : decisionOriginal.parse(JSON.parse(raw)));
    } catch {
      setOriginal(undefined);
    }
  }, [actor.join(':'), id]);
  function exact(value: DecisionOriginal) {
    const raw = localStorage.getItem(key);
    return (
      raw !== null &&
      JSON.stringify(decisionOriginal.parse(JSON.parse(raw))) === JSON.stringify(value)
    );
  }
  async function reconcile(original: DecisionOriginal) {
    if (
      JSON.stringify(original.actor) !== JSON.stringify(actor.map((value) => value ?? null)) ||
      original.approvalId !== id ||
      !exact(original)
    )
      throw Error('Original changed');
    const observed = reviewSchema.parse(
      await command(
        { command: 'REVIEW_UPDATE', approvalId: original.approvalId },
        actor,
        lease.isHeld,
      ),
    );
    if (
      observed.actorId !== actor[2] ||
      observed.approval.approvalRequestId !== `urn:openpc:resource:${original.approvalId}` ||
      observed.approval.candidateDigest !== original.candidateDigest ||
      observed.candidate.candidateDigest !== original.candidateDigest ||
      observed.candidate.resourceRef !== `urn:openpc:resource:${original.policyId}` ||
      observed.candidate.expectedRevision !== original.expectedRevision ||
      observed.approval.makerSubjectRef !== original.maker ||
      !exact(original)
    )
      throw Error('Original changed');
    const confirmed =
      original.action === 'approve'
        ? observed.approval.state === 'APPROVED' &&
          observed.approval.checkerSubjectRef === `urn:openpc:resource:${actor[2]}` &&
          BigInt(observed.approval.revision) > BigInt(original.approvalRevision)
        : observed.candidate.state === 'CONSUMED' &&
          !!original.businessIdempotencyKey &&
          observed.candidate.businessIdempotencyKey === original.businessIdempotencyKey;
    if (!confirmed) {
      setMessage('The original action is not yet confirmed. Its saved record remains.');
      return;
    }
    const history = `openpc:foundation-policy-decision-history:v1:${original.approvalId}:${original.action}`;
    const receipt = JSON.stringify({
      original,
      approval: observed.approval,
      candidateState: observed.candidate.state,
    });
    const previous = localStorage.getItem(history);
    if (previous !== null && previous !== receipt) throw Error('History changed');
    localStorage.setItem(history, receipt);
    if (localStorage.getItem(history) !== receipt || !exact(original))
      throw Error('History not retained');
    localStorage.removeItem(key);
    if (localStorage.getItem(key) !== null) throw Error('Original retained');
    notifyPlatformCustodyChange();
    setOriginal(null);
    setMessage(
      original.action === 'approve'
        ? 'The original approval was recorded.'
        : 'The original candidate was consumed.',
    );
    refresh();
  }
  async function checkOriginal() {
    if (!original || running.current || !lease.isHeld() || governedMakerVerificationPresent())
      return;
    running.current = true;
    setBusy(true);
    try {
      await reconcile(original);
    } catch {
      setMessage('The original action could not be confirmed. Its saved record remains.');
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  const matches = (value: Review) =>
    value.actorId === actor[2] &&
    value.approval.approvalRequestId === selected.approval.approvalRequestId &&
    value.approval.candidateDigest === selected.approval.candidateDigest &&
    value.candidate.candidateDigest === selected.candidate.candidateDigest &&
    value.candidate.candidateDigest === value.approval.candidateDigest &&
    value.candidate.resourceRef === `urn:openpc:resource:${policy.policyId}` &&
    value.candidate.resourceRef === selected.candidate.resourceRef &&
    value.candidate.expectedRevision === String(policy.revision) &&
    value.approval.revision === selected.approval.revision;
  async function decide(action: 'approve' | 'activate') {
    if (
      running.current ||
      original !== null ||
      !lease.isHeld() ||
      !z.uuidv7().safeParse(id).success ||
      governedMakerVerificationPresent() ||
      hasPlatformBootstrapOriginal() ||
      platformEnvelopeWorkPresent()
    )
      return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let dispatched = false;
    try {
      const before = reviewSchema.parse(
        await command({ command: 'REVIEW_UPDATE', approvalId: id }, actor, lease.isHeld),
      );
      if (
        !matches(before) ||
        (action === 'approve'
          ? maker || before.approval.state !== 'REQUESTED'
          : !maker ||
            before.approval.state !== 'APPROVED' ||
            before.candidate.state === 'CONSUMED' ||
            !before.candidate.businessIdempotencyKey)
      )
        throw Error('Review changed');
      const binding =
        action === 'approve'
          ? before.approvalStepUp
          : {
              actionIntentId: foundationPolicyAdministration.updateAction,
              actionIntentDigest: policy.updateActionDigest,
              resourceId: before.candidate.resourceRef.slice(-36),
              resourceDigest: before.candidate.candidateDigest,
            };
      if (
        action === 'approve' &&
        (binding.actionIntentId !== onboardingActions.approveRequest ||
          binding.actionIntentDigest !== onboardingActionDigests.approveRequest ||
          binding.resourceId !== id ||
          binding.resourceDigest !==
            (await digestJson({
              actionIntentId: onboardingActions.approveRequest,
              approvalRequestId: before.approval.approvalRequestId,
              candidateDigest: before.approval.candidateDigest,
              expectedRevision: before.approval.revision,
              decision: 'APPROVE',
            })))
      )
        throw Error('Approval binding changed');
      await performGovernedMakerStepUp({
        actor: actor.map((value) => value ?? null),
        originalRef: id,
        candidateDigest: before.candidate.candidateDigest,
        scope: {
          action,
          policyId: policy.policyId,
          approvalRevision: before.approval.revision,
          expectedRevision: before.candidate.expectedRevision,
        },
        step: binding,
        isCurrent: () => lease.isHeld() && localStorage.getItem(key) === null,
        verifyCurrent: async () => {
          await verifyPlatformSession(actor, AbortSignal.timeout(15000));
        },
      });
      const after = reviewSchema.parse(
        await command({ command: 'REVIEW_UPDATE', approvalId: id }, actor, lease.isHeld),
      );
      if (
        !matches(after) ||
        after.approval.state !== before.approval.state ||
        after.candidate.state !== before.candidate.state ||
        !lease.isHeld()
      )
        throw Error('Review changed');
      const input =
        action === 'approve'
          ? { command: 'APPROVE_UPDATE', approvalId: id }
          : {
              command: 'ACTIVATE_UPDATE',
              policyId: binding.resourceId,
              candidateDigest: binding.resourceDigest,
              expectedRevision: after.candidate.expectedRevision,
              approvalRequestId: id,
              idempotencyKey: after.candidate.businessIdempotencyKey,
            };
      if (hasPlatformBootstrapOriginal() || platformEnvelopeWorkPresent())
        throw Error('Another original exists');
      const saved = decisionOriginal.parse({
        actor: actor.map((value) => value ?? null),
        input,
        phase: 'SUBMITTED',
        action,
        approvalId: id,
        candidateDigest: before.candidate.candidateDigest,
        approvalRevision: before.approval.revision,
        expectedRevision: before.candidate.expectedRevision,
        maker: before.approval.makerSubjectRef,
        policyId: policy.policyId,
        businessIdempotencyKey: before.candidate.businessIdempotencyKey ?? null,
      });
      localStorage.setItem(key, JSON.stringify(saved));
      if (!exact(saved)) throw Error('Original not retained');
      notifyPlatformCustodyChange();
      setOriginal(saved);
      dispatched = true;
      await command(input, actor, lease.isHeld);
      await reconcile(saved);
    } catch {
      setMessage(
        dispatched
          ? 'The original action was not confirmed. Check the owner record before trying again.'
          : 'The action was not sent. Check the review and authentication before continuing.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  return (
    <Box className="mt-5">
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {original === undefined && (
        <Text role="status">
          Saved policy custody is unavailable or belongs to an older workflow. It remains preserved.
        </Text>
      )}
      {original && (
        <Text role="status">
          A policy update action remains saved for exact owner reconciliation.
        </Text>
      )}
      <Flex className="justify-end gap-3">
        {original && (
          <Button
            variant="outline"
            disabled={
              busy || verificationBlocked || lease.state !== 'held' || original.approvalId !== id
            }
            onClick={() => void checkOriginal()}
          >
            Check original action
          </Button>
        )}
        {!maker && selected.approval.state === 'REQUESTED' && (
          <Button
            className="primary"
            disabled={busy || original !== null || custodyBlocked || lease.state !== 'held'}
            onClick={() => void decide('approve')}
          >
            Approve with authenticator
          </Button>
        )}
        {maker &&
          selected.approval.state === 'APPROVED' &&
          selected.candidate.state !== 'CONSUMED' && (
            <Button
              className="primary"
              disabled={
                busy ||
                original !== null ||
                custodyBlocked ||
                lease.state !== 'held' ||
                !selected.candidate.businessIdempotencyKey
              }
              onClick={() => void decide('activate')}
            >
              Activate approved policy
            </Button>
          )}
      </Flex>
      {message && (
        <Text role="status" className="mt-3 text-sm">
          {message}
        </Text>
      )}
    </Box>
  );
}
