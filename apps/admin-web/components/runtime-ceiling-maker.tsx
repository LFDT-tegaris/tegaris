'use client';

import { Box, Button, Checkbox, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { runtimeInvocationCapabilities } from '../../../packages/security-kernel/src/runtime-invocation-capabilities';
import {
  runtimeCeilingAllocation,
  runtimeCeilingViewSchema,
} from '../../../services/control-api/src/configuration/runtime-ceiling/contract';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { usePlatformCustodyBlocked } from '../lib/use-platform-custody-block';
import {
  notifyPlatformCustodyChange,
  otherPlatformBootstrapOriginalPresent,
} from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { ceilingPreview, validateCeilingSnapshot } from '../lib/runtime-ceiling-review';
import {
  readCeilingOriginal,
  saveCeilingOriginal,
  ceilingHistoryKey,
  ceilingOriginalKey,
  ceilingOriginal,
  type CeilingOriginal,
} from '../lib/runtime-ceiling-custody';
import { digestJson } from '../lib/deployment-transaction';
import { usePlatformEnvelopeMakerLease } from '../lib/use-workflow-lease';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailTabs } from './detail-tabs';
import { RuntimeCeilingDecision } from './runtime-ceiling-decision';
import { useSession, actorKey } from './session';

const endpoint = '/api/v1/ui/runtime-ceiling-workbench';
const fields = z.object({
  platformContextId: z.uuidv7(),
  targetParticipantId: z.uuidv7(),
  targetPrivacyDomainId: z.uuidv7(),
  resourceIds: z.array(z.string()).min(1),
  factPublicationTargetResourceIds: z.array(z.string()).optional(),
  capabilityIds: z.array(z.string()).min(1),
  riskClasses: z.array(z.string()).min(1),
  validUntil: z.iso.datetime({ precision: 3 }),
});
const empty = {
  platformContextId: '',
  targetParticipantId: '',
  targetPrivacyDomainId: '',
  resources: '',
  facts: '',
  capabilities: '',
  risks: '',
  additionalAllocations: '',
  validUntil: '',
  reason: '',
};
const lines = (value: string) =>
  [
    ...new Set(
      value
        .split(/[\n,]/u)
        .map((x) => x.trim())
        .filter(Boolean),
    ),
  ].sort();
const digestGrant = (
  grant: NonNullable<z.infer<typeof runtimeCeilingViewSchema>['grants']>[number] | undefined,
) => grant && JSON.stringify([grant.resourceIds, grant.capabilityIds, grant.riskClasses]);

function assertCommittedCeiling(
  confirmed: Awaited<ReturnType<typeof validateCeilingSnapshot>>,
  saved: CeilingOriginal,
) {
  const effect = runtimeCeilingViewSchema.parse(confirmed.result);
  const addition = saved.candidate.addition;
  const grant =
    addition && 'kind' in addition
      ? {
          resourceIds: [...new Set(addition.allocations.map(({ binding }) => binding))].sort(),
          capabilityIds: addition.capabilityIds,
          riskClasses: addition.riskClasses,
        }
      : undefined;
  if (
    confirmed.candidate.state !== 'CONSUMED' ||
    confirmed.operation?.state !== 'SUCCEEDED' ||
    confirmed.operation.truthState !== 'SUCCESS' ||
    !confirmed.operation.operationId ||
    effect.resourceRef !== `urn:openpc:resource:${saved.candidate.resourceId}` ||
    effect.targetParticipantId !== saved.candidate.targetParticipantId ||
    effect.targetPrivacyDomainId !== saved.candidate.targetPrivacyDomainId ||
    effect.platformContextId !== saved.candidate.platformContextId ||
    effect.platformEpoch !== saved.candidate.expectedPlatformEpoch ||
    effect.platformDigest !== saved.candidate.expectedPlatformDigest ||
    JSON.stringify(effect.resourceIds) !== JSON.stringify(saved.candidate.resourceIds) ||
    JSON.stringify(effect.factPublicationTargetResourceIds) !==
      JSON.stringify(saved.candidate.factPublicationTargetResourceIds ?? []) ||
    JSON.stringify(effect.capabilityIds) !== JSON.stringify(saved.candidate.capabilityIds) ||
    JSON.stringify(effect.riskClasses) !== JSON.stringify(saved.candidate.riskClasses) ||
    (grant && digestGrant(effect.grants?.at(-1)) !== digestGrant(grant)) ||
    effect.validUntil !== saved.candidate.validUntil ||
    effect.predecessorId !== saved.candidate.addition?.predecessorId ||
    confirmed.candidate.operationRef !== `urn:openpc:operation:${confirmed.operation.operationId}`
  )
    throw Error('Owner result unconfirmed');
  return z.uuidv7().parse(confirmed.operation.operationId);
}

export function RuntimeCeilingMaker({
  participantId,
  reviewOnly,
  addition,
}: {
  participantId: string;
  reviewOnly: boolean;
  addition?:
    | {
        platformContextId: string;
        targetPrivacyDomainId: string;
        allocation: z.infer<typeof runtimeCeilingAllocation>;
      }
    | undefined;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const custodyBlocked = usePlatformCustodyBlocked(ceilingOriginalKey);
  const session = useSession();
  const lease = usePlatformEnvelopeMakerLease();
  const [form, setForm] = useState({ ...empty, targetParticipantId: participantId });
  const [scopedGrant, setScopedGrant] = useState(false);
  const [saved, setSaved] = useState<CeilingOriginal | null>();
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [checkerId, setCheckerId] = useState('');
  const query = useQuery({
    queryKey: ['runtime-ceiling-context', ...actorKey(session.data)],
    enabled: session.data?.authenticated === true && session.data.contextMode === 'PLATFORM',
    queryFn: async ({ signal }) => {
      const response = await fetch(endpoint, { cache: 'no-store', signal });
      if (!response.ok) throw Error('Platform authority unavailable');
      const value = z.object({ actor: simulationActor }).parse(await response.json());
      const current = session.data;
      if (
        !current ||
        current.sessionId !== value.actor.sessionId ||
        current.principalId !== value.actor.principalId ||
        current.participantId !== value.actor.participantId ||
        current.contextEpoch !== value.actor.contextEpoch ||
        (current.privacyDomainId && current.privacyDomainId !== value.actor.privacyDomainId)
      )
        throw Error('Platform context changed');
      const original = readCeilingOriginal();
      setSaved(original);
      return value.actor;
    },
    retry: false,
  });
  const checkers = useQuery({
    queryKey: ['runtime-ceiling-checkers', ...actorKey(session.data), participantId],
    enabled: !!query.data,
    retry: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/rpc-access-workbench?${new URLSearchParams({ mode: 'platform', participantId })}`,
        { cache: 'no-store', signal },
      );
      const result = z
        .object({
          actor: simulationActor,
          requiresStepUp: z.unknown().optional(),
          checkers: z
            .array(z.object({ principalId: z.uuidv7(), displayName: z.string() }))
            .optional(),
        })
        .parse(response.ok ? await response.json() : undefined);
      if (!query.data || !sameSimulationActor(result.actor, query.data) || result.requiresStepUp)
        throw Error('Checker authority unavailable');
      return (result.checkers ?? []).filter(
        (value) => value.principalId !== result.actor.principalId,
      );
    },
  });
  const approvalStatus = useQuery({
    queryKey: ['runtime-ceiling-approval', ...actorKey(session.data), saved?.approvalId],
    enabled:
      !!query.data &&
      saved?.phase === 'APPROVAL' &&
      !!saved.approvalId &&
      sameSimulationActor(saved.actor, query.data),
    retry: false,
    queryFn: async ({ signal }) => {
      if (!query.data || !saved?.approvalId) throw Error('Original unavailable');
      const response = await fetch(
        `${endpoint}?${new URLSearchParams({ approvalId: saved.approvalId })}`,
        { cache: 'no-store', signal },
      );
      const current = await validateCeilingSnapshot(
        response.ok ? await response.json() : undefined,
        query.data,
        saved.approvalId,
      );
      if (
        current.candidate.candidateDigest !== saved.candidateDigest ||
        current.approval.makerSubjectRef !== `urn:openpc:resource:${query.data.principalId}` ||
        current.approval.checkerSubjectRef !== `urn:openpc:resource:${saved.checkerId}`
      )
        throw Error('Original approval changed');
      return current;
    },
  });
  async function prepare() {
    const actor = query.data;
    if (!actor || busy || !lease.isHeld() || saved !== null) return;
    if (
      otherPlatformBootstrapOriginalPresent(ceilingOriginalKey) ||
      platformEnvelopeWorkPresent()
    ) {
      setMessage('Another Platform request remains saved. Reconcile it before continuing.');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      if (readCeilingOriginal()) throw Error('Original exists');
      const extraAllocations =
        addition && scopedGrant
          ? await Promise.all(
              z
                .array(z.uuidv7())
                .max(255)
                .parse(lines(form.additionalAllocations))
                .filter((id) => id !== addition.allocation.id)
                .map(async (id) => {
                  const query = new URLSearchParams({
                    view: 'detail',
                    kind: 'contract-allocations',
                    id,
                  });
                  const response = await fetch(`/api/v1/ui/platform-contracts?${query}`, {
                    cache: 'no-store',
                  });
                  const row = z
                    .object({
                      state: z.literal('ACTIVE'),
                      allocation_id: z.literal(id),
                      platform_context_id: z.literal(addition.platformContextId),
                      recipient_participant_id: z.literal(participantId),
                      recipient_privacy_domain_id: z.literal(addition.targetPrivacyDomainId),
                      revision: z.string(),
                      projection: z.object({ runtimeBindingId: z.uuidv7() }),
                    })
                    .parse(response.ok ? (await response.json()).data : undefined);
                  return runtimeCeilingAllocation.parse({
                    id,
                    revision: row.revision,
                    binding: `urn:openpc:resource:${row.projection.runtimeBindingId}`,
                  });
                }),
            )
          : [];
      const selection = addition
        ? {
            platformContextId: addition.platformContextId,
            targetParticipantId: participantId,
            targetPrivacyDomainId: addition.targetPrivacyDomainId,
            ...(lines(form.facts).length ? {factPublicationTargetResourceIds: lines(form.facts)} : {}),
            allocations: lines(form.facts).length ? [] : [addition.allocation, ...extraAllocations].sort((a, b) =>
              a.id.localeCompare(b.id),
            ),
            ...(scopedGrant
              ? {
                  grant: {
                    capabilityIds: lines(form.capabilities),
                    riskClasses: lines(form.risks),
                  },
                }
              : {}),
          }
        : fields.parse({
            platformContextId: form.platformContextId.trim(),
            targetParticipantId: form.targetParticipantId.trim(),
            targetPrivacyDomainId: form.targetPrivacyDomainId.trim(),
            resourceIds: lines(form.resources),
            ...(lines(form.facts).length
              ? { factPublicationTargetResourceIds: lines(form.facts) }
              : {}),
            capabilityIds: lines(form.capabilities),
            riskClasses: lines(form.risks),
            validUntil: new Date(form.validUntil).toISOString(),
          });
      if (selection.targetParticipantId !== participantId || form.reason.trim().length < 10)
        throw Error('Invalid selection');
      const requestKey = crypto.randomUUID();
      const response = await fetch(endpoint, {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'PREVIEW',
          kind: 'runtime-ceiling',
          fields: selection,
          reason: form.reason.trim(),
          requestKey,
        }),
      });
      if (!response.ok) throw Error('Preview unavailable');
      const result = ceilingPreview.parse(await response.json()),
        candidate = result.preview.candidate;
      for (const [key, expected] of Object.entries(selection)) {
        if (key === 'grant') {
          if (
            !candidate.addition ||
            !('kind' in candidate.addition) ||
            JSON.stringify({
              capabilityIds: candidate.addition.capabilityIds,
              riskClasses: candidate.addition.riskClasses,
            }) !== JSON.stringify(expected)
          )
            throw Error('Scoped grant changed');
          continue;
        }
        if (
          JSON.stringify(
            key === 'allocations'
              ? candidate.addition?.allocations
              : candidate[key as keyof typeof candidate],
          ) !== JSON.stringify(expected)
        )
          throw Error('Selection changed');
      }
      if (
        Boolean(addition && scopedGrant) !==
        Boolean(candidate.addition && 'kind' in candidate.addition)
      )
        throw Error('Ceiling addition mode changed');
      if (
        candidate.reason !== form.reason.trim() ||
        (await digestJson(candidate)) !== result.preview.candidateDigest ||
        !lease.isHeld() ||
        readCeilingOriginal()
      )
        throw Error('Candidate changed');
      const current = await fetch(endpoint, { cache: 'no-store' });
      const owner = z
        .object({ actor: simulationActor })
        .parse(current.ok ? await current.json() : undefined);
      if (!sameSimulationActor(owner.actor, actor)) throw Error('Context changed');
      const original: CeilingOriginal = {
        actor,
        phase: 'PREPARED',
        requestKey,
        reviewToken: result.reviewToken,
        candidate,
        candidateDigest: result.preview.candidateDigest,
      };
      saveCeilingOriginal(original, actor);
      setSaved(original);
      setMessage('Review saved. Independent approval and execution are being completed.');
    } catch {
      setMessage('The review could not be confirmed. No approval request was sent.');
    } finally {
      setBusy(false);
    }
  }
  async function requestApproval() {
    const actor = query.data;
    if (!actor || !saved || busy || !lease.isHeld() || saved.phase !== 'PREPARED') return;
    if (
      otherPlatformBootstrapOriginalPresent(ceilingOriginalKey) ||
      platformEnvelopeWorkPresent()
    ) {
      setMessage('Another Platform request remains saved. Reconcile it before continuing.');
      return;
    }
    setBusy(true);
    try {
      const checker = z.uuidv7().parse(checkerId.trim());
      const latestCheckers = await checkers.refetch();
      if (!latestCheckers.data?.some((value) => value.principalId === checker))
        throw Error('Checker unavailable');
      if (
        checker === actor.principalId ||
        !sameSimulationActor(saved.actor, actor) ||
        saved.candidate.targetParticipantId !== participantId ||
        JSON.stringify(readCeilingOriginal()) !== JSON.stringify(saved) ||
        (await digestJson(saved.candidate)) !== saved.candidateDigest
      )
        throw Error('Original changed');
      const current = await fetch(endpoint, { cache: 'no-store' });
      const owner = z
        .object({ actor: simulationActor })
        .parse(current.ok ? await current.json() : undefined);
      if (!sameSimulationActor(owner.actor, actor) || !lease.isHeld())
        throw Error('Context changed');
      let original: CeilingOriginal = { ...saved, phase: 'REQUESTING', checkerId: checker };
      saveCeilingOriginal(original, actor);
      setSaved(original);
      const response = await fetch(endpoint, {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'REQUEST_APPROVAL',
          reviewToken: original.reviewToken,
          checkerId: checker,
        }),
      });
      if (!response.ok) throw Error('Original response unavailable');
      const value = z.object({ approvalId: z.uuidv7() }).parse(await response.json());
      original = { ...original, approvalId: value.approvalId };
      saveCeilingOriginal(original, actor);
      setSaved(original);
      await confirmApproval(original);
    } catch {
      setMessage(
        'The original request may be running. Check its owner state before another request.',
      );
    } finally {
      setBusy(false);
    }
  }
  async function confirmApproval(original: CeilingOriginal) {
    const actor = query.data;
    const approvalId = original.approvalId;
    if (!actor || !approvalId || !sameSimulationActor(original.actor, actor))
      throw Error('Original approval unavailable');
    const response = await fetch(`${endpoint}?${new URLSearchParams({ approvalId })}`, {
      cache: 'no-store',
    });
    const snapshot = await validateCeilingSnapshot(
      response.ok ? await response.json() : undefined,
      actor,
      approvalId,
    );
    if (
      snapshot.candidate.candidateDigest !== original.candidateDigest ||
      snapshot.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      snapshot.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}` ||
      !lease.isHeld() ||
      JSON.stringify(readCeilingOriginal()) !== JSON.stringify(original)
    )
      throw Error('Original approval mismatch');
    const confirmed: CeilingOriginal = { ...original, phase: 'APPROVAL' };
    saveCeilingOriginal(confirmed, actor);
    setSaved(confirmed);
    setMessage('The approval request is recorded. The assigned checker must review it.');
  }

  async function reconcileApproval() {
    if (busy || !saved || saved.phase !== 'REQUESTING' || !saved.approvalId || !lease.isHeld())
      return;
    setBusy(true);
    try {
      await confirmApproval(saved);
    } catch {
      setMessage('The saved approval could not be confirmed by its owner.');
    } finally {
      setBusy(false);
    }
  }

  async function executeCeiling() {
    const actor = query.data;
    if (
      !actor ||
      !saved ||
      saved.phase !== 'APPROVAL' ||
      !saved.approvalId ||
      busy ||
      !lease.isHeld()
    )
      return;
    if (
      otherPlatformBootstrapOriginalPresent(ceilingOriginalKey) ||
      platformEnvelopeWorkPresent()
    ) {
      setMessage('Another Platform request remains saved. Reconcile it before continuing.');
      return;
    }
    setBusy(true);
    let dispatched = false;
    try {
      if (
        !sameSimulationActor(saved.actor, actor) ||
        saved.candidate.targetParticipantId !== participantId ||
        JSON.stringify(readCeilingOriginal()) !== JSON.stringify(saved)
      )
        throw Error('Original changed');
      const id = saved.approvalId;
      const read = async () => {
        const response = await fetch(`${endpoint}?${new URLSearchParams({ approvalId: id })}`, {
          cache: 'no-store',
        });
        return validateCeilingSnapshot(response.ok ? await response.json() : undefined, actor, id);
      };
      const before = await read(),
        step = before.stepUp;
      if (
        before.approval.state !== 'APPROVED' ||
        before.candidate.state !== 'APPROVED' ||
        before.candidate.approvalUsable === false ||
        before.candidate.makerSessionMatches === false ||
        before.candidate.candidateDigest !== saved.candidateDigest ||
        before.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        before.approval.checkerSubjectRef !== `urn:openpc:resource:${saved.checkerId}` ||
        Date.parse(before.candidate.expiresAt) <= Date.now() ||
        !before.reviewToken ||
        !before.candidate.attemptId ||
        !before.candidate.businessIdempotencyKey ||
        !step ||
        step.actionIntentId !== saved.candidate.actionIntentId ||
        step.actionIntentDigest !== saved.candidate.actionIntentDigest ||
        step.resourceId !== saved.candidate.resourceId ||
        step.resourceDigest !== saved.candidateDigest
      )
        throw Error('Approval unavailable');
      const verifyCurrent = async () => {
        const expected = actorKey(session.data);
        if (
          expected[0] !== actor.sessionId ||
          expected[1] !== 'PLATFORM' ||
          expected[2] !== actor.principalId ||
          expected[3] !== actor.participantId ||
          (expected[4] && expected[4] !== actor.privacyDomainId) ||
          expected[5] !== actor.contextEpoch
        )
          throw Error('Platform context changed');
        await verifyPlatformSession(expected, AbortSignal.timeout(15000));
      };
      await verifyCurrent();
      await performGovernedMakerStepUp({
        actor,
        originalRef: id,
        candidateDigest: saved.candidateDigest,
        step,
        isCurrent: () =>
          lease.isHeld() && JSON.stringify(readCeilingOriginal()) === JSON.stringify(saved),
        verifyCurrent,
      });
      const latest = await read();
      if (
        !lease.isHeld() ||
        JSON.stringify(readCeilingOriginal()) !== JSON.stringify(saved) ||
        latest.approval.state !== 'APPROVED' ||
        latest.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        latest.approval.checkerSubjectRef !== `urn:openpc:resource:${saved.checkerId}` ||
        latest.candidate.state !== 'APPROVED' ||
        latest.candidate.candidateDigest !== saved.candidateDigest ||
        latest.candidate.approvalUsable === false ||
        latest.candidate.makerSessionMatches === false ||
        Date.parse(latest.candidate.expiresAt) <= Date.now() ||
        !latest.reviewToken ||
        !latest.candidate.attemptId ||
        !latest.candidate.businessIdempotencyKey ||
        JSON.stringify(latest.stepUp) !== JSON.stringify(step) ||
        latest.candidate.attemptId !== before.candidate.attemptId ||
        latest.candidate.businessIdempotencyKey !== before.candidate.businessIdempotencyKey
      )
        throw Error('Approval changed');
      const original: CeilingOriginal = {
        ...saved,
        phase: 'EXECUTING',
        executionReviewToken: latest.reviewToken,
        executionAttemptId: latest.candidate.attemptId,
        executionBusinessKey: latest.candidate.businessIdempotencyKey,
      };
      saveCeilingOriginal(original, actor);
      setSaved(original);
      dispatched = true;
      const response = await fetch(endpoint, {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'EXECUTE',
          approvalId: id,
          reviewToken: latest.reviewToken,
        }),
      });
      if (!response.ok) throw Error('Original operation unconfirmed');
      const confirmed = await read();
      const operationId = assertCommittedCeiling(confirmed, original);
      if (JSON.stringify(readCeilingOriginal()) !== JSON.stringify(original))
        throw Error('Owner result unconfirmed');
      const complete: CeilingOriginal = {
        ...original,
        phase: 'COMPLETE',
        operationId,
      };
      saveCeilingOriginal(complete, actor);
      setSaved(complete);
      setMessage(
        'The owner confirmed the ceiling operation. Assignments and runtime adoption remain separate.',
      );
    } catch {
      setMessage(
        !dispatched && governedMakerVerificationPresent()
          ? 'No ceiling admission was sent. The authenticator verification is unconfirmed.'
          : 'The original operation could not be confirmed. Check its owner state before retrying.',
      );
    } finally {
      setBusy(false);
    }
  }
  async function checkOriginal() {
    const actor = query.data;
    if (
      !actor ||
      !saved ||
      saved.phase !== 'EXECUTING' ||
      !saved.approvalId ||
      busy ||
      !lease.isHeld() ||
      saved.candidate.targetParticipantId !== participantId ||
      saved.actor.principalId !== actor.principalId ||
      saved.actor.participantId !== actor.participantId ||
      saved.actor.privacyDomainId !== actor.privacyDomainId
    )
      return;
    setBusy(true);
    try {
      const original = localStorage.getItem(ceilingOriginalKey);
      if (!original || JSON.stringify(readCeilingOriginal()) !== JSON.stringify(saved))
        throw Error('Original changed');
      const response = await fetch(
        `${endpoint}?${new URLSearchParams({ approvalId: saved.approvalId, view: 'reconciliation' })}`,
        { cache: 'no-store', signal: AbortSignal.timeout(20000) },
      );
      const current = await validateCeilingSnapshot(
        response.ok ? await response.json() : undefined,
        actor,
        saved.approvalId,
      );
      if (
        current.candidate.candidateDigest !== saved.candidateDigest ||
        current.candidate.attemptId !== saved.executionAttemptId ||
        current.candidate.businessIdempotencyKey !== saved.executionBusinessKey ||
        current.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        current.approval.checkerSubjectRef !== `urn:openpc:resource:${saved.checkerId}`
      )
        throw Error('Owner result differs');

      const expired =
        current.candidate.state === 'EXPIRED' &&
        current.candidate.runtimeCeilingExpiredWithoutCommit === true &&
        current.candidate.operationRef === null;
      if (!expired) assertCommittedCeiling(current, saved);
      await verifyPlatformSession(actorKey(session.data), AbortSignal.timeout(15000));
      if (!lease.isHeld() || localStorage.getItem(ceilingOriginalKey) !== original)
        throw Error('Original changed');

      const key = `${ceilingHistoryKey}:${saved.requestKey}`;
      const record = JSON.stringify({
        original,
        outcome: expired ? 'EXPIRED_WITHOUT_COMMIT' : 'COMMITTED',
        operationRef: current.candidate.operationRef,
      });
      const prior = localStorage.getItem(key);
      if (prior !== null && prior !== record) throw Error('History differs');
      localStorage.setItem(key, record);
      if (
        localStorage.getItem(key) !== record ||
        localStorage.getItem(ceilingOriginalKey) !== original
      )
        throw Error('History could not be retained');
      localStorage.removeItem(ceilingOriginalKey);
      notifyPlatformCustodyChange();
      setSaved(null);
      setMessage(
        expired
          ? 'The request expired without admitting a ceiling. The original was retained.'
          : 'The owner confirmed the ceiling operation. The original was retained.',
      );
    } catch {
      setMessage('The original operation is still unconfirmed and remains saved.');
    } finally {
      setBusy(false);
    }
  }
  function retainCompleted() {
    const actor = query.data;
    if (
      !actor ||
      !saved ||
      saved.phase !== 'COMPLETE' ||
      !sameSimulationActor(saved.actor, actor) ||
      !lease.isHeld()
    )
      return;
    try {
      const current = readCeilingOriginal();
      if (JSON.stringify(current) !== JSON.stringify(saved)) throw Error('Original changed');
      const raw = localStorage.getItem(ceilingHistoryKey);
      const history = raw !== null ? z.array(ceilingOriginal).max(1000).parse(JSON.parse(raw)) : [];
      if (!history.some((value) => JSON.stringify(value) === JSON.stringify(saved))) {
        if (history.length >= 1000) throw Error('History limit reached');
        history.push(saved);
      }
      localStorage.setItem(ceilingHistoryKey, JSON.stringify(history));
      const retained = z
        .array(ceilingOriginal)
        .parse(JSON.parse(localStorage.getItem(ceilingHistoryKey) ?? 'null'));
      if (
        !retained.some((value) => JSON.stringify(value) === JSON.stringify(saved)) ||
        JSON.stringify(readCeilingOriginal()) !== JSON.stringify(saved)
      )
        throw Error('History not retained');
      localStorage.removeItem(ceilingOriginalKey);
      setSaved(null);
      setMessage('The completed ceiling was retained. You can prepare another request.');
    } catch {
      setMessage('The completed original could not be retained. It remains saved.');
    }
  }
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
      </Box>
    );
  const set =
    (key: keyof typeof empty) =>
    (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
      setForm({ ...form, [key]: event.target.value });
  function toggle(key: 'capabilities' | 'risks', value: string, checked: boolean) {
    const next = new Set(lines(form[key]));
    if (checked) next.add(value);
    else next.delete(value);
    setForm({ ...form, [key]: [...next].sort().join(',') });
  }
  return (
    <Box className="max-w-[1100px]">
      <h1>Participant runtime ceiling</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Set an upper bound on runtime authority. Independent approval and separate assignments
        remain necessary.
      </Text>
      <DetailTabs
        label="Runtime ceiling views"
        items={[
          {
            href: `/platform/participants/${participantId}/ceiling`,
            label: 'Prepare',
            selected: !reviewOnly,
          },
          {
            href: `/platform/participants/${participantId}/ceiling?view=approval`,
            label: 'Approval',
            selected: reviewOnly,
          },
        ]}
      />
      {query.isError && (
        <Text role="alert">
          Platform authority is unavailable. Verify the current session and try again.
        </Text>
      )}
      {!reviewOnly && (
        <>
          {saved ? (
            <dl className="mt-6">
              <DetailRow label="Candidate" help="Digest of the exact owner-prepared ceiling.">
                <CopyValue value={saved.candidateDigest} label="candidate digest" />
              </DetailRow>
              <DetailRow label="Status" help="Saved original request stage.">
                {saved.phase}
              </DetailRow>
              {saved.approvalId && (
                <DetailRow label="Approval" help="The assigned checker uses this approval ID.">
                  <CopyValue value={saved.approvalId} label="approval ID" />
                </DetailRow>
              )}
              <DetailRow label="Target" help="Participant receiving this authority bound.">
                <CopyValue value={saved.candidate.targetParticipantId} label="participant ID" />
              </DetailRow>
              <DetailRow label="Privacy domain" help="The target privacy domain.">
                <CopyValue
                  value={saved.candidate.targetPrivacyDomainId}
                  label="privacy domain ID"
                />
              </DetailRow>
              {saved.candidate.addition && (
                <DetailRow
                  label="Added contract bindings"
                  help="Bindings added to the active scope."
                >
                  {saved.candidate.addition.allocations.map(({ binding }) => binding).join(', ')}
                </DetailRow>
              )}
              {saved.candidate.addition && 'kind' in saved.candidate.addition && (
                <>
                  <DetailRow
                    label="Added capabilities"
                    help="Capabilities limited to the named bindings."
                  >
                    {saved.candidate.addition.capabilityIds.join(', ')}
                  </DetailRow>
                  <DetailRow
                    label="Added risk classes"
                    help="Risk classes limited to the named bindings."
                  >
                    {saved.candidate.addition.riskClasses.join(', ')}
                  </DetailRow>
                </>
              )}
              <DetailRow label="Runtime resources" help="Resources bounded by this ceiling.">
                {saved.candidate.resourceIds.join(', ')}
              </DetailRow>
              <DetailRow label="Fact publication targets" help="Allowed Fact publication targets.">
                {saved.candidate.factPublicationTargetResourceIds?.join(', ') || 'None'}
              </DetailRow>
              <DetailRow label="Capabilities" help="Bounded runtime capabilities.">
                {saved.candidate.capabilityIds.join(', ')}
              </DetailRow>
              <DetailRow label="Risk classes" help="Bounded risk classes.">
                {saved.candidate.riskClasses.join(', ')}
              </DetailRow>
              <DetailRow label="Valid until" help="The ceiling deadline.">
                {saved.candidate.validUntil}
              </DetailRow>
              <DetailRow label="Reason" help="The reason submitted for approval.">
                {saved.candidate.reason}
              </DetailRow>
            </dl>
          ) : (
            saved === null && (
              <Box className="mt-6">
                {addition ? (
                  <>
                    {!scopedGrant && <FloatingTextarea
                      label="Fact targets only (include existing references)"
                      value={form.facts} onChange={set('facts')} />}
                    <Checkbox.Root
                      disabled={lines(form.facts).length > 0}
                      checked={scopedGrant}
                      onCheckedChange={(details) => setScopedGrant(details.checked === true)}
                    >
                      <Checkbox.HiddenInput />
                      <Checkbox.Control />
                      <Checkbox.Label>Add scoped capabilities and risks</Checkbox.Label>
                    </Checkbox.Root>
                    {scopedGrant && (
                      <FloatingTextarea
                        label="Additional allocation IDs"
                        value={form.additionalAllocations}
                        onChange={set('additionalAllocations')}
                      />
                    )}
                    <dl>
                      <DetailRow label="Allocation" help="Active catalogue allocation to add.">
                        <CopyValue value={addition.allocation.id} label="allocation ID" />
                      </DetailRow>
                      <DetailRow
                        label="Contract binding"
                        help="Runtime binding for the allocated contract."
                      >
                        <CopyValue value={addition.allocation.binding} label="contract binding" />
                      </DetailRow>
                    </dl>
                  </>
                ) : (
                  <>
                    <div className="grid gap-x-4 md:grid-cols-2">
                      <FloatingInput
                        label="Platform context ID"
                        required
                        value={form.platformContextId}
                        onChange={set('platformContextId')}
                      />
                      <FloatingInput
                        label="Target Participant ID"
                        required
                        value={form.targetParticipantId}
                        onChange={set('targetParticipantId')}
                      />
                      <FloatingInput
                        label="Target privacy domain ID"
                        required
                        value={form.targetPrivacyDomainId}
                        onChange={set('targetPrivacyDomainId')}
                      />
                      <FloatingInput
                        label="Valid until"
                        type="datetime-local"
                        required
                        value={form.validUntil}
                        onChange={set('validUntil')}
                      />
                    </div>
                    <FloatingTextarea
                      label="Runtime resource references"
                      required
                      value={form.resources}
                      onChange={set('resources')}
                    />
                    <FloatingTextarea
                      label="Fact publication target references"
                      value={form.facts}
                      onChange={set('facts')}
                    />
                  </>
                )}
                {(!addition || scopedGrant) && (
                  <div className="my-4 grid gap-6 md:grid-cols-2">
                    <fieldset>
                      <legend className="mb-3 text-sm font-medium">
                        Runtime capabilities {scopedGrant ? '(leave empty for LOW visibility only)' : '*'}
                      </legend>
                      <div className="grid gap-3">
                        {runtimeInvocationCapabilities.map((value) => (
                          <Checkbox.Root
                            key={value}
                            checked={lines(form.capabilities).includes(value)}
                            onCheckedChange={(details) =>
                              toggle('capabilities', value, details.checked === true)
                            }
                          >
                            <Checkbox.HiddenInput />
                            <Checkbox.Control />
                            <Checkbox.Label>{value.replaceAll('_', ' ')}</Checkbox.Label>
                          </Checkbox.Root>
                        ))}
                      </div>
                    </fieldset>
                    <fieldset>
                      <legend className="mb-3 text-sm font-medium">
                        Risk classes <span className="text-[var(--ui-error)]">*</span>
                      </legend>
                      <div className="grid gap-3">
                        {['LOW', 'STANDARD', 'HIGH', 'BREAK_GLASS'].map((value) => (
                          <Checkbox.Root
                            key={value}
                            checked={lines(form.risks).includes(value)}
                            onCheckedChange={(details) =>
                              toggle('risks', value, details.checked === true)
                            }
                          >
                            <Checkbox.HiddenInput />
                            <Checkbox.Control />
                            <Checkbox.Label>{value.replaceAll('_', ' ')}</Checkbox.Label>
                          </Checkbox.Root>
                        ))}
                      </div>
                    </fieldset>
                  </div>
                )}
                <FloatingTextarea
                  label="Reason"
                  required
                  value={form.reason}
                  onChange={set('reason')}
                />
                <Flex className="justify-end">
                  <Button
                    disabled={busy || custodyBlocked || lease.state !== 'held'}
                    onClick={() => void prepare()}
                  >
                    {addition
                      ? scopedGrant
                        ? 'Review scoped grant'
                        : 'Review contract addition'
                      : 'Review ceiling'}
                  </Button>
                </Flex>
              </Box>
            )
          )}
          {saved && (
            <Text role="status" className="mt-4">
              {saved.phase === 'REQUESTING'
                ? 'The original request needs owner confirmation before any retry.'
                : 'The saved original is retained.'}
            </Text>
          )}
          {saved?.phase === 'EXECUTING' &&
            query.data &&
            saved.actor.principalId === query.data.principalId &&
            saved.actor.participantId === query.data.participantId &&
            saved.actor.privacyDomainId === query.data.privacyDomainId &&
            saved.candidate.targetParticipantId === participantId && (
              <Button
                variant="outline"
                disabled={busy || lease.state !== 'held'}
                onClick={() => void checkOriginal()}
              >
                Check original
              </Button>
            )}
          {saved?.phase === 'REQUESTING' && saved.approvalId && (
            <Button
              disabled={busy || lease.state !== 'held'}
              onClick={() => void reconcileApproval()}
            >
              Check saved approval
            </Button>
          )}
          {saved?.phase === 'PREPARED' &&
            query.data &&
            sameSimulationActor(saved.actor, query.data) &&
            saved.candidate.targetParticipantId === participantId && (
              <Box className="mt-4">
                <div className="max-w-[650px]">
                  <FloatingChakraSelect
                    label="Independent checker"
                    required
                    placeholder="Select an independent checker"
                    value={checkerId}
                    onChange={setCheckerId}
                    options={(checkers.data ?? []).map((value) => ({
                      label: value.displayName,
                      value: value.principalId,
                    }))}
                  />
                  {checkers.isError && (
                    <Text role="status">
                      Checker options are unavailable.{' '}
                      <Link
                        href={`/platform/participants/${participantId}/authority`}
                        className="text-[var(--ui-link)] underline"
                      >
                        Verify Platform authority
                      </Link>{' '}
                      and return to this review.
                    </Text>
                  )}
                </div>
                <Flex className="justify-end">
                  <Button
                    disabled={busy || custodyBlocked || lease.state !== 'held'}
                    onClick={() => void requestApproval()}
                  >
                    Request approval
                  </Button>
                </Flex>
              </Box>
            )}
          {saved?.phase === 'APPROVAL' &&
            query.data &&
            sameSimulationActor(saved.actor, query.data) &&
            saved.candidate.targetParticipantId === participantId && (
              <Flex className="mt-4 flex-wrap items-center justify-end gap-3">
                <Text role="status" className="text-sm text-[var(--ui-muted)]">
                  {approvalStatus.isLoading
                    ? 'Checking approval…'
                    : approvalStatus.isError
                      ? 'Approval status unavailable.'
                      : `Approval: ${approvalStatus.data?.approval.state ?? 'unavailable'}`}
                </Text>
                <Button
                  className="secondary"
                  disabled={busy || approvalStatus.isFetching}
                  onClick={() => void approvalStatus.refetch()}
                >
                  Refresh approval
                </Button>
                <Button
                  disabled={
                    busy ||
                    verificationBlocked ||
                    custodyBlocked ||
                    lease.state !== 'held' ||
                    approvalStatus.data?.approval.state !== 'APPROVED' ||
                    approvalStatus.data?.candidate.state !== 'APPROVED'
                  }
                  onClick={() => void executeCeiling()}
                >
                  Verify and admit ceiling
                </Button>
              </Flex>
            )}
          {!reviewOnly && saved?.phase === 'COMPLETE' && (
            <Flex className="mt-4 justify-end">
              <Button disabled={busy || lease.state !== 'held'} onClick={retainCompleted}>
                Retain and prepare another
              </Button>
            </Flex>
          )}
        </>
      )}
      {reviewOnly && query.data && (
        <RuntimeCeilingDecision
          actor={query.data}
          participantId={participantId}
          isHeld={lease.isHeld}
        />
      )}
      {!reviewOnly && custodyBlocked && !verificationBlocked && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another Platform request remains saved. Reconcile it before continuing.
        </Text>
      )}
      {(!reviewOnly || !query.data) && (
        <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      )}
      {message && (
        <Text role="status" className="mt-4">
          {message}
        </Text>
      )}
    </Box>
  );
}
