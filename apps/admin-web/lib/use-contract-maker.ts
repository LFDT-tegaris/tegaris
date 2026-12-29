'use client';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { governedMakerVerificationPresent, performGovernedMakerStepUp } from './governed-step-up';
import {
  abiView,
  logicalContractView,
  bindingView,
  methodView,
} from './workbench-shared/lib/contract-catalogue';
import { transactionFields } from './workbench-shared/lib/transaction-workflow';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { useContractRegistrationLease } from './use-workflow-lease';
import {
  contractOriginal,
  contractCustodyKey,
  contractHistoryKey,
  legacyContractPresent,
  readContractOriginal,
  type ContractOriginal,
} from './contract-custody';
import {
  contractRegistrationActionDigest,
  contractRegistrationOperation,
  readContractSnapshot,
  validateContractRegistrationPreview,
} from './contract-transaction';
import { digestJson } from './deployment-transaction';
import { abiCandidate, compactAbiCandidate, sameAbiTimestamp } from './contract-abi-candidate';
import { contractDraft, contractDraftKey } from './contract-draft';
import { retainAbiOriginal } from './contract-abi-history';

type Kind = 'contract-asset' | 'contract-binding' | 'contract-abi' | 'contract-method';
const previewSchema = z.object({
  reviewToken: z
    .string()
    .min(80)
    .max(6 * 1024 * 1024),
  preview: z.object({
    kind: z.enum(['contract-asset', 'contract-binding', 'contract-abi', 'contract-method']),
    candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    candidate: z.record(z.string(), z.unknown()),
    redactedFields: z.array(z.unknown()),
    authority: z.literal('NONE'),
  }),
});
const approvalResponse = z.object({ approvalId: z.uuidv7() });

/** Retains the exact original before each owner write and never retries an uncertain write. */
export function useContractMaker(actor: SimulationActor, kind: Kind) {
  const lease = useContractRegistrationLease(),
    active = useRef(false),
    running = useRef(false);
  const [saved, setSaved] = useState<ContractOriginal | null | undefined>(undefined);
  const [loaded, setLoaded] = useState(false),
    [legacy, setLegacy] = useState(false);
  const [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    active.current = true;
    try {
      const original = readContractOriginal(),
        parsed = contractOriginal.safeParse(original);
      setSaved(original === null ? null : parsed.success ? parsed.data : undefined);
      setLegacy(legacyContractPresent());
    } catch {
      setSaved(undefined);
      setLegacy(true);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  const own = !!saved && sameSimulationActor(saved.actor, actor) && saved.kind === kind;
  const sameScope =
    !!saved &&
    saved.kind === kind &&
    saved.actor.principalId === actor.principalId &&
    saved.actor.participantId === actor.participantId &&
    saved.actor.privacyDomainId === actor.privacyDomainId;
  const canContinue = !!saved && sameScope && !own && saved.phase === 'APPROVAL';
  const canCheckResume =
    !!saved &&
    sameScope &&
    saved.phase === 'RESUMING' &&
    sameSimulationActor(saved.resume?.actor ?? saved.actor, actor);
  const canCheckOriginal = !!saved && (saved.phase === 'RESUMING' ? canCheckResume : own);
  const canViewOriginal =
    !!saved && (saved.phase === 'RESUMING' ? canCheckResume : own || canContinue);
  function matches(original: ContractOriginal) {
    try {
      return (
        JSON.stringify(readContractOriginal()) === JSON.stringify(contractOriginal.parse(original))
      );
    } catch {
      return false;
    }
  }
  function save(original: ContractOriginal) {
    if (!contractOriginal.safeParse(original).success) throw Error('Original invalid');
    localStorage.setItem(contractCustodyKey, JSON.stringify(original));
    if (!matches(original)) throw Error('Original not retained');
    if (active.current) setSaved(original);
  }
  async function post(body: unknown) {
    const response = await fetch('/api/v1/ui/transaction-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw Error('Owner response unconfirmed');
    return response.json();
  }
  async function snapshot(id: string, original: ContractOriginal) {
    const value = await readContractSnapshot(actor, id, new AbortController().signal);
    if (
      value.kind !== original.kind ||
      value.candidate.candidateDigest !== original.candidateDigest ||
      value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      value.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}` ||
      (original.kind === 'contract-abi'
        ? (await digestJson(original.candidate)) !==
          (await digestJson(compactAbiCandidate(value.candidate.candidate)))
        : (await digestJson(original.candidate)) !== value.candidate.candidateDigest)
    )
      throw Error('Original changed');
    if (value.result) {
      const parsed =
        value.kind === 'contract-asset'
          ? logicalContractView.safeParse(value.result)
          : value.kind === 'contract-abi'
            ? abiView.safeParse(value.result)
            : value.kind === 'contract-method'
              ? methodView.safeParse(value.result)
              : bindingView.safeParse(value.result);
      if (!parsed.success) throw Error('Result unavailable');
      const result = parsed.data;
      const resultId =
        'logicalContractId' in result && value.kind === 'contract-asset'
          ? result.logicalContractId
          : 'abiArtifactId' in result && value.kind === 'contract-abi'
            ? result.abiArtifactId
            : 'contractMethodPolicyId' in result && value.kind === 'contract-method'
              ? result.contractMethodPolicyId
              : 'runtimeBindingId' in result
                ? result.runtimeBindingId
                : undefined;
      if (resultId !== value.candidate.resourceRef) throw Error('Result changed');
      if (
        typeof original.candidate.resourceId === 'string' &&
        resultId !== `urn:openpc:resource:${original.candidate.resourceId}`
      )
        throw Error('Planned resource changed');
      const expectedFields =
        value.kind === 'contract-asset'
          ? ['logicalName', 'displayName']
          : value.kind === 'contract-abi'
            ? ['abiDigest']
            : value.kind === 'contract-method'
              ? [
                  'runtimeBindingId',
                  'abiArtifactId',
                  'canonicalSignature',
                  'selector',
                  'effect',
                  'approvalRequirement',
                  'mfaRequirement',
                  'rpcMethodPolicyDigest',
                  'nestedCallSetDigest',
                ]
              : [
                  'logicalContractId',
                  'chainId',
                  'networkId',
                  'genesisDigest',
                  'contractAddress',
                  'codeDigest',
                  'abiArtifactId',
                  'abiDigest',
                  'abiVersion',
                ];
      const actual = result as Record<string, unknown>;
      if (expectedFields.some((field) => actual[field] !== original.candidate[field]))
        throw Error('Result differs from original');
      if (value.kind === 'contract-abi') {
        const provenance = z
          .object({
            source: z.string(),
            locator: z.string(),
            retrievedAt: z.string(),
            sourceDigest: z.string(),
          })
          .parse(original.candidate.provenance);
        if (
          !('canonicalAbi' in result) ||
          (await digestJson(result.canonicalAbi)) !== original.candidate.abiDigest ||
          result.provenance.source !== provenance.source ||
          result.provenance.locator !== provenance.locator ||
          result.provenance.sourceDigest !== provenance.sourceDigest ||
          !sameAbiTimestamp(result.provenance.retrievedAt, provenance.retrievedAt)
        )
          throw Error('ABI result differs from original');
      }
      if (value.kind === 'contract-binding') {
        const raw = value.result;
        if (
          ['proxyAddress', 'implementationAddress', 'implementationCodeDigest'].some(
            (field) => (raw[field] ?? null) !== (original.candidate[field] ?? null),
          ) ||
          (await digestJson(raw.transactionPolicy ?? null)) !==
            (await digestJson(original.candidate.transactionPolicy ?? null))
        )
          throw Error('Binding settings differ from original');
      }
      if (value.kind === 'contract-method') {
        const raw = value.result;
        for (const field of [
          'requiredRoles',
          'environments',
          'argumentRuleVersionId',
          'ptvRecipientPolicy',
          'ptvFactAdmissionProfile',
        ])
          if (
            (await digestJson(raw[field] ?? null)) !==
            (await digestJson(original.candidate[field] ?? null))
          )
            throw Error('Method settings differ from original');
      }
    }
    return value;
  }
  const query = useQuery({
    queryKey: [
      'contract-original',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      saved?.approvalId,
      saved?.candidateDigest,
    ],
    enabled: !!saved && canViewOriginal && !!saved.approvalId,
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: () => snapshot(saved!.approvalId!, saved!),
  });
  async function retain(original: ContractOriginal) {
    const normalized = contractOriginal.parse(original);
    if (original.kind === 'contract-abi') {
      await retainAbiOriginal(normalized);
      return;
    }
    const raw = localStorage.getItem(contractHistoryKey),
      history = raw !== null ? z.array(contractOriginal).parse(JSON.parse(raw)) : [];
    const previous = history.find((entry) => entry.requestKey === normalized.requestKey);
    if (previous && JSON.stringify(previous) !== JSON.stringify(normalized))
      throw Error('History mismatch');
    if (!previous)
      localStorage.setItem(contractHistoryKey, JSON.stringify([...history, normalized]));
    const verified = z
      .array(contractOriginal)
      .parse(JSON.parse(localStorage.getItem(contractHistoryKey) ?? 'null'));
    if (!verified.some((entry) => JSON.stringify(entry) === JSON.stringify(normalized)))
      throw Error('History not retained');
  }
  async function reconcileResume(original: ContractOriginal) {
    const resume = original.resume;
    if (
      !resume ||
      original.phase !== 'RESUMING' ||
      original.actor.principalId !== actor.principalId ||
      original.actor.participantId !== actor.participantId ||
      original.actor.privacyDomainId !== actor.privacyDomainId ||
      !sameSimulationActor(resume.actor ?? original.actor, actor) ||
      !lease.isHeld() ||
      !matches(original)
    )
      throw Error('Resume original changed');
    const predecessor = await snapshot(resume.predecessorApprovalId, original);
    if (
      !active.current ||
      !lease.isHeld() ||
      !matches(original) ||
      legacyContractPresent() ||
      predecessor.candidate.attemptId !== resume.predecessorAttemptId ||
      predecessor.candidate.attempt !== resume.predecessorAttempt ||
      BigInt(predecessor.approval.revision) < BigInt(resume.approvalRevision)
    )
      throw Error('Predecessor changed');
    const successorRef = predecessor.candidate.successorApprovalRef;
    if (!successorRef) {
      if (active.current)
        setMessage('The original resume is not yet confirmed. Check the same request again later.');
      return;
    }
    const successorId = successorRef.slice(-36);
    if (
      successorRef !== `urn:openpc:resource:${successorId}` ||
      !z.uuidv7().safeParse(successorId).success
    )
      throw Error('Successor reference invalid');
    const successor = await snapshot(successorId, original);
    if (
      !active.current ||
      !lease.isHeld() ||
      !matches(original) ||
      legacyContractPresent() ||
      successor.candidate.predecessorApprovalRef !==
        `urn:openpc:resource:${resume.predecessorApprovalId}` ||
      successor.candidate.resourceRef !== predecessor.candidate.resourceRef ||
      successor.candidate.expectedRevision !== predecessor.candidate.expectedRevision ||
      !successor.candidate.attemptId ||
      successor.candidate.attemptId === resume.predecessorAttemptId ||
      !successor.candidate.attempt ||
      BigInt(successor.candidate.attempt) !== BigInt(resume.predecessorAttempt) + 1n ||
      successor.candidate.makerSessionMatches !== true ||
      successor.candidate.successorApprovalRef ||
      !['APPROVAL_REQUESTED', 'APPROVED'].includes(successor.candidate.state) ||
      !['REQUESTED', 'APPROVED'].includes(successor.approval.state) ||
      !successor.reviewToken ||
      successor.reviewToken.length < 80 ||
      successor.reviewToken.length > 6 * 1024 * 1024
    )
      throw Error('Successor could not be confirmed');
    await retain(original);
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    if (!active.current || !lease.isHeld() || !matches(original))
      throw Error('Resume original changed');
    save({
      ...original,
      actor,
      phase: 'APPROVAL',
      requestKey: successor.candidate.attemptId,
      reservationId: successorId,
      approvalId: successorId,
      reviewToken: successor.reviewToken,
      resume: undefined,
    });
    if (active.current)
      setMessage('A fresh approval was read. The previous attempt remains in saved history.');
  }
  async function reconcile(original: ContractOriginal, id: string) {
    if (!lease.isHeld() || !matches(original)) throw Error('Original changed');
    if (original.phase === 'RESUMING') {
      await reconcileResume(original);
      return;
    }
    if (!sameSimulationActor(original.actor, actor)) throw Error('Original actor changed');
    const value = await snapshot(id, original);
    if (!lease.isHeld() || !matches(original)) throw Error('Original changed');
    if (value.candidate.state === 'CONSUMED') {
      if (
        !value.candidate.operationRef ||
        value.candidate.operationRef !== `urn:openpc:operation:${value.operation?.operationId}`
      )
        throw Error('Operation unconfirmed');
      save({ ...original, approvalId: id, phase: 'COMPLETE' });
      if (active.current)
        setMessage(
          'The original governed operation was admitted. Check its outcome and registered result separately.',
        );
      return;
    }
    if (original.phase === 'EXECUTING') {
      if (active.current)
        setMessage(
          'The original execution is not yet confirmed. Check the same request again later.',
        );
      return;
    }
    if (
      ['EXPIRED', 'CANCELLED'].includes(value.candidate.state) ||
      ['EXPIRED', 'CANCELLED', 'REJECTED'].includes(value.approval.state)
    ) {
      if (original.phase === 'REQUESTING') save({ ...original, approvalId: id, phase: 'APPROVAL' });
      if (active.current)
        setMessage(
          'This approval is no longer usable. Keep the original while its existing resume path is completed.',
        );
      return;
    }
    if (!['APPROVAL_REQUESTED', 'APPROVED'].includes(value.candidate.state))
      throw Error('Candidate unavailable');
    save({ ...original, approvalId: id, phase: 'APPROVAL' });
    if (active.current)
      setMessage('The original approval was read. Approval and registration are separate.');
  }
  async function prepare(fields: Record<string, unknown>, reason: string) {
    if (!loaded || saved !== null || legacy || running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      if (!reason.trim() || readContractOriginal() || legacyContractPresent())
        throw Error('Original exists');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      const requestKey = crypto.randomUUID();
      const response = previewSchema.parse(
        await post({
          command: 'PREVIEW',
          kind,
          fields,
          reason: reason.trim(),
          requestKey,
        }),
      );
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !active.current ||
        !lease.isHeld() ||
        readContractOriginal() ||
        legacyContractPresent() ||
        !(await validateContractRegistrationPreview(kind, fields, reason.trim(), response.preview))
      )
        throw Error('Preview changed');
      save({
        actor,
        kind,
        phase: 'PREPARED',
        requestKey,
        reviewToken: response.reviewToken,
        candidateDigest: response.preview.candidateDigest,
        candidate:
          kind === 'contract-abi'
            ? compactAbiCandidate(response.preview.candidate)
            : response.preview.candidate,
      });
      setMessage(
        'Review the exact request and select an independent checker. Preparation does not register a contract.',
      );
    } catch {
      if (active.current)
        setMessage('The exact preview could not be confirmed. Existing work remains unchanged.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function request(checkerId: string) {
    if (
      !saved ||
      !own ||
      saved.phase !== 'PREPARED' ||
      Boolean(saved.reservationId) ||
      !z.uuidv7().safeParse(checkerId).success ||
      checkerId === actor.principalId ||
      running.current ||
      !lease.isHeld()
    )
      return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original = saved;
    let abiDraftRaw: string | null = null;
    try {
      if (!matches(original) || legacyContractPresent()) throw Error('Original changed');
      if (original.kind === 'contract-abi') {
        abiDraftRaw = localStorage.getItem(contractDraftKey('contract-abi'));
        const draft = contractDraft.parse(abiDraftRaw === null ? null : JSON.parse(abiDraftRaw));
        if (!sameSimulationActor(draft.actor, actor)) throw Error('ABI draft changed');
        const candidate = await abiCandidate(
          transactionFields('contract-abi', draft.values),
          draft.reason.trim(),
          contractRegistrationOperation('contract-abi').actionIntentId,
          await contractRegistrationActionDigest('contract-abi'),
        );
        if (
          (await digestJson(candidate)) !== original.candidateDigest ||
          (await digestJson(compactAbiCandidate(candidate))) !==
            (await digestJson(original.candidate))
        )
          throw Error('ABI draft changed');
      }
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !active.current ||
        !lease.isHeld() ||
        !matches(original) ||
        legacyContractPresent() ||
        (original.kind === 'contract-abi' &&
          localStorage.getItem(contractDraftKey('contract-abi')) !== abiDraftRaw)
      )
        throw Error('Context changed');
      original = { ...original, checkerId, phase: 'REQUESTING' };
      save(original);
      const result = approvalResponse.parse(
        await post({
          command: 'REQUEST_APPROVAL',
          reviewToken: original.reviewToken,
          checkerId,
        }),
      );
      if (!lease.isHeld() || !matches(original)) throw Error('Original changed');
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
      } else if (active.current)
        setMessage(
          original.kind === 'contract-abi'
            ? 'The approval request could not be prepared. Check the saved ABI source and session.'
            : 'The approval request could not be prepared.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function check() {
    if (!saved || !canCheckOriginal || !saved.checkerId || running.current || !lease.isHeld())
      return;
    running.current = true;
    setBusy(true);
    try {
      if (!saved.approvalId) throw Error('Approval ID unavailable');
      await reconcile(saved, saved.approvalId);
      if (saved.approvalId) await query.refetch();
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
  async function resume() {
    if (
      !saved ||
      !(own || canContinue) ||
      saved.phase !== 'APPROVAL' ||
      !saved.approvalId ||
      running.current ||
      !lease.isHeld()
    )
      return;
    running.current = true;
    setBusy(true);
    let original = saved;
    try {
      if (!matches(original) || legacyContractPresent()) throw Error('Original changed');
      const current = await snapshot(original.approvalId!, original);
      if (
        !active.current ||
        !lease.isHeld() ||
        !matches(original) ||
        legacyContractPresent() ||
        !current.candidate.canRequestResume ||
        current.candidate.successorApprovalRef ||
        !current.candidate.attemptId ||
        !current.candidate.attempt
      )
        throw Error('Resume unavailable');
      const marker = {
        actor,
        predecessorApprovalId: original.approvalId!,
        predecessorAttemptId: current.candidate.attemptId,
        predecessorAttempt: current.candidate.attempt,
        approvalRevision: current.approval.revision,
        reason:
          current.candidate.makerSessionMatches === false
            ? 'Continue the unchanged setup request in the current sign-in session.'
            : 'Resume the unchanged request after approval expiry.',
      };
      original = { ...original, phase: 'RESUMING', resume: marker };
      save(original);
      await post({
        command: 'RESUME',
        approvalId: marker.predecessorApprovalId,
        predecessorCandidateId: marker.predecessorAttemptId,
        expectedAttempt: marker.predecessorAttempt,
        expectedRevision: marker.approvalRevision,
        reason: marker.reason,
      });
      await reconcileResume(original);
    } catch {
      if (original.phase === 'RESUMING') {
        try {
          await reconcileResume(original);
        } catch {
          if (active.current)
            setMessage('The original resume is unconfirmed. Check it before continuing.');
        }
      } else if (active.current) setMessage('A fresh approval could not be prepared.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function execute() {
    if (
      !saved ||
      !own ||
      (saved.phase !== 'APPROVAL' && saved.phase !== 'EXECUTING') ||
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
      if (!matches(original) || legacyContractPresent()) throw Error('Original changed');
      const before = await snapshot(original.approvalId!, original),
        step = before.stepUp;
      if (
        (original.phase === 'EXECUTING' &&
          (original.kind !== 'contract-method' ||
            before.operation ||
            before.candidate.operationRef ||
            before.candidate.canRequestResume ||
            before.candidate.attemptId !== original.executionAttemptId ||
            before.candidate.businessIdempotencyKey !== original.executionBusinessKey)) ||
        before.approval.state !== 'APPROVED' ||
        before.candidate.state !== 'APPROVED' ||
        before.candidate.approvalUsable === false ||
        before.candidate.makerSessionMatches !== true ||
        Date.parse(before.candidate.expiresAt) <= Date.now() ||
        !before.reviewToken ||
        !before.candidate.attemptId ||
        !before.candidate.businessIdempotencyKey ||
        !step ||
        step.actionIntentId !== before.candidate.actionIntentId ||
        step.actionIntentDigest !== (await contractRegistrationActionDigest(kind)) ||
        step.resourceId !== before.candidate.resourceRef.slice(-36) ||
        step.resourceDigest !== original.candidateDigest ||
        !lease.isHeld() ||
        !matches(original)
      )
        throw Error('Execution unavailable');
      await performGovernedMakerStepUp({
        actor,
        originalRef: original.approvalId!,
        candidateDigest: original.candidateDigest,
        step,
        isCurrent: () => active.current && lease.isHeld() && matches(original),
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000)),
      });
      const after = await snapshot(original.approvalId!, original);
      if (
        !active.current ||
        !lease.isHeld() ||
        !matches(original) ||
        legacyContractPresent() ||
        after.approval.state !== 'APPROVED' ||
        after.approval.revision !== before.approval.revision ||
        after.candidate.state !== 'APPROVED' ||
        after.candidate.approvalUsable === false ||
        after.candidate.makerSessionMatches !== true ||
        Date.parse(after.candidate.expiresAt) <= Date.now() ||
        !after.reviewToken ||
        after.candidate.attemptId !== before.candidate.attemptId ||
        after.candidate.businessIdempotencyKey !== before.candidate.businessIdempotencyKey ||
        JSON.stringify(after.stepUp) !== JSON.stringify(step)
      )
        throw Error('Execution changed');
      const executionOriginal: ContractOriginal = {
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
      if (
        saved.phase === 'APPROVAL' &&
        original.phase === 'EXECUTING' &&
        !dispatched &&
        lease.isHeld() &&
        matches(original)
      ) {
        try {
          const {
            executionReviewToken: _token,
            executionAttemptId: _attempt,
            executionBusinessKey: _key,
            ...review
          } = original;
          save({ ...review, phase: 'APPROVAL' });
          if (active.current)
            setMessage('Registration was not sent. Refresh the request before trying again.');
        } catch {
          if (active.current) setMessage('The original request could not be updated safely.');
        }
      } else if (original.phase === 'EXECUTING' && original.approvalId) {
        try {
          await reconcile(original, original.approvalId);
          await query.refetch();
        } catch {
          if (active.current)
            setMessage('The original execution is unconfirmed. Check it before another attempt.');
        }
      } else if (active.current)
        setMessage(
          governedMakerVerificationPresent()
            ? 'Registration was not sent. The authenticator verification remains unconfirmed.'
            : 'Registration was not sent. Refresh the request before trying again.',
        );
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
      running.current ||
      !['PREPARED', 'COMPLETE'].includes(saved.phase)
    )
      return false;
    running.current = true;
    setBusy(true);
    const original = saved;
    try {
      if (!matches(original) || legacyContractPresent()) throw Error('Original changed');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (!active.current || !lease.isHeld() || !matches(original)) throw Error('Context changed');
      await retain(original);
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (!active.current || !matches(original) || !lease.isHeld())
        throw Error('History not retained');
      localStorage.removeItem(contractCustodyKey);
      if (localStorage.getItem(contractCustodyKey) !== null) throw Error('Original not cleared');
      if (active.current) {
        setSaved(null);
        setMessage('The original was retained. A new request can now be prepared.');
      }
      return true;
    } catch {
      if (active.current)
        setMessage('The original could not be retained safely. It remains unchanged.');
      return false;
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  return {
    saved,
    own,
    canContinue,
    canCheckOriginal,
    canViewOriginal,
    loaded,
    legacy,
    busy,
    message,
    lease,
    query,
    prepare,
    request,
    check,
    resume,
    execute,
    archive,
  };
}
