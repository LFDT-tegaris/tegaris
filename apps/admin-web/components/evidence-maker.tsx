'use client';
import { isProtectedProofKind, protectedProofInput } from '../lib/protected-proof';
import { protectedDeliveryPresent } from '../lib/protected-delivery-custody';
import { runtimeRetirementInput } from '../lib/runtime-retirement';
import { isFactRetirement, factRetirementInput } from '../lib/fact-retirement';
import { ProtectedProofSummary } from './protected-proof-summary';
import { FactRetirementSummary } from './fact-retirement-summary';
import { FactRetirementPreparation } from './fact-retirement-preparation';
import { deletionPlans, isDeletionPlanKind, readDeletionPlan } from '../lib/evidence-deletion-plan';
import { evidenceExportOriginalPresent } from '../lib/evidence-export-custody';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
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
import { digestJson } from '../lib/deployment-transaction';
import {
  evidenceMakerKind,
  evidenceActionDigest,
  validateEvidencePreview,
  readEvidenceReview,
  type EvidenceReviewSnapshot,
} from '../lib/evidence-review';
import {
  archiveEvidenceOriginal,
  legacyEvidencePresent,
  readEvidenceOriginal,
  saveEvidenceOriginal,
  type EvidenceOriginal,
} from '../lib/evidence-custody';
import { interactionOriginalPresent } from '../lib/interaction-custody';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionKey,
  readerAdmissionDraftKey,
  readerAdmissionDecisionKey,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
import { useReaderAdmissionLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { readEvidenceExport } from '../lib/evidence-export';
import { EvidenceSelection } from './evidence-selection';
type Kind = z.infer<typeof evidenceMakerKind>;
const labels: Record<Kind, string> = {
  'protected-proof-retention': 'Retain protected Identity proof',
  'protected-proof-access': 'Request protected proof access',
  'evidence-deletion-runtime': 'Retire runtime artifact',
  'evidence-deletion-fact': 'Retire Fact payload',
  'evidence-deletion-candidate': 'Retire candidate payload',
  ...(Object.fromEntries(
    Object.entries(deletionPlans).map(([kind, plan]) => [kind, plan.label]),
  ) as Record<keyof typeof deletionPlans, string>),
  'evidence-export': 'Export selected evidence',
  'retention-policy': 'Activate retention policy',
  'retention-policy-retire': 'Retire retention policy',
  'evidence-hold': 'Create evidence hold',
  'evidence-hold-release': 'Release evidence hold',
  'evidence-participant-hold': 'Create Participant-wide hold',
  'evidence-participant-hold-release': 'Release Participant-wide hold',
};
const principalPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuidv7(),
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
function conflicting() {
  try {
    return (
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      localStorage.getItem(readerAdmissionDecisionKey) !== null ||
      providerQualificationDraftPresent() ||
      interactionOriginalPresent() ||
      protectedDeliveryPresent() ||
      evidenceExportOriginalPresent() ||
      legacyEvidencePresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent()
    );
  } catch {
    return true;
  }
}
export function EvidenceMaker({
  initialKind,
  initialExportId,
  initialDeletionId,
  initialEvidenceId,
}: {
  initialKind?: string;
  initialExportId?: string;
  initialDeletionId?: string;
  initialEvidenceId?: string;
}) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Evidence request']} status="Loading workspace…" />
    );
  if (
    session.isError ||
    !parsed.success ||
    !session.data?.authenticated ||
    session.data.contextMode !== 'PARTICIPANT'
  )
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to prepare an evidence request.</p>
      </Box>
    );
  const initial = evidenceMakerKind.safeParse(initialKind);
  return (
    <Scoped
      key={actorKey(session.data).join(':')}
      actor={parsed.data}
      initial={initial.success ? initial.data : 'evidence-hold'}
      initialExportId={initialExportId}
      initialDeletionId={initialDeletionId}
      initialEvidenceId={initialEvidenceId}
    />
  );
}
function Scoped({
  actor,
  initial,
  initialExportId,
  initialDeletionId,
  initialEvidenceId,
}: {
  actor: SimulationActor;
  initial: Kind;
  initialExportId?: string;
  initialDeletionId?: string;
  initialEvidenceId?: string;
}) {
  const client = useQueryClient();
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useReaderAdmissionLease(),
    [kind, setKind] = useState<Kind>(initial),
    [values, setValues] = useState<Record<string, string>>({
      exportId: initialExportId ?? '',
      deletionReference: initialDeletionId ?? '',
      evidenceId: initialEvidenceId ?? '',
    }),
    [reason, setReason] = useState(''),
    [checker, setChecker] = useState(''),
    [search, setSearch] = useState(''),
    [debounced, setDebounced] = useState(''),
    [approvalInput, setApprovalInput] = useState(''),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [owner, setOwner] = useState<EvidenceReviewSnapshot>(),
    [visible, setVisible] = useState(true),
    [, setRevision] = useState(0);
  const active = useRef(true),
    running = useRef(false),
    visibleRef = useRef(true),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    const hide = () => {
        visibleRef.current = false;
        setVisible(false);
        setValues({});
        setReason('');
        setChecker('');
        setSearch('');
        setOwner(undefined);
        void client.cancelQueries({ queryKey: ['evidence-export-maker'] });
        client.removeQueries({ queryKey: ['evidence-export-maker'] });
      },
      focus = () => {
        visibleRef.current = true;
        setVisible(true);
      },
      visibility = () => {
        if (document.visibilityState !== 'visible') hide();
      };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      active.current = false;
      controller.current?.abort();
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
      void client.cancelQueries({ queryKey: ['evidence-export-maker'] });
      client.removeQueries({ queryKey: ['evidence-export-maker'] });
    };
  }, [client]);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const saved = lease.state === 'held' ? readEvidenceOriginal(actor) : { state: 'empty' as const };
  const selectedExportId = values.exportId?.trim().replace(/^urn:openpc:resource:/u, '') ?? '';
  const selectedExport = useQuery({
    queryKey: ['evidence-export-maker', ...Object.values(actor), selectedExportId],
    enabled:
      visible &&
      kind === 'evidence-export' &&
      z.uuidv7().safeParse(selectedExportId).success &&
      saved.state === 'empty',
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => readEvidenceExport(actor, selectedExportId, signal),
  });

  const checkers = useQuery({
    queryKey: ['evidence-maker-checkers', ...Object.values(actor), debounced],
    enabled: visible && saved.state === 'saved' && saved.value.phase === 'PREPARED',
    refetchOnWindowFocus: false,
    staleTime: 60000,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
          search: debounced,
          state: 'ACTIVE',
          kind: 'USER',
          limit: '10',
        }),
        response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
          cache: 'no-store',
          signal,
        });
      const page = principalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            x.effect.kind !== 'USER',
        )
      )
        throw Error('Checker scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page.items.filter((x) => x.effect.principalId !== actor.principalId);
    },
  });
  function save(value: EvidenceOriginal, raw: string | null) {
    if (!lease.isHeld()) throw Error('Coordination lost');
    const next = saveEvidenceOriginal(actor, value, raw);
    setRevision((v) => v + 1);
    return next;
  }
  async function post(value: unknown, signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/transaction-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(value),
      signal,
    });
    if (!response.ok) throw Error('Owner unavailable');
    return response.json();
  }
  async function exact(value: EvidenceOriginal, signal: AbortSignal) {
    if (!value.approvalId || !value.checkerId) throw Error('Original approval unavailable');
    const result = await readEvidenceReview(actor, value.approvalId, signal);
    if (
      result.kind !== value.kind ||
      result.candidate.candidateDigest !== value.candidateDigest ||
      result.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      result.approval.checkerSubjectRef !== `urn:openpc:resource:${value.checkerId}` ||
      (await digestJson(result.candidate.candidate)) !== (await digestJson(value.candidate)) ||
      (isFactRetirement(value.kind) &&
        (!result.factRetirement ||
          (await digestJson(result.factRetirement)) !==
            (await digestJson(value.factRetirement)))) ||
      (value.kind === 'evidence-export' &&
        (!result.evidenceSelection ||
          (await digestJson(result.evidenceSelection)) !==
            (await digestJson(value.exportSelection))))
    )
      throw Error('Original changed');
    return result;
  }
  async function checkDeletionPlan(value: EvidenceOriginal, signal: AbortSignal) {
    if (!isDeletionPlanKind(value.kind)) return;
    const plan = await readDeletionPlan(actor, value.kind, value.deletionReference!, signal);
    if (
      (await digestJson(plan.selection)) !== (await digestJson(value.candidate.selection)) ||
      plan.beforeDigest !== value.candidate.beforeDigest
    )
      throw Error('Deletion plan changed');
  }
  async function checkRuntimeRetirement(value: EvidenceOriginal, signal: AbortSignal) {
    if (value.kind !== 'evidence-deletion-runtime' || !value.runtimeRetirementInput) return;
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    const fields = value.runtimeRetirementInput;
    const preview = await validateEvidencePreview(
      actor,
      value.kind,
      fields,
      value.reason,
      await post(
        {
          command: 'PREVIEW',
          kind: value.kind,
          fields,
          reason: value.reason,
          requestKey: crypto.randomUUID(),
        },
        signal,
      ),
    );
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    if (preview.preview.candidateDigest !== value.candidateDigest)
      throw Error('Runtime retirement plan changed');
  }
  async function checkProtectedProof(value: EvidenceOriginal, signal: AbortSignal) {
    if (!isProtectedProofKind(value.kind) || !value.protectedInput) return;
    if (
      value.kind === 'protected-proof-access' &&
      'expiresAt' in value.protectedInput &&
      Date.parse(value.protectedInput.expiresAt) <= Date.now()
    )
      throw Error('Protected access expired');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    const fields = value.protectedInput;
    const preview = await validateEvidencePreview(
      actor,
      value.kind,
      fields,
      value.reason,
      await post(
        {
          command: 'PREVIEW',
          kind: value.kind,
          fields,
          reason: value.reason,
          requestKey: crypto.randomUUID(),
        },
        signal,
      ),
    );
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    if (preview.preview.candidateDigest !== value.candidateDigest)
      throw Error('Protected proof source changed');
  }
  async function checkOriginal() {
    if (saved.state !== 'saved' || running.current || !lease.isHeld() || !visibleRef.current)
      return;
    const approvalId =
      saved.value.approvalId ?? approvalInput.trim().replace(/^urn:openpc:resource:/u, '');
    if (!z.uuidv7().safeParse(approvalId).success) {
      setStatus(
        'Enter the exact approval ID obtained from the owner. Preserve the original before any new request.',
      );
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      const selected = { ...saved.value, approvalId },
        result = await exact(selected, run.signal);
      if (!lease.isHeld()) throw Error('Coordination lost');
      if (visibleRef.current) setOwner(result);
      if (
        saved.value.phase === 'EXECUTING' &&
        result.candidate.state === 'CONSUMED' &&
        result.operation?.state === 'SUCCEEDED' &&
        result.operation.truthState === 'SUCCESS'
      ) {
        archiveEvidenceOriginal(result.operation.operationId, saved.raw);
        setRevision((v) => v + 1);
        setStatus(
          'The owner confirmed the original operation. Its saved record remains in history; inspect coverage and physical outcomes separately.',
        );
        return;
      }
      if (
        saved.value.phase === 'REQUESTING' &&
        ((result.approval.state === 'REQUESTED' &&
          result.candidate.state === 'APPROVAL_REQUESTED') ||
          (result.approval.state === 'APPROVED' && result.candidate.state === 'APPROVED'))
      )
        save({ ...selected, phase: 'APPROVAL' }, saved.raw);
      setStatus(
        saved.value.phase === 'EXECUTING'
          ? 'The original operation is not yet confirmed. Keep it and check again before another action.'
          : 'The exact approval was read from its owner. Approval and execution remain separate.',
      );
    } catch {
      if (active.current)
        setStatus('The original evidence request could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  function fieldsFor(): Record<string, unknown> {
    const get = (name: string) => {
        const value = (values[name] ?? '').trim();
        if (!value) throw Error('Missing field');
        return value;
      },
      optional = (name: string) => (values[name] ?? '').trim() || null;
    if (isProtectedProofKind(kind))
      return protectedProofInput.parse(
        kind === 'protected-proof-retention'
          ? {
              evidenceId: get('evidenceId'),
              purpose: get('purpose'),
              caseReference: get('caseReference'),
              retainUntil: get('retainUntil'),
            }
          : {
              objectRef: get('objectRef'),
              purpose: get('purpose'),
              caseReference: get('caseReference'),
              expiresAt: get('expiresAt'),
            },
      );
    if (kind === 'evidence-deletion-runtime')
      return runtimeRetirementInput.parse({
        retentionPolicyId: get('retentionPolicyId'),
        previousDeletionJobId: optional('previousDeletionJobId'),
      });
    if (isFactRetirement(kind))
      return factRetirementInput.parse({
        evidenceId: get('evidenceId'),
        hostDigest: get('hostDigest'),
        retentionPolicyId: get('retentionPolicyId'),
      });
    if (isDeletionPlanKind(kind)) {
      const id = z.uuidv7().parse(get('deletionReference').replace(/^urn:openpc:resource:/u, ''));
      return { [deletionPlans[kind].field]: `urn:openpc:resource:${id}` };
    }
    if (kind === 'evidence-export') {
      const value = selectedExport.data;
      if (!value || selectedExport.isError || value.selected.state !== 'REQUESTED')
        throw Error('Export unavailable');
      return {
        targetRef: value.selected.evidenceExportId,
        expectedRevision: value.selected.revision,
        inputDigest: value.selection.requestDigest,
      };
    }
    if (kind === 'retention-policy')
      return {
        predecessorPolicyId: optional('predecessorPolicyId'),
        policy: {
          dataClass: get('dataClass'),
          policyVersion: get('policyVersion'),
          retentionPeriodMs: get('retentionPeriodMs'),
          localGraceMs: get('localGraceMs'),
          sinkQuorum: Number(get('sinkQuorum')),
          deletionMode: get('deletionMode'),
          makerCheckerRequired: get('makerCheckerRequired') === 'true',
        },
      };
    if (
      kind === 'retention-policy-retire' ||
      kind === 'evidence-hold-release' ||
      kind === 'evidence-participant-hold-release'
    )
      return { targetRef: get('targetRef'), expectedRevision: get('expectedRevision') };
    if (kind === 'evidence-participant-hold')
      return { holdKind: get('holdKind'), selector: { type: 'PARTICIPANT' } };
    const type = get('selectorType');
    const selector =
      type === 'PRIVACY_DOMAIN'
        ? { type }
        : type === 'SEQUENCE_RANGE'
          ? {
              type,
              streamId: get('streamId'),
              fromSequence: get('fromSequence'),
              throughSequence: optional('throughSequence'),
            }
          : type === 'DIGEST'
            ? { type, recordDigest: get('recordDigest') }
            : type === 'PROJECTION'
              ? { type, projectionId: get('projectionId') }
              : type === 'FACT_TYPE_KEY'
                ? {
                    type,
                    factType: get('factType'),
                    factProfileId: get('factProfileId'),
                    factKeyDigest: optional('factKeyDigest'),
                  }
                : type === 'BLOCK_RANGE'
                  ? {
                      type,
                      chainId: get('chainId'),
                      genesisDigest: get('genesisDigest'),
                      fromBlock: get('fromBlock'),
                      throughBlock: optional('throughBlock'),
                    }
                  : type === 'GENERATION'
                    ? {
                        type,
                        generation:
                          get('generationKind') === 'CANONICAL_FACT'
                            ? {
                                kind: 'CANONICAL_FACT',
                                factProfileId: get('factProfileId'),
                                canonicalGeneration: get('canonicalGeneration'),
                              }
                            : { kind: 'RUNTIME_CONFIGURATION', generationId: get('generationId') },
                      }
                    : null;
    if (!selector) throw Error('Invalid selector');
    return { holdKind: get('holdKind'), selector };
  }
  async function preview() {
    if (
      saved.state !== 'empty' ||
      running.current ||
      !lease.isHeld() ||
      conflicting() ||
      !visibleRef.current
    )
      return;
    let fields: Record<string, unknown>;
    try {
      fields = fieldsFor();
      if (!reason.trim() || reason.trim().length > 1024) throw Error('Reason required');
    } catch {
      setStatus('Review the required fields and reason.');
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (
        !lease.isHeld() ||
        !visibleRef.current ||
        readEvidenceOriginal(actor).state !== 'empty' ||
        conflicting()
      )
        throw Error('Workspace changed');
      if (kind === 'evidence-export') {
        const fresh = await selectedExport.refetch();
        if (
          fresh.isError ||
          !fresh.data ||
          fresh.data.selected.state !== 'REQUESTED' ||
          fresh.data.selected.evidenceExportId !== fields.targetRef ||
          fresh.data.selected.revision !== fields.expectedRevision ||
          fresh.data.selection.requestDigest !== fields.inputDigest ||
          (await digestJson(fresh.data.selection)) !==
            (await digestJson(selectedExport.data?.selection)) ||
          !visibleRef.current
        )
          throw Error('Export changed');
      }
      const deletionPlan = isDeletionPlanKind(kind)
        ? await readDeletionPlan(actor, kind, values.deletionReference, run.signal)
        : undefined;
      const requestKey = crypto.randomUUID(),
        result = await validateEvidencePreview(
          actor,
          kind,
          deletionPlan ?? fields,
          reason.trim(),
          await post(
            { command: 'PREVIEW', kind, fields, reason: reason.trim(), requestKey },
            run.signal,
          ),
        );
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!lease.isHeld() || !visibleRef.current || conflicting()) throw Error('Coordination lost');
      save(
        {
          actor,
          kind,
          phase: 'PREPARED',
          requestKey,
          reviewToken: result.reviewToken,
          candidateDigest: result.preview.candidateDigest,
          candidate: result.preview.candidate,
          reason: reason.trim(),
          ...(isProtectedProofKind(kind)
            ? { protectedInput: protectedProofInput.parse(fields) }
            : {}),
          ...(kind === 'evidence-deletion-runtime'
            ? { runtimeRetirementInput: runtimeRetirementInput.parse(fields) }
            : {}),
          ...(isFactRetirement(kind) && result.preview.factRetirement
            ? {
                factRetirementInput: factRetirementInput.parse(fields),
                factRetirement: result.preview.factRetirement,
              }
            : {}),
          ...(deletionPlan
            ? {
                deletionReference: values.deletionReference
                  .trim()
                  .replace(/^urn:openpc:resource:/u, ''),
              }
            : {}),
          ...(kind === 'evidence-export' && selectedExport.data
            ? { exportSelection: selectedExport.data.selection }
            : {}),
        },
        null,
      );
      setStatus('The evidence candidate is prepared. Review it and choose an independent checker.');
    } catch {
      if (active.current)
        setStatus(
          'The evidence review could not be prepared or retained. No approval request was sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function requestApproval() {
    if (
      saved.state !== 'saved' ||
      saved.value.phase !== 'PREPARED' ||
      running.current ||
      !lease.isHeld() ||
      !visibleRef.current ||
      !z.uuidv7().safeParse(checker).success ||
      checker === actor.principalId
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (saved.value.kind === 'evidence-export') {
        const selected = await readEvidenceExport(
          actor,
          String(saved.value.candidate.targetRef).slice(-36),
          run.signal,
        );
        if (
          selected.selected.state !== 'REQUESTED' ||
          selected.selected.revision !== saved.value.candidate.expectedRevision ||
          (await digestJson(selected.selection)) !== (await digestJson(saved.value.exportSelection))
        )
          throw Error('Export changed');
      }
      await checkDeletionPlan(saved.value, run.signal);
      await checkRuntimeRetirement(saved.value, run.signal);
      await checkProtectedProof(saved.value, run.signal);
      const fresh = await checkers.refetch();
      if (
        fresh.isError ||
        !fresh.data?.some((x) => x.effect.principalId === checker) ||
        !lease.isHeld() ||
        !visibleRef.current ||
        conflicting()
      )
        throw Error('Checker changed');
      const initial = { ...saved.value, checkerId: checker, phase: 'REQUESTING' as const };
      let raw = save(initial, saved.raw);
      dispatched = true;
      const result = z
        .object({ approvalId: z.uuidv7() })
        .parse(
          await post(
            { command: 'REQUEST_APPROVAL', reviewToken: initial.reviewToken, checkerId: checker },
            run.signal,
          ),
        );
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const next = { ...initial, approvalId: result.approvalId };
      raw = save(next, raw);
      const observed = await exact(next, run.signal);
      if (!lease.isHeld()) throw Error('Coordination lost');
      if (visibleRef.current) setOwner(observed);
      save({ ...next, phase: 'APPROVAL' }, raw);
      setStatus('Approval requested. The independent checker must decide before execution.');
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original approval request may have continued. Preserve it and check the exact owner request before another submission.'
            : 'The approval request was not sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function execute() {
    if (
      saved.state !== 'saved' ||
      saved.value.phase !== 'APPROVAL' ||
      !saved.value.approvalId ||
      running.current ||
      !lease.isHeld() ||
      !visibleRef.current
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      const before = await exact(saved.value, run.signal),
        action = await evidenceActionDigest(saved.value.kind),
        step = before.stepUp;
      if (
        before.approval.state !== 'APPROVED' ||
        before.candidate.state !== 'APPROVED' ||
        before.candidate.approvalUsable === false ||
        before.candidate.makerSessionMatches === false ||
        Date.parse(before.candidate.expiresAt) <= Date.now() ||
        !step ||
        step.actionIntentId !== before.approval.actionIntentId ||
        step.actionIntentDigest !== action ||
        step.resourceId !== before.candidate.resourceRef.slice(-36) ||
        step.resourceDigest !== saved.value.candidateDigest
      )
        throw Error('Execution unavailable');
      await checkDeletionPlan(saved.value, run.signal);
      await checkRuntimeRetirement(saved.value, run.signal);
      await checkProtectedProof(saved.value, run.signal);
      await performGovernedMakerStepUp({
        actor,
        originalRef: saved.value.approvalId,
        candidateDigest: saved.value.candidateDigest,
        step,
        signal: run.signal,
        isCurrent: () => {
          const original = readEvidenceOriginal(actor);
          return (
            active.current &&
            lease.isHeld() &&
            !run.signal.aborted &&
            original.state === 'saved' &&
            original.raw === saved.raw
          );
        },
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', run.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      await checkDeletionPlan(saved.value, run.signal);
      await checkRuntimeRetirement(saved.value, run.signal);
      await checkProtectedProof(saved.value, run.signal);
      const fresh = await exact(saved.value, run.signal);
      if (
        fresh.approval.state !== 'APPROVED' ||
        fresh.approval.revision !== before.approval.revision ||
        fresh.candidate.state !== 'APPROVED' ||
        fresh.candidate.approvalUsable === false ||
        fresh.candidate.makerSessionMatches === false ||
        Date.parse(fresh.candidate.expiresAt) <= Date.now() ||
        JSON.stringify(fresh.stepUp) !== JSON.stringify(step) ||
        !lease.isHeld() ||
        !visibleRef.current ||
        conflicting()
      )
        throw Error('Execution changed');
      save({ ...saved.value, phase: 'EXECUTING' }, saved.raw);
      dispatched = true;
      await post(
        {
          command: 'EXECUTE',
          reviewToken: saved.value.reviewToken,
          approvalId: saved.value.approvalId,
        },
        run.signal,
      );
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus('Execution sent. Check the original owner operation to confirm its outcome.');
      }
    } catch {
      if (active.current) {
        setRevision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The original operation may have continued. Check the same owner record before another action.'
            : 'The approval or identity verification could not be confirmed. No evidence operation was sent.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const current = saved.state === 'saved' ? saved.value : undefined,
    selector = values.selectorType ?? '',
    generation = values.generationKind ?? '';
  function input(name: string, label: string, optional = false) {
    return (
      <FloatingInput
        key={name}
        label={`${label}${optional ? ' (optional)' : ''}`}
        required={!optional}
        value={values[name] ?? ''}
        onChange={(event) => setValues((previous) => ({ ...previous, [name]: event.target.value }))}
      />
    );
  }
  function select(name: string, label: string, options: string[]) {
    return (
      <div key={name} className="my-4">
        <FloatingChakraSelect
          label={label}
          placeholder="Choose a value"
          required
          value={values[name] ?? ''}
          options={options.map((value) => ({ value, label: value.replaceAll('_', ' ') }))}
          onChange={(value) => setValues((previous) => ({ ...previous, [name]: value }))}
        />
      </div>
    );
  }
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/evidence">Evidence audit</BackLink>
      <h1>Prepare evidence request</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the exact evidence candidate, obtain independent approval and execute it separately.
      </Text>
      {!visible && (
        <Text className="mt-6 text-sm text-[var(--ui-muted)]">
          Evidence is hidden while this window is inactive.
        </Text>
      )}
      {visible && (
        <div>
          {lease.state !== 'held' ? (
            <Box className="state mt-6">
              <h2>Evidence workflow unavailable</h2>
              <p>Close another governed request tab or use a browser that supports coordination.</p>
            </Box>
          ) : saved.state === 'conflict' || (saved.state === 'empty' && conflicting()) ? (
            <Box className="state mt-6">
              <h2>Saved evidence work needs attention</h2>
              <p>
                Existing governed work belongs to another context, came from the previous workspace,
                or could not be read. It has not been changed.
              </p>
            </Box>
          ) : null}
          {lease.state === 'held' && saved.state === 'empty' && !conflicting() && (
            <div className="my-4">
              <FloatingChakraSelect
                label="Evidence action"
                placeholder="Choose an action"
                value={kind}
                options={Object.entries(labels).map(([value, label]) => ({ value, label }))}
                onChange={(value) => {
                  const parsed = evidenceMakerKind.safeParse(value);
                  if (parsed.success) {
                    setKind(parsed.data);
                    setValues({});
                  }
                }}
              />
            </div>
          )}
          {lease.state === 'held' &&
            saved.state === 'empty' &&
            !conflicting() &&
            isFactRetirement(kind) && (
              <FactRetirementPreparation
                key={kind}
                actor={actor}
                source={kind === 'evidence-deletion-fact' ? 'fact' : 'candidate'}
                onPrepare={(selection) => setValues((previous) => ({ ...previous, ...selection }))}
                onClear={() =>
                  setValues((previous) => ({
                    ...previous,
                    evidenceId: '',
                    hostDigest: '',
                    retentionPolicyId: '',
                  }))
                }
              />
            )}
          {lease.state === 'held' && saved.state === 'empty' && !conflicting() && (
            <form
              className="mt-5"
              onSubmit={(event) => {
                event.preventDefault();
                void preview();
              }}
            >
              <Text className="mb-3 text-sm text-[var(--ui-muted)]">
                {isProtectedProofKind(kind)
                  ? 'Review the exact protected source or object and obtain independent approval. Protected proof delivery is a separate one-time action.'
                  : kind === 'evidence-deletion-runtime'
                    ? 'The owner resolves the next exact runtime artifact and checks its retention and custody before review.'
                    : isFactRetirement(kind)
                      ? 'Choose an installed target and active retention policy above. The owner derives the exact source before review.'
                      : isDeletionPlanKind(kind)
                        ? 'The owner rechecks eligibility, preservation holds and archive coverage. Approval and physical deletion are separate.'
                        : kind.includes('participant-hold')
                          ? 'Participant-wide holds require the root privacy context and explicit authority. A hold grants no evidence access.'
                          : kind.startsWith('retention')
                            ? 'A retention policy alone does not establish deletion eligibility.'
                            : 'A hold preserves matching evidence and grants no evidence access.'}
              </Text>
              <div className="grid gap-x-4 md:grid-cols-2">
                {isFactRetirement(kind) &&
                  values.evidenceId &&
                  values.hostDigest &&
                  values.retentionPolicyId && (
                    <div className="md:col-span-2">
                      <dl>
                        <DetailRow label="Evidence" help="The selected source evidence.">
                          <CopyValue value={values.evidenceId} label="evidence reference" />
                        </DetailRow>
                        <DetailRow label="Installed target" help="The selected store digest.">
                          <CopyValue value={values.hostDigest} label="target digest" />
                        </DetailRow>
                        <DetailRow
                          label="Retention policy"
                          help="The selected active retention policy."
                        >
                          <CopyValue value={values.retentionPolicyId} label="retention policy" />
                        </DetailRow>
                      </dl>
                    </div>
                  )}
                {isProtectedProofKind(kind) && (
                  <>
                    {kind === 'protected-proof-retention'
                      ? input('evidenceId', 'Authentication evidence reference')
                      : input('objectRef', 'Protected object reference')}
                    {input('purpose', 'Purpose')}
                    {input('caseReference', 'Case reference')}
                    {kind === 'protected-proof-retention'
                      ? input('retainUntil', 'Retain until (UTC, six fractional digits)')
                      : input('expiresAt', 'Access expires at (UTC, six fractional digits)')}
                  </>
                )}
                {kind === 'evidence-deletion-runtime' && (
                  <>
                    {input('retentionPolicyId', 'Retention policy reference')}
                    {input('previousDeletionJobId', 'Previous retirement result reference', true)}
                  </>
                )}
                {isDeletionPlanKind(kind) &&
                  input('deletionReference', 'Evidence or previous deletion ID')}
                {(kind === 'evidence-hold' || kind === 'evidence-participant-hold') &&
                  select('holdKind', 'Hold kind', ['LEGAL', 'REGULATORY', 'INCIDENT'])}
                {kind === 'evidence-hold' && (
                  <>
                    {select('selectorType', 'Evidence to preserve', [
                      'PRIVACY_DOMAIN',
                      'SEQUENCE_RANGE',
                      'DIGEST',
                      'PROJECTION',
                      'FACT_TYPE_KEY',
                      'BLOCK_RANGE',
                      'GENERATION',
                    ])}
                    {selector === 'SEQUENCE_RANGE' && (
                      <>
                        {input('streamId', 'Evidence stream')}
                        {input('fromSequence', 'First sequence')}
                        {input('throughSequence', 'Last sequence', true)}
                      </>
                    )}
                    {selector === 'DIGEST' && input('recordDigest', 'Receipt digest')}
                    {selector === 'PROJECTION' && input('projectionId', 'Projection reference')}
                    {selector === 'FACT_TYPE_KEY' && (
                      <>
                        {select('factType', 'Fact type', [
                          'CONTRACT_STATE_CALL',
                          'RELATIONSHIP',
                          'EXTERNAL_DECISION',
                        ])}
                        {input('factProfileId', 'Fact profile reference')}
                        {input('factKeyDigest', 'Fact key digest', true)}
                      </>
                    )}
                    {selector === 'BLOCK_RANGE' && (
                      <>
                        {input('chainId', 'Chain ID')}
                        {input('genesisDigest', 'Genesis digest')}
                        {input('fromBlock', 'First block')}
                        {input('throughBlock', 'Last block', true)}
                      </>
                    )}
                    {selector === 'GENERATION' && (
                      <>
                        {select('generationKind', 'Generation kind', [
                          'RUNTIME_CONFIGURATION',
                          'CANONICAL_FACT',
                        ])}
                        {generation === 'RUNTIME_CONFIGURATION' &&
                          input('generationId', 'Runtime configuration generation')}
                        {generation === 'CANONICAL_FACT' && (
                          <>
                            {input('factProfileId', 'Fact profile reference')}
                            {input('canonicalGeneration', 'Canonical Fact generation')}
                          </>
                        )}
                      </>
                    )}
                  </>
                )}
                {kind === 'evidence-export' && (
                  <>
                    <FloatingInput
                      label="Export request ID"
                      required
                      value={values.exportId ?? ''}
                      onChange={(event) =>
                        setValues((previous) => ({ ...previous, exportId: event.target.value }))
                      }
                    />
                    <div className="md:col-span-2">
                      {selectedExport.isFetching ? (
                        <Text className="text-sm text-[var(--ui-muted)]">
                          Loading selected records…
                        </Text>
                      ) : selectedExport.isError ? (
                        <Text role="alert" className="text-sm text-[var(--ui-error)]">
                          The export selection could not be confirmed.
                        </Text>
                      ) : selectedExport.data ? (
                        <>
                          <Text className="text-sm text-[var(--ui-muted)]">
                            {selectedExport.data.selection.records.length} records ·{' '}
                            {selectedExport.data.selection.range.streamId} · sequences{' '}
                            {selectedExport.data.selection.range.fromSequence}–
                            {selectedExport.data.selection.range.throughSequence}. State:{' '}
                            {selectedExport.data.selected.state}.
                          </Text>
                          <details className="mt-3 text-sm">
                            <summary className="cursor-pointer text-[var(--ui-link)]">
                              Review exact selected records
                            </summary>
                            <div className="mt-4">
                              <EvidenceSelection selection={selectedExport.data.selection} />
                            </div>
                          </details>
                        </>
                      ) : null}
                    </div>
                  </>
                )}
                {kind === 'retention-policy' && (
                  <>
                    {select('dataClass', 'Retained data class', [
                      'RAW_SOURCE_BODY',
                      'NORMALIZED_JSON_PROJECTION',
                      'SEARCH_PROJECTION',
                      'RUNTIME_ARTIFACT',
                      'ADMITTED_FACT',
                      'CANDIDATE_PROJECTION',
                      'AUDIT_EVIDENCE',
                      'NOTIFICATION_PAYLOAD',
                      'OUTBOX_INBOX',
                      'IDENTITY_RECORD',
                    ])}
                    {input('policyVersion', 'Policy version')}
                    {input('predecessorPolicyId', 'Previous policy reference', true)}
                    {input('retentionPeriodMs', 'Retention period (milliseconds)')}
                    {input('localGraceMs', 'Local grace (milliseconds)')}
                    {select('sinkQuorum', 'Required sink acknowledgements', [
                      '0',
                      '1',
                      '2',
                      '3',
                      '4',
                      '5',
                      '6',
                      '7',
                      '8',
                    ])}
                    {select('deletionMode', 'Deletion mode', [
                      'ROW_DELETE',
                      'PROJECTION_DELETE',
                      'IDENTIFIER_ALIAS',
                      'CRYPTO_SHRED',
                    ])}
                    {select('makerCheckerRequired', 'Independent deletion approval', [
                      'true',
                      'false',
                    ])}
                  </>
                )}
                {(kind === 'retention-policy-retire' ||
                  kind === 'evidence-hold-release' ||
                  kind === 'evidence-participant-hold-release') && (
                  <>
                    {input('targetRef', 'Target resource reference')}
                    {input('expectedRevision', 'Expected revision')}
                  </>
                )}
                <div className="md:col-span-2">
                  <FloatingTextarea
                    label="Reason"
                    required
                    rows={3}
                    maxLength={1024}
                    value={reason}
                    onChange={(event) => setReason(event.target.value)}
                  />
                </div>
              </div>
              <Flex className="mt-5 justify-end">
                <Button
                  type="submit"
                  className="primary cursor-pointer"
                  disabled={
                    busy ||
                    (kind === 'evidence-export' &&
                      (selectedExport.isFetching ||
                        selectedExport.isError ||
                        selectedExport.data?.selected.state !== 'REQUESTED'))
                  }
                >
                  Review request
                </Button>
              </Flex>
            </form>
          )}
          {current && (
            <Box className="mt-6">
              <h2>Saved evidence request</h2>
              <Text className="mt-2 text-sm text-[var(--ui-muted)]">
                {current.phase === 'REQUESTING' || current.phase === 'EXECUTING'
                  ? 'The original outcome must be checked before another action.'
                  : 'The exact reviewed original is retained in this workspace.'}
              </Text>
              <dl className="mt-3 max-w-[1000px]">
                <DetailRow label="Action" help="The evidence action being reviewed.">
                  {labels[current.kind]}
                </DetailRow>
                <DetailRow label="Candidate digest" help="The immutable owner candidate.">
                  <CopyValue value={current.candidateDigest} label="candidate digest" />
                </DetailRow>
                <DetailRow label="Reason" help="The reason recorded for the request.">
                  {current.reason}
                </DetailRow>
                {current.approvalId && (
                  <DetailRow label="Approval" help="The exact approval request.">
                    <CopyValue value={current.approvalId} label="approval ID" />
                  </DetailRow>
                )}
                {owner && (
                  <>
                    <DetailRow label="Approval state" help="The independent approval state.">
                      <StatusBadge label={owner.approval.state} />
                    </DetailRow>
                    <DetailRow label="Candidate state" help="The separate owner candidate state.">
                      <StatusBadge label={owner.candidate.state} />
                    </DetailRow>
                  </>
                )}
              </dl>
              {isProtectedProofKind(current.kind) && (
                <ProtectedProofSummary kind={current.kind} candidate={current.candidate} />
              )}
              {current.factRetirement && <FactRetirementSummary value={current.factRetirement} />}
              {current.exportSelection && (
                <details className="mt-5 text-sm">
                  <summary className="cursor-pointer text-[var(--ui-link)]">
                    Review exact selected records
                  </summary>
                  <div className="mt-4">
                    <EvidenceSelection selection={current.exportSelection} />
                  </div>
                </details>
              )}
              <details
                className="mt-5 text-sm"
                open={
                  isDeletionPlanKind(current.kind) ||
                  current.kind === 'evidence-deletion-runtime' ||
                  undefined
                }
              >
                <summary className="cursor-pointer text-[var(--ui-link)]">
                  View reviewed candidate
                </summary>
                <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                  {JSON.stringify(current.candidate, null, 2)}
                </pre>
              </details>
              {current.phase === 'PREPARED' && (
                <div className="mt-4 max-w-[550px]">
                  <SearchCombobox
                    label="Independent checker"
                    placeholder="Search users"
                    value={checker}
                    items={(checkers.data ?? []).map((x) => ({
                      value: x.effect.principalId,
                      label: x.effect.displayLabel,
                    }))}
                    loading={checkers.isFetching}
                    onSearch={(value) => {
                      setChecker('');
                      setSearch(value);
                    }}
                    onSelect={setChecker}
                  />
                  {checkers.isError && (
                    <Text role="alert" className="text-sm text-[var(--ui-error)]">
                      Eligible checkers could not be loaded.
                    </Text>
                  )}
                </div>
              )}
              {current.phase === 'REQUESTING' && !current.approvalId && (
                <div className="mt-4 max-w-[550px]">
                  <FloatingInput
                    label="Original approval ID"
                    value={approvalInput}
                    onChange={(event) => setApprovalInput(event.target.value)}
                  />
                  <Text className="text-sm text-[var(--ui-muted)]">
                    Enter the exact ID obtained from the owner. The candidate and checker must match
                    the saved original.
                  </Text>
                </div>
              )}
              <Flex className="mt-5 flex-wrap justify-end gap-2">
                {current.phase === 'PREPARED' && (
                  <Button
                    className="primary cursor-pointer"
                    disabled={busy || !checkers.data}
                    onClick={() => void requestApproval()}
                  >
                    Request approval
                  </Button>
                )}
                {current.phase !== 'PREPARED' && (
                  <Button
                    className="secondary cursor-pointer"
                    disabled={busy}
                    onClick={() => void checkOriginal()}
                  >
                    Check original
                  </Button>
                )}
                {current.phase === 'APPROVAL' &&
                  owner?.approval.state === 'APPROVED' &&
                  owner.candidate.state === 'APPROVED' && (
                    <Button
                      className="primary cursor-pointer"
                      disabled={busy || verificationBlocked}
                      onClick={() => void execute()}
                    >
                      Verify and execute
                    </Button>
                  )}
              </Flex>
            </Box>
          )}
          <GovernedMakerVerificationNotice blocked={verificationBlocked} />
          {status && (
            <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
              {status}
            </Text>
          )}
        </div>
      )}
    </Box>
  );
}
