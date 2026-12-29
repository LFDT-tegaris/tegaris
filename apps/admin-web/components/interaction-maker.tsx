'use client';
import {
  originalApprovalMessage,
  readOriginalApprovalRequest,
  type OriginalApprovalDisposition,
} from '../lib/original-approval-request';
import { evidenceExportOriginalPresent } from '../lib/evidence-export-custody';
import { Accordion, Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { loadSimulationWorkloadCatalogue } from '../lib/simulation-workload-catalogue';
import { IdentityVerificationPanel } from './identity-verification-panel';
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
  interactionKind,
  interactionActionDigest,
  validateInteractionPreview,
  readInteractionSnapshot,
  type InteractionSnapshot,
} from '../lib/interaction-review';
import {
  archiveInteractionOriginal,
  legacyInteractionPresent,
  readInteractionOriginal,
  saveInteractionOriginal,
  type InteractionOriginal,
} from '../lib/interaction-custody';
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
import { evidenceOriginalPresent } from '../lib/evidence-custody';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { ConstructorSettingsFields, readConstructorSettings } from './constructor-settings-fields';
import { CiglGrantFields } from './cigl-grant-fields';
import { CiglAnalysisFields } from './cigl-analysis-fields';
import { CiglReviewFields } from './cigl-review-fields';
type Kind = z.infer<typeof interactionKind>;
type Field = {
  name: string;
  label: string;
  json?: boolean;
  multiline?: boolean;
  optional?: boolean;
  choices?: string[];
};
const target: Field = { name: 'targetRef', label: 'Target resource reference' },
  revision: Field = { name: 'expectedRevision', label: 'Expected revision' };
const config: Record<Kind, { label: string; help: string; fields: Field[] }> = {
  'cigl-analysis': {
    label: 'Create interaction analysis',
    help: 'Bind the analysis to the exact transaction hash or ETH_CALL intent and current source revisions. Analysis grants no runtime permission.',
    fields: [{ name: 'definition', label: 'Analysis definition', json: true }],
  },
  'cigl-observation': {
    label: 'Record signed observation',
    help: 'Attach the target-signed analysis receipt to the exact analysis revision. The receipt is shown by digest and is not stored as plaintext in this browser.',
    fields: [
      target,
      revision,
      { name: 'signedReceipt', label: 'Signed analysis receipt', multiline: true },
    ],
  },
  'cigl-review': {
    label: 'Review interaction actions',
    help: 'Select exact observed action digests and maximum values. Approval does not activate the compiled profile.',
    fields: [target, revision, { name: 'review', label: 'Action review definition', json: true }],
  },
  'cigl-grant': {
    label: 'Create method grant',
    help: 'Bind the method, subject, surface and effect to current source revisions. A shared grant starts disabled.',
    fields: [
      { name: 'definition', label: 'Method grant definition', json: true },
      { name: 'expectedRuntimeBindingRevision', label: 'Expected runtime binding revision' },
      { name: 'expectedMethodRevision', label: 'Expected method revision' },
    ],
  },
  'cigl-grant-status': {
    label: 'Change method grant status',
    help: 'Activate or disable the exact grant revision. Activation requires current dependency evidence.',
    fields: [
      target,
      revision,
      { name: 'status', label: 'Grant status', choices: ['ACTIVE', 'DISABLED'] },
      { name: 'dependencyBundle', label: 'Verified dependency bundle', json: true, optional: true },
    ],
  },
  'cigl-settings': {
    label: 'Publish interaction settings',
    help: 'Publish explicit modes, trace limits and supported preflight and post-mine behavior.',
    fields: [
      { name: 'resourceId', label: 'Planned resource ID', optional: true },
      { name: 'definition', label: 'Interaction settings definition', json: true },
    ],
  },
  'cigl-activation': {
    label: 'Activate compiled profiles',
    help: 'Select exact profile revisions and source digests for the target runtime generation. Read back the target after activation.',
    fields: [
      target,
      revision,
      { name: 'expectedGenerationDigest', label: 'Expected generation digest' },
      { name: 'participantEpoch', label: 'Participant epoch' },
      { name: 'profiles', label: 'Compiled profile selections', json: true },
      { name: 'policyRenewal', label: 'Approved policy renewal', json: true, optional: true },
      {
        name: 'configurationTransition',
        label: 'Governed configuration transition',
        json: true,
        optional: true,
      },
    ],
  },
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
      evidenceOriginalPresent() ||
      evidenceExportOriginalPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent() ||
      legacyInteractionPresent()
    );
  } catch {
    return true;
  }
}
export function InteractionMaker({
  constructorMode = false,
  grantPrefill,
  analysisPrefill,
}: {
  constructorMode?: boolean;
  grantPrefill?: { grant: string; revision: string };
  analysisPrefill?: { analysis: string; revision: '1' };
}) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Interaction request']} status="Loading workspace…" />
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
        <p>Select a Participant workspace to prepare an interaction request.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${constructorMode}:${grantPrefill?.grant ?? ''}:${grantPrefill?.revision ?? ''}:${analysisPrefill?.analysis ?? ''}:${analysisPrefill?.revision ?? ''}`}
      actor={parsed.data}
      constructorMode={constructorMode}
      grantPrefill={grantPrefill}
      analysisPrefill={analysisPrefill}
    />
  );
}
function Scoped({
  actor,
  constructorMode,
  grantPrefill,
  analysisPrefill,
}: {
  actor: SimulationActor;
  constructorMode: boolean;
  grantPrefill?: { grant: string; revision: string };
  analysisPrefill?: { analysis: string; revision: '1' };
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useReaderAdmissionLease(),
    [kind, setKind] = useState<Kind>(
      constructorMode
        ? 'cigl-settings'
        : grantPrefill
          ? 'cigl-grant-status'
          : analysisPrefill
            ? 'cigl-observation'
            : 'cigl-analysis',
    ),
    [values, setValues] = useState<Record<string, string>>(
      grantPrefill && !constructorMode
        ? {
            targetRef: `urn:openpc:resource:${grantPrefill.grant}`,
            expectedRevision: grantPrefill.revision,
          }
        : analysisPrefill && !constructorMode
          ? {
              targetRef: `urn:openpc:resource:${analysisPrefill.analysis}`,
              expectedRevision: analysisPrefill.revision,
            }
          : {},
    ),
    [guidedGrant, setGuidedGrant] = useState(true),
    [guidedValues, setGuidedValues] = useState<Record<string, string>>({}),
    [guidedAnalysis, setGuidedAnalysis] = useState(true),
    [analysisValues, setAnalysisValues] = useState<Record<string, string>>({}),
    [guidedReview, setGuidedReview] = useState(true),
    [guidedReviewDefinition, setGuidedReviewDefinition] = useState(''),
    [reason, setReason] = useState(''),
    [checker, setChecker] = useState(''),
    [approvalInput, setApprovalInput] = useState(''),
    [search, setSearch] = useState(''),
    [debounced, setDebounced] = useState(''),
    [busy, setBusy] = useState(false),
    [verifyingWorkloads, setVerifyingWorkloads] = useState(false),
    [workloadVerifyError, setWorkloadVerifyError] = useState(false),
    [status, setStatus] = useState(''),
    [owner, setOwner] = useState<InteractionSnapshot>(),
    [recovery, setRecovery] = useState<{ key: string; result: OriginalApprovalDisposition }>(),
    [, setRevision] = useState(0);
  const active = useRef(true),
    running = useRef(false),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const saved =
    lease.state === 'held' ? readInteractionOriginal(actor) : { state: 'empty' as const };
  const editing = lease.state === 'held' && saved.state === 'empty' && !conflicting();
  const workloads = useQuery<Awaited<ReturnType<typeof loadSimulationWorkloadCatalogue>>>({
    queryKey: [
      'deployment-simulation-workloads',
      actor.sessionId,
      'PARTICIPANT',
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ],
    enabled: editing && kind === 'cigl-analysis' && guidedAnalysis && !busy,
    staleTime: (query) => (query.state.data?.requiresStepUp ? 0 : 30_000),
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => loadSimulationWorkloadCatalogue(actor, signal),
  });
  const loadingAnalysis = kind === 'cigl-analysis' && guidedAnalysis && workloads.isLoading;
  const analysisStepUp =
    kind === 'cigl-analysis' && guidedAnalysis && workloads.data?.requiresStepUp;
  function verifyWorkloads() {
    const step = workloads.data?.requiresStepUp;
    if (!step || verifyingWorkloads || busy || verificationBlocked) return;
    setVerifyingWorkloads(true);
    setWorkloadVerifyError(false);
    void performGovernedMakerStepUp({
      actor,
      originalRef: step.resourceId,
      candidateDigest: step.resourceDigest,
      step,
      isCurrent: () => active.current && lease.isHeld(),
      verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000)),
    })
      .then(async () => {
        const refreshed = await workloads.refetch();
        if (refreshed.isError || refreshed.data?.requiresStepUp)
          throw Error('Workload catalogue remains unavailable');
      })
      .catch(() => setWorkloadVerifyError(true))
      .finally(() => setVerifyingWorkloads(false));
  }
  const checkers = useQuery({
    queryKey: ['interaction-maker-checkers', ...Object.values(actor), debounced],
    enabled: saved.state === 'saved' && saved.value.phase === 'PREPARED',
    refetchOnWindowFocus: false,
    staleTime: 60000,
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
  function save(value: InteractionOriginal, raw: string | null) {
    if (!lease.isHeld()) throw Error('Coordination lost');
    const next = saveInteractionOriginal(actor, value, raw);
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
  async function exact(value: InteractionOriginal, signal: AbortSignal) {
    if (!value.approvalId || !value.checkerId) throw Error('Original approval unavailable');
    const result = await readInteractionSnapshot(actor, value.approvalId, signal);
    if (
      result.kind !== value.kind ||
      result.candidate.candidateDigest !== value.candidateDigest ||
      result.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      result.approval.checkerSubjectRef !== `urn:openpc:resource:${value.checkerId}` ||
      (await digestJson(result.candidate.candidate)) !== (await digestJson(value.candidate)) ||
      (await digestJson(result.candidate.redactedFields)) !==
        (await digestJson(value.redactedFields))
    )
      throw Error('Original changed');
    return result;
  }
  async function checkOriginal(action: 'check' | 'continue' | 'archive' = 'check') {
    if (saved.state !== 'saved' || running.current || !lease.isHeld()) return;
    let approvalId =
      saved.value.approvalId ?? approvalInput.trim().replace(/^urn:openpc:resource:/u, '');
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      if (saved.value.phase === 'REQUESTING' && !approvalId) {
        const original = saved.value;
        const outcome = await readOriginalApprovalRequest(
          (body) => post(body, run.signal),
          original,
        );
        if (!lease.isHeld()) throw Error('Coordination lost');
        setRecovery({ key: original.requestKey, result: outcome });
        if (action === 'archive') {
          if (outcome.state !== 'EXPIRED_UNUSED' && outcome.state !== 'DIGEST_CONFLICT')
            throw Error('Original is not closed by its owner');
          archiveInteractionOriginal(original.requestKey, saved.raw);
          setRevision((v) => v + 1);
          setStatus('The original request was retained in history.');
          return;
        }
        if (outcome.state === 'FOUND') approvalId = outcome.approvalId;
        else if (action === 'continue' && outcome.canContinue) {
          approvalId = z.object({ approvalId: z.uuidv7() }).parse(
            await post(
              {
                command: 'REQUEST_APPROVAL',
                continueOriginal: true,
                reviewToken: original.reviewToken,
                checkerId: original.checkerId,
              },
              run.signal,
            ),
          ).approvalId;
        } else {
          setStatus(originalApprovalMessage[outcome.state]);
          return;
        }
      }
      if (!z.uuidv7().safeParse(approvalId).success) {
        setStatus('Enter a valid original approval ID.');
        return;
      }
      const selected = { ...saved.value, approvalId };
      const result = await exact(selected, run.signal);
      if (!lease.isHeld()) throw Error('Coordination lost');
      setOwner(result);
      if (
        saved.value.phase === 'EXECUTING' &&
        result.candidate.state === 'CONSUMED' &&
        result.operation?.state === 'SUCCEEDED' &&
        result.operation.truthState === 'SUCCESS'
      ) {
        archiveInteractionOriginal(result.operation.operationId, saved.raw);
        setRevision((v) => v + 1);
        setStatus(
          'The owner confirmed the original operation. Its saved record remains in history; inspect installed runtime state separately.',
        );
        return;
      }
      // A rolled-back execution can still have a usable approval. Keep the
      // original review token, business key and checker. Execution performs
      // its own fresh owner checks and Maker verification again.
      if (
        saved.value.phase === 'EXECUTING' &&
        result.candidate.state === 'APPROVED' &&
        result.approval.state === 'APPROVED' &&
        result.candidate.approvalUsable !== false &&
        result.candidate.makerSessionMatches !== false &&
        Date.parse(result.candidate.expiresAt) > Date.now() &&
        !result.operation &&
        !result.candidate.operationRef &&
        result.stepUp
      ) {
        save({ ...selected, phase: 'APPROVAL' }, saved.raw);
        setStatus(
          'The original approval is still available. Verify again to execute the same request.',
        );
        return;
      }
      if (saved.value.phase === 'REQUESTING') save({ ...selected, phase: 'APPROVAL' }, saved.raw);
      setStatus(
        saved.value.phase === 'EXECUTING'
          ? 'The original operation is not yet confirmed. Keep it and check again before another action.'
          : 'The exact approval was read from its owner. Approval and execution remain separate.',
      );
    } catch {
      if (active.current)
        setStatus('The original interaction request could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function preview() {
    if (saved.state !== 'empty' || running.current || !lease.isHeld() || conflicting()) return;
    if (
      kind === 'cigl-grant-status' &&
      values.status === 'DISABLED' &&
      values.dependencyBundle?.trim()
    ) {
      setStatus('');
      return;
    }
    let fields: Record<string, unknown> = {};
    try {
      for (const field of config[kind].fields) {
        const source =
          kind === 'cigl-grant' && guidedGrant
            ? guidedValues
            : kind === 'cigl-analysis' && guidedAnalysis
              ? analysisValues
              : values;
        const text =
          kind === 'cigl-review' && guidedReview && field.name === 'review'
            ? guidedReviewDefinition
            : (source[field.name] ?? '').trim();
        if (constructorMode && kind === 'cigl-settings' && field.name === 'definition') {
          const definition = readConstructorSettings(text);
          if (!definition) throw Error('Unsupported constructor settings');
          fields[field.name] = definition;
          continue;
        }
        if (!text && field.optional) continue;
        if (!text) throw Error('Missing field');
        fields[field.name] = field.json ? JSON.parse(text) : text;
      }
      if (!reason.trim() || reason.trim().length > 1024) throw Error('Reason required');
    } catch {
      setStatus(
        kind === 'cigl-grant' && guidedGrant
          ? 'Choose a deployment, method, subject, surface, effect and reason.'
          : kind === 'cigl-analysis' && guidedAnalysis
            ? 'Choose the target, workload, deployment, method, input and validity, then enter a reason.'
            : kind === 'cigl-review' && guidedReview
              ? 'Enter an observed analysis, a maximum value for each action, and a reason.'
              : 'Review the required fields, JSON definitions and reason.',
      );
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!lease.isHeld() || readInteractionOriginal(actor).state !== 'empty' || conflicting())
        throw Error('Workspace changed');
      const requestKey = crypto.randomUUID(),
        result = await validateInteractionPreview(
          kind,
          fields,
          reason.trim(),
          await post(
            { command: 'PREVIEW', kind, fields, reason: reason.trim(), requestKey },
            run.signal,
          ),
        );
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!lease.isHeld() || conflicting()) throw Error('Coordination lost');
      save(
        {
          actor,
          kind,
          phase: 'PREPARED',
          requestKey,
          reviewToken: result.reviewToken,
          candidateDigest: result.preview.candidateDigest,
          candidate: result.preview.candidate,
          redactedFields: result.preview.redactedFields,
          reason: reason.trim(),
        },
        null,
      );
      if (kind === 'cigl-observation')
        setValues((previous) => ({ ...previous, signedReceipt: '' }));
      setStatus(
        'The interaction candidate is prepared. Review it and choose an independent checker.',
      );
    } catch {
      if (active.current)
        setStatus(
          'The interaction review could not be prepared or retained. No approval request was sent.',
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
      const fresh = await checkers.refetch();
      if (
        fresh.isError ||
        !fresh.data?.some((x) => x.effect.principalId === checker) ||
        !lease.isHeld() ||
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
      setOwner(observed);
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
      !lease.isHeld()
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      const before = await exact(saved.value, run.signal),
        action = await interactionActionDigest(saved.value.kind),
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
      await performGovernedMakerStepUp({
        actor,
        originalRef: saved.value.approvalId,
        candidateDigest: saved.value.candidateDigest,
        step,
        signal: run.signal,
        isCurrent: () => {
          const original = readInteractionOriginal(actor);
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
            : 'The approval or identity verification could not be confirmed. No interaction operation was sent.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const current = saved.state === 'saved' ? saved.value : undefined;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={constructorMode ? '/deployments' : '/interactions'}>
        {constructorMode ? 'Contract deployments' : 'Interaction governance'}
      </BackLink>
      <h1>{constructorMode ? 'Configure constructor checks' : 'Prepare interaction request'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review an exact interaction candidate, obtain independent approval and execute it
        separately.
      </Text>
      {lease.state !== 'held' ? (
        <Box className="state mt-6">
          <h2>Interaction workflow unavailable</h2>
          <p>Close another governed request tab or use a browser that supports coordination.</p>
        </Box>
      ) : saved.state === 'conflict' || (saved.state === 'empty' && conflicting()) ? (
        <Box className="state mt-6">
          <h2>Saved interaction work needs attention</h2>
          <p>
            Existing governed work belongs to another context, came from the previous workspace, or
            could not be read. It has not been changed.
          </p>
        </Box>
      ) : null}
      {editing && (
        <>
          {!constructorMode && (
            <div className="my-4">
              <FloatingChakraSelect
                label="Interaction action"
                placeholder="Choose an action"
                value={kind}
                options={Object.entries(config).map(([value, item]) => ({
                  value,
                  label: item.label,
                }))}
                onChange={(value) => {
                  const parsed = interactionKind.safeParse(value);
                  if (parsed.success) {
                    setKind(parsed.data);
                    setValues({});
                    setGuidedGrant(true);
                    setGuidedAnalysis(true);
                    setGuidedReview(true);
                    setGuidedReviewDefinition('');
                    setStatus('');
                  }
                }}
              />
            </div>
          )}
          {analysisStepUp ? (
            <IdentityVerificationPanel
              description="Verify your identity to load workloads for interaction analysis."
              busy={verifyingWorkloads}
              disabled={busy || verificationBlocked}
              onVerify={verifyWorkloads}
            >
              {workloadVerifyError && (
                <Text role="alert">Identity verification could not be confirmed.</Text>
              )}
            </IdentityVerificationPanel>
          ) : loadingAnalysis ? (
            <Text role="status" className="state">
              Loading analysis workloads…
            </Text>
          ) : null}
          <form
            hidden={Boolean(analysisStepUp) || loadingAnalysis}
            className="mt-5"
            onSubmit={(e) => {
              e.preventDefault();
              void preview();
            }}
          >
            <div className="max-w-[900px]">
              <Text className="mb-3 text-sm text-[var(--ui-muted)]">{config[kind].help}</Text>
              <div className="grid gap-x-4 md:grid-cols-2">
                {kind === 'cigl-analysis' && (
                  <CiglAnalysisFields
                    actor={actor}
                    active={guidedAnalysis && !analysisStepUp && !loadingAnalysis}
                    workloads={workloads}
                    disabled={busy}
                    onChange={setAnalysisValues}
                  />
                )}
                {kind === 'cigl-analysis' && (
                  <Accordion.Root
                    collapsible
                    className="md:col-span-2"
                    onValueChange={({ value }) => setGuidedAnalysis(value.length === 0)}
                  >
                    <Accordion.Item value="advanced-analysis">
                      <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-2 text-left text-sm text-[var(--ui-link)]">
                        Advanced analysis definition <Accordion.ItemIndicator />
                      </Accordion.ItemTrigger>
                      <Accordion.ItemContent>
                        <Accordion.ItemBody>
                          <FloatingTextarea
                            label="Analysis definition"
                            rows={7}
                            required={!guidedAnalysis}
                            disabled={busy || guidedAnalysis}
                            value={values.definition ?? ''}
                            onChange={(event) =>
                              setValues((previous) => ({
                                ...previous,
                                definition: event.target.value,
                              }))
                            }
                          />
                        </Accordion.ItemBody>
                      </Accordion.ItemContent>
                    </Accordion.Item>
                  </Accordion.Root>
                )}
                {kind === 'cigl-grant' && (
                  <CiglGrantFields
                    actor={actor}
                    active={guidedGrant}
                    disabled={busy}
                    onChange={setGuidedValues}
                  />
                )}
                {kind === 'cigl-grant' && (
                  <Accordion.Root
                    collapsible
                    className="md:col-span-2"
                    onValueChange={({ value }) => setGuidedGrant(value.length === 0)}
                  >
                    <Accordion.Item value="advanced-grant">
                      <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-2 text-left text-sm text-[var(--ui-link)]">
                        Advanced grant definition <Accordion.ItemIndicator />
                      </Accordion.ItemTrigger>
                      <Accordion.ItemContent>
                        <Accordion.ItemBody>
                          <FloatingTextarea
                            label="Method grant definition"
                            rows={7}
                            required={!guidedGrant}
                            disabled={busy || guidedGrant}
                            value={values.definition ?? ''}
                            onChange={(event) =>
                              setValues((previous) => ({
                                ...previous,
                                definition: event.target.value,
                              }))
                            }
                          />
                          <div className="grid gap-x-4 md:grid-cols-2">
                            {config['cigl-grant'].fields.slice(1).map((field) => (
                              <FloatingInput
                                key={field.name}
                                label={field.label}
                                required={!guidedGrant}
                                disabled={busy || guidedGrant}
                                value={values[field.name] ?? ''}
                                onChange={(event) =>
                                  setValues((previous) => ({
                                    ...previous,
                                    [field.name]: event.target.value,
                                  }))
                                }
                              />
                            ))}
                          </div>
                        </Accordion.ItemBody>
                      </Accordion.ItemContent>
                    </Accordion.Item>
                  </Accordion.Root>
                )}
                {kind !== 'cigl-grant' &&
                  kind !== 'cigl-analysis' &&
                  config[kind].fields
                    .filter(
                      (field) =>
                        !(
                          kind === 'cigl-activation' &&
                          ['policyRenewal', 'configurationTransition'].includes(field.name)
                        ) &&
                        (kind !== 'cigl-grant-status' ||
                          field.name !== 'dependencyBundle' ||
                          values.status === 'ACTIVE' ||
                          !!values.dependencyBundle?.trim()),
                    )
                    .map((field) =>
                      kind === 'cigl-review' && field.name === 'review' ? (
                        <Box key={field.name} className="md:col-span-2">
                          <Box display={guidedReview ? 'block' : 'none'}>
                            <CiglReviewFields
                              key={`${values.targetRef ?? ''}:${values.expectedRevision ?? ''}`}
                              actor={actor}
                              target={values.targetRef ?? ''}
                              revision={values.expectedRevision ?? ''}
                              active={guidedReview}
                              disabled={busy || !guidedReview}
                              onChange={setGuidedReviewDefinition}
                              onEdit={() => setStatus('')}
                            />
                          </Box>
                          <Accordion.Root
                            collapsible
                            onValueChange={({ value }) => {
                              setGuidedReview(value.length === 0);
                              setStatus('');
                            }}
                          >
                            <Accordion.Item value="advanced-review">
                              <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-2 text-left text-sm text-[var(--ui-link)]">
                                Advanced action review definition <Accordion.ItemIndicator />
                              </Accordion.ItemTrigger>
                              <Accordion.ItemContent>
                                <Accordion.ItemBody>
                                  <FloatingTextarea
                                    label="Action review definition"
                                    rows={7}
                                    required={!guidedReview}
                                    disabled={busy || guidedReview}
                                    value={values.review ?? ''}
                                    onChange={(event) => {
                                      setValues((previous) => ({
                                        ...previous,
                                        review: event.target.value,
                                      }));
                                      setStatus('');
                                    }}
                                  />
                                </Accordion.ItemBody>
                              </Accordion.ItemContent>
                            </Accordion.Item>
                          </Accordion.Root>
                        </Box>
                      ) : constructorMode &&
                        kind === 'cigl-settings' &&
                        field.name === 'definition' ? (
                        <ConstructorSettingsFields
                          key={field.name}
                          value={values.definition ?? ''}
                          disabled={busy}
                          onChange={(definition) =>
                            setValues((previous) => ({ ...previous, definition }))
                          }
                        />
                      ) : field.choices ? (
                        <div className="my-4" key={field.name}>
                          <FloatingChakraSelect
                            label={field.label}
                            placeholder="Choose a value"
                            required={!field.optional}
                            value={values[field.name] ?? ''}
                            options={field.choices.map((value) => ({ value, label: value }))}
                            onChange={(value) => {
                              setValues((previous) => ({ ...previous, [field.name]: value }));
                              if (kind === 'cigl-grant-status' && field.name === 'status')
                                setStatus('');
                            }}
                          />
                        </div>
                      ) : field.json || field.multiline ? (
                        <div className="md:col-span-2" key={field.name}>
                          <FloatingTextarea
                            label={`${field.label}${field.optional ? ' (optional)' : ''}`}
                            required={!field.optional}
                            rows={field.json ? 7 : 4}
                            value={values[field.name] ?? ''}
                            onChange={(e) => {
                              setValues((previous) => ({
                                ...previous,
                                [field.name]: e.target.value,
                              }));
                              if (kind === 'cigl-grant-status' && field.name === 'dependencyBundle')
                                setStatus('');
                            }}
                          />
                          {kind === 'cigl-grant-status' &&
                            field.name === 'dependencyBundle' &&
                            values.status === 'DISABLED' && (
                              <Text role="alert" className="text-sm text-[var(--ui-warning)]">
                                Remove the dependency bundle before disabling this grant.
                              </Text>
                            )}
                        </div>
                      ) : (
                        <FloatingInput
                          key={field.name}
                          label={`${field.label}${field.optional ? ' (optional)' : ''}`}
                          required={!field.optional}
                          value={values[field.name] ?? ''}
                          onChange={(e) => {
                            if (
                              kind === 'cigl-review' &&
                              ['targetRef', 'expectedRevision'].includes(field.name)
                            ) {
                              setGuidedReviewDefinition('');
                              setStatus('');
                            }
                            setValues((previous) => ({
                              ...previous,
                              [field.name]: e.target.value,
                            }));
                          }}
                        />
                      ),
                    )}
                {kind === 'cigl-activation' && (
                  <Accordion.Root collapsible className="md:col-span-2">
                    <Accordion.Item value="activation-dependencies">
                      <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-2 text-left text-sm text-[var(--ui-link)]">
                        <span>
                          Optional activation dependencies
                          {values.policyRenewal?.trim() || values.configurationTransition?.trim()
                            ? ' (contains a draft)'
                            : ''}
                        </span>
                        <Accordion.ItemIndicator />
                      </Accordion.ItemTrigger>
                      <Accordion.ItemContent>
                        <Accordion.ItemBody>
                          <Text className="text-sm text-[var(--ui-muted)]">
                            Include both when adding WRITE to the serving READ configuration.
                          </Text>
                          {config['cigl-activation'].fields
                            .filter((field) =>
                              ['policyRenewal', 'configurationTransition'].includes(field.name),
                            )
                            .map((field) => (
                              <FloatingTextarea
                                key={field.name}
                                label={`${field.label} (optional)`}
                                rows={7}
                                value={values[field.name] ?? ''}
                                onChange={(event) => {
                                  setValues((previous) => ({
                                    ...previous,
                                    [field.name]: event.target.value,
                                  }));
                                  setStatus('');
                                }}
                              />
                            ))}
                        </Accordion.ItemBody>
                      </Accordion.ItemContent>
                    </Accordion.Item>
                  </Accordion.Root>
                )}
                <div className="md:col-span-2">
                  <FloatingTextarea
                    label="Reason"
                    required
                    rows={3}
                    maxLength={1024}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                </div>
              </div>
              <Flex className="mt-5 justify-end">
                <Button type="submit" className="primary cursor-pointer" disabled={busy}>
                  Review request
                </Button>
              </Flex>
            </div>
          </form>
        </>
      )}
      {current && (
        <Box className="mt-6">
          <h2>Saved interaction request</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {current.phase === 'REQUESTING' || current.phase === 'EXECUTING'
              ? 'The original outcome must be checked before another action.'
              : 'The exact reviewed original is retained in this workspace.'}
          </Text>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Action" help="The interaction action being reviewed.">
              {config[current.kind].label}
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
          <details className="mt-5 text-sm">
            <summary className="cursor-pointer text-[var(--ui-link)]">
              View reviewed candidate
            </summary>
            <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
              {JSON.stringify(current.candidate, null, 2)}
            </pre>
          </details>
          {current.redactedFields.map((field) => (
            <Text key={field.field} className="mt-2 break-all text-xs text-[var(--ui-muted)]">
              {field.field}: {field.digest} · {field.byteLength} bytes
            </Text>
          ))}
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
                If you have the approval ID, enter it here. Otherwise Check original looks up the
                saved request.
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
            {current.phase === 'REQUESTING' &&
              !approvalInput &&
              recovery?.key === current.requestKey &&
              recovery.result.canContinue && (
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() => void checkOriginal('continue')}
                >
                  Continue original request
                </Button>
              )}
            {current.phase === 'REQUESTING' &&
              !approvalInput &&
              recovery?.key === current.requestKey &&
              ['EXPIRED_UNUSED', 'DIGEST_CONFLICT'].includes(recovery.result.state) && (
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() => void checkOriginal('archive')}
                >
                  Archive original request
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
    </Box>
  );
}
