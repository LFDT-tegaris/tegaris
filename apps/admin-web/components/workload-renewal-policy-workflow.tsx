'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useRenewalPolicyLease } from '../lib/use-workflow-lease';
import { uuidV7 } from '../lib/workbench-shared/lib/uuid-v7';
import {
  archiveRenewalOriginal,
  loadRenewalPolicy,
  parseRenewalView,
  readRenewalOriginal,
  renewalDefinitionSchema,
  renewalOriginalKey,
  saveRenewalOriginal,
  type RenewalOriginal,
  type RenewalView,
} from '../lib/workload-renewal-workflow';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';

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
const fields = [
  ['principalId', 'Workload principal ID'],
  ['workloadId', 'Workload reference'],
  ['issuerProfileDigest', 'Issuer profile digest'],
  ['providerQualificationDigest', 'Provider qualification digest'],
  ['attestationProfileDigest', 'Attestation profile digest'],
  ['managedAttestorScopeDigest', 'Managed attestor scope digest'],
  ['maximumInstances', 'Maximum instances'],
  ['maximumEnrollmentsPerMinute', 'Maximum enrollments per minute'],
  ['certificateLifetimeSeconds', 'Certificate lifetime (seconds)'],
  ['recoveryReserveSeconds', 'Recovery reserve (seconds)'],
  ['maximumOverlapSeconds', 'Maximum overlap (seconds)'],
  ['validFrom', 'Valid from (UTC)'],
  ['validUntil', 'Valid until (UTC)'],
] as const;
const numeric = new Set([
  'maximumInstances',
  'maximumEnrollmentsPerMinute',
  'certificateLifetimeSeconds',
  'recoveryReserveSeconds',
  'maximumOverlapSeconds',
]);
type Mutation = 'CREATE' | 'REVISE' | 'SUSPEND' | 'REVOKE';
async function post(body: unknown, signal: AbortSignal) {
  const response = await fetch('/api/v1/ui/workload-workbench', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok) throw Error('Policy owner unavailable');
  return response.json();
}
export function WorkloadRenewalPolicyWorkflow({
  mode,
  initialPolicyId,
}: {
  mode: 'maker' | 'review';
  initialPolicyId?: string;
}) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  if (!parsed.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh your session before continuing.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${mode}`}
      actor={parsed.data}
      mode={mode}
      initialPolicyId={initialPolicyId}
    />
  );
}
function Scoped({
  actor,
  mode,
  initialPolicyId,
}: {
  actor: SimulationActor;
  mode: 'maker' | 'review';
  initialPolicyId?: string;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useRenewalPolicyLease();
  const [mutation, setMutation] = useState<Mutation>(initialPolicyId ? 'REVISE' : 'CREATE'),
    [policyId, setPolicyId] = useState(initialPolicyId ?? ''),
    [expectedRevision, setExpectedRevision] = useState(initialPolicyId ? '' : '0');
  const [values, setValues] = useState<Record<string, string>>({}),
    [reason, setReason] = useState(''),
    [checker, setChecker] = useState(''),
    [search, setSearch] = useState(''),
    [debounced, setDebounced] = useState(''),
    [approvalId, setApprovalId] = useState('');
  const [view, setView] = useState<RenewalView>(),
    [completed, setCompleted] = useState(false),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [revision, setRevision] = useState(0);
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
  const checkers = useQuery({
    queryKey: ['renewal-policy-checkers', ...Object.values(actor), debounced],
    enabled: mode === 'maker' && lease.state === 'held',
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search: debounced,
        state: 'ACTIVE',
        kind: 'USER',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Checkers unavailable');
      const value = checkerPage.parse(await response.json());
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.authorizedEmpty !== (value.items.length === 0) ||
        value.items.some(
          (item) =>
            item.effect.participantId !== actor.participantId ||
            item.effect.state !== 'ACTIVE' ||
            item.effect.kind !== 'USER',
        )
      )
        throw Error('Checker scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const currentPolicy = useQuery({
    queryKey: ['workload-renewal-policy', ...Object.values(actor), initialPolicyId],
    enabled:
      mode === 'maker' && lease.state === 'held' && z.uuidv7().safeParse(initialPolicyId).success,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => loadRenewalPolicy(actor, initialPolicyId!, signal),
  });
  const saved = lease.state === 'held' ? readRenewalOriginal(actor) : { state: 'empty' as const };
  const original = saved.state === 'saved' ? saved.value : undefined;
  const selectedChecker = checkers.data?.items.find((item) => item.effect.principalId === checker);
  const checkerItems = (checkers.data?.items ?? [])
    .filter((item) => item.effect.principalId !== actor.principalId)
    .map((item) => ({ value: item.effect.principalId, label: item.effect.displayLabel }));
  function save(value: RenewalOriginal, expected: string | null) {
    if (!lease.isHeld()) throw Error('Coordination lost');
    const raw = saveRenewalOriginal(actor, value, expected);
    setRevision((v) => v + 1);
    return raw;
  }
  async function ownerRead(
    selector: { reviewToken?: string; approvalRequestId?: string },
    signal: AbortSignal,
  ) {
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    const value = await parseRenewalView(
      await post({ command: 'POLICY_READ_ORIGINAL', ...selector }, signal),
      actor,
    );
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return value;
  }
  function sameReview(left: RenewalView['review'], right: RenewalView['review']) {
    return (
      !!left &&
      !!right &&
      left.policyId === right.policyId &&
      left.mutation === right.mutation &&
      left.candidateDigest === right.candidateDigest &&
      left.makerPrincipalId === right.makerPrincipalId &&
      left.checkerPrincipalId === right.checkerPrincipalId &&
      JSON.stringify(left.body) === JSON.stringify(right.body)
    );
  }
  function saveObserved(previous: RenewalOriginal, raw: string, value: RenewalView) {
    if (!sameReview(previous.review, value.review)) throw Error('Original candidate changed');
    const id = value.approval?.approvalRequestId.slice(-36);
    if (previous.approvalId && id !== previous.approvalId) throw Error('Original approval changed');
    if (value.outcome === 'UNRESOLVED' || !value.approval) return raw;
    const next: RenewalOriginal = {
      actor,
      review: previous.review,
      ...((previous.originalReviewToken ?? previous.reviewToken)
        ? { originalReviewToken: previous.originalReviewToken ?? previous.reviewToken }
        : {}),
      ...(value.reviewToken
        ? { reviewToken: value.reviewToken }
        : previous.reviewToken
          ? { reviewToken: previous.reviewToken }
          : {}),
      approvalId: id,
      ...(previous.pending ? { pending: previous.pending } : {}),
    };
    return save(next, raw);
  }
  function finish(previous: RenewalOriginal, raw: string, value: RenewalView) {
    if (value.outcome !== 'OBSERVED') return false;
    const terminalOperation =
      value.operation &&
      (value.operation.state === 'SUCCEEDED' || value.operation.state === 'FAILED');
    const checkerApproved =
      previous.pending === 'APPROVE' &&
      value.approval?.state === 'APPROVED' &&
      value.candidateState === 'APPROVED' &&
      previous.review.checkerPrincipalId === actor.principalId;
    const cancelled = ['CANCELLED', 'EXPIRED'].includes(value.candidateState ?? '');
    if (!terminalOperation && !checkerApproved && !cancelled) return false;
    if (!lease.isHeld()) throw Error('Coordination lost');
    archiveRenewalOriginal(
      raw,
      value.operation?.operationId ?? previous.approvalId ?? previous.review.policyId,
    );
    setCompleted(true);
    setRevision((v) => v + 1);
    return true;
  }
  async function readSaved() {
    if (saved.state !== 'saved' || running.current || !lease.isHeld()) return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      const value = await ownerRead(
        {
          ...(saved.value.reviewToken ? { reviewToken: saved.value.reviewToken } : {}),
          ...(saved.value.approvalId ? { approvalRequestId: saved.value.approvalId } : {}),
        },
        run.signal,
      );
      if (!sameReview(saved.value.review, value.review)) throw Error('Original changed');
      if (value.outcome === 'UNRESOLVED') {
        setView(value);
        setStatus(
          'The original outcome remains unresolved. Keep the original and check again later.',
        );
        return;
      }
      let raw = saveObserved(saved.value, saved.raw, value);
      const current = readRenewalOriginal(actor);
      if (current.state !== 'saved' || current.raw !== raw) throw Error('Original changed');
      if (finish(current.value, raw, value)) {
        setView(value);
        setStatus(
          'The owner confirmed the original terminal result. Its saved record remains in history.',
        );
        return;
      }
      if (current.value.pending === 'SUBMIT' && value.approval) {
        const next = { ...current.value, pending: undefined };
        raw = save(next, current.raw);
      }
      setView(value);
      setStatus(
        'The exact original was read from the owner. Approval and committed effect remain separate.',
      );
    } catch {
      if (active.current)
        setStatus('The original policy outcome could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function readApproval() {
    if (running.current || !lease.isHeld() || saved.state !== 'empty') return;
    const id = approvalId.trim().replace(/^urn:openpc:resource:/, '');
    if (!z.uuidv7().safeParse(id).success) {
      setStatus('Enter a valid approval UUID.');
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      const value = await ownerRead({ approvalRequestId: id }, run.signal);
      if (!value.review || value.approval?.approvalRequestId !== `urn:openpc:resource:${id}`)
        throw Error('Approval changed');
      if (active.current) {
        setView(value);
        setStatus('The exact approval was read from its owner.');
      }
    } catch {
      if (active.current) setStatus('The approval could not be read in this workspace.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function prepare() {
    if (running.current || !lease.isHeld() || saved.state !== 'empty') return;
    const id = policyId.trim(),
      expected = expectedRevision.trim();
    const reasonText = reason.trim();
    if (
      !z.uuidv7().safeParse(id).success ||
      !/^(0|[1-9][0-9]{0,19})$/.test(expected) ||
      (mutation === 'CREATE' ? expected !== '0' : expected === '0') ||
      !selectedChecker ||
      checker === actor.principalId ||
      !reasonText ||
      reasonText.length > 1024 ||
      reasonText.normalize('NFC') !== reasonText
    ) {
      setStatus('Enter a valid policy ID, expected revision, independent checker and reason.');
      return;
    }
    let definition: unknown;
    if (mutation === 'CREATE' || mutation === 'REVISE') {
      const parsed = renewalDefinitionSchema.safeParse({
        version: 1,
        participantId: actor.participantId,
        privacyDomainId: actor.privacyDomainId,
        policyId: id,
        ...Object.fromEntries(
          fields.map(([key]) => [key, numeric.has(key) ? Number(values[key]) : values[key]]),
        ),
      });
      if (!parsed.success) {
        setStatus('Review the policy fields, UTC timestamps, renewal reserve and overlap bounds.');
        return;
      }
      definition = parsed.data;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const current = await checkers.refetch();
      if (
        current.isError ||
        !current.data?.items.some(
          (item) => item.effect.principalId === checker && checker !== actor.principalId,
        )
      )
        throw Error('Checker changed');
      if (!lease.isHeld() || readRenewalOriginal(actor).state !== 'empty')
        throw Error('Original changed');
      const value = await parseRenewalView(
        await post(
          {
            command: 'POLICY_PREPARE',
            mutation,
            policyId: id,
            expectedRevision: expected,
            ...(definition ? { definition } : {}),
            reason: reasonText,
            checkerPrincipalId: checker,
            expectedSessionId: actor.sessionId,
          },
          run.signal,
        ),
        actor,
      );
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (
        !value.review ||
        !value.reviewToken ||
        value.outcome !== 'PREPARED' ||
        value.review.policyId !== id ||
        value.review.mutation !== mutation ||
        value.review.makerPrincipalId !== actor.principalId ||
        value.review.checkerPrincipalId !== checker ||
        value.review.body.reason !== reasonText ||
        value.review.body.expectedRevision !== expected ||
        JSON.stringify(value.review.body.definition ?? null) !== JSON.stringify(definition ?? null)
      )
        throw Error('Review changed');
      save(
        {
          actor,
          review: value.review,
          reviewToken: value.reviewToken,
          originalReviewToken: value.reviewToken,
        },
        null,
      );
      setView(value);
      setStatus('Policy change prepared. Review its exact definition before requesting approval.');
    } catch {
      if (active.current)
        setStatus('The policy review could not be prepared. No policy submission was sent.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function submit() {
    if (
      saved.state !== 'saved' ||
      saved.value.pending ||
      saved.value.approvalId ||
      !saved.value.reviewToken ||
      running.current ||
      !lease.isHeld()
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let raw = saved.raw;
    let dispatched = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      raw = save({ ...saved.value, pending: 'SUBMIT' }, raw);
      dispatched = true;
      const value = await parseRenewalView(
        await post({ command: 'POLICY_SUBMIT', reviewToken: saved.value.reviewToken }, run.signal),
        actor,
      );
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!sameReview(saved.value.review, value.review)) throw Error('Original changed');
      if (value.outcome === 'UNRESOLVED' || !value.approval) {
        setView(value);
        setStatus('The original request remains unresolved. Check it before another submission.');
        return;
      }
      const id = value.approval.approvalRequestId.slice(-36);
      save(
        {
          actor,
          review: saved.value.review,
          reviewToken: value.reviewToken ?? saved.value.reviewToken,
          originalReviewToken: saved.value.originalReviewToken ?? saved.value.reviewToken,
          approvalId: id,
        },
        raw,
      );
      setView(value);
      setStatus('Approval requested. The independent checker must decide before commit.');
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original submission may have continued. Check its owner record before another attempt.'
            : 'The policy submission was not sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function decide(action: 'APPROVE' | 'COMMIT') {
    if (running.current || !lease.isHeld()) return;
    const chosen = view;
    if (
      !chosen?.review ||
      !chosen.approval ||
      !chosen.stepUp ||
      !(action === 'APPROVE' ? chosen.canApprove : chosen.canCommit)
    ) {
      setStatus('Read the current owner review before continuing.');
      return;
    }
    const id = chosen.approval.approvalRequestId.slice(-36);
    if (!z.uuidv7().safeParse(id).success) return;
    if (
      saved.state === 'conflict' ||
      (saved.state === 'saved' &&
        (saved.value.pending ||
          !sameReview(saved.value.review, chosen.review) ||
          (saved.value.approvalId && saved.value.approvalId !== id)))
    ) {
      setStatus('Reconcile the saved original before continuing.');
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      let current = await ownerRead(
        {
          approvalRequestId: id,
          ...(saved.state === 'saved' && saved.value.reviewToken
            ? { reviewToken: saved.value.reviewToken }
            : {}),
        },
        run.signal,
      );
      if (
        !sameReview(chosen.review, current.review) ||
        !(action === 'APPROVE' ? current.canApprove : current.canCommit) ||
        !current.stepUp ||
        JSON.stringify(current.stepUp) !== JSON.stringify(chosen.stepUp)
      )
        throw Error('Review changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: id,
        candidateDigest: chosen.review.candidateDigest,
        step: current.stepUp,
        signal: run.signal,
        isCurrent: () => {
          const original = readRenewalOriginal(actor);
          return (
            active.current &&
            lease.isHeld() &&
            !run.signal.aborted &&
            (saved.state === 'empty'
              ? original.state === 'empty'
              : saved.state === 'saved' && original.state === 'saved' && original.raw === saved.raw)
          );
        },
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', run.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const fresh = await ownerRead(
        {
          approvalRequestId: id,
          ...(saved.state === 'saved' && saved.value.reviewToken
            ? { reviewToken: saved.value.reviewToken }
            : {}),
        },
        run.signal,
      );
      if (
        !sameReview(current.review, fresh.review) ||
        !(action === 'APPROVE' ? fresh.canApprove : fresh.canCommit) ||
        !fresh.stepUp ||
        JSON.stringify(fresh.stepUp) !== JSON.stringify(current.stepUp) ||
        fresh.approval?.revision !== current.approval?.revision
      )
        throw Error('Review changed');
      const token =
        fresh.reviewToken ?? (saved.state === 'saved' ? saved.value.reviewToken : undefined);
      if (action === 'COMMIT' && !token) throw Error('Original review unavailable');
      const record: RenewalOriginal = {
        actor,
        review: chosen.review,
        ...(token ? { reviewToken: token } : {}),
        ...((
          saved.state === 'saved'
            ? (saved.value.originalReviewToken ?? saved.value.reviewToken)
            : chosen.reviewToken
        )
          ? {
              originalReviewToken:
                saved.state === 'saved'
                  ? (saved.value.originalReviewToken ?? saved.value.reviewToken)
                  : chosen.reviewToken,
            }
          : {}),
        approvalId: id,
        pending: action,
      };
      const raw = save(record, saved.state === 'saved' ? saved.raw : null);
      dispatched = true;
      const command =
        action === 'APPROVE'
          ? {
              command: 'POLICY_APPROVE',
              approvalRequestId: id,
              candidateDigest: chosen.review.candidateDigest,
              expectedRevision: chosen.review.body.expectedRevision,
              approvalRevision: fresh.approval!.revision,
              mutation: chosen.review.mutation,
              policyId: chosen.review.policyId,
            }
          : { command: 'POLICY_COMMIT', approvalRequestId: id, reviewToken: token };
      const result = await parseRenewalView(await post(command, run.signal), actor);
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (
        !sameReview(record.review, result.review) ||
        result.approval?.approvalRequestId !== `urn:openpc:resource:${id}`
      )
        throw Error('Original changed');
      let retained = saveObserved(record, raw, result);
      const next = readRenewalOriginal(actor);
      if (next.state !== 'saved' || next.raw !== retained) throw Error('Original changed');
      if (finish(next.value, retained, result)) {
        setStatus(
          action === 'APPROVE'
            ? 'Approval recorded. The maker must separately commit.'
            : 'The original operation reached a terminal owner state.',
        );
      } else
        setStatus(
          'The original operation remains pending. Check its owner result before another action.',
        );
      setView(result);
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original operation may have continued. Check its owner record before another attempt.'
            : 'The review or identity verification could not be confirmed. No policy action was sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const shown = view?.review ?? original?.review;
  const pending = !!original?.pending;
  const defining = mutation === 'CREATE' || mutation === 'REVISE';
  async function useCurrentPolicy() {
    const current = await currentPolicy.refetch();
    if (
      current.isError ||
      !current.data ||
      !lease.isHeld() ||
      readRenewalOriginal(actor).state !== 'empty'
    ) {
      setStatus('The current policy could not be confirmed.');
      return;
    }
    setPolicyId(current.data.policyId);
    setExpectedRevision(current.data.revision);
    setMutation((value) => (value === 'CREATE' ? 'REVISE' : value));
    setValues(
      Object.fromEntries(fields.map(([key]) => [key, String(current.data!.definition[key])])),
    );
    setStatus('Current owner policy loaded as a starting point.');
  }
  return (
    <Box className="max-w-[1100px]" key={revision}>
      <BackLink href="/workload-credentials/renewal-policies">Renewal policies</BackLink>
      <h1>{mode === 'maker' ? 'Change renewal policy' : 'Review renewal policy approval'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Governed renewal configuration does not itself admit instances, install credentials or grant
        runtime access.
      </Text>
      {lease.state !== 'held' ? (
        <Box className="state mt-5">
          <h2>Policy workflow unavailable</h2>
          <p>Close another policy workflow tab or use a browser that supports coordination.</p>
        </Box>
      ) : saved.state === 'conflict' ? (
        <Box className="state mt-5">
          <h2>Saved policy work needs attention</h2>
          <p>
            Existing work belongs to another context, came from an older workspace or could not be
            read. It has not been changed.
          </p>
        </Box>
      ) : null}
      {saved.state === 'saved' && (
        <Box className="mt-6">
          <h2>Saved original</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {pending
              ? 'The original outcome must be reconciled before another action.'
              : 'The original review is retained for this workspace.'}
          </Text>
          <Flex className="mt-4 justify-end">
            <Button
              className="secondary cursor-pointer"
              disabled={busy}
              onClick={() => void readSaved()}
            >
              Check original
            </Button>
          </Flex>
        </Box>
      )}
      {lease.state === 'held' && saved.state === 'empty' && mode === 'review' && (
        <form
          className="mt-6 max-w-[650px]"
          onSubmit={(event) => {
            event.preventDefault();
            void readApproval();
          }}
        >
          <FloatingInput
            label="Approval ID"
            required
            value={approvalId}
            onChange={(event) => {
              setApprovalId(event.target.value);
              setView(undefined);
            }}
          />
          <Flex className="mt-4 justify-end">
            <Button type="submit" className="primary cursor-pointer" disabled={busy}>
              Find approval
            </Button>
          </Flex>
        </form>
      )}
      {lease.state === 'held' && saved.state === 'empty' && mode === 'maker' && !view && (
        <form
          className="mt-6"
          onSubmit={(event) => {
            event.preventDefault();
            void prepare();
          }}
        >
          {initialPolicyId && (
            <Button
              type="button"
              className="secondary cursor-pointer"
              disabled={
                busy || currentPolicy.isFetching || !z.uuidv7().safeParse(initialPolicyId).success
              }
              onClick={() => void useCurrentPolicy()}
            >
              Use current policy as starting point
            </Button>
          )}
          <div className="grid gap-x-4 md:grid-cols-2">
            <div className="my-4">
              <FloatingChakraSelect
                label="Policy change"
                required
                placeholder="Choose a change"
                value={mutation}
                options={[
                  { value: 'CREATE', label: 'Create' },
                  { value: 'REVISE', label: 'Revise' },
                  { value: 'SUSPEND', label: 'Suspend' },
                  { value: 'REVOKE', label: 'Revoke' },
                ]}
                onChange={(value) => {
                  if (
                    value === 'CREATE' ||
                    value === 'REVISE' ||
                    value === 'SUSPEND' ||
                    value === 'REVOKE'
                  ) {
                    setMutation(value);
                    setExpectedRevision(value === 'CREATE' ? '0' : '');
                  }
                }}
              />
            </div>
            <FloatingInput
              label="Policy ID"
              required
              value={policyId}
              onChange={(event) => setPolicyId(event.target.value)}
            />
            <FloatingInput
              label="Expected revision"
              required
              inputMode="numeric"
              value={expectedRevision}
              onChange={(event) => setExpectedRevision(event.target.value)}
            />
            <div className="flex items-center">
              <Button
                type="button"
                className="secondary cursor-pointer"
                onClick={() => setPolicyId(uuidV7())}
                disabled={mutation !== 'CREATE'}
              >
                Generate policy ID
              </Button>
            </div>
            {defining &&
              fields.map(([key, label]) => (
                <FloatingInput
                  key={key}
                  label={label}
                  required
                  value={values[key] ?? ''}
                  inputMode={numeric.has(key) ? 'numeric' : undefined}
                  onChange={(event) =>
                    setValues((previous) => ({ ...previous, [key]: event.target.value }))
                  }
                />
              ))}
            <SearchCombobox
              label="Independent checker"
              placeholder="Search users"
              value={checker}
              items={checkerItems}
              loading={checkers.isFetching}
              onSearch={(value) => {
                setChecker('');
                setSearch(value);
              }}
              onSelect={setChecker}
            />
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
          {defining && (
            <Text className="text-sm text-[var(--ui-muted)]">
              Use UTC timestamps with milliseconds. Overlap must be shorter than the recovery
              reserve, and the reserve must be shorter than the renewal lead time.
            </Text>
          )}
          {checkers.isError && (
            <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
              Checkers are unavailable in this workspace.
            </Text>
          )}
          <Flex className="mt-5 justify-end">
            <Button
              type="submit"
              className="primary cursor-pointer"
              disabled={busy || !checkers.data}
            >
              Review policy change
            </Button>
          </Flex>
        </form>
      )}
      {shown && (
        <Box className="mt-6">
          <h2>{shown.mutation} policy review</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Policy" help="The exact renewal policy identifier.">
              <CopyValue value={shown.policyId} label="policy ID" />
            </DetailRow>
            <DetailRow label="Expected revision" help="The revision bound to this candidate.">
              {shown.body.expectedRevision}
            </DetailRow>
            <DetailRow label="Candidate digest" help="The immutable policy change digest.">
              <CopyValue value={shown.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow label="Maker" help="The principal who prepared this change.">
              <CopyValue value={shown.makerPrincipalId} label="maker ID" />
            </DetailRow>
            <DetailRow label="Checker" help="The independent reviewer.">
              <CopyValue value={shown.checkerPrincipalId} label="checker ID" />
            </DetailRow>
            <DetailRow label="Reason" help="The reason recorded for the change.">
              {shown.body.reason}
            </DetailRow>
            {view?.approval && (
              <DetailRow label="Approval" help="The owner-recorded approval state.">
                <StatusBadge label={view.approval.state} />
              </DetailRow>
            )}
            {view?.candidateState && (
              <DetailRow label="Candidate" help="The owner-recorded candidate state.">
                <StatusBadge label={view.candidateState} />
              </DetailRow>
            )}
          </dl>
          {shown.body.definition && (
            <details className="mt-5 text-sm">
              <summary className="cursor-pointer text-[var(--ui-link)]">
                View proposed definition
              </summary>
              <dl className="mt-3 max-w-[1000px]">
                {fields.map(([key, label]) => (
                  <DetailRow
                    key={key}
                    label={label}
                    help="The value in the exact reviewed policy definition."
                  >
                    {String(shown.body.definition?.[key] ?? '')}
                  </DetailRow>
                ))}
              </dl>
            </details>
          )}
          <Flex className="mt-5 flex-wrap justify-end gap-2">
            {mode === 'maker' &&
              saved.state === 'saved' &&
              !pending &&
              !original?.approvalId &&
              original?.reviewToken && (
                <Button
                  className="primary cursor-pointer"
                  disabled={busy}
                  onClick={() => void submit()}
                >
                  Request approval
                </Button>
              )}
            {view?.canApprove && !pending && (
              <Button
                className="primary cursor-pointer"
                disabled={busy || verificationBlocked}
                onClick={() => void decide('APPROVE')}
              >
                Verify and approve
              </Button>
            )}
            {view?.canCommit && !pending && (
              <Button
                className="primary cursor-pointer"
                disabled={busy || verificationBlocked}
                onClick={() => void decide('COMMIT')}
              >
                Verify and commit
              </Button>
            )}
          </Flex>
        </Box>
      )}
      {view?.operation && (
        <Text className="mt-5 text-sm text-[var(--ui-muted)]">
          Original operation: {view.operation.state} · {view.operation.truthState}
        </Text>
      )}
      {completed && mode === 'maker' && saved.state === 'empty' && (
        <Flex className="mt-5 justify-end">
          <Button
            className="secondary cursor-pointer"
            onClick={() => {
              setView(undefined);
              setCompleted(false);
              setStatus('');
            }}
          >
            Start another policy change
          </Button>
        </Flex>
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
