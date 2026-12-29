'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { digestJson } from '../lib/deployment-transaction';
import { legacyDeploymentPresent } from '../lib/deployment-custody';
import { activationGovernanceOriginalPresent } from '../lib/activation-governance';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { lifecycleOriginalPresent } from '../lib/release-maker';
import { occurrenceStageKey } from '../lib/occurrence-stage-custody';
import { usePolicyReleaseLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { BackLink } from './back-link';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { useSession } from './session';

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/),
  revisionValue = z.string().regex(/^[1-9][0-9]{0,18}$/),
  ref = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/);
const previewSchema = z.object({
  releaseBundleId: ref,
  releaseRevision: revisionValue,
  policyVersionId: z.uuidv7(),
  targetGenerationDigest: digest,
  dependencyClosureDigest: digest,
  simulationId: z.uuidv7(),
  simulationInputDigest: digest,
  simulationResultDigest: digest,
  factGenerationDigest: digest,
  matchedTargetCount: z.string().regex(/^(0|[1-9][0-9]*)$/),
  totalTargetCount: revisionValue,
  targets: z
    .array(
      z.object({
        targetId: z.uuidv7(),
        expectedRevision: revisionValue,
        expectedPredecessorDigest: digest.nullable(),
        configurationDigest: digest,
        providerProfileId: z.uuidv7(),
        projectionPlanId: z.uuidv7().nullable(),
        configuredMatch: z.boolean(),
      }),
    )
    .min(1)
    .max(256),
  activationPreviewDigest: digest,
});
const reviewSchema = z.object({
  stageReviewToken: z.string().min(80).max(65536),
  preview: previewSchema,
});
const operationSchema = z.object({
  operationId: z.uuid(),
  actionIntentId: z.literal('ACT-ACTIVATION_OCCURRENCES_CREATE_RESOURCE-V1'),
  intentDigest: z.literal(
    'sha256:ab25e0e1acc4faa65753906943f99e359ef60e4f90cd70f8cfb72bfd4e9c0dfd',
  ),
  idempotencyKey: z.string().min(16).max(128),
  resourceRef: ref,
  revision: z.literal('1'),
  state: z.literal('ACCEPTED'),
  truthState: z.literal('SUCCESS'),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
const originalSchema = z
  .object({
    actor: simulationActor,
    phase: z.enum(['STAGING', 'STAGED']),
    preview: previewSchema,
    stageReviewToken: z.string().min(80).max(65536),
    reason: z.string().min(10).max(1024),
    resourceReservationId: z.uuidv7().optional(),
    operation: operationSchema.optional(),
  })
  .refine((v) => (v.phase === 'STAGED' ? !!v.operation : !v.operation));
type Review = z.infer<typeof reviewSchema>;
type Original = z.infer<typeof originalSchema>;
const historyKey = 'openpc:occurrence-stage-history:v1';
function matches(value: Original) {
  try {
    const raw = localStorage.getItem(occurrenceStageKey);
    return (
      !!raw &&
      JSON.stringify(originalSchema.parse(JSON.parse(raw))) ===
        JSON.stringify(originalSchema.parse(value))
    );
  } catch {
    return false;
  }
}
async function validPreview(value: Review, releaseId: string, expectedRevision: string) {
  const p = value.preview,
    { activationPreviewDigest, ...source } = p;
  return (
    p.releaseBundleId === `urn:openpc:resource:${releaseId}` &&
    p.releaseRevision === expectedRevision &&
    p.totalTargetCount === String(p.targets.length) &&
    p.matchedTargetCount === String(p.targets.filter((t) => t.configuredMatch).length) &&
    p.targets.every((t) => !t.configuredMatch || t.expectedPredecessorDigest !== null) &&
    (await digestJson(source)) === activationPreviewDigest
  );
}
export function OccurrenceStage() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Release']} status="Loading workspace…" />;
  if (!session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT' || !actor.success)
    return (
      <Box className="state">
        <h2>Participant context required</h2>
      </Box>
    );
  return <Scoped key={`${actor.data.sessionId}:${actor.data.contextEpoch}`} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const lease = usePolicyReleaseLease(),
    [original, setOriginal] = useState<Original | null>(),
    [releaseId, setReleaseId] = useState(''),
    [revision, setRevision] = useState(''),
    [reason, setReason] = useState(''),
    [reservation, setReservation] = useState(''),
    [review, setReview] = useState<Review>(),
    [targetPage, setTargetPage] = useState(0),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    if (lease.state !== 'held') return;
    try {
      const raw = localStorage.getItem(occurrenceStageKey);
      setOriginal(raw !== null ? originalSchema.parse(JSON.parse(raw)) : null);
    } catch {
      setOriginal(undefined);
      setMessage('Saved staging request could not be read. It remains unchanged.');
    }
  }, [lease.state, actor.sessionId, actor.contextEpoch]);
  async function current() {
    if (!lease.isHeld()) throw Error('Workspace changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!lease.isHeld()) throw Error('Workspace changed');
  }
  async function previewOwner() {
    const id = z.uuidv7().parse(releaseId.trim()),
      expected = revisionSchema(),
      why = z.string().trim().min(10).max(1024).parse(reason),
      reserved = reservation.trim() ? z.uuidv7().parse(reservation.trim()) : undefined;
    await current();
    const response = await fetch('/api/v1/ui/policy-release-workbench', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        command: 'PREVIEW_OCCURRENCE',
        releaseId: id,
        expectedRevision: expected,
        reason: why,
        ...(reserved ? { resourceReservationId: reserved } : {}),
      }),
    });
    const result = reviewSchema.parse(response.status === 201 ? await response.json() : undefined);
    if (!(await validPreview(result, id, expected))) throw Error('Preview changed');
    await current();
    return result;
  }
  function revisionSchema() {
    return revisionValue.parse(revision.trim());
  }
  async function prepare() {
    if (busy || original !== null || !lease.isHeld()) return;
    setBusy(true);
    setReview(undefined);
    try {
      if (
        lifecycleOriginalPresent(actor) ||
        activationGovernanceOriginalPresent() ||
        legacyDeploymentPresent()
      )
        throw Error('Original exists');
      const value = await previewOwner();
      if (
        lifecycleOriginalPresent(actor) ||
        activationGovernanceOriginalPresent() ||
        legacyDeploymentPresent()
      )
        throw Error('Original exists');
      setReview(value);
      setMessage('Review the exact target cohort. Staging does not activate the policy.');
    } catch {
      setMessage(
        'The current release or target preview could not be confirmed. No staging request was sent.',
      );
    } finally {
      setBusy(false);
    }
  }
  async function stage() {
    if (busy || !review || original !== null || !lease.isHeld()) return;
    setBusy(true);
    let pending: Original | undefined,
      confirmed = false,
      dispatched = false;
    try {
      if (
        lifecycleOriginalPresent(actor) ||
        activationGovernanceOriginalPresent() ||
        legacyDeploymentPresent()
      )
        throw Error('Original exists');
      const fresh = await previewOwner();
      if ((await digestJson(fresh.preview)) !== (await digestJson(review.preview)))
        throw Error('Targets changed');
      await current();
      if (
        lifecycleOriginalPresent(actor) ||
        activationGovernanceOriginalPresent() ||
        legacyDeploymentPresent()
      )
        throw Error('Original exists');
      pending = originalSchema.parse({
        actor,
        phase: 'STAGING',
        preview: fresh.preview,
        stageReviewToken: fresh.stageReviewToken,
        reason: reason.trim(),
        ...(reservation.trim() ? { resourceReservationId: reservation.trim() } : {}),
      });
      if (localStorage.getItem(occurrenceStageKey) !== null) throw Error('Original exists');
      localStorage.setItem(occurrenceStageKey, JSON.stringify(pending));
      if (!matches(pending)) throw Error('Original not retained');
      setOriginal(pending);
      dispatched = true;
      const response = await fetch('/api/v1/ui/policy-release-workbench', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'STAGE_OCCURRENCE',
          stageReviewToken: pending.stageReviewToken,
        }),
      });
      const operation = operationSchema.parse(
        response.status === 202 ? await response.json() : undefined,
      );
      if (!lease.isHeld() || !matches(pending)) throw Error('Original changed');
      const next = originalSchema.parse({ ...pending, phase: 'STAGED', operation });
      localStorage.setItem(occurrenceStageKey, JSON.stringify(next));
      if (!matches(next)) throw Error('Original not retained');
      setOriginal(next);
      confirmed = true;
      await current();
      setMessage(
        'The owner accepted this occurrence. Activation and runtime adoption are separate.',
      );
    } catch {
      setMessage(
        confirmed
          ? 'The owner returned an operation, but the session could not be confirmed. The original remains saved.'
          : dispatched
            ? 'The original staging request is unconfirmed. Preserve it and check the owner before another request.'
            : 'The preview or session changed. No staging request was sent.',
      );
    } finally {
      setBusy(false);
    }
  }
  async function retain() {
    if (
      !original ||
      original.phase !== 'STAGED' ||
      !sameSimulationActor(original.actor, actor) ||
      busy
    )
      return;
    setBusy(true);
    try {
      await current();
      if (!matches(original)) throw Error('Original changed');
      const raw = localStorage.getItem(historyKey),
        history = raw !== null ? z.array(originalSchema).parse(JSON.parse(raw)) : [],
        normalized = originalSchema.parse(original);
      const prior = history.find(
        (v) => v.operation?.operationId === normalized.operation?.operationId,
      );
      if (prior && JSON.stringify(prior) !== JSON.stringify(normalized))
        throw Error('History mismatch');
      if (!prior) history.push(normalized);
      localStorage.setItem(historyKey, JSON.stringify(history));
      if (
        !z
          .array(originalSchema)
          .parse(JSON.parse(localStorage.getItem(historyKey) ?? 'null'))
          .some((v) => JSON.stringify(v) === JSON.stringify(normalized)) ||
        !matches(original) ||
        !lease.isHeld()
      )
        throw Error('History unavailable');
      localStorage.removeItem(occurrenceStageKey);
      setOriginal(null);
      setReview(undefined);
      setMessage('The staging original was retained.');
    } catch {
      setMessage('The original could not be retained. It remains saved.');
    } finally {
      setBusy(false);
    }
  }
  const own = original && sameSimulationActor(original.actor, actor),
    shown = own ? original.preview : review?.preview;
  function edit(fn: () => void) {
    fn();
    setReview(undefined);
    setTargetPage(0);
    setMessage('');
  }
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/lifecycle/activations">Policy activations</BackLink>
      <h1>Stage an activation occurrence</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review current targets for a published release. Staging records intent; independent approval
        and activation remain separate.
      </Text>
      {lease.state !== 'held' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another lifecycle workflow is open, or browser coordination is unavailable.
        </Text>
      )}
      {original && !own && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved staging request belongs to another workspace. Preserve it.
        </Text>
      )}
      {own && original.phase === 'STAGING' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          The original staging request is unconfirmed. Do not submit another.
        </Text>
      )}
      {original === null && (
        <form
          className="mt-6"
          onSubmit={(e) => {
            e.preventDefault();
            void prepare();
          }}
        >
          <div className="grid gap-x-4 md:grid-cols-2">
            <FloatingInput
              label="Published release ID"
              required
              value={releaseId}
              onChange={(e) => edit(() => setReleaseId(e.target.value))}
            />
            <FloatingInput
              label="Release revision"
              required
              value={revision}
              onChange={(e) => edit(() => setRevision(e.target.value))}
            />
            <div className="md:col-span-2">
              <FloatingTextarea
                label="Staging reason"
                required
                value={reason}
                maxLength={1024}
                onChange={(e) => edit(() => setReason(e.target.value))}
              />
            </div>
            <FloatingInput
              label="Reserved occurrence operation ID"
              value={reservation}
              onChange={(e) => edit(() => setReservation(e.target.value))}
            />
          </div>
          <Flex className="mt-4 justify-end">
            <Button className="primary" type="submit" disabled={busy || lease.state !== 'held'}>
              Review current targets
            </Button>
          </Flex>
        </form>
      )}
      {shown && (
        <section className="mt-6 border-t border-[var(--ui-border)] pt-5">
          <h2 className="text-base font-semibold">Reviewed target cohort</h2>
          <dl className="mt-3">
            <DetailRow label="Release" help="The exact published release.">
              <CopyValue value={shown.releaseBundleId} label="release" />
            </DetailRow>
            <DetailRow label="Release revision" help="The owner revision reviewed for staging.">
              {shown.releaseRevision}
            </DetailRow>
            <DetailRow
              label="Configuration matches"
              help="A configuration match does not prove runtime access."
            >
              {shown.matchedTargetCount} / {shown.totalTargetCount}
            </DetailRow>
            <DetailRow label="Preview digest" help="The exact current target cohort preview.">
              <CopyValue value={shown.activationPreviewDigest} label="preview digest" />
            </DetailRow>
          </dl>
          <Flex className="mt-5 mb-3 items-center">
            <Text className="text-sm text-[var(--ui-muted)]">Targets in this preview</Text>
            <CursorPagination
              canPrevious={targetPage > 0}
              canNext={(targetPage + 1) * 10 < shown.targets.length}
              onPrevious={() => setTargetPage((page) => Math.max(0, page - 1))}
              onNext={() => setTargetPage((page) => page + 1)}
            />
          </Flex>
          <DataTable>
            <thead>
              <tr>
                <th>Target</th>
                <th>Revision</th>
                <th>Provider</th>
                <th>Configuration</th>
              </tr>
            </thead>
            <tbody>
              {shown.targets.slice(targetPage * 10, targetPage * 10 + 10).map((target) => (
                <tr key={target.targetId}>
                  <td>
                    <CopyValue value={target.targetId} label="runtime target" />
                  </td>
                  <td>{target.expectedRevision}</td>
                  <td>
                    <CopyValue value={target.providerProfileId} label="provider" />
                  </td>
                  <td>{target.configuredMatch ? 'Matched' : 'Not matched'}</td>
                </tr>
              ))}
            </tbody>
          </DataTable>
          <details className="mt-3 text-sm">
            <summary className="cursor-pointer text-[var(--ui-link)]">
              View exact target details
            </summary>
            <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
              {JSON.stringify(shown.targets, null, 2)}
            </pre>
          </details>
        </section>
      )}
      {own && original.phase === 'STAGED' && original.operation && (
        <Text className="mt-4 text-sm">
          The saved operation recorded an occurrence.{' '}
          <Link
            className="text-[var(--ui-link)]"
            href={`/lifecycle/activations/${original.operation.resourceRef.slice(-36)}`}
          >
            View occurrence
          </Link>
        </Text>
      )}
      {message && (
        <Text role="status" className="mt-4 text-sm">
          {message}
        </Text>
      )}
      <Flex className="mt-5 justify-end gap-2">
        {review && original === null && (
          <Button
            className="primary"
            disabled={busy || lease.state !== 'held'}
            onClick={() => void stage()}
          >
            Stage reviewed occurrence
          </Button>
        )}
        {own && original.phase === 'STAGED' && (
          <Button variant="outline" disabled={busy} onClick={() => void retain()}>
            Retain and finish
          </Button>
        )}
      </Flex>
    </Box>
  );
}
