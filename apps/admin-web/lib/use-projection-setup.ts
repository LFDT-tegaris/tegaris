'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  operationResponseSchema,
  projectionPlanResponseSchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { digestJson } from './deployment-transaction';
import { factSourceReference } from './fact-source-kind';
import { legacyReaderAdmissionPresent, readerAdmissionPresent } from './reader-admission';
import {
  legacyReaderSetupPresent,
  readerSetupKey,
  readerSetupDraftKey,
  readerSetupReviewFresh,
} from './reader-setup';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { verifySessionActor } from './verify-session-actor';
import { readReaderSource } from './use-reader-admission';
import { runtimeActivationPresent } from './runtime-activation-setup';
import { runtimeDiscoveryPresent } from './runtime-discovery';
import {
  matchesProjectionOriginal,
  projectionCandidate,
  projectionDraft,
  projectionFields,
  projectionOriginal,
  projectionSetupDraftKey,
  projectionSetupHistoryPrefix,
  projectionSetupKey,
  readProjectionDraft,
  readProjectionOriginal,
  type ProjectionOriginal,
} from './projection-setup';

type Draft = z.infer<typeof projectionDraft>;
export async function readProjection(actor: SimulationActor, id: string) {
  const response = await fetch(
    `/api/v1/ui/setup-workbench?${new URLSearchParams({ kind: 'projections', resourceId: id })}`,
    { cache: 'no-store' },
  );
  const value = z
    .object({ actor: simulationActor, result: projectionPlanResponseSchema })
    .parse(response.ok ? await response.json() : undefined);
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.result.projectionPlanId !== `urn:openpc:resource:${id}`
  )
    throw Error('Plan changed');
  await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
  return value.result;
}
export function useProjectionSetup(
  actor: SimulationActor,
  kind: Draft['kind'],
  resourceId: string,
) {
  const lease = useReaderAdmissionLease(),
    running = useRef(false),
    mounted = useRef(false);
  const [saved, setSaved] = useState<ProjectionOriginal | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readProjectionOriginal());
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      mounted.current = false;
    };
  }, []);
  const own =
    !!saved &&
    sameSimulationActor(saved.actor, actor) &&
    saved.fields.kind === kind &&
    (kind === 'projections'
      ? 'indexerProfileId' in saved.fields && saved.fields.indexerProfileId.endsWith(resourceId)
      : 'targetRef' in saved.fields && saved.fields.targetRef.endsWith(resourceId));
  function matches(v: ProjectionOriginal) {
    try {
      return JSON.stringify(readProjectionOriginal()) === JSON.stringify(v);
    } catch {
      return false;
    }
  }
  function save(v: ProjectionOriginal) {
    projectionOriginal.parse(v);
    localStorage.setItem(projectionSetupKey, JSON.stringify(v));
    if (!matches(v)) throw Error('Original not retained');
    if (mounted.current) setSaved(v);
  }
  function otherWork() {
    try {
      return (
        readerAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        legacyReaderSetupPresent() ||
        localStorage.getItem(readerSetupKey) !== null ||
        localStorage.getItem(readerSetupDraftKey) !== null ||
        runtimeActivationPresent() ||
        runtimeDiscoveryPresent()
      );
    } catch {
      return true;
    }
  }
  async function run(fn: () => Promise<void>) {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await fn();
    } catch {
      if (mounted.current)
        setMessage(
          'The request could not be confirmed. Any saved original is preserved; check it before another attempt.',
        );
    } finally {
      running.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  async function post(body: unknown) {
    const r = await fetch('/api/v1/ui/setup-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw Error('Owner unconfirmed');
    return r.json();
  }
  async function currentFields(draft: Draft) {
    const ref = `urn:openpc:resource:${resourceId}`;
    if (kind === 'projections') {
      await readReaderSource(actor, resourceId);
      return projectionFields.parse({
        kind,
        indexerProfileId: ref,
        planDigest: draft.planDigest.trim(),
        reason: draft.reason.trim(),
      });
    }
    const plan = await readProjection(actor, resourceId);
    if (plan.state === 'RETIRED' || plan.planDigest !== draft.planDigest.trim())
      throw Error('Plan changed');
    return projectionFields.parse({
      kind,
      targetRef: ref,
      expectedRevision: plan.revision,
      inputDigest: plan.planDigest,
      reason: draft.reason.trim(),
    });
  }
  async function prepare(raw: Draft) {
    await run(async () => {
      if (
        !loaded ||
        saved !== null ||
        readProjectionOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readProjectionDraft()) !== JSON.stringify(raw) ||
        !sameSimulationActor(raw.actor, actor) ||
        raw.kind !== kind ||
        raw.resourceId !== resourceId
      )
        throw Error('Draft changed');
      const fields = await currentFields(raw),
        candidate = await projectionCandidate(fields),
        requestKey = crypto.randomUUID(),
        preparedAt = Date.now(),
        candidateDigest = await digestJson(candidate);
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !lease.isHeld() ||
        readProjectionOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readProjectionDraft()) !== JSON.stringify(raw)
      )
        throw Error('Context changed');
      const { kind: ignored, reason, ...input } = fields;
      const response = z
        .object({
          actor: simulationActor,
          preview: z.record(z.string(), z.unknown()),
          authority: z.literal('NONE'),
          reviewToken: z.string().min(80).max(1000000),
        })
        .parse(await post({ command: 'PREVIEW_INDEXER', kind, requestKey, fields: input, reason }));
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      const previewDigest = await digestJson(response.preview);
      if (
        !sameSimulationActor(response.actor, actor) ||
        !lease.isHeld() ||
        readProjectionOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readProjectionDraft()) !== JSON.stringify(raw) ||
        previewDigest !== candidateDigest
      )
        throw Error('Preview changed');
      save({
        actor,
        phase: 'PREPARED',
        requestKey,
        preparedAt,
        reviewToken: response.reviewToken,
        fields,
        candidate,
        candidateDigest,
      });
      localStorage.removeItem(projectionSetupDraftKey);
      setMessage('Review prepared. Confirm the exact request before submission.');
    });
  }
  async function reconcile(original: ProjectionOriginal) {
    if (
      !original.operationId ||
      !matches(original) ||
      !lease.isHeld() ||
      !(await matchesProjectionOriginal(original, actor))
    )
      throw Error('Original changed');
    const r = await fetch(
      `/api/v1/ui/setup-workbench?${new URLSearchParams({ kind, operationId: original.operationId })}`,
      { cache: 'no-store' },
    );
    const value = z
      .object({ actor: simulationActor, operation: operationResponseSchema })
      .parse(r.ok ? await r.json() : undefined);
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    const op = value.operation;
    if (
      !sameSimulationActor(value.actor, actor) ||
      op.operationId !== original.operationId ||
      op.actionIntentId !== original.candidate.actionIntentId ||
      op.idempotencyKey !== `workbench-indexer-${original.requestKey}` ||
      !lease.isHeld() ||
      !matches(original)
    )
      throw Error('Operation changed');
    if (op.state === 'SUCCEEDED' && op.truthState === 'SUCCESS') {
      if (!op.resourceRef || !factSourceReference.safeParse(op.resourceRef).success)
        throw Error('Plan unavailable');
      const plan = await readProjection(actor, op.resourceRef.slice(-36)),
        fields = original.fields;
      if (
        (fields.kind === 'projections' &&
          (plan.indexerProfileId !== fields.indexerProfileId ||
            plan.planDigest !== fields.planDigest)) ||
        (fields.kind === 'projection-validation' &&
          (op.resourceRef !== fields.targetRef || plan.planDigest !== fields.inputDigest)) ||
        !lease.isHeld() ||
        !matches(original)
      )
        throw Error('Plan changed');
      save({
        ...original,
        phase: 'COMPLETE',
        completion: {
          operationId: op.operationId,
          state: op.state,
          truthState: op.truthState,
          resourceRef: op.resourceRef,
          planState: plan.state,
          readiness: plan.readiness,
          revision: plan.revision,
        },
      });
      setMessage('The original operation and plan were confirmed. Runtime adoption is separate.');
    } else if (op.state === 'FAILED' && op.truthState === 'FAILED') {
      save({
        ...original,
        phase: 'COMPLETE',
        completion: {
          operationId: op.operationId,
          state: op.state,
          truthState: op.truthState,
          resourceRef: op.resourceRef,
        },
      });
      setMessage(
        'The owner reports the original operation failed. Retain it before starting another.',
      );
    } else setMessage(`Original operation: ${op.state}. Check it again before another attempt.`);
  }
  async function submit() {
    await run(async () => {
      if (
        !saved ||
        !own ||
        saved.phase !== 'PREPARED' ||
        !matches(saved) ||
        otherWork() ||
        !readerSetupReviewFresh(saved.preparedAt) ||
        !(await matchesProjectionOriginal(saved, actor))
      )
        throw Error('Review unavailable');
      if (saved.fields.kind === 'projections') await readReaderSource(actor, resourceId);
      else {
        const plan = await readProjection(actor, resourceId);
        if (
          plan.revision !== saved.fields.expectedRevision ||
          plan.planDigest !== saved.fields.inputDigest ||
          plan.state === 'RETIRED'
        )
          throw Error('Plan changed');
      }
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !lease.isHeld() ||
        !matches(saved) ||
        otherWork() ||
        !readerSetupReviewFresh(saved.preparedAt)
      )
        throw Error('Context changed');
      const original = { ...saved, phase: 'SUBMITTING' as const };
      save(original);
      const response = z
        .object({
          actor: simulationActor,
          operation: z.object({ operationId: z.uuidv7() }).optional(),
          truthState: z.string().optional(),
        })
        .parse(await post({ command: 'EXECUTE_INDEXER', reviewToken: original.reviewToken }));
      if (!sameSimulationActor(response.actor, actor) || !lease.isHeld() || !matches(original))
        throw Error('Original changed');
      if (!response.operation) return;
      const next = { ...original, operationId: response.operation.operationId };
      save(next);
      await reconcile(next);
    });
  }
  async function check() {
    await run(async () => {
      if (!saved || !own || saved.phase !== 'SUBMITTING' || !saved.operationId || !matches(saved))
        throw Error('Original unavailable');
      await reconcile(saved);
    });
  }
  async function archive() {
    await run(async () => {
      if (!saved || !own || !matches(saved) || !['PREPARED', 'COMPLETE'].includes(saved.phase))
        throw Error('Original unavailable');
      const key = projectionSetupHistoryPrefix + saved.requestKey,
        text = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== text) throw Error('History exists');
      localStorage.setItem(key, text);
      if (localStorage.getItem(key) !== text || !matches(saved))
        throw Error('History not retained');
      localStorage.removeItem(projectionSetupKey);
      if (localStorage.getItem(projectionSetupKey) !== null) throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return { lease, saved, loaded, own, busy, message, prepare, submit, check, archive };
}
