'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { operationResponseSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import { digestJson } from './deployment-transaction';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { loadTargetRecord } from './event-targets';
import { readerAdmissionPresent, legacyReaderAdmissionPresent } from './reader-admission';
import {
  readerSetupKey,
  readerSetupDraftKey,
  legacyReaderSetupPresent,
  readerSetupReviewFresh,
} from './reader-setup';
import { projectionSetupPresent } from './projection-setup';
import { runtimeDiscoveryPresent } from './runtime-discovery';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { verifySessionActor } from './verify-session-actor';
import {
  matchesRuntimeActivationOriginal,
  readRuntimeActivationDraft,
  readRuntimeActivationOriginal,
  runtimeActivationAction,
  runtimeActivationCandidate,
  runtimeActivationDraft,
  runtimeActivationDraftKey,
  runtimeActivationHistoryPrefix,
  runtimeActivationKey,
  runtimeActivationOriginal,
  type RuntimeActivationOriginal,
} from './runtime-activation-setup';

type Draft = z.infer<typeof runtimeActivationDraft>;
export function useRuntimeActivationSetup(actor: SimulationActor, id: string) {
  const lease = useReaderAdmissionLease(),
    running = useRef(false),
    mounted = useRef(false);
  const [saved, setSaved] = useState<RuntimeActivationOriginal | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readRuntimeActivationOriginal());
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
    saved.candidate.targetRef === `urn:openpc:resource:${id}`;
  function matches(v: RuntimeActivationOriginal) {
    try {
      return JSON.stringify(readRuntimeActivationOriginal()) === JSON.stringify(v);
    } catch {
      return false;
    }
  }
  function save(v: RuntimeActivationOriginal) {
    runtimeActivationOriginal.parse(v);
    localStorage.setItem(runtimeActivationKey, JSON.stringify(v));
    if (!matches(v)) throw Error('Original not retained');
    if (mounted.current) setSaved(v);
  }
  function otherWork() {
    try {
      return (
        readerAdmissionPresent() ||
        legacyReaderAdmissionPresent() ||
        legacyReaderSetupPresent() ||
        projectionSetupPresent() ||
        runtimeDiscoveryPresent() ||
        localStorage.getItem(readerSetupKey) !== null ||
        localStorage.getItem(readerSetupDraftKey) !== null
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
  async function target() {
    return loadTargetRecord(actor, id, new AbortController().signal);
  }
  async function prepare(raw: Draft) {
    await run(async () => {
      if (
        !loaded ||
        saved !== null ||
        readRuntimeActivationOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readRuntimeActivationDraft()) !== JSON.stringify(raw) ||
        !sameSimulationActor(raw.actor, actor) ||
        raw.targetId !== id ||
        !raw.reason.trim()
      )
        throw Error('Draft changed');
      const before = await target(),
        action = await runtimeActivationAction(),
        requestKey = crypto.randomUUID(),
        preparedAt = Date.now();
      if (
        !lease.isHeld() ||
        readRuntimeActivationOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readRuntimeActivationDraft()) !== JSON.stringify(raw)
      )
        throw Error('Context changed');
      const response = z
        .object({
          actor: simulationActor,
          preview: runtimeActivationCandidate,
          authority: z.literal('NONE'),
          reviewToken: z.string().min(80).max(1000000),
        })
        .parse(
          await post({
            command: 'PREVIEW_INDEXER',
            kind: 'runtime-activation',
            requestKey,
            fields: { targetRef: `urn:openpc:resource:${id}`, expectedRevision: before.revision },
            reason: raw.reason.trim(),
          }),
        );
      const after = await target(),
        candidate = response.preview,
        candidateDigest = await digestJson(candidate);
      if (
        !sameSimulationActor(response.actor, actor) ||
        candidate.targetRef !== `urn:openpc:resource:${id}` ||
        candidate.expectedRevision !== before.revision ||
        after.revision !== before.revision ||
        candidate.reason !== raw.reason.trim() ||
        candidate.actionIntentId !== action.id ||
        candidate.actionIntentDigest !== action.digest ||
        !lease.isHeld() ||
        readRuntimeActivationOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readRuntimeActivationDraft()) !== JSON.stringify(raw)
      )
        throw Error('Candidate changed');
      save({
        actor,
        phase: 'PREPARED',
        requestKey,
        preparedAt,
        reviewToken: response.reviewToken,
        candidate,
        candidateDigest,
      });
      localStorage.removeItem(runtimeActivationDraftKey);
      setMessage('Review prepared. Confirm the target and generation before submission.');
    });
  }
  async function reconcile(original: RuntimeActivationOriginal) {
    if (
      !original.operationId ||
      !matches(original) ||
      !lease.isHeld() ||
      !(await matchesRuntimeActivationOriginal(original, actor))
    )
      throw Error('Original changed');
    const r = await fetch(
      `/api/v1/ui/setup-workbench?${new URLSearchParams({ kind: 'runtime-activation', operationId: original.operationId })}`,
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
      (op.resourceRef && op.resourceRef !== original.candidate.targetRef) ||
      !lease.isHeld() ||
      !matches(original)
    )
      throw Error('Operation changed');
    if (op.state === 'SUCCEEDED' && op.truthState === 'SUCCESS') {
      if (op.resourceRef !== original.candidate.targetRef) throw Error('Target unavailable');
      const readback = await target();
      if (!lease.isHeld() || !matches(original)) throw Error('Original changed');
      save({
        ...original,
        phase: 'COMPLETE',
        completion: {
          operationId: op.operationId,
          state: op.state,
          truthState: op.truthState,
          targetState: readback.state,
          targetRevision: readback.revision,
          desiredGenerationDigest: readback.desiredGenerationDigest,
          activeGenerationDigest: readback.activeGenerationDigest,
        },
      });
      setMessage(
        readback.desiredGenerationDigest === original.candidate.replacementDigest
          ? 'The original operation and target were confirmed. Current serving and effective access remain separate.'
          : 'The original operation succeeded. The target now has a newer desired generation.',
      );
    } else if (op.state === 'FAILED' && op.truthState === 'FAILED') {
      save({
        ...original,
        phase: 'COMPLETE',
        completion: { operationId: op.operationId, state: op.state, truthState: op.truthState },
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
        !(await matchesRuntimeActivationOriginal(saved, actor))
      )
        throw Error('Review unavailable');
      const current = await target();
      if (current.revision !== saved.candidate.expectedRevision) throw Error('Target changed');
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
      const key = runtimeActivationHistoryPrefix + saved.requestKey,
        text = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== text) throw Error('History exists');
      localStorage.setItem(key, text);
      if (localStorage.getItem(key) !== text || !matches(saved))
        throw Error('History not retained');
      localStorage.removeItem(runtimeActivationKey);
      if (localStorage.getItem(runtimeActivationKey) !== null) throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return { lease, saved, loaded, own, busy, message, prepare, submit, check, archive };
}
