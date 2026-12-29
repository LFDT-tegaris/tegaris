'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { operationResponseSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { digestJson } from './deployment-transaction';
import { factSourceReference } from './fact-source-kind';
import { legacyReaderAdmissionPresent, readerAdmissionPresent } from './reader-admission';
import { verifySessionActor } from './verify-session-actor';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { readReaderSource } from './use-reader-admission';
import { projectionSetupPresent } from './projection-setup';
import { runtimeActivationPresent } from './runtime-activation-setup';
import { runtimeDiscoveryPresent } from './runtime-discovery';
import {
  legacyReaderSetupPresent,
  matchesReaderSetupOriginal,
  readReaderSetupDraft,
  readReaderSetupOriginal,
  readerSetupCandidate,
  readerSetupDraftKey,
  readerSetupFields,
  readerSetupHistoryPrefix,
  readerSetupKey,
  readerSetupOriginal,
  readerSetupReviewFresh,
  type ReaderSetupDraftFields,
  type ReaderSetupOriginal,
} from './reader-setup';

export function useReaderSetup(actor: SimulationActor) {
  const lease = useReaderAdmissionLease(),
    running = useRef(false),
    mounted = useRef(false);
  const [saved, setSaved] = useState<ReaderSetupOriginal | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readReaderSetupOriginal());
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      mounted.current = false;
    };
  }, []);
  const own = !!saved && sameSimulationActor(saved.actor, actor);
  function matches(original: ReaderSetupOriginal) {
    try {
      return JSON.stringify(readReaderSetupOriginal()) === JSON.stringify(original);
    } catch {
      return false;
    }
  }
  function save(original: ReaderSetupOriginal) {
    readerSetupOriginal.parse(original);
    localStorage.setItem(readerSetupKey, JSON.stringify(original));
    if (!matches(original)) throw Error('Original not retained');
    if (mounted.current) setSaved(original);
  }
  function otherWork() {
    return (
      readerAdmissionPresent() ||
      legacyReaderAdmissionPresent() ||
      legacyReaderSetupPresent() ||
      projectionSetupPresent() ||
      runtimeActivationPresent() ||
      runtimeDiscoveryPresent()
    );
  }
  async function run(action: () => Promise<void>) {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await action();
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
  async function post(value: unknown) {
    const r = await fetch('/api/v1/ui/setup-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(value),
    });
    if (!r.ok) throw Error('Owner response unconfirmed');
    return r.json();
  }
  async function prepare(raw: ReaderSetupDraftFields) {
    await run(async () => {
      if (!loaded || saved !== null || readReaderSetupOriginal() !== null || otherWork())
        throw Error('Original exists');
      const draft = readReaderSetupDraft();
      if (
        !draft ||
        !sameSimulationActor(draft.actor, actor) ||
        draft.engine !== raw.engine ||
        draft.engineVersion !== raw.engineVersion ||
        draft.methodProfileDigest !== raw.methodProfileDigest ||
        draft.reason !== raw.reason
      )
        throw Error('Draft changed');
      const fields = readerSetupFields.parse({
          engine: raw.engine,
          engineVersion: raw.engineVersion.trim(),
          methodProfileDigest: raw.methodProfileDigest.trim(),
          reason: raw.reason.trim(),
        }),
        candidate = await readerSetupCandidate(actor, fields),
        requestKey = crypto.randomUUID(),
        preparedAt = Date.now();
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (!lease.isHeld() || readReaderSetupOriginal() !== null || otherWork())
        throw Error('Context changed');
      const value = z
        .object({
          actor: simulationActor,
          preview: z.record(z.string(), z.unknown()),
          authority: z.literal('NONE'),
          reviewToken: z.string().min(80).max(1000000),
        })
        .parse(
          await post({
            command: 'PREVIEW_INDEXER',
            kind: 'indexers',
            requestKey,
            fields: {
              engine: fields.engine,
              engineVersion: fields.engineVersion,
              methodProfileDigest: fields.methodProfileDigest,
            },
            reason: fields.reason,
          }),
        );
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      const previewDigest = await digestJson(value.preview);
      const candidateDigest = await digestJson(candidate);
      const current = readReaderSetupDraft();
      if (
        !sameSimulationActor(value.actor, actor) ||
        !lease.isHeld() ||
        readReaderSetupOriginal() !== null ||
        otherWork() ||
        !current ||
        !sameSimulationActor(current.actor, actor) ||
        current.engine !== raw.engine ||
        current.engineVersion !== raw.engineVersion ||
        current.methodProfileDigest !== raw.methodProfileDigest ||
        current.reason !== raw.reason ||
        previewDigest !== candidateDigest
      )
        throw Error('Review changed');
      save({
        actor,
        phase: 'PREPARED',
        requestKey,
        preparedAt,
        reviewToken: value.reviewToken,
        candidate,
        candidateDigest,
      });
      localStorage.removeItem(readerSetupDraftKey);
      setMessage('Review prepared. Confirm the exact reader before submission.');
    });
  }
  async function reconcile(original: ReaderSetupOriginal) {
    if (!original.operationId || !lease.isHeld() || !matches(original))
      throw Error('Original unavailable');
    const fields = {
      engine: original.candidate.engine,
      engineVersion: original.candidate.engineVersion,
      methodProfileDigest: original.candidate.methodProfileDigest,
      reason: original.candidate.reason,
    };
    if (!(await matchesReaderSetupOriginal(original, actor, fields)))
      throw Error('Original changed');
    const params = new URLSearchParams({ kind: 'indexers', operationId: original.operationId }),
      response = await fetch(`/api/v1/ui/setup-workbench?${params}`, { cache: 'no-store' });
    const value = z
      .object({ actor: simulationActor, operation: operationResponseSchema })
      .parse(response.ok ? await response.json() : undefined);
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    if (
      !sameSimulationActor(value.actor, actor) ||
      value.operation.operationId !== original.operationId ||
      value.operation.actionIntentId !== original.candidate.actionIntentId ||
      value.operation.idempotencyKey !== `workbench-indexer-${original.requestKey}` ||
      !lease.isHeld() ||
      !matches(original)
    )
      throw Error('Operation changed');
    const op = value.operation;
    if (op.state === 'SUCCEEDED' && op.truthState === 'SUCCESS') {
      if (!op.resourceRef || !factSourceReference.safeParse(op.resourceRef).success)
        throw Error('Reader reference unavailable');
      const reader = await readReaderSource(actor, op.resourceRef.slice(-36));
      if (
        reader.engine !== original.candidate.engine ||
        reader.engineVersion !== original.candidate.engineVersion ||
        reader.methodProfileDigest !== original.candidate.methodProfileDigest ||
        !lease.isHeld() ||
        !matches(original)
      )
        throw Error('Reader result changed');
      save({
        ...original,
        phase: 'COMPLETE',
        completion: {
          operationId: op.operationId,
          state: op.state,
          truthState: op.truthState,
          resourceRef: op.resourceRef,
          readerState: reader.state,
          readerRevision: reader.revision,
        },
      });
      if (mounted.current)
        setMessage(
          'The original operation and reader were confirmed. Qualification remains separate.',
        );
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
      if (mounted.current)
        setMessage(
          'The owner reports the original operation failed. Retain it before starting another.',
        );
    } else if (mounted.current)
      setMessage(`Original operation: ${op.state}. Check it again before another attempt.`);
  }
  async function submit() {
    await run(async () => {
      if (
        !saved ||
        !own ||
        saved.phase !== 'PREPARED' ||
        !matches(saved) ||
        otherWork() ||
        !readerSetupReviewFresh(saved.preparedAt)
      )
        throw Error('Original unavailable');
      const fields = {
        engine: saved.candidate.engine,
        engineVersion: saved.candidate.engineVersion,
        methodProfileDigest: saved.candidate.methodProfileDigest,
        reason: saved.candidate.reason,
      };
      if (!(await matchesReaderSetupOriginal(saved, actor, fields))) throw Error('Review changed');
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
      const answer = z
        .object({
          actor: simulationActor,
          operation: z.object({ operationId: z.uuidv7() }).optional(),
          truthState: z.string().optional(),
        })
        .parse(await post({ command: 'EXECUTE_INDEXER', reviewToken: original.reviewToken }));
      if (!sameSimulationActor(answer.actor, actor) || !lease.isHeld() || !matches(original))
        throw Error('Original changed');
      if (!answer.operation) return;
      const next = { ...original, operationId: answer.operation.operationId };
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
        throw Error('Original cannot be retained');
      const key = readerSetupHistoryPrefix + saved.requestKey,
        text = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== text) throw Error('History exists');
      localStorage.setItem(key, text);
      if (localStorage.getItem(key) !== text || !matches(saved))
        throw Error('History not retained');
      localStorage.removeItem(readerSetupKey);
      if (localStorage.getItem(readerSetupKey) !== null) throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return { lease, saved, loaded, own, busy, message, prepare, submit, check, archive };
}
