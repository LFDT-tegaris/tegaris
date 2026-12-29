'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  createRuntimeTargetSchema,
  operationResponseSchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { digestJson } from './deployment-transaction';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { factSourceReference } from './fact-source-kind';
import { loadTargetRecord } from './event-targets';
import { readerAdmissionPresent, legacyReaderAdmissionPresent } from './reader-admission';
import {
  readerSetupKey,
  readerSetupDraftKey,
  legacyReaderSetupPresent,
  readerSetupReviewFresh,
} from './reader-setup';
import { projectionSetupPresent } from './projection-setup';
import { runtimeActivationPresent } from './runtime-activation-setup';
import { useReaderAdmissionLease } from './use-workflow-lease';
import { verifySessionActor } from './verify-session-actor';
import {
  matchesRuntimeDiscoveryOriginal,
  readRuntimeDiscoveryDraft,
  readRuntimeDiscoveryOriginal,
  runtimeDiscoveryAction,
  runtimeDiscoveryDraft,
  runtimeDiscoveryDraftKey,
  runtimeDiscoveryHistoryPrefix,
  runtimeDiscoveryKey,
  runtimeDiscoveryOriginal,
  type RuntimeDiscoveryOriginal,
} from './runtime-discovery';

type Draft = z.infer<typeof runtimeDiscoveryDraft>;
export function useRuntimeDiscovery(actor: SimulationActor) {
  const lease = useReaderAdmissionLease(),
    running = useRef(false),
    mounted = useRef(false);
  const [saved, setSaved] = useState<RuntimeDiscoveryOriginal | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readRuntimeDiscoveryOriginal());
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      mounted.current = false;
    };
  }, []);
  const own = !!saved && sameSimulationActor(saved.actor, actor);
  function matches(v: RuntimeDiscoveryOriginal) {
    try {
      return JSON.stringify(readRuntimeDiscoveryOriginal()) === JSON.stringify(v);
    } catch {
      return false;
    }
  }
  function save(v: RuntimeDiscoveryOriginal) {
    runtimeDiscoveryOriginal.parse(v);
    localStorage.setItem(runtimeDiscoveryKey, JSON.stringify(v));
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
        runtimeActivationPresent() ||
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
  async function prepare(raw: Draft) {
    await run(async () => {
      if (
        !loaded ||
        saved !== null ||
        readRuntimeDiscoveryOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readRuntimeDiscoveryDraft()) !== JSON.stringify(raw) ||
        !sameSimulationActor(raw.actor, actor) ||
        !raw.reason.trim() ||
        (raw.targetId.trim() && !z.uuidv7().safeParse(raw.targetId.trim()).success)
      )
        throw Error('Draft changed');
      const requestKey = crypto.randomUUID(),
        preparedAt = Date.now();
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (
        !lease.isHeld() ||
        readRuntimeDiscoveryOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readRuntimeDiscoveryDraft()) !== JSON.stringify(raw)
      )
        throw Error('Context changed');
      const response = z
        .object({
          actor: simulationActor,
          preview: createRuntimeTargetSchema,
          authority: z.literal('NONE'),
          reviewToken: z.string().min(80).max(1000000),
        })
        .parse(
          await post({
            command: 'PREVIEW_RUNTIME',
            requestKey,
            ...(raw.targetId.trim() ? { targetRuntimeId: raw.targetId.trim() } : {}),
            reason: raw.reason.trim(),
          }),
        );
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      const candidate = response.preview,
        candidateDigest = await digestJson(candidate);
      if (
        !sameSimulationActor(response.actor, actor) ||
        candidate.resourceId !== (raw.targetId.trim() || undefined) ||
        candidate.reason !== raw.reason.trim() ||
        candidate.participantId !== `urn:openpc:participant:${actor.participantId}` ||
        candidate.actionIntentId !== runtimeDiscoveryAction.id ||
        candidate.actionIntentDigest !== runtimeDiscoveryAction.digest ||
        !lease.isHeld() ||
        readRuntimeDiscoveryOriginal() !== null ||
        otherWork() ||
        JSON.stringify(readRuntimeDiscoveryDraft()) !== JSON.stringify(raw)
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
      localStorage.removeItem(runtimeDiscoveryDraftKey);
      setMessage('Review prepared. Confirm the target identity before recording it.');
    });
  }
  async function reconcile(original: RuntimeDiscoveryOriginal) {
    if (
      !original.operationId ||
      !matches(original) ||
      !lease.isHeld() ||
      !(await matchesRuntimeDiscoveryOriginal(original, actor))
    )
      throw Error('Original changed');
    const r = await fetch(
      `/api/v1/ui/setup-workbench?${new URLSearchParams({ operationId: original.operationId })}`,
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
      op.actionIntentId !== runtimeDiscoveryAction.id ||
      op.idempotencyKey !== `workbench-runtime-${original.requestKey}` ||
      !lease.isHeld() ||
      !matches(original)
    )
      throw Error('Operation changed');
    if (op.state === 'SUCCEEDED' && op.truthState === 'SUCCESS') {
      if (
        !op.resourceRef ||
        !factSourceReference.safeParse(op.resourceRef).success ||
        (original.candidate.resourceId &&
          op.resourceRef !== `urn:openpc:resource:${original.candidate.resourceId}`)
      )
        throw Error('Target unavailable');
      const result = await loadTargetRecord(
        actor,
        op.resourceRef.slice(-36),
        new AbortController().signal,
      );
      if (!lease.isHeld() || !matches(original)) throw Error('Target changed');
      save({
        ...original,
        phase: 'COMPLETE',
        completion: {
          operationId: op.operationId,
          state: op.state,
          truthState: op.truthState,
          resourceRef: op.resourceRef,
          targetState: result.state,
          targetRevision: result.revision,
        },
      });
      setMessage(
        'The original operation and target were confirmed. Authentication and activation remain separate.',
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
        !(await matchesRuntimeDiscoveryOriginal(saved, actor))
      )
        throw Error('Review unavailable');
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
        .parse(await post({ command: 'CREATE_RUNTIME', reviewToken: original.reviewToken }));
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
      const key = runtimeDiscoveryHistoryPrefix + saved.requestKey,
        text = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== text) throw Error('History exists');
      localStorage.setItem(key, text);
      if (localStorage.getItem(key) !== text || !matches(saved))
        throw Error('History not retained');
      localStorage.removeItem(runtimeDiscoveryKey);
      if (localStorage.getItem(runtimeDiscoveryKey) !== null) throw Error('Original retained');
      setSaved(null);
      setMessage('The original was retained.');
    });
  }
  return { lease, saved, loaded, own, busy, message, prepare, submit, check, archive };
}
