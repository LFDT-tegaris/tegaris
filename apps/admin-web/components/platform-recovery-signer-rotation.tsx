'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  identityEnvelopeRecoveryReceiptView,
  identityEnvelopeRecoveryRotationCreationView,
  identityEnvelopeRecoveryRotationQueueView,
} from '../lib/platform-recovery-views';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  contextEpoch: z.string(),
});
type Actor = z.infer<typeof actorSchema>;
type Receipt = z.infer<typeof identityEnvelopeRecoveryReceiptView>;
const pendingKey = 'openpc:identity-envelope-rotation-pending:v2';
const pendingSchema = z.object({
  actor: actorSchema,
  enrollmentId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  recoveryId: z.uuidv7(),
  rotationId: z.uuidv7(),
  expectedRevision: z.string().regex(/^[1-9][0-9]{0,18}$/u),
  idempotencyKey: z.string().regex(/^envelope-recovery-[0-9a-f-]{36}$/u),
});
const phaseKey = 'openpc:identity-envelope-recovery-phase:v1';
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextEpoch === b.contextEpoch
  );
}
export function signerRotationOriginalPresent() {
  try {
    return localStorage.getItem(pendingKey) !== null;
  } catch {
    return true;
  }
}
function pending() {
  try {
    const raw = localStorage.getItem(pendingKey);
    if (raw === null) return { state: 'empty' as const };
    const value = pendingSchema.safeParse(JSON.parse(raw));
    return value.success
      ? { state: 'saved' as const, raw, value: value.data }
      : { state: 'invalid' as const };
  } catch {
    return { state: 'invalid' as const };
  }
}
function originalPhase(scope: string, revision: string) {
  const raw = localStorage.getItem(phaseKey);
  let map: Record<string, unknown>;
  try {
    const parsed = raw !== null ? JSON.parse(raw) : {};
    if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') throw Error();
    map = parsed;
  } catch {
    throw Error('Saved rotation phases unavailable');
  }
  const key = JSON.stringify([scope, revision]),
    found = map[key];
  if (found !== undefined) {
    if (typeof found !== 'string' || !/^envelope-recovery-[0-9a-f-]{36}$/u.test(found))
      throw Error('Invalid original phase');
    return found;
  }
  const value = 'envelope-recovery-' + crypto.randomUUID();
  map[key] = value;
  if (localStorage.getItem(phaseKey) !== raw) throw Error('Phase changed');
  localStorage.setItem(phaseKey, JSON.stringify(map));
  return value;
}
export function PlatformRecoverySignerRotation({
  actor,
  enrollmentId,
  privacyDomainId,
  initial,
  lease,
  allowed,
  onBusyChange,
}: {
  actor: Actor;
  enrollmentId: string;
  privacyDomainId: string;
  initial: Receipt;
  lease: { state: string; isHeld: () => boolean };
  allowed: boolean;
  onBusyChange: (busy: boolean) => void;
}) {
  const [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [creation, setCreation] =
      useState<z.infer<typeof identityEnvelopeRecoveryRotationCreationView>>(),
    [queue, setQueue] = useState<z.infer<typeof identityEnvelopeRecoveryRotationQueueView>>(),
    [, revision] = useState(0),
    active = useRef(true),
    running = useRef(false),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  const saved = lease.state === 'held' ? pending() : { state: 'invalid' as const };
  async function current(signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
    const value = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(actorSchema)
      .parse(response.ok ? await response.json() : undefined);
    if (!same(actor, value)) throw Error('Context changed');
  }
  async function post(command: unknown, signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/platform-recovery-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enrollmentId, privacyDomainId, command }),
      signal,
    });
    const value = z
      .object({ actor: actorSchema, view: z.unknown() })
      .parse(response.ok ? await response.json() : undefined);
    if (!same(actor, value.actor)) throw Error('Context changed');
    return value.view;
  }
  async function verify(signal: AbortSignal) {
    await current(signal);
    const value = identityEnvelopeRecoveryReceiptView.parse(
        await post({ kind: 'READ', recoveryId: initial.recoveryId }, signal),
      ),
      now = Date.now();
    if (
      value.recoveryId !== initial.recoveryId ||
      value.enrollmentId !== enrollmentId ||
      value.intentDigest !== initial.intentDigest ||
      value.intent.rotationId !== initial.intent.rotationId ||
      value.actors.executorPrincipalId !== actor.principalId ||
      value.state !== 'ACTIVE' ||
      value.authority !== 'IDENTITY_ENVELOPE_SIGNER_REPAIR_ONLY' ||
      value.expired ||
      value.enrollmentState !== 'ACTIVE' ||
      value.receivingTrustState !== 'ACTIVE' ||
      !value.lease ||
      value.lease.recoveryId !== value.recoveryId ||
      value.lease.enrollmentId !== enrollmentId ||
      value.lease.rotationId !== value.intent.rotationId ||
      Date.parse(value.lease.validFrom) > now ||
      Date.parse(value.lease.validUntil) <= now
    )
      throw Error('Repair lease unavailable');
    await current(signal);
    if (!active.current || !lease.isHeld()) throw Error('Context changed');
    return value;
  }
  function phaseScope() {
    return JSON.stringify([
      actor.participantId,
      actor.principalId,
      enrollmentId,
      privacyDomainId,
      initial.recoveryId,
      initial.intent.rotationId,
    ]);
  }
  async function readRotation() {
    if (running.current || !lease.isHeld() || !allowed) return;
    running.current = true;
    onBusyChange(true);
    setBusy(true);
    const run = new AbortController();
    controller.current = run;
    try {
      await verify(run.signal);
      const value = identityEnvelopeRecoveryRotationCreationView.parse(
        await post({ kind: 'ROTATION_CREATE', recoveryId: initial.recoveryId }, run.signal),
      );
      if (
        value.recoveryId !== initial.recoveryId ||
        value.enrollmentId !== enrollmentId ||
        value.rotationId !== initial.intent.rotationId
      )
        throw Error('Rotation changed');
      await current(run.signal);
      if (!active.current || !lease.isHeld()) throw Error('Context changed');
      setCreation(value);
      setStatus('The reserved rotation was read from its owner.');
    } catch {
      if (active.current)
        setStatus('The reserved rotation could not be confirmed. Read the original case again.');
    } finally {
      running.current = false;
      onBusyChange(false);
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function advance() {
    if (running.current || !lease.isHeld() || !allowed || !creation) return;
    running.current = true;
    onBusyChange(true);
    setBusy(true);
    const run = new AbortController();
    controller.current = run;
    let dispatched = false;
    try {
      await verify(run.signal);
      const existing = pending();
      if (existing.state === 'invalid') throw Error('Original unavailable');
      let raw: string, value: z.infer<typeof pendingSchema>;
      if (existing.state === 'saved') {
        value = existing.value;
        raw = existing.raw;
        if (
          !same(value.actor, actor) ||
          value.enrollmentId !== enrollmentId ||
          value.privacyDomainId !== privacyDomainId ||
          value.recoveryId !== initial.recoveryId ||
          value.rotationId !== initial.intent.rotationId
        )
          throw Error('Original changed');
      } else {
        const expectedRevision =
          queue?.state === 'COMMITTED' && queue.result
            ? queue.result.revision
            : creation.currentRevision;
        value = {
          actor,
          enrollmentId,
          privacyDomainId,
          recoveryId: initial.recoveryId,
          rotationId: initial.intent.rotationId,
          expectedRevision,
          idempotencyKey: originalPhase(phaseScope(), expectedRevision),
        };
        raw = JSON.stringify(value);
        if (!active.current || !lease.isHeld() || pending().state !== 'empty')
          throw Error('Context changed');
        localStorage.setItem(pendingKey, raw);
        if (localStorage.getItem(pendingKey) !== raw) throw Error('Original unavailable');
      }
      dispatched = true;
      const result = identityEnvelopeRecoveryRotationQueueView.parse(
        await post(
          {
            kind: 'ROTATION_ADVANCE',
            recoveryId: value.recoveryId,
            expectedRevision: value.expectedRevision,
            idempotencyKey: value.idempotencyKey,
          },
          run.signal,
        ),
      );
      if (
        result.recoveryId !== value.recoveryId ||
        result.rotationId !== value.rotationId ||
        result.fromRevision !== value.expectedRevision
      )
        throw Error('Phase changed');
      await current(run.signal);
      if (!active.current || !lease.isHeld() || localStorage.getItem(pendingKey) !== raw)
        throw Error('Original changed');
      setQueue(result);
      if (result.state === 'COMMITTED') {
        const history = `openpc:identity-envelope-rotation-history:v2:${result.operationId}`,
          prior = localStorage.getItem(history);
        if (prior !== null && prior !== raw) throw Error('History changed');
        if (prior === null) localStorage.setItem(history, raw);
        if (localStorage.getItem(history) !== raw) throw Error('History unavailable');
        localStorage.removeItem(pendingKey);
        revision((v) => v + 1);
        setStatus('The owner confirmed the committed rotation phase.');
      } else
        setStatus(
          'The original rotation phase remains pending. Reconcile the same phase before continuing.',
        );
    } catch {
      if (active.current) {
        revision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The phase may have continued. Reconcile the saved original before another phase.'
            : 'The rotation phase was not sent. Verify the original case and lease.',
        );
      }
    } finally {
      running.current = false;
      onBusyChange(false);
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const live =
    initial.state === 'ACTIVE' &&
    initial.authority === 'IDENTITY_ENVELOPE_SIGNER_REPAIR_ONLY' &&
    !!initial.lease &&
    Date.parse(initial.lease.validUntil) > Date.now() &&
    !initial.expired &&
    initial.actors.executorPrincipalId === actor.principalId;
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <h2 className="text-base font-semibold">Signer rotation</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Each phase retains its original identity until the owner confirms the result. Rotation does
        not grant ordinary permissions; post-review remains separate.
      </Text>
      {saved.state === 'invalid' && (
        <Text className="mt-3 text-sm">
          Saved rotation custody is unavailable or belongs to another workspace.
        </Text>
      )}
      {creation && (
        <Box className="mt-4 text-sm">
          <Text>
            Rotation: <CopyValue value={creation.rotationId} label="rotation ID" />
          </Text>
          <Text className="mt-2">
            Phase: <StatusBadge label={queue?.result?.state ?? creation.currentState} /> · Revision{' '}
            {queue?.result?.revision ?? creation.currentRevision}
          </Text>
          {queue && (
            <>
              <Text className="mt-2">
                Original operation: <CopyValue value={queue.operationId} label="operation ID" /> ·{' '}
                <StatusBadge label={queue.state} />
              </Text>
              <Text className="mt-2">
                {queue.fromState} → {queue.toState}. Permission effect: NONE.
              </Text>
              {queue.attempts.map((attempt) => (
                <Text key={attempt.attemptId} className="mt-1">
                  {attempt.method}: {attempt.state}
                  {attempt.ambiguityKind ? ` (${attempt.ambiguityKind})` : ''}
                </Text>
              ))}
            </>
          )}
          {(queue?.result?.state ?? creation.currentState) === 'CUTOVER_FENCED' && (
            <Text className="mt-3">
              Activate the governed Platform Root envelope under the selected signer before
              observation and old-key retirement.{' '}
              <Link className="text-[var(--ui-link)]" href="/platform/participants">
                Open Platform administration
              </Link>
            </Text>
          )}
        </Box>
      )}
      <Flex className="mt-4 flex-wrap justify-end gap-2">
        <Button
          className="secondary cursor-pointer"
          disabled={busy || !allowed || lease.state !== 'held' || !live}
          onClick={() => void readRotation()}
        >
          Read reserved rotation
        </Button>
        {creation && (
          <Button
            className="primary cursor-pointer"
            disabled={
              busy ||
              !allowed ||
              lease.state !== 'held' ||
              !live ||
              saved.state === 'invalid' ||
              queue?.state === 'FAILED' ||
              queue?.result?.state === 'COMPLETE' ||
              (!queue && creation.currentState === 'COMPLETE')
            }
            onClick={() => void advance()}
          >
            {saved.state === 'saved' || (queue && queue.state !== 'COMMITTED')
              ? 'Reconcile original phase'
              : 'Advance rotation'}
          </Button>
        )}
      </Flex>
      {status && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </Box>
  );
}
