'use client';
import { Box, Button, Flex, Text, Textarea } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { localFactAction } from '../../../packages/ui-shell/src/local-runtime-contract';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  factAdmissionKey,
  factAdmissionRecord,
  factOperation,
  type FactAdmissionRecord,
} from '../lib/fact-admission';
import { useFactAdmissionLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { FloatingInput } from './floating-field';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
const artifact = z.object({
  factArtifactId: z.string(),
  artifactDigest: z.string(),
  revision: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
});
const selectedResponse = z.object({
  actor: simulationActor,
  selected: z.object({ artifact, etag: z.string() }).nullable(),
  operation: factOperation.nullable(),
});
export function FactAdmission({
  actor,
  resourceRef,
}: {
  actor: SimulationActor;
  resourceRef: string;
}) {
  const lease = useFactAdmissionLease(),
    active = useRef(true),
    running = useRef(false);
  const verificationBlocked = useGovernedMakerVerification();
  const [loaded, setLoaded] = useState(false),
    [conflict, setConflict] = useState(false),
    [pending, setPending] = useState<FactAdmissionRecord>(),
    [reason, setReason] = useState(''),
    [operationInput, setOperationInput] = useState(''),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [confirmed, setConfirmed] = useState(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const raw = localStorage.getItem(factAdmissionKey),
        record = raw !== null ? factAdmissionRecord.parse(JSON.parse(raw)) : undefined;
      if (record && !sameSimulationActor(record.command.actor, actor)) {
        setConflict(true);
      } else {
        setConflict(false);
        setPending(record);
      }
      setLoaded(true);
    } catch {
      setConflict(true);
      setLoaded(true);
    }
  }, [
    lease.state,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  async function current() {
    if (!active.current || !lease.isHeld()) throw Error('Workspace changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!active.current || !lease.isHeld()) throw Error('Workspace changed');
  }
  async function read(reference: string, operationId?: string) {
    const params = new URLSearchParams({
      view: 'detail',
      resourceRef: reference,
      ...(operationId ? { operationId } : {}),
    });
    const r = await fetch(`/api/v1/ui/fact-workbench?${params}`, {
      cache: 'no-store',
      signal: AbortSignal.timeout(15000),
    });
    const value = selectedResponse.parse(r.ok ? await r.json() : undefined);
    const item = value.selected?.artifact;
    if (
      !sameSimulationActor(value.actor, actor) ||
      !item ||
      item.factArtifactId !== reference ||
      item.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      item.privacyDomainId !== `urn:openpc:privacy-domain:${actor.privacyDomainId}`
    )
      throw Error('Fact context changed');
    await current();
    return value;
  }
  async function observe(original: FactAdmissionRecord) {
    if (!original.operationId) throw Error('No operation ID');
    const value = await read(original.command.resourceRef, original.operationId),
      op = value.operation;
    if (
      !op ||
      op.operationId !== original.operationId ||
      op.resourceRef !== original.command.resourceRef ||
      op.idempotencyKey !== original.command.idempotencyKey
    )
      throw Error('Original operation mismatch');
    await current();
    if (localStorage.getItem(factAdmissionKey) !== JSON.stringify(original))
      throw Error('Original changed');
    setConfirmed(true);
    setStatus(
      `The owner recorded ${op.state}. Current artifact state and runtime installation must be checked separately.`,
    );
  }
  async function submit() {
    if (
      !lease.isHeld() ||
      pending ||
      conflict ||
      running.current ||
      !reason.trim() ||
      verificationBlocked
    )
      return;
    running.current = true;
    setBusy(true);
    let original: FactAdmissionRecord | undefined;
    try {
      await current();
      const before = await read(resourceRef);
      const s = before.selected!;
      const why = reason.trim();
      if (why.length > 1024) throw Error('Reason too long');
      await performGovernedMakerStepUp({
        actor,
        originalRef: resourceRef,
        candidateDigest: s.artifact.artifactDigest,
        step: {
          actionIntentId: localFactAction.actionIntentId,
          actionIntentDigest: localFactAction.actionIntentDigest,
        },
        isCurrent: () =>
          active.current && lease.isHeld() && localStorage.getItem(factAdmissionKey) === null,
        verifyCurrent: current,
      });
      await current();
      const after = await read(resourceRef);
      if (
        !after.selected ||
        after.selected.etag !== s.etag ||
        after.selected.artifact.revision !== s.artifact.revision ||
        after.selected.artifact.artifactDigest !== s.artifact.artifactDigest
      )
        throw Error('Artifact changed');
      original = factAdmissionRecord.parse({
        command: {
          actor,
          resourceRef,
          etag: s.etag,
          idempotencyKey: crypto.randomUUID(),
          body: {
            actionIntentId: localFactAction.downstreamActionIntentId,
            actionIntentDigest: localFactAction.downstreamActionIntentDigest,
            expectedRevision: s.artifact.revision,
            replacementDigest: s.artifact.artifactDigest,
            reason: why,
          },
        },
      });
      if (localStorage.getItem(factAdmissionKey) !== null) throw Error('Original exists');
      localStorage.setItem(factAdmissionKey, JSON.stringify(original));
      if (localStorage.getItem(factAdmissionKey) !== JSON.stringify(original))
        throw Error('Original not retained');
      setPending(original);
      const r = await fetch('/api/v1/ui/fact-workbench', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(original.command),
      });
      const op = factOperation.parse(r.status === 202 ? await r.json() : undefined);
      if (op.resourceRef !== resourceRef || op.idempotencyKey !== original.command.idempotencyKey)
        throw Error('Operation mismatch');
      if (localStorage.getItem(factAdmissionKey) !== JSON.stringify(original))
        throw Error('Original changed');
      original = { ...original, operationId: op.operationId };
      localStorage.setItem(factAdmissionKey, JSON.stringify(original));
      if (localStorage.getItem(factAdmissionKey) !== JSON.stringify(original))
        throw Error('Original not retained');
      setPending(original);
      await current();
      await observe(original);
    } catch {
      setStatus(
        original
          ? 'The original admission may still be running. It remains saved; reconcile its owner operation before considering a retry.'
          : 'The artifact, workspace or authenticator could not be confirmed. No request was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function check() {
    if (!pending?.operationId || running.current) return;
    running.current = true;
    setBusy(true);
    try {
      await observe(pending);
    } catch {
      setStatus(
        'The original operation could not be confirmed. Its saved request remains unchanged.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function findOriginal() {
    if (!pending || pending.operationId || running.current || !lease.isHeld()) return;
    const parsed = z.uuidv7().safeParse(
      operationInput
        .trim()
        .replace(/^urn:openpc:operation:/u, '')
        .toLowerCase(),
    );
    if (!parsed.success) {
      setStatus('Enter the original operation UUID or operation reference.');
      return;
    }
    running.current = true;
    setBusy(true);
    setStatus('');
    try {
      const value = await read(pending.command.resourceRef, parsed.data);
      if (
        !value.operation ||
        value.operation.operationId !== parsed.data ||
        value.operation.resourceRef !== pending.command.resourceRef ||
        value.operation.idempotencyKey !== pending.command.idempotencyKey ||
        localStorage.getItem(factAdmissionKey) !== JSON.stringify(pending)
      )
        throw Error('Original operation mismatch');
      const next = factAdmissionRecord.parse({ ...pending, operationId: parsed.data });
      localStorage.setItem(factAdmissionKey, JSON.stringify(next));
      if (localStorage.getItem(factAdmissionKey) !== JSON.stringify(next))
        throw Error('Original not retained');
      setPending(next);
      await observe(next);
    } catch {
      setStatus('The operation could not be confirmed. The original remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  function finish() {
    if (!pending?.operationId || !confirmed || !lease.isHeld()) return;
    try {
      const raw = JSON.stringify(pending),
        key = `openpc:fact-admission-completed:v1:${pending.operationId}`;
      if (localStorage.getItem(factAdmissionKey) !== raw) throw Error('Original changed');
      const prior = localStorage.getItem(key);
      if (prior !== null && prior !== raw) throw Error('Archive conflict');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || localStorage.getItem(factAdmissionKey) !== raw)
        throw Error('Archive unavailable');
      localStorage.removeItem(factAdmissionKey);
      setPending(undefined);
      setConfirmed(false);
      setStatus('The completed admission request was preserved.');
    } catch {
      setStatus('The original remains saved because its archive could not be confirmed.');
    }
  }
  if (lease.state === 'checking' || (lease.state === 'held' && !loaded))
    return (
      <Box className="mt-6 h-20 animate-pulse rounded bg-[var(--ui-subtle)]" aria-busy="true" />
    );
  if (lease.state !== 'held')
    return (
      <Box className="state">
        <h2>Admission workflow unavailable</h2>
        <p>Another new-UI admission is open, or browser coordination is unavailable.</p>
        <Button onClick={lease.retry}>Check again</Button>
      </Box>
    );
  if (conflict)
    return (
      <Box className="state">
        <h2>Saved admission needs attention</h2>
        <p>A saved request belongs to another context or cannot be read. It remains unchanged.</p>
      </Box>
    );
  if (pending && pending.command.resourceRef !== resourceRef)
    return (
      <Box className="state">
        <h2>Another admission is saved</h2>
        <Link href={`/facts/${pending.command.resourceRef.slice(-36)}`}>
          Open the original artifact
        </Link>
      </Box>
    );
  return (
    <Box className="mt-6 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
      <h2>Admit candidate</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        The owner validates the current candidate and signs admission. Older Workbench tabs do not
        share this screen’s coordination.
      </Text>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {pending ? (
        <Text className="mt-4 text-sm">
          Original request retained.{' '}
          {pending.operationId ? (
            <>
              Operation <CopyValue value={pending.operationId} label="admission operation ID" />.
            </>
          ) : (
            'The response did not include an operation ID; reconcile with the owner before retrying.'
          )}
        </Text>
      ) : (
        <label className="mt-4 grid gap-2 text-sm">
          Reason{' '}
          <Textarea
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            maxLength={1024}
          />
        </label>
      )}
      {status ? (
        <Text role="status" className="mt-3 text-sm">
          {status}
        </Text>
      ) : null}
      {pending && !pending.operationId && (
        <form
          className="mt-4 max-w-[560px]"
          onSubmit={(event) => {
            event.preventDefault();
            void findOriginal();
          }}
        >
          <FloatingInput
            label="Original operation ID"
            value={operationInput}
            onChange={(event) => setOperationInput(event.target.value)}
          />
          <Flex className="mt-3 justify-end">
            <Button type="submit" className="secondary" disabled={busy || !operationInput.trim()}>
              Match original operation
            </Button>
          </Flex>
        </form>
      )}
      <Flex className="mt-4 justify-end gap-2">
        {pending?.operationId ? (
          <Button className="secondary" disabled={busy} onClick={() => void check()}>
            Check original operation
          </Button>
        ) : null}
        {pending && confirmed ? (
          <Button className="secondary" disabled={busy} onClick={finish}>
            Finish review
          </Button>
        ) : null}
        {!pending ? (
          <Button
            className="primary"
            disabled={busy || verificationBlocked || !reason.trim()}
            onClick={() => void submit()}
          >
            Verify and admit candidate
          </Button>
        ) : null}
      </Flex>
    </Box>
  );
}
