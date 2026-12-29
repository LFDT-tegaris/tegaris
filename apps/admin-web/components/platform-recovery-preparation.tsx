'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import {
  platformRecoverySourceView,
  platformRecoveryDraftView,
  platformRecoveryReceiptView,
} from '../lib/platform-recovery-views';
import { usePlatformRecoveryCeremonyLease } from '../lib/use-workflow-lease';
import { digestJson } from '../lib/deployment-transaction';
import { FloatingInput } from './floating-field';
import { CopyValue } from './copy-value';

const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  contextEpoch: z.string(),
});
type Actor = z.infer<typeof actorSchema>;
type Source = z.infer<typeof platformRecoverySourceView>;
const originalKey = 'openpc:platform-recovery-creation:v2';
const originalSchema = z.object({
  actor: actorSchema,
  enrollmentId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  replacementId: z.uuidv7(),
  preparationDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
});
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextEpoch === b.contextEpoch
  );
}
function original() {
  try {
    const raw = localStorage.getItem(originalKey);
    if (raw === null) return { state: 'empty' as const };
    const parsed = originalSchema.safeParse(JSON.parse(raw));
    return parsed.success
      ? { state: 'saved' as const, raw, value: parsed.data }
      : { state: 'invalid' as const };
  } catch {
    return { state: 'invalid' as const };
  }
}
export function PlatformRecoveryPreparation({
  actor,
  enrollmentId,
  privacyDomainId,
  source,
}: {
  actor: Actor;
  enrollmentId: string;
  privacyDomainId: string;
  source: Source;
}) {
  const lease = usePlatformRecoveryCeremonyLease(),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [caseInput, setCaseInput] = useState(''),
    [caseId, setCaseId] = useState(''),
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
  const saved = lease.state === 'held' ? original() : { state: 'invalid' as const };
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
    const result = z
      .object({ actor: actorSchema, view: z.unknown() })
      .parse(response.ok ? await response.json() : undefined);
    if (!same(actor, result.actor)) throw Error('Context changed');
    return result.view;
  }
  function archive(raw: string, id: string) {
    if (!lease.isHeld() || localStorage.getItem(originalKey) !== raw)
      throw Error('Original changed');
    const key = `openpc:platform-recovery-creation-history:v2:${id}`,
      prior = localStorage.getItem(key);
    if (prior !== null && prior !== raw) throw Error('History changed');
    if (prior === null) localStorage.setItem(key, raw);
    if (localStorage.getItem(key) !== raw) throw Error('History unavailable');
    localStorage.removeItem(originalKey);
    revision((v) => v + 1);
  }
  async function create() {
    if (
      running.current ||
      !lease.isHeld() ||
      original().state !== 'empty' ||
      actor.principalId !== source.source.executorPrincipalId
    )
      return;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    const run = new AbortController();
    controller.current = run;
    try {
      await current(run.signal);
      const latest = platformRecoverySourceView.parse(await post({ kind: 'SOURCE' }, run.signal));
      const digest = await digestJson(source.preparation);
      if (
        latest.enrollmentId !== enrollmentId ||
        latest.source.executorPrincipalId !== actor.principalId ||
        Date.parse(latest.proposalBefore) <= Date.now() ||
        (await digestJson(latest.preparation)) !== digest ||
        !active.current ||
        !lease.isHeld() ||
        original().state !== 'empty'
      )
        throw Error('Source changed');
      const raw = JSON.stringify({
        actor,
        enrollmentId,
        privacyDomainId,
        replacementId: source.preparation.replacementId,
        preparationDigest: digest,
      });
      localStorage.setItem(originalKey, raw);
      if (localStorage.getItem(originalKey) !== raw) throw Error('Original unavailable');
      dispatched = true;
      const draft = platformRecoveryDraftView.parse(
        await post({ kind: 'CREATE', preparation: latest.preparation }, run.signal),
      );
      if (
        draft.intent.enrollmentId !== enrollmentId ||
        draft.intent.preparation.replacementId !== source.preparation.replacementId ||
        (await digestJson(draft.intent.preparation)) !== digest
      )
        throw Error('Draft changed');
      await current(run.signal);
      if (!active.current) throw Error('Context changed');
      archive(raw, draft.intent.recoveryId);
      setCaseId(draft.intent.recoveryId);
      setStatus('The owner created the draft. It grants no recovery authority.');
    } catch {
      if (active.current) {
        revision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The original creation may have continued. Find its exact case ID with the owner and reconcile it here before another attempt.'
            : 'The case was not created. Read the enrolled source again.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function reconcile() {
    const pending = original(),
      id = caseInput.trim().replace(/^urn:openpc:resource:/u, '');
    if (
      running.current ||
      !lease.isHeld() ||
      pending.state !== 'saved' ||
      !z.uuidv7().safeParse(id).success
    )
      return;
    running.current = true;
    setBusy(true);
    const run = new AbortController();
    controller.current = run;
    try {
      if (
        !same(actor, pending.value.actor) ||
        pending.value.enrollmentId !== enrollmentId ||
        pending.value.privacyDomainId !== privacyDomainId
      )
        throw Error('Original context changed');
      await current(run.signal);
      const result = platformRecoveryReceiptView.parse(
        await post({ kind: 'READ', recoveryId: id }, run.signal),
      );
      if (
        result.enrollmentId !== enrollmentId ||
        result.recoveryId !== id ||
        result.intent.preparation.replacementId !== pending.value.replacementId ||
        (await digestJson(result.intent.preparation)) !== pending.value.preparationDigest
      )
        throw Error('Original changed');
      await current(run.signal);
      if (!active.current) throw Error('Context changed');
      archive(pending.raw, id);
      setCaseId(id);
      setStatus('The exact original case was confirmed by its owner.');
    } catch {
      if (active.current)
        setStatus(
          'The supplied case could not be matched to the saved original. It remains retained.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <h2 className="text-base font-semibold">Prepare administration recovery</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the exact proposed handoff before creating a draft. Separate authenticator proofs and
        two custodians are required to activate a bounded lease.
      </Text>
      <details className="mt-4 text-sm">
        <summary className="cursor-pointer text-[var(--ui-link)]">Review proposed handoff</summary>
        <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
          {JSON.stringify(source.preparation, null, 2)}
        </pre>
      </details>
      {lease.state !== 'held' ? (
        <Text className="mt-3 text-sm">
          Close another recovery ceremony tab or use a browser that supports coordination.
        </Text>
      ) : saved.state !== 'empty' ? (
        <>
          <Text className="mt-3 text-sm">
            A saved original must be reconciled before another case can be created.
          </Text>
          <div className="mt-4 max-w-[550px]">
            <FloatingInput
              label="Original case ID"
              value={caseInput}
              onChange={(event) => setCaseInput(event.target.value)}
            />
          </div>
        </>
      ) : null}
      {caseId && (
        <Text className="mt-4 text-sm">
          Original case: <CopyValue value={caseId} label="recovery case ID" />.{' '}
          <Link
            href={`/platform/recovery/case?enrollment=${encodeURIComponent(enrollmentId)}&privacy=${encodeURIComponent(privacyDomainId)}&recovery=${encodeURIComponent(caseId)}`}
            className="text-[var(--ui-link)]"
          >
            Continue to case
          </Link>
        </Text>
      )}
      <Flex className="mt-4 justify-end">
        <Button
          className="primary cursor-pointer"
          disabled={
            busy ||
            lease.state !== 'held' ||
            (saved.state === 'empty'
              ? actor.principalId !== source.source.executorPrincipalId || !!caseId
              : saved.state !== 'saved')
          }
          onClick={() => void (saved.state === 'saved' ? reconcile() : create())}
        >
          {saved.state === 'saved' ? 'Check original case' : 'Create recovery draft'}
        </Button>
      </Flex>
      {status && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </Box>
  );
}
