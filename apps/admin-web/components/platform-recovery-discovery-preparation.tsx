'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  discoveryCertificateRecoverySourceView,
  discoveryCertificateRecoveryDraftView,
  discoveryCertificateRecoveryReceiptView,
} from '../lib/platform-recovery-views';
import { digestJson } from '../lib/deployment-transaction';
import { usePlatformRecoveryCeremonyLease } from '../lib/use-workflow-lease';
import { FloatingInput } from './floating-field';
import { CopyValue } from './copy-value';
const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  contextEpoch: z.string(),
});
type Actor = z.infer<typeof actorSchema>;
type Source = z.infer<typeof discoveryCertificateRecoverySourceView>;
const key = 'openpc:platform-recovery-creation:v2';
const originalSchema = z.object({
  kind: z.literal('DISCOVERY'),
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
    const raw = localStorage.getItem(key);
    if (raw === null) return { state: 'empty' as const };
    const value = originalSchema.safeParse(JSON.parse(raw));
    return value.success
      ? { state: 'saved' as const, raw, value: value.data }
      : { state: 'invalid' as const };
  } catch {
    return { state: 'invalid' as const };
  }
}
function sourceBody(source: Source) {
  return { source: source.source, certificateRecovery: source.certificateRecovery };
}
async function matchesIntent(
  intent: z.infer<typeof discoveryCertificateRecoveryReceiptView>['intent'],
  source: Source,
) {
  return (
    intent.enrollmentId === source.enrollmentId &&
    (await digestJson(intent.certificateRecovery)) ===
      (await digestJson(source.certificateRecovery))
  );
}
export function PlatformRecoveryDiscoveryPreparation({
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
      body: JSON.stringify({
        enrollmentId,
        privacyDomainId,
        command,
        purpose: 'DISCOVERY_CERTIFICATE_REPLACEMENT',
      }),
      signal,
    });
    const result = z
      .object({ actor: actorSchema, view: z.unknown() })
      .parse(response.ok ? await response.json() : undefined);
    if (!same(actor, result.actor)) throw Error('Context changed');
    return result.view;
  }
  function archive(raw: string, id: string) {
    if (!lease.isHeld() || localStorage.getItem(key) !== raw) throw Error('Original changed');
    const history = `openpc:platform-recovery-creation-history:v2:${id}`,
      prior = localStorage.getItem(history);
    if (prior !== null && prior !== raw) throw Error('History changed');
    if (prior === null) localStorage.setItem(history, raw);
    if (localStorage.getItem(history) !== raw) throw Error('History unavailable');
    localStorage.removeItem(key);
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
      const latest = discoveryCertificateRecoverySourceView.parse(
          await post({ kind: 'SOURCE' }, run.signal),
        ),
        digest = await digestJson(sourceBody(source));
      if (
        latest.enrollmentId !== enrollmentId ||
        latest.source.executorPrincipalId !== actor.principalId ||
        (await digestJson(sourceBody(latest))) !== digest ||
        !active.current ||
        !lease.isHeld() ||
        original().state !== 'empty'
      )
        throw Error('Source changed');
      const raw = JSON.stringify({
        kind: 'DISCOVERY',
        actor,
        enrollmentId,
        privacyDomainId,
        replacementId: enrollmentId,
        preparationDigest: digest,
      });
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw) throw Error('Original unavailable');
      dispatched = true;
      const draft = discoveryCertificateRecoveryDraftView.parse(
        await post({ kind: 'CREATE' }, run.signal),
      );
      if (!(await matchesIntent(draft.intent, source))) throw Error('Draft changed');
      await current(run.signal);
      if (!active.current) throw Error('Context changed');
      archive(raw, draft.intent.recoveryId);
      setCaseId(draft.intent.recoveryId);
      setStatus(
        'The owner created the discovery certificate recovery draft; it grants no authority.',
      );
    } catch {
      if (active.current) {
        revision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The original case may have been created. Find its owner case ID and reconcile it before another attempt.'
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
    const saved = original(),
      id = caseInput.trim().replace(/^urn:openpc:resource:/u, '');
    if (
      running.current ||
      !lease.isHeld() ||
      saved.state !== 'saved' ||
      !z.uuidv7().safeParse(id).success
    )
      return;
    running.current = true;
    setBusy(true);
    const run = new AbortController();
    controller.current = run;
    try {
      if (
        !same(actor, saved.value.actor) ||
        saved.value.enrollmentId !== enrollmentId ||
        saved.value.privacyDomainId !== privacyDomainId
      )
        throw Error('Original context changed');
      await current(run.signal);
      const latest = discoveryCertificateRecoverySourceView.parse(
        await post({ kind: 'SOURCE' }, run.signal),
      );
      if (
        latest.enrollmentId !== enrollmentId ||
        (await digestJson(sourceBody(latest))) !== saved.value.preparationDigest
      )
        throw Error('Source changed');
      const value = discoveryCertificateRecoveryReceiptView.parse(
        await post({ kind: 'READ', recoveryId: id }, run.signal),
      );
      if (
        value.enrollmentId !== enrollmentId ||
        value.recoveryId !== id ||
        !['DRAFT', 'REQUESTED', 'ACTIVE'].includes(value.state) ||
        !(await matchesIntent(value.intent, latest))
      )
        throw Error('Original changed');
      await current(run.signal);
      if (!active.current) throw Error('Context changed');
      archive(saved.raw, id);
      setCaseId(id);
      setStatus('The exact original discovery certificate recovery case was confirmed.');
    } catch {
      if (active.current)
        setStatus('The case could not be matched to the saved original. It remains retained.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const link = (id: string) =>
    `/platform/recovery/case?enrollment=${encodeURIComponent(enrollmentId)}&privacy=${encodeURIComponent(privacyDomainId)}&recovery=${encodeURIComponent(id)}&purpose=DISCOVERY_CERTIFICATE_REPLACEMENT`;
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <h2 className="text-base font-semibold">Prepare discovery certificate recovery</h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the exact predecessor and successor certificate binding. Independent custodians must
        approve before the exact successor is committed.
      </Text>
      <details className="mt-4 text-sm">
        <summary className="cursor-pointer text-[var(--ui-link)]">
          Review certificate binding
        </summary>
        <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
          {JSON.stringify(sourceBody(source), null, 2)}
        </pre>
      </details>
      {lease.state !== 'held' ? (
        <Text className="mt-3 text-sm">
          Close another recovery ceremony tab or use a browser that supports coordination.
        </Text>
      ) : saved.state !== 'empty' ? (
        <>
          <Text className="mt-3 text-sm">
            A saved original must be reconciled before creating another case.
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
          <Link href={link(caseId)} className="text-[var(--ui-link)]">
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
          {saved.state === 'saved'
            ? 'Check original case'
            : 'Create discovery certificate recovery draft'}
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
