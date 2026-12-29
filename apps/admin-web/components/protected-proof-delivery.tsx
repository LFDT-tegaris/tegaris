'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { digestJson } from '../lib/deployment-transaction';
import { protectedObjectBinding, protectedProofSource } from '../lib/protected-proof';
import {
  archiveProtectedDelivery,
  readProtectedDelivery,
  saveProtectedDelivery,
} from '../lib/protected-delivery-custody';
import { evidenceOriginalPresent } from '../lib/evidence-custody';
import { evidenceExportOriginalPresent } from '../lib/evidence-export-custody';
import { interactionOriginalPresent } from '../lib/interaction-custody';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionKey,
  readerAdmissionDraftKey,
  readerAdmissionDecisionKey,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { useReaderAdmissionLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { EvidenceTabs } from './evidence-tabs';
import Link from 'next/link';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { DetailsSkeleton } from './details-skeleton';
const reference = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u),
  digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const access = z
  .object({
    accessRef: reference,
    participantId: z.string(),
    privacyDomainId: z.string(),
    object: protectedObjectBinding,
    purpose: z.string(),
    caseReference: z.string(),
    recipientPrincipalId: z.uuidv7(),
    expiresAt: z.iso.datetime({ precision: 6 }),
    state: z.enum(['AVAILABLE', 'CONSUMED', 'EXPIRED']),
    creationOperationId: z.uuidv7(),
    consumptionOperationId: z.uuidv7().nullable(),
    revision: z.string(),
    createdAt: z.string(),
    updatedAt: z.string(),
  })
  .strict();
const operation = z
  .object({
    operationId: z.uuidv7(),
    resourceRef: reference,
    actionIntentId: z.string(),
    idempotencyKey: z.string(),
    state: z.literal('SUCCEEDED'),
    truthState: z.literal('SUCCESS'),
  })
  .passthrough();
const selection = z
  .object({ actorKey: digest, access, accessDigest: digest, operation: operation.optional() })
  .strict();
const result = z
  .object({
    operation,
    disclosure: z
      .object({
        version: z.literal('OPENPC_PROTECTED_IDENTITY_PROOF_V1'),
        participantId: z.string(),
        privacyDomainId: z.string(),
        source: protectedProofSource,
        assertionBase64: z.string().min(4).max(87384),
        coseSign1Base64: z.string().min(4).max(87384),
      })
      .strict()
      .nullable(),
  })
  .strict();
function conflicting() {
  try {
    return (
      evidenceOriginalPresent() ||
      evidenceExportOriginalPresent() ||
      interactionOriginalPresent() ||
      providerQualificationDraftPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent() ||
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      localStorage.getItem(readerAdmissionDecisionKey) !== null
    );
  } catch {
    return true;
  }
}
export function ProtectedProofDelivery() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Protected access']} status="Loading workspace…" />
    );
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to inspect protected access.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const lease = useReaderAdmissionLease(),
    [id, setId] = useState(''),
    [view, setView] = useState<z.infer<typeof selection>>(),
    [status, setStatus] = useState(''),
    [busy, setBusy] = useState(false),
    [visible, setVisible] = useState(true),
    [, setRevision] = useState(0),
    active = useRef(true),
    running = useRef(false),
    visibleRef = useRef(true),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    const hide = () => {
      visibleRef.current = false;
      setVisible(false);
      setView(undefined);
      setId('');
      controller.current?.abort();
    };
    const focus = () => {
      visibleRef.current = true;
      setVisible(true);
    };
    const visibility = () => {
      if (document.visibilityState !== 'visible') hide();
    };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      active.current = false;
      controller.current?.abort();
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, []);
  const saved =
    lease.state === 'held' ? readProtectedDelivery(actor) : { state: 'conflict' as const };
  async function exact(accessId: string, signal: AbortSignal, reconcile = false) {
    const response = await fetch(
      `/api/v1/ui/protected-proof-workbench?${new URLSearchParams({ accessId, ...(reconcile ? { reconcile: '1' } : {}) })}`,
      { cache: 'no-store', signal },
    );
    const selected = selection.parse(response.ok ? await response.json() : undefined),
      expectedActor = await digestJson({
        participantId: actor.participantId,
        privacyDomainId: actor.privacyDomainId,
        principalId: actor.principalId,
        sessionId: actor.sessionId,
        contextEpoch: actor.contextEpoch,
      });
    if (
      selected.actorKey !== expectedActor ||
      selected.access.accessRef !== `urn:openpc:resource:${accessId}` ||
      selected.access.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      selected.access.privacyDomainId !== actor.privacyDomainId ||
      selected.access.recipientPrincipalId !== actor.principalId ||
      (await digestJson(selected.access)) !== selected.accessDigest
    )
      throw Error('Protected access changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    if (!visibleRef.current || !lease.isHeld()) throw Error('Workspace changed');
    return selected;
  }
  async function inspect() {
    if (running.current || !visibleRef.current || !lease.isHeld() || saved.state === 'conflict')
      return;
    const accessId =
      saved.state === 'saved'
        ? saved.value.accessId
        : id.trim().replace(/^urn:openpc:resource:/u, '');
    if (!z.uuidv7().safeParse(accessId).success) {
      setStatus('Enter the exact protected access UUID.');
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    setView(undefined);
    try {
      const selected = await exact(accessId, run.signal, saved.state === 'saved');
      if (saved.state === 'saved') {
        if (selected.actorKey !== saved.value.actorKey) throw Error('Actor changed');
        if (
          selected.access.state === 'CONSUMED' &&
          selected.access.consumptionOperationId &&
          selected.operation?.operationId === selected.access.consumptionOperationId &&
          selected.operation.resourceRef === selected.access.accessRef &&
          selected.operation.actionIntentId === 'ACT-PROTECTED_PROOF_ACCESS_CONSUME_RESOURCE-V1' &&
          selected.operation.idempotencyKey === `protected-delivery-${saved.value.requestKey}`
        ) {
          archiveProtectedDelivery(saved.raw, selected.operation.operationId);
          setRevision((v) => v + 1);
          setStatus('The original delivery was consumed. The proof cannot be delivered again.');
        } else
          setStatus(
            'The original delivery is not confirmed. Keep it and check again; do not submit another delivery.',
          );
      } else {
        setView(selected);
        setStatus(
          selected.access.state === 'AVAILABLE'
            ? 'Review the exact approved access before consuming it.'
            : 'This access is not available for delivery.',
        );
      }
    } catch {
      if (active.current)
        setStatus(
          'The exact protected access could not be confirmed. Any original delivery remains saved.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function consume() {
    if (
      !view ||
      saved.state !== 'empty' ||
      running.current ||
      !lease.isHeld() ||
      !visibleRef.current ||
      conflicting() ||
      view.access.state !== 'AVAILABLE' ||
      Date.parse(view.access.expiresAt) <= Date.now()
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      const fresh = await exact(view.access.accessRef.slice(-36), run.signal);
      if (
        fresh.accessDigest !== view.accessDigest ||
        fresh.access.state !== 'AVAILABLE' ||
        Date.parse(fresh.access.expiresAt) <= Date.now() ||
        conflicting()
      )
        throw Error('Access changed');
      const original = {
          actor,
          accessId: fresh.access.accessRef.slice(-36),
          actorKey: fresh.actorKey,
          accessDigest: fresh.accessDigest,
          requestKey: crypto.randomUUID(),
        },
        raw = saveProtectedDelivery(original);
      setRevision((v) => v + 1);
      dispatched = true;
      const response = await fetch('/api/v1/ui/protected-proof-workbench', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          accessId: original.accessId,
          actorKey: original.actorKey,
          accessDigest: original.accessDigest,
          requestKey: original.requestKey,
        }),
        signal: run.signal,
      });
      if (!response.ok) throw Error('Delivery unknown');
      const data: unknown = await response.json();
      if (z.object({ truthState: z.literal('UNKNOWN') }).safeParse(data).success)
        throw Error('Delivery unknown');
      const delivered = result.parse(data);
      if (
        delivered.operation.resourceRef !== fresh.access.accessRef ||
        delivered.operation.actionIntentId !== 'ACT-PROTECTED_PROOF_ACCESS_CONSUME_RESOURCE-V1' ||
        delivered.operation.idempotencyKey !== `protected-delivery-${original.requestKey}`
      )
        throw Error('Operation changed');
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!visibleRef.current || !lease.isHeld()) throw Error('Workspace changed');
      if (
        delivered.disclosure &&
        (delivered.disclosure.participantId !== actor.participantId ||
          delivered.disclosure.privacyDomainId !== actor.privacyDomainId ||
          (await digestJson(delivered.disclosure)) !== fresh.access.object.objectDigest ||
          (await digestJson(delivered.disclosure.source)) !==
            (await digestJson(fresh.access.object.source)))
      )
        throw Error('Disclosure changed');
      archiveProtectedDelivery(raw, delivered.operation.operationId);
      setRevision((v) => v + 1);
      setView(undefined);
      if (delivered.disclosure) {
        const url = URL.createObjectURL(
          new Blob([JSON.stringify(delivered.disclosure, null, 2)], { type: 'application/json' }),
        );
        const link = document.createElement('a');
        link.href = url;
        link.download = `protected-proof-${original.accessId}.json`;
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        setStatus(
          'The original delivery was consumed and the download was started. It cannot be replayed.',
        );
      } else
        setStatus('The original delivery was already consumed. Proof bytes cannot be replayed.');
    } catch {
      if (active.current) {
        setView(undefined);
        setRevision((v) => v + 1);
        setStatus(
          dispatched
            ? 'The delivery outcome is unknown. Check the original access before any further action.'
            : 'The access could not be confirmed. No delivery was sent.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <Flex className="page-head flex-wrap justify-between gap-4">
        <Box>
          <h1>Protected proof delivery</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Review an independently approved access. Delivery is bound to its recipient and session
            and can be consumed once.
          </Text>
        </Box>
        <Flex className="gap-2">
          <Button asChild className="secondary cursor-pointer">
            <Link href="/evidence/manage?kind=protected-proof-retention">Retain proof</Link>
          </Button>
          <Button asChild className="primary cursor-pointer">
            <Link href="/evidence/manage?kind=protected-proof-access">Request access</Link>
          </Button>
        </Flex>
      </Flex>
      <EvidenceTabs selected="protected" />
      {!visible ? (
        <Text className="mt-6 text-sm text-[var(--ui-muted)]">
          Protected access is hidden while this window is inactive.
        </Text>
      ) : lease.state !== 'held' ? (
        <Box className="state mt-6">
          <h2>Delivery unavailable</h2>
          <p>Close another governed request tab or use a browser that supports coordination.</p>
        </Box>
      ) : saved.state === 'conflict' ? (
        <Box className="state mt-6">
          <h2>Saved delivery needs attention</h2>
          <p>The original belongs to another context or cannot be read. It has not been changed.</p>
        </Box>
      ) : (
        <>
          {saved.state === 'empty' && conflicting() && (
            <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
              Another governed original needs attention before delivery.
            </Text>
          )}
          {saved.state === 'empty' && (
            <FloatingInput
              label="Protected access ID"
              required
              value={id}
              onChange={(event) => {
                setId(event.target.value);
                setView(undefined);
              }}
            />
          )}
          <Flex className="mt-4 justify-end">
            <Button disabled={busy} onClick={() => void inspect()}>
              {saved.state === 'saved' ? 'Check original delivery' : 'Read protected access'}
            </Button>
          </Flex>
          {status && (
            <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
              {status}
            </Text>
          )}
          {view && (
            <>
              <dl className="mt-5">
                <DetailRow label="State" help="The access owner state.">
                  <StatusBadge label={view.access.state} />
                </DetailRow>
                <DetailRow label="Purpose" help="The approved disclosure purpose.">
                  {view.access.purpose}
                </DetailRow>
                <DetailRow label="Case" help="The approved case reference.">
                  {view.access.caseReference}
                </DetailRow>
                <DetailRow label="Object" help="The exact protected object and version.">
                  <CopyValue value={view.access.object.objectRef} label="object reference" /> ·{' '}
                  {view.access.object.objectVersion}
                </DetailRow>
                <DetailRow label="Recipient" help="The approved principal.">
                  <CopyValue value={view.access.recipientPrincipalId} label="recipient" />
                </DetailRow>
                <DetailRow label="Expires" help="The access validity deadline.">
                  {new Date(view.access.expiresAt).toLocaleString()}
                </DetailRow>
              </dl>
              <Flex className="mt-5 justify-end">
                <Button
                  className="primary cursor-pointer"
                  disabled={busy || conflicting() || view.access.state !== 'AVAILABLE'}
                  onClick={() => void consume()}
                >
                  Consume once and download proof
                </Button>
              </Flex>
            </>
          )}
        </>
      )}
    </Box>
  );
}
