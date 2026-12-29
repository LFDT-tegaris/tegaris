'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  platformRecoveryChallengeView,
  platformRecoveryReceiptView,
} from '../lib/platform-recovery-views';
import { usePlatformRecoveryCeremonyLease } from '../lib/use-workflow-lease';
import { PlatformRecoveryDiscoveryRotation } from './platform-recovery-discovery-rotation';
import { discoveryRotationOriginalPresent } from './platform-recovery-discovery-governance';
import { localRootExpiryRecoveryReceiptView } from '../lib/platform-recovery-views';
import {
  identityEnvelopeRecoveryReceiptView,
  discoveryCertificateRecoveryReceiptView,
} from '../lib/platform-recovery-views';
import {
  PlatformRecoverySignerRotation,
  signerRotationOriginalPresent,
} from './platform-recovery-signer-rotation';

const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  contextEpoch: z.string(),
});
type Actor = z.infer<typeof actorSchema>;
type Receipt =
  | z.infer<typeof platformRecoveryReceiptView>
  | z.infer<typeof localRootExpiryRecoveryReceiptView>
  | z.infer<typeof identityEnvelopeRecoveryReceiptView>
  | z.infer<typeof discoveryCertificateRecoveryReceiptView>;
type Phase = 'REQUEST' | 'APPROVE' | 'ACTIVATE';
const pendingKey = 'openpc:platform-recovery-proof:v2';
const pendingSchema = z.object({
  actor: actorSchema,
  enrollmentId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  recoveryId: z.uuidv7(),
  intentDigest: z.string(),
  phase: z.enum(['REQUEST', 'APPROVE', 'ACTIVATE', 'CLOSE']),
  challengeId: z.uuid(),
});
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextEpoch === b.contextEpoch
  );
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
function decode(value: string) {
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (c) =>
    c.charCodeAt(0),
  ).buffer;
}
function encode(value: ArrayBuffer) {
  return btoa(String.fromCharCode(...new Uint8Array(value)))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '');
}
async function assertion(challenge: z.infer<typeof platformRecoveryChallengeView>) {
  if (
    typeof PublicKeyCredential === 'undefined' ||
    !navigator.credentials ||
    challenge.rpId !== window.location.hostname ||
    Date.parse(challenge.expiresAt) <= Date.now()
  )
    throw Error('Authenticator unavailable');
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: decode(challenge.challenge),
      rpId: challenge.rpId,
      allowCredentials: challenge.credentialIds.map((id) => ({
        type: 'public-key' as const,
        id: decode(id),
      })),
      userVerification: 'required',
      timeout: Math.max(1, Math.min(300000, Date.parse(challenge.expiresAt) - Date.now())),
    },
  });
  if (!(credential instanceof PublicKeyCredential)) throw Error('Assertion unavailable');
  const response = credential.response as AuthenticatorAssertionResponse;
  if (
    !(response.authenticatorData instanceof ArrayBuffer) ||
    !(response.clientDataJSON instanceof ArrayBuffer) ||
    !(response.signature instanceof ArrayBuffer)
  )
    throw Error('Invalid assertion');
  return JSON.stringify({
    credentialId: encode(credential.rawId),
    authenticatorData: encode(response.authenticatorData),
    clientDataJson: encode(response.clientDataJSON),
    signature: encode(response.signature),
  });
}

export function PlatformRecoveryAdministration({
  actor,
  enrollmentId,
  privacyDomainId,
  initial,
  onRead,
}: {
  actor: Actor;
  enrollmentId: string;
  privacyDomainId: string;
  initial: Receipt;
  onRead: (value: Receipt) => void;
}) {
  const lease = usePlatformRecoveryCeremonyLease(),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [rotationBusy, setRotationBusy] = useState(false),
    rotationBusyRef = useRef(false),
    [, revise] = useState(0),
    running = useRef(false),
    active = useRef(true),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  const rootRecovery = initial.intent.schema === 'pc.identity.local-root-expiry-recovery-intent';
  const signerRecovery = initial.intent.schema === 'pc.identity.identity-envelope-recovery-intent';
  const discoveryRecovery =
    initial.intent.schema === 'pc.identity.discovery-certificate-recovery-intent';
  const receiptSchema = rootRecovery
    ? localRootExpiryRecoveryReceiptView
    : signerRecovery
      ? identityEnvelopeRecoveryReceiptView
      : discoveryRecovery
        ? discoveryCertificateRecoveryReceiptView
        : platformRecoveryReceiptView;
  const saved = lease.state === 'held' ? pending() : { state: 'invalid' as const };
  const isExecutor = initial.actors.executorPrincipalId === actor.principalId,
    isCustodian = initial.actors.custodianPrincipalIds.includes(actor.principalId);
  const can = (phase: Phase, value: Receipt) => {
    const now = Date.now();
    if (Date.parse(value.intent.validFrom) > now || Date.parse(value.intent.validUntil) <= now)
      return false;
    const approvals = value.proofs.filter((proof) => proof.phase === 'APPROVE');
    if ('receivingTrustState' in value) {
      if (
        value.expired ||
        value.enrollmentState !== 'ACTIVE' ||
        value.receivingTrustState !== 'ACTIVE'
      )
        return false;
      const fresh = (at: string) => now >= Date.parse(at) && now - Date.parse(at) < 300000;
      if (
        phase !== 'REQUEST' &&
        !value.proofs.some(
          (proof) =>
            proof.phase === 'REQUEST' &&
            typeof proof.verifiedAt === 'string' &&
            fresh(proof.verifiedAt),
        )
      )
        return false;
      if (
        phase === 'ACTIVATE' &&
        !approvals.every(
          (proof) =>
            'verifiedAt' in proof &&
            typeof proof.verifiedAt === 'string' &&
            fresh(proof.verifiedAt),
        )
      )
        return false;
    }
    if (phase === 'REQUEST')
      return value.state === 'DRAFT' && value.actors.executorPrincipalId === actor.principalId;
    if (phase === 'APPROVE')
      return (
        value.state === 'REQUESTED' &&
        value.actors.custodianPrincipalIds.includes(actor.principalId) &&
        !approvals.some((proof) => proof.principalId === actor.principalId)
      );
    return (
      value.state === 'REQUESTED' &&
      value.actors.executorPrincipalId === actor.principalId &&
      approvals.length === 2 &&
      new Set(approvals.map((proof) => proof.principalId)).size === 2 &&
      approvals.every((proof) => value.actors.custodianPrincipalIds.includes(proof.principalId))
    );
  };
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
        ...(discoveryRecovery ? { purpose: 'DISCOVERY_CERTIFICATE_REPLACEMENT' } : {}),
      }),
      signal,
    });
    const raw = z
      .object({ actor: actorSchema, view: z.unknown() })
      .parse(response.ok ? await response.json() : undefined);
    if (!same(raw.actor, actor)) throw Error('Context changed');
    return raw.view;
  }
  async function current(signal: AbortSignal) {
    const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
    const session = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(actorSchema)
      .parse(response.ok ? await response.json() : undefined);
    if (!same(session, actor)) throw Error('Context changed');
  }
  async function read(signal: AbortSignal) {
    const value = receiptSchema.parse(
      await post({ kind: 'READ', recoveryId: initial.recoveryId }, signal),
    );
    if (
      value.enrollmentId !== enrollmentId ||
      value.recoveryId !== initial.recoveryId ||
      value.intentDigest !== initial.intentDigest
    )
      throw Error('Case changed');
    await current(signal);
    return value;
  }
  async function reconcile() {
    if (running.current || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    const run = new AbortController();
    controller.current = run;
    try {
      const value = await read(run.signal);
      if (!active.current || !lease.isHeld()) throw Error('Context changed');
      onRead(value);
      const original = pending();
      if (
        original.state === 'saved' &&
        same(original.value.actor, actor) &&
        original.value.enrollmentId === enrollmentId &&
        original.value.privacyDomainId === privacyDomainId &&
        original.value.recoveryId === value.recoveryId &&
        original.value.intentDigest === value.intentDigest &&
        (original.value.phase === 'CLOSE'
          ? ['COMPLETED', 'REVOKED', 'EXPIRED'].includes(value.state)
          : value.proofs.some(
              (proof) =>
                proof.phase === original.value.phase && proof.principalId === actor.principalId,
            ))
      ) {
        if (localStorage.getItem(pendingKey) !== original.raw || !lease.isHeld())
          throw Error('Original changed');
        const history = `openpc:platform-recovery-proof-history:v2:${original.value.challengeId}`;
        const prior = localStorage.getItem(history);
        if (prior !== null && prior !== original.raw) throw Error('History changed');
        if (prior === null) localStorage.setItem(history, original.raw);
        if (localStorage.getItem(history) !== original.raw) throw Error('History unavailable');
        localStorage.removeItem(pendingKey);
        revise((x) => x + 1);
        setStatus(
          original.value.phase === 'CLOSE'
            ? 'The owner reports the case is terminal; this read does not establish which action closed it.'
            : 'The owner confirmed the original recovery action.',
        );
      } else
        setStatus(
          original.state === 'empty'
            ? 'The original case was refreshed.'
            : 'The original proof is not confirmed. Preserve it and check the owner again.',
        );
    } catch {
      if (active.current)
        setStatus('The original case could not be confirmed. Any saved proof remains retained.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function prove(phase: Phase) {
    if (
      running.current ||
      !lease.isHeld() ||
      pending().state !== 'empty' ||
      ((signerRecovery || discoveryRecovery) &&
        (rotationBusyRef.current ||
          (signerRecovery ? signerRotationOriginalPresent() : discoveryRotationOriginalPresent())))
    )
      return;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    const run = new AbortController();
    controller.current = run;
    try {
      const signal = run.signal;
      await current(signal);
      const before = await read(signal);
      if (!can(phase, before) || before.revision !== initial.revision || !lease.isHeld())
        throw Error('Case changed');
      const challenge = platformRecoveryChallengeView.parse(
        await post({ kind: 'CHALLENGE', recoveryId: before.recoveryId, phase }, signal),
      );
      if (
        challenge.phase !== phase ||
        challenge.intentDigest !== before.intentDigest ||
        Date.parse(challenge.expiresAt) <= Date.now()
      )
        throw Error('Challenge changed');
      const signed = await assertion(challenge);
      await current(signal);
      const fresh = await read(signal);
      if (
        !can(phase, fresh) ||
        fresh.revision !== before.revision ||
        Date.parse(challenge.expiresAt) <= Date.now() ||
        !active.current ||
        !lease.isHeld() ||
        pending().state !== 'empty'
      )
        throw Error('Case changed');
      const original = JSON.stringify({
        actor,
        enrollmentId,
        privacyDomainId,
        recoveryId: fresh.recoveryId,
        intentDigest: fresh.intentDigest,
        phase,
        challengeId: challenge.challengeId,
      });
      localStorage.setItem(pendingKey, original);
      if (localStorage.getItem(pendingKey) !== original) throw Error('Original unavailable');
      dispatched = true;
      const result = receiptSchema.parse(
        await post(
          {
            kind: 'PROVE',
            recoveryId: fresh.recoveryId,
            phase,
            proof: {
              challengeId: challenge.challengeId,
              challenge: challenge.challenge,
              intentDigest: challenge.intentDigest,
              assertion: signed,
            },
          },
          signal,
        ),
      );
      if (
        result.recoveryId !== fresh.recoveryId ||
        result.enrollmentId !== enrollmentId ||
        result.intentDigest !== fresh.intentDigest ||
        !result.proofs.some(
          (proof) => proof.phase === phase && proof.principalId === actor.principalId,
        )
      )
        throw Error('Proof unconfirmed');
      await current(signal);
      if (!lease.isHeld() || localStorage.getItem(pendingKey) !== original)
        throw Error('Original changed');
      const history = `openpc:platform-recovery-proof-history:v2:${challenge.challengeId}`,
        prior = localStorage.getItem(history);
      if (prior !== null && prior !== original) throw Error('History changed');
      if (prior === null) localStorage.setItem(history, original);
      if (localStorage.getItem(history) !== original) throw Error('History unavailable');
      localStorage.removeItem(pendingKey);
      revise((x) => x + 1);
      onRead(result);
      setStatus('The owner recorded the original proof.');
    } catch {
      if (active.current) revise((x) => x + 1);
      if (active.current)
        setStatus(
          dispatched
            ? 'The proof may have continued. Read the original case before another action.'
            : 'The proof was not sent. Read the original case and verify your authenticator.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function closeCase() {
    if (
      running.current ||
      !lease.isHeld() ||
      pending().state !== 'empty' ||
      ((signerRecovery || discoveryRecovery) &&
        (rotationBusyRef.current ||
          (signerRecovery ? signerRotationOriginalPresent() : discoveryRotationOriginalPresent())))
    )
      return;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    const run = new AbortController();
    controller.current = run;
    try {
      const before = await read(run.signal);
      if (
        before.revision !== initial.revision ||
        ['COMPLETED', 'REVOKED', 'EXPIRED'].includes(before.state) ||
        (before.actors.executorPrincipalId !== actor.principalId &&
          !before.actors.custodianPrincipalIds.includes(actor.principalId)) ||
        !active.current ||
        !lease.isHeld() ||
        pending().state !== 'empty'
      )
        throw Error('Case changed');
      const operationId = crypto.randomUUID();
      const original = JSON.stringify({
        actor,
        enrollmentId,
        privacyDomainId,
        recoveryId: before.recoveryId,
        intentDigest: before.intentDigest,
        phase: 'CLOSE',
        challengeId: operationId,
      });
      localStorage.setItem(pendingKey, original);
      if (localStorage.getItem(pendingKey) !== original) throw Error('Original unavailable');
      dispatched = true;
      const result = receiptSchema.parse(
        await post({ kind: 'CLOSE', recoveryId: before.recoveryId }, run.signal),
      );
      if (
        result.recoveryId !== before.recoveryId ||
        result.enrollmentId !== enrollmentId ||
        result.intentDigest !== before.intentDigest ||
        !['COMPLETED', 'REVOKED', 'EXPIRED'].includes(result.state)
      )
        throw Error('Closure unconfirmed');
      await current(run.signal);
      if (!active.current || !lease.isHeld() || localStorage.getItem(pendingKey) !== original)
        throw Error('Original changed');
      const history = `openpc:platform-recovery-proof-history:v2:${operationId}`;
      const prior = localStorage.getItem(history);
      if (prior !== null && prior !== original) throw Error('History changed');
      if (prior === null) localStorage.setItem(history, original);
      if (localStorage.getItem(history) !== original) throw Error('History unavailable');
      localStorage.removeItem(pendingKey);
      revise((x) => x + 1);
      onRead(result);
      setStatus('The owner reports the case is terminal.');
    } catch {
      if (active.current) {
        revise((x) => x + 1);
        setStatus(
          dispatched
            ? 'The closure may have continued. Read the original case before another action.'
            : 'The closure was not sent. Read the original case again.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <h2 className="text-base font-semibold">
        {rootRecovery
          ? 'Root expiry recovery proofs'
          : signerRecovery
            ? 'Signer recovery proofs'
            : discoveryRecovery
              ? 'Discovery certificate recovery proofs'
              : 'Administration recovery proofs'}
      </h2>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        {rootRecovery
          ? 'The executor and two independent custodians authenticate the exact Root successor. No ordinary administration or runtime authority is granted.'
          : signerRecovery
            ? 'The executor and two custodians authenticate signer repair. This does not grant ordinary administration or runtime authority.'
            : 'The executor and two independent custodians authenticate separately. A recorded case does not itself grant a usable lease.'}
      </Text>
      {lease.state !== 'held' ? (
        <Text className="mt-3 text-sm">
          Close another recovery ceremony tab or use a browser that supports coordination.
        </Text>
      ) : saved.state !== 'empty' ? (
        <Text className="mt-3 text-sm">
          A saved recovery action needs owner readback before another action can be sent.
        </Text>
      ) : null}
      <Flex className="mt-4 flex-wrap justify-end gap-2">
        <Button
          className="secondary cursor-pointer"
          disabled={busy || lease.state !== 'held'}
          onClick={() => void reconcile()}
        >
          Read original case
        </Button>
        {can('REQUEST', initial) && (
          <Button
            className="primary cursor-pointer"
            disabled={busy || lease.state !== 'held' || saved.state !== 'empty'}
            onClick={() => void prove('REQUEST')}
          >
            Verify request
          </Button>
        )}
        {can('APPROVE', initial) && (
          <Button
            className="primary cursor-pointer"
            disabled={busy || lease.state !== 'held' || saved.state !== 'empty'}
            onClick={() => void prove('APPROVE')}
          >
            Approve as custodian
          </Button>
        )}
        {can('ACTIVATE', initial) && (
          <Button
            className="primary cursor-pointer"
            disabled={busy || lease.state !== 'held' || saved.state !== 'empty'}
            onClick={() => void prove('ACTIVATE')}
          >
            {rootRecovery
              ? 'Commit Root successor'
              : signerRecovery
                ? 'Activate signer repair lease'
                : discoveryRecovery
                  ? 'Activate certificate recovery lease'
                  : 'Activate recovery lease'}
          </Button>
        )}
        {(isExecutor || isCustodian) &&
          !['COMPLETED', 'REVOKED', 'EXPIRED'].includes(initial.state) && (
            <Button
              className="secondary cursor-pointer"
              disabled={
                busy ||
                rotationBusy ||
                (signerRecovery && signerRotationOriginalPresent()) ||
                (discoveryRecovery && discoveryRotationOriginalPresent()) ||
                lease.state !== 'held' ||
                saved.state !== 'empty' ||
                (!isExecutor && !isCustodian) ||
                ['COMPLETED', 'REVOKED', 'EXPIRED'].includes(initial.state)
              }
              onClick={() => void closeCase()}
            >
              Close recovery case
            </Button>
          )}
      </Flex>
      {status && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
      {discoveryRecovery && (
        <PlatformRecoveryDiscoveryRotation
          actor={actor}
          enrollmentId={enrollmentId}
          privacyDomainId={privacyDomainId}
          initial={discoveryCertificateRecoveryReceiptView.parse(initial)}
          onCase={onRead}
          lease={lease}
          allowed={!busy && saved.state === 'empty'}
          onBusyChange={(value) => {
            rotationBusyRef.current = value;
            setRotationBusy(value);
            revise((x) => x + 1);
          }}
        />
      )}
      {signerRecovery && (
        <PlatformRecoverySignerRotation
          actor={actor}
          enrollmentId={enrollmentId}
          privacyDomainId={privacyDomainId}
          initial={identityEnvelopeRecoveryReceiptView.parse(initial)}
          lease={lease}
          allowed={!busy && saved.state === 'empty'}
          onBusyChange={(value) => {
            rotationBusyRef.current = value;
            setRotationBusy(value);
            revise((x) => x + 1);
          }}
        />
      )}
    </Box>
  );
}
