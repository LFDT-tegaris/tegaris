'use client';
import { IdentityVerificationPanel } from './identity-verification-panel';
import { Button, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performWebAuthnStepUp } from '../../../packages/ui-shell/src/bff-client';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  governedMakerVerificationPresent,
  notifyGovernedVerificationChange,
  sessionChangePending,
  withGovernedVerificationLease,
} from '../lib/governed-step-up';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { usePlatformAuthorityProofLease } from '../lib/use-workflow-lease';
import { otherPlatformBootstrapOriginalPresent } from '../lib/platform-bootstrap-custody';
import { ceilingOriginalKey, readCeilingOriginal } from '../lib/runtime-ceiling-custody';

const key = 'openpc:platform-authority-proof-original:v1';
const identity = z.object({
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  privacyDomainId: z.uuid().nullish(),
  contextEpoch: z.string(),
  role: z.enum(['operator', 'viewer']),
});
const action = z.object({
  actionIntentId: z.literal('ACT-IDENTITY_UPDATE_STEP_UP-V1'),
  actionIntentDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  resourceId: z.uuid(),
  resourceDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
});
const original = z.object({
  actor: identity,
  action,
  challengeDigest: z
    .string()
    .regex(/^sha256:[a-f0-9]{64}$/)
    .optional(),
});
type Actor = z.infer<typeof identity>;
type Step = z.infer<typeof action>;
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    (a.privacyDomainId ?? null) === (b.privacyDomainId ?? null) &&
    a.contextEpoch === b.contextEpoch &&
    a.role === b.role
  );
}
async function hash(value: unknown) {
  const bytes = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(bytes))
    .map((item) => item.toString(16).padStart(2, '0'))
    .join('')}`;
}
export function PlatformAuthorityProof({
  actor,
  step,
  readOwner,
  onConfirmed,
  description = 'Verify your Platform authenticator to read the selected Participant’s authority.',
}: {
  actor: Actor;
  step?: Step;
  readOwner: () => Promise<{ requiresStepUp?: unknown } | undefined>;
  onConfirmed: () => void;
  description?: string;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const active = useRef(true),
    [pending, setPending] = useState<z.infer<typeof original> | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  const lease = usePlatformAuthorityProofLease(!!step || pending !== null);
  useEffect(() => {
    active.current = true;
    try {
      const raw = localStorage.getItem(key);
      setPending(raw !== null ? original.parse(JSON.parse(raw)) : null);
    } catch {
      setPending(undefined);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  async function current() {
    const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
    if (!response.ok) throw Error('Session unavailable');
    const value = z
      .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
      .and(identity)
      .parse(await response.json());
    if (!same(actor, value)) throw Error('Session changed');
  }
  function readSaved() {
    const raw = localStorage.getItem(key);
    return raw !== null ? original.parse(JSON.parse(raw)) : null;
  }
  function exact(saved: z.infer<typeof original>) {
    const stored = readSaved();
    return (
      !!stored &&
      same(stored.actor, saved.actor) &&
      stored.action.actionIntentId === saved.action.actionIntentId &&
      stored.action.actionIntentDigest === saved.action.actionIntentDigest &&
      stored.action.resourceId === saved.action.resourceId &&
      stored.action.resourceDigest === saved.action.resourceDigest &&
      stored.challengeDigest === saved.challengeDigest
    );
  }
  async function reconcile() {
    setBusy(true);
    try {
      const saved = readSaved();
      if (!saved || !same(saved.actor, actor) || !lease.isHeld())
        throw Error('Original context unavailable');
      await current();
      const state = await readOwner();
      if (!state || state.requiresStepUp) throw Error('Original not confirmed');
      await current();
      if (!lease.isHeld() || !exact(saved)) throw Error('Original changed');
      setMessage(
        'The session is currently verified, but this read cannot identify the original assertion. The original remains saved.',
      );
    } catch {
      setMessage(
        'The original verification remains unconfirmed. Check its owner state before another assertion.',
      );
    } finally {
      if (active.current) setBusy(false);
    }
  }
  async function verify() {
    if (!step || !lease.isHeld()) return;
    setBusy(true);
    let saved: z.infer<typeof original> | undefined;
    try {
      if (readSaved()) throw Error('Original already saved');
      await current();
      if (
        step.resourceId !== actor.sessionId ||
        step.resourceDigest !==
          (await hash({ purpose: 'rpc-platform-catalogue', sessionId: actor.sessionId }))
      )
        throw Error('Proof binding mismatch');
      const ceilingBytes = localStorage.getItem(ceilingOriginalKey);
      const ceiling = readCeilingOriginal();
      const ceilingUnchanged = () =>
        localStorage.getItem(ceilingOriginalKey) === ceilingBytes &&
        !otherPlatformBootstrapOriginalPresent(ceilingOriginalKey);
      if (
        (ceiling &&
          (ceiling.phase !== 'PREPARED' ||
            ceiling.actor.sessionId !== actor.sessionId ||
            ceiling.actor.principalId !== actor.principalId ||
            ceiling.actor.participantId !== actor.participantId ||
            ceiling.actor.contextEpoch !== actor.contextEpoch ||
            (!!actor.privacyDomainId &&
              ceiling.actor.privacyDomainId !== actor.privacyDomainId))) ||
        !ceilingUnchanged() ||
        !active.current ||
        !lease.isHeld() ||
        readSaved() ||
        localStorage.getItem('openpc:platform-envelope-decision-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-maker-original:v1') !== null ||
        localStorage.getItem('openpc:platform-envelope-submission-original:v1') !== null
      )
        throw Error('Context changed');
      await withGovernedVerificationLease(async () => {
        if (
          governedMakerVerificationPresent() ||
          sessionChangePending() ||
          !active.current ||
          !lease.isHeld() ||
          !ceilingUnchanged()
        )
          throw Error('Original verification exists');
        await performWebAuthnStepUp({ ...step, stepUp: 'FRESH_WEBAUTHN_MAX_5M' }, step, {
          isCurrent: () =>
            active.current &&
            lease.isHeld() &&
            !sessionChangePending() &&
            ceilingUnchanged() &&
            (!saved || exact(saved)),
          beforeVerification: async (challenge) => {
            if (
              governedMakerVerificationPresent() ||
              sessionChangePending() ||
              !active.current ||
              !lease.isHeld() ||
              !ceilingUnchanged()
            )
              throw Error('Original verification exists');
            const challengeDigest = await hash(challenge);
            if (
              governedMakerVerificationPresent() ||
              sessionChangePending() ||
              !active.current ||
              !lease.isHeld() ||
              !ceilingUnchanged()
            )
              throw Error('Original verification exists');
            saved = { actor, action: step, challengeDigest };
            localStorage.setItem(key, JSON.stringify(saved));
            if (!exact(saved)) throw Error('Original not saved');
            notifyGovernedVerificationChange();
            setPending(saved);
          },
        });
        await current();
        const state = await readOwner();
        if (
          !state ||
          state.requiresStepUp ||
          !lease.isHeld() ||
          !saved ||
          !exact(saved) ||
          !ceilingUnchanged()
        )
          throw Error('Owner state unconfirmed');
        localStorage.removeItem(key);
        if (localStorage.getItem(key) !== null) throw Error('Original not cleared');
        notifyGovernedVerificationChange();
        setPending(null);
        setMessage('Identity verification was confirmed by the owner.');
        onConfirmed();
      });
    } catch {
      setMessage(
        saved
          ? 'The original verification is unconfirmed. Check its owner state before another assertion.'
          : 'Verification could not be prepared for the current Platform session.',
      );
    } finally {
      if (active.current) setBusy(false);
    }
  }
  if (!loaded) return null;
  if (!step && pending === null)
    return message ? (
      <Text role="status" className="mb-5 text-sm text-[var(--ui-muted)]">
        {message}
      </Text>
    ) : null;
  return (
    <IdentityVerificationPanel
      {...(!step ? { title: 'Original verification requires checking' } : {})}
      description={`${step ? description : 'A prior verification is still saved for reconciliation.'} Older Workbench tabs do not share this screen’s coordination.`}
      onVerify={step && pending === null ? () => void verify() : undefined}
      busy={busy}
      disabled={verificationBlocked || lease.state !== 'held'}
      actions={
        pending ? (
          <Button
            type="button"
            className="secondary cursor-pointer"
            disabled={busy || !same(pending.actor, actor) || lease.state !== 'held'}
            onClick={() => void reconcile()}
          >
            Check original verification
          </Button>
        ) : null
      }
    >
      <GovernedMakerVerificationNotice blocked={verificationBlocked && !pending} />
      {pending === undefined && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          Original verification custody is unavailable.
        </Text>
      )}
      {message && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
    </IdentityVerificationPanel>
  );
}
