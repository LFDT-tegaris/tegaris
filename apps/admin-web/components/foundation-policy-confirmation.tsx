'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  foundationConfirmationLifetimeMs,
  foundationOperatorCount,
} from '../../../packages/security-kernel/src/foundation-policy-contract';
import {
  foundationConfirmationKey,
  hasPlatformBootstrapOriginal,
} from '../lib/platform-bootstrap-custody';
import { usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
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

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const policySchema = z.object({
  policyId: z.uuidv7(),
  revision: z.number().int().positive(),
  state: z.enum(['PENDING', 'ACTIVE']),
  intentDigest: digest,
  validUntil: z.iso.datetime(),
  confirmations: z.number().int().min(0).max(foundationOperatorCount),
  confirmed: z.boolean(),
});
const optionsSchema = z.object({
  challenge: z.string().min(32).max(256),
  intentDigest: digest,
  rpId: z.string().min(1),
  credentialIds: z.array(z.string().min(1)).length(1),
  userVerification: z.literal('required'),
});
const originalSchema = z.object({
  actor: z.array(z.string().nullable()).length(6),
  policyId: z.uuidv7(),
  revision: z.number().int().positive(),
  intentDigest: digest,
  challengeDigest: digest.optional(),
});
type Policy = z.infer<typeof policySchema>;
type Original = z.infer<typeof originalSchema>;
const historyKey = 'openpc:foundation-confirmation-history:v1';
const normalizedActor = (actor: readonly (string | null | undefined)[]) =>
  actor.map((value) => value ?? null);
const sameActor = (
  left: readonly (string | null)[],
  right: readonly (string | null | undefined)[],
) => JSON.stringify(left) === JSON.stringify(normalizedActor(right));
const decode = (value: string) =>
  Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
const encode = (value: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(value)))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '');

type Props = {
  actor: readonly (string | null | undefined)[];
  policy: Policy;
  refresh(): void;
  custodyPending: boolean | undefined;
};
export function FoundationPolicyConfirmation(props: Props) {
  if (props.policy.state === 'ACTIVE' && props.custodyPending !== true) return null;
  return <Confirmation {...props} />;
}
function Confirmation({ actor, policy, refresh }: Props) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = usePlatformBootstrapMakerLease();
  const [original, setOriginal] = useState<Original | null>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const running = useRef(false);
  useEffect(() => {
    if (lease.state !== 'held') return;
    try {
      const value = localStorage.getItem(foundationConfirmationKey);
      setOriginal(value !== null ? originalSchema.parse(JSON.parse(value)) : null);
    } catch {
      setOriginal(undefined);
      setMessage('The saved confirmation cannot be read. It has been preserved.');
    }
  }, [lease.state, actor.join(':')]);
  async function current() {
    if (!lease.isHeld()) throw Error('Workspace changed');
    if (localStorage.getItem('openpc:session-change-attempt:v1') !== null)
      throw Error('Session change unresolved');
    await verifyPlatformSession(actor, AbortSignal.timeout(15000));
    if (!lease.isHeld()) throw Error('Workspace changed');
  }
  async function command(body: object) {
    await current();
    const response = await fetch('/api/v1/ui/foundation-policy', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw Error('Owner unavailable');
    const value: unknown = await response.json();
    await current();
    return value;
  }
  function matching(value: Original) {
    const raw = localStorage.getItem(foundationConfirmationKey);
    return !!raw && JSON.stringify(originalSchema.parse(JSON.parse(raw))) === JSON.stringify(value);
  }
  async function archive(value: Original) {
    if (!sameActor(value.actor, actor) || !matching(value)) throw Error('Original changed');
    const raw = localStorage.getItem(historyKey),
      history = raw !== null ? z.array(originalSchema).parse(JSON.parse(raw)) : [];
    const next = JSON.stringify([...history, value]);
    localStorage.setItem(historyKey, next);
    if (localStorage.getItem(historyKey) !== next || !matching(value))
      throw Error('History not retained');
    localStorage.removeItem(foundationConfirmationKey);
    if (localStorage.getItem(foundationConfirmationKey) !== null)
      throw Error('Original could not be cleared');
    notifyGovernedVerificationChange();
    setOriginal(null);
    setMessage('The owner recorded confirmation for this policy.');
    refresh();
  }
  async function confirm() {
    if (running.current || original !== null || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let dispatched = false;
    try {
      await withGovernedVerificationLease(async () => {
        if (governedMakerVerificationPresent() || sessionChangePending())
          throw Error('Original verification exists');
        if (
          hasPlatformBootstrapOriginal() ||
          platformEnvelopeWorkPresent() ||
          localStorage.getItem(foundationConfirmationKey) !== null ||
          localStorage.getItem('openpc:foundation-policy-original:v1') !== null
        )
          throw Error('Another original exists');
        const before = policySchema.parse(await command({ command: 'READ' }));
        if (
          before.state !== 'PENDING' ||
          before.confirmed ||
          Date.parse(before.validUntil) <= Date.now() ||
          before.policyId !== policy.policyId ||
          before.revision !== policy.revision ||
          before.intentDigest !== policy.intentDigest
        )
          throw Error('Policy changed');
        const options = optionsSchema.parse(await command({ command: 'CONFIRM_OPTIONS' }));
        if (options.intentDigest !== before.intentDigest) throw Error('Policy changed');
        const credential = await navigator.credentials.get({
          publicKey: {
            challenge: decode(options.challenge),
            rpId: options.rpId,
            allowCredentials: options.credentialIds.map((id) => ({
              type: 'public-key' as const,
              id: decode(id),
            })),
            userVerification: options.userVerification,
          },
        });
        if (
          !(credential instanceof PublicKeyCredential) ||
          !(credential.response instanceof AuthenticatorAssertionResponse)
        )
          throw Error('Cancelled');
        const fresh = policySchema.parse(await command({ command: 'READ' }));
        if (
          fresh.state !== 'PENDING' ||
          fresh.confirmed ||
          Date.parse(fresh.validUntil) <= Date.now() ||
          fresh.policyId !== before.policyId ||
          fresh.revision !== before.revision ||
          fresh.intentDigest !== before.intentDigest
        )
          throw Error('Policy changed');
        const assertion = JSON.stringify({
          credentialId: credential.id,
          authenticatorData: encode(credential.response.authenticatorData),
          clientDataJson: encode(credential.response.clientDataJSON),
          signature: encode(credential.response.signature),
        });
        const challengeHash = await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(options.challenge),
        );
        const value = originalSchema.parse({
          actor: normalizedActor(actor),
          policyId: before.policyId,
          revision: before.revision,
          intentDigest: before.intentDigest,
          challengeDigest: `sha256:${Array.from(new Uint8Array(challengeHash))
            .map((byte) => byte.toString(16).padStart(2, '0'))
            .join('')}`,
        });
        if (
          hasPlatformBootstrapOriginal() ||
          platformEnvelopeWorkPresent() ||
          localStorage.getItem(foundationConfirmationKey) !== null ||
          localStorage.getItem('openpc:foundation-policy-original:v1') !== null
        )
          throw Error('Original exists');
        localStorage.setItem(foundationConfirmationKey, JSON.stringify(value));
        if (!matching(value)) throw Error('Original not retained');
        notifyGovernedVerificationChange();
        setOriginal(value);
        refresh();
        dispatched = true;
        const result = policySchema.parse(
          await command({
            command: 'CONFIRM',
            intentDigest: before.intentDigest,
            challenge: options.challenge,
            assertion,
          }),
        );
        if (
          result.policyId !== value.policyId ||
          result.revision !== value.revision ||
          result.intentDigest !== value.intentDigest ||
          !result.confirmed
        )
          throw Error('Confirmation response changed');
        await archive(value);
      });
    } catch {
      setMessage(
        dispatched
          ? 'The confirmation outcome is not yet verified. Check the owner record before another attempt.'
          : 'Confirmation was not sent. Check the policy and try again.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  if (policy.state === 'ACTIVE' && original === null) return null;
  return (
    <Box className="mt-6 border-t border-[var(--ui-border)] pt-5">
      <Text className="text-sm text-[var(--ui-muted)]">
        Both initial Platform operators must confirm the same policy. Confirmations remain valid for{' '}
        {foundationConfirmationLifetimeMs / 60000} minutes while pending; this does not grant
        runtime data access.
      </Text>
      <Text className="mt-2 text-sm">
        {policy.confirmations} of {foundationOperatorCount} operators confirmed.
        {policy.confirmed ? ' Your confirmation is recorded.' : ''}
      </Text>
      {original && !sameActor(original.actor, actor) && (
        <Text role="alert" className="mt-2 text-sm">
          A confirmation from another session is retained. Return to that session to check it.
        </Text>
      )}
      {message && (
        <Text role="status" className="mt-2 text-sm">
          {message}
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked && !original} />
      <Flex className="mt-4 justify-end">
        {original && sameActor(original.actor, actor) ? (
          <Button
            disabled={busy || !lease.isHeld()}
            onClick={() => {
              setBusy(true);
              void command({ command: 'READ' })
                .then((response) => {
                  const result = policySchema.parse(response);
                  if (!sameActor(original.actor, actor) || !matching(original))
                    throw Error('Original changed');
                  setMessage(
                    result.policyId === original.policyId &&
                      result.revision === original.revision &&
                      result.intentDigest === original.intentDigest &&
                      result.confirmed
                      ? 'The owner reports your confirmation for this policy. The original request remains unresolved and saved.'
                      : 'The original request remains unresolved and saved.',
                  );
                })
                .catch(() =>
                  setMessage('The owner record is unavailable. The original remains saved.'),
                )
                .finally(() => setBusy(false));
            }}
          >
            Check original confirmation
          </Button>
        ) : (
          policy.state === 'PENDING' &&
          !policy.confirmed && (
            <Button
              disabled={busy || verificationBlocked || original !== null || !lease.isHeld()}
              onClick={() => void confirm()}
            >
              {busy ? 'Confirming…' : 'Confirm with authenticator'}
            </Button>
          )
        )}
      </Flex>
    </Box>
  );
}
