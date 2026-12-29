'use client';

import { Box, Button, Checkbox, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  initialAuthenticatorKey,
  initialAuthenticatorPresent,
} from '../lib/initial-authenticator-custody';
import { useInitialAuthenticatorLease } from '../lib/use-workflow-lease';
import { BackLink } from './back-link';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { useSession } from './session';

const actorSchema = z.object({
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  contextMode: z.enum(['PLATFORM', 'PARTICIPANT']).optional(),
  privacyDomainId: z.uuid().nullish(),
  contextEpoch: z.string().nullish(),
});
const originalSchema = z
  .object({
    actor: actorSchema,
    phase: z.enum(['OPTIONS', 'ENROLLMENT']),
    enrollmentId: z.uuid().optional(),
    privacyDomainId: z.uuid().optional(),
  })
  .refine((value) => (value.phase === 'OPTIONS' ? !value.enrollmentId : !!value.enrollmentId));
const enrollmentSchema = z.object({
  enrollmentId: z.uuid(),
  participantId: z.uuid(),
  principalId: z.uuid(),
  state: z.enum(['PENDING', 'EXPIRED', 'COMPLETED']),
  expiresAt: z.string().datetime(),
  credential: z.object({ credentialId: z.uuid(), active: z.boolean() }).nullable(),
});
type Actor = z.infer<typeof actorSchema>;
type Original = z.infer<typeof originalSchema>;
type Enrollment = z.infer<typeof enrollmentSchema>;
const historyKey = 'openpc:initial-authenticator-history:v1';
function encode(bytes: ArrayBuffer) {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
}
function sameActor(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextMode === b.contextMode &&
    (a.privacyDomainId ?? null) === (b.privacyDomainId ?? null) &&
    (a.contextEpoch ?? null) === (b.contextEpoch ?? null)
  );
}
function matchesOriginal(value: Original) {
  try {
    const raw = localStorage.getItem(initialAuthenticatorKey);
    return (
      !!raw &&
      JSON.stringify(originalSchema.parse(JSON.parse(raw))) ===
        JSON.stringify(originalSchema.parse(value))
    );
  } catch {
    return false;
  }
}
async function verifyActor(actor: Actor) {
  const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
  const value = z
    .object({ authenticated: z.literal(true) })
    .and(actorSchema)
    .parse(response.ok ? await response.json() : undefined);
  if (!sameActor(value, actor)) throw Error('Session changed');
}
export function InitialAuthenticator() {
  const session = useSession();
  const actor = actorSchema.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Authenticator']} status="Loading workspace…" />;
  if (!session.data?.authenticated || !actor.success)
    return (
      <Box className="state">
        <h2>Session unavailable</h2>
        <p>Sign in before setting up an authenticator.</p>
      </Box>
    );
  const presentation = z
    .object({ authenticatorStatus: z.string(), oidcAuthenticationFresh: z.boolean() })
    .safeParse(session.data.presentation);
  return (
    <Scoped
      key={actor.data.sessionId}
      actor={actor.data}
      contexts={session.data.availableContexts ?? []}
      refresh={() => session.refetch()}
      setupRequired={
        presentation.success && presentation.data.authenticatorStatus === 'SETUP_REQUIRED'
      }
      fresh={presentation.success ? presentation.data.oidcAuthenticationFresh : undefined}
    />
  );
}
function Scoped({
  actor,
  contexts,
  setupRequired,
  fresh,
  refresh,
}: {
  actor: Actor;
  contexts: { participantId: string; privacyDomainId: string }[];
  setupRequired: boolean;
  fresh: boolean | undefined;
  refresh: () => Promise<unknown>;
}) {
  const lease = useInitialAuthenticatorLease();
  const [original, setOriginal] = useState<Original | null>();
  const [readback, setReadback] = useState<Enrollment>();
  const [lookupId, setLookupId] = useState('');
  const [lookupResult, setLookupResult] = useState<Enrollment>();
  const [lookupMessage, setLookupMessage] = useState('');
  const [domain, setDomain] = useState(() =>
    setupRequired && contexts.filter((c) => c.participantId === actor.participantId).length === 1
      ? contexts.find((c) => c.participantId === actor.participantId)!.privacyDomainId
      : '',
  );
  const [busy, setBusy] = useState(false);
  const identityInFlight = useRef(false);
  const identityLive = useRef(false);
  const [hardwareAttestation, setHardwareAttestation] = useState(false);
  const [message, setMessage] = useState('');
  const choices = contexts.filter((c) => c.participantId === actor.participantId);
  useEffect(() => {
    identityLive.current = true;
    return () => {
      identityLive.current = false;
    };
  }, []);
  useEffect(() => {
    if (lease.state !== 'held') return;
    try {
      const raw = localStorage.getItem(initialAuthenticatorKey);
      const legacyKey = `openpc:authenticator-enrollment:${actor.sessionId}`;
      if (
        Object.keys(sessionStorage).some(
          (key) => key.startsWith('openpc:authenticator-enrollment:') && key !== legacyKey,
        )
      )
        throw Error('Another original registration is retained');
      const legacy = sessionStorage.getItem(legacyKey);
      if (raw) {
        const value = originalSchema.parse(JSON.parse(raw));
        if (legacy && value.enrollmentId !== legacy) throw Error('Conflicting originals');
        setOriginal(value);
      } else if (legacy) {
        const enrollmentId = z.uuid().parse(legacy);
        const value: Original = { actor, phase: 'ENROLLMENT', enrollmentId };
        localStorage.setItem(initialAuthenticatorKey, JSON.stringify(value));
        setOriginal(value);
      } else setOriginal(null);
    } catch {
      setOriginal(undefined);
      setMessage('Saved registration could not be opened. Preserve it and check the original.');
    }
  }, [
    lease.state,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.contextMode,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  function save(value: Original) {
    if (!lease.isHeld()) throw Error('Workspace changed');
    const normalized = originalSchema.parse(value);
    localStorage.setItem(initialAuthenticatorKey, JSON.stringify(normalized));
    if (!matchesOriginal(normalized)) throw Error('Original not retained');
    setOriginal(normalized);
  }
  async function readEnrollment(enrollmentId: string) {
    if (!lease.isHeld()) throw Error('Workspace unavailable');
    await verifyActor(actor);
    const response = await fetch(
      `/api/v1/ui/webauthn/enrollment?${new URLSearchParams({ enrollmentId })}`,
      { cache: 'no-store' },
    );
    const result = enrollmentSchema.parse(response.ok ? await response.json() : undefined);
    if (
      result.enrollmentId !== enrollmentId ||
      result.principalId !== actor.principalId ||
      result.participantId !== actor.participantId
    )
      throw Error('Enrollment changed');
    await verifyActor(actor);
    if (!lease.isHeld()) throw Error('Workspace changed');
    return result;
  }
  async function read(value: Original) {
    if (!value.enrollmentId || !sameActor(value.actor, actor) || !lease.isHeld())
      throw Error('Original unavailable');
    const result = await readEnrollment(value.enrollmentId);
    if (!lease.isHeld() || !matchesOriginal(value)) throw Error('Original changed');
    setReadback(result);
    return result;
  }
  async function lookup() {
    if (busy || !lease.isHeld()) return;
    const id = z.uuid().safeParse(lookupId.trim());
    if (!id.success) {
      setLookupResult(undefined);
      setLookupMessage('Enter a valid registration ID.');
      return;
    }
    setBusy(true);
    setLookupMessage('');
    try {
      setLookupResult(await readEnrollment(id.data));
      setLookupMessage('Identity returned this registration.');
    } catch {
      setLookupResult(undefined);
      setLookupMessage('This registration could not be read in the current account.');
    } finally {
      setBusy(false);
    }
  }
  async function check() {
    if (!original || busy) return;
    setBusy(true);
    try {
      const result = await read(original);
      setMessage(
        result.state === 'COMPLETED' && result.credential?.active
          ? 'Identity confirmed the authenticator.'
          : `Registration status: ${result.state}.`,
      );
    } catch {
      setMessage('The original registration could not be confirmed. It remains saved.');
    } finally {
      setBusy(false);
    }
  }
  async function start() {
    if (
      busy ||
      original !== null ||
      !lease.isHeld() ||
      (setupRequired && !domain) ||
      fresh === false ||
      actor.contextMode !== 'PLATFORM'
    )
      return;
    setBusy(true);
    setMessage('Follow the browser authenticator prompt.');
    let saved: Original | undefined;
    try {
      await verifyActor(actor);
      if (!lease.isHeld() || initialAuthenticatorPresent()) throw Error('Original exists');
      saved = {
        actor,
        phase: 'OPTIONS',
        ...(setupRequired && domain ? { privacyDomainId: domain } : {}),
      };
      save(saved);
      const response = await fetch('/api/v1/ui/webauthn/initial-registration/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          expectedSessionId: actor.sessionId,
          hardwareAttestation: !setupRequired && hardwareAttestation,
          ...(setupRequired && domain ? { privacyDomainId: domain } : {}),
        }),
      });
      const options = z
        .object({ enrollmentId: z.uuid(), publicKey: z.unknown() })
        .parse(response.ok ? await response.json() : undefined);
      if (!lease.isHeld() || !matchesOriginal(saved)) throw Error('Original changed');
      saved = { ...saved, phase: 'ENROLLMENT', enrollmentId: options.enrollmentId };
      save(saved);
      await verifyActor(actor);
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
        options.publicKey as PublicKeyCredentialCreationOptionsJSON,
      );
      const credential = await navigator.credentials.create({ publicKey });
      if (
        !(credential instanceof PublicKeyCredential) ||
        !(credential.response instanceof AuthenticatorAttestationResponse)
      )
        throw Error('Authenticator unavailable');
      await verifyActor(actor);
      if (!lease.isHeld() || !matchesOriginal(saved)) throw Error('Original changed');
      const attestation = credential.response;
      const completed = await fetch('/api/v1/ui/webauthn/initial-registration/complete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: saved.enrollmentId,
          expectedSessionId: actor.sessionId,
          response: {
            id: credential.id,
            rawId: encode(credential.rawId),
            type: credential.type,
            response: {
              attestationObject: encode(attestation.attestationObject),
              clientDataJSON: encode(attestation.clientDataJSON),
              transports: attestation.getTransports(),
            },
            clientExtensionResults: credential.getClientExtensionResults(),
            authenticatorAttachment: credential.authenticatorAttachment,
          },
        }),
      });
      if (!completed.ok) throw Error('Completion unconfirmed');
      const result = await read(saved);
      setMessage(
        result.state === 'COMPLETED' && result.credential?.active
          ? 'Identity confirmed the authenticator.'
          : 'Check the original registration before continuing.',
      );
    } catch {
      if (saved?.enrollmentId) {
        try {
          const result = await read(saved);
          if (result.state === 'COMPLETED' && result.credential?.active) {
            setMessage('Identity confirmed the original authenticator.');
            return;
          }
        } catch {
          /* Preserve the original. */
        }
      }
      setMessage(
        !saved
          ? 'The session or saved work could not be confirmed. No registration request was sent.'
          : saved.enrollmentId
            ? 'Registration is unconfirmed. Check the original before starting another.'
            : 'The registration request is unconfirmed and its ID was not returned. Preserve the original and contact an administrator.',
      );
    } finally {
      setBusy(false);
    }
  }
  async function verifyIdentity() {
    if (busy || identityInFlight.current || original !== null || !lease.isHeld()) return;
    identityInFlight.current = true;
    setBusy(true);
    try {
      await verifyActor(actor);
      if (!identityLive.current || !lease.isHeld() || initialAuthenticatorPresent())
        throw Error('Session or registration changed');
      const response = await fetch('/api/v1/ui/oidc-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          returnPath: '/authenticators/setup',
          participantId: actor.participantId,
          freshAuthentication: true,
        }),
      });
      const value = z
        .object({ authorizationUri: z.string().url() })
        .parse(response.ok ? await response.json() : undefined);
      await verifyActor(actor);
      if (!identityLive.current || !lease.isHeld() || initialAuthenticatorPresent())
        throw Error('Session or registration changed');
      try {
        sessionStorage.setItem('openpc:oidc-return-pending', '1');
      } catch {
        // The owner still binds the fresh authentication to this session.
      }
      window.location.assign(value.authorizationUri);
    } catch {
      if (identityLive.current) {
        setMessage(
          'Identity verification could not be started. Check your session and saved work.',
        );
        setBusy(false);
      }
      identityInFlight.current = false;
    }
  }
  async function retain() {
    if (!original || !readback || busy || !['COMPLETED', 'EXPIRED'].includes(readback.state))
      return;
    setBusy(true);
    try {
      const fresh = await read(original);
      if (
        fresh.state !== readback.state ||
        (fresh.state === 'COMPLETED' && !fresh.credential?.active)
      )
        throw Error('State changed');
      const raw = localStorage.getItem(historyKey),
        history = raw !== null ? z.array(originalSchema).parse(JSON.parse(raw)) : [];
      const normalized = originalSchema.parse(original);
      if (!history.some((v) => JSON.stringify(v) === JSON.stringify(normalized)))
        history.push(normalized);
      localStorage.setItem(historyKey, JSON.stringify(history));
      if (
        !z
          .array(originalSchema)
          .parse(JSON.parse(localStorage.getItem(historyKey) ?? 'null'))
          .some((v) => JSON.stringify(v) === JSON.stringify(normalized))
      )
        throw Error('History unavailable');
      if (!lease.isHeld() || !matchesOriginal(original)) throw Error('Original changed');
      sessionStorage.removeItem(`openpc:authenticator-enrollment:${actor.sessionId}`);
      localStorage.removeItem(initialAuthenticatorKey);
      setOriginal(null);
      setReadback(undefined);
      setMessage('The original registration was retained.');
      await refresh().catch(() => undefined);
    } catch {
      setMessage('The original could not be retained safely. It remains saved.');
    } finally {
      setBusy(false);
    }
  }
  const own = original && sameActor(original.actor, actor);
  return (
    <Box className="max-w-[800px]">
      <BackLink href="/session">Session and context</BackLink>
      <h1>Set up an authenticator</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Register the authenticator required for initial access or after account recovery. Identity
        confirms whether registration completed.
      </Text>
      {lease.state !== 'held' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another setup is open, or browser coordination is unavailable.
        </Text>
      )}
      {original === null && setupRequired && choices.length > 0 && (
        <Box className="mt-6 max-w-[500px]">
          <FloatingChakraSelect
            label="Privacy domain"
            placeholder="Choose a domain if needed"
            value={domain}
            onChange={setDomain}
            options={choices.map((c) => ({ value: c.privacyDomainId, label: c.privacyDomainId }))}
          />
        </Box>
      )}
      {setupRequired && !domain && (
        <Text className="mt-3 text-sm text-[var(--ui-muted)]">
          Select the privacy domain for initial setup.
        </Text>
      )}
      {original === null && !setupRequired && (
        <Checkbox.Root
          className="mt-5"
          checked={hardwareAttestation}
          onCheckedChange={(value) => setHardwareAttestation(value.checked === true)}
          disabled={busy}
        >
          <Checkbox.HiddenInput />
          <Checkbox.Control>
            <Checkbox.Indicator />
          </Checkbox.Control>
          <Checkbox.Label>
            Request hardware attestation for recovery executor qualification
          </Checkbox.Label>
        </Checkbox.Root>
      )}
      {original && !own && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This registration belongs to another session. Preserve it and return to its original
          session.
        </Text>
      )}
      {own && original.enrollmentId ? (
        <dl className="mt-5">
          <DetailRow label="Registration" help="The original Identity enrollment identifier.">
            <CopyValue value={original.enrollmentId} label="registration ID" />
          </DetailRow>
          {readback && (
            <DetailRow label="Owner status" help="Identity's current enrollment state.">
              <StatusBadge label={readback.state} />
            </DetailRow>
          )}
        </dl>
      ) : own ? (
        <Text className="mt-5 text-sm">
          An original registration request is retained without a returned ID.
        </Text>
      ) : null}
      {message && (
        <Text role="status" className="mt-4 text-sm">
          {message}
        </Text>
      )}
      <Flex className="mt-6 justify-end gap-2">
        {original === null && (fresh === false || actor.contextMode !== 'PLATFORM') ? (
          <Button
            className="primary"
            disabled={busy || lease.state !== 'held'}
            onClick={() => void verifyIdentity()}
          >
            Verify identity
          </Button>
        ) : (
          original === null && (
            <Button
              className="primary"
              disabled={busy || lease.state !== 'held' || (setupRequired && !domain)}
              onClick={() => void start()}
            >
              Register authenticator
            </Button>
          )
        )}
        {own && original.enrollmentId && (
          <Button
            variant="outline"
            disabled={busy || lease.state !== 'held'}
            onClick={() => void check()}
          >
            Check original registration
          </Button>
        )}
        {own && readback && ['COMPLETED', 'EXPIRED'].includes(readback.state) && (
          <Button
            className="primary"
            disabled={busy || lease.state !== 'held'}
            onClick={() => void retain()}
          >
            Retain and finish
          </Button>
        )}
      </Flex>
      <details className="mt-8 border-t border-[var(--ui-border)] pt-4 text-sm">
        <summary className="cursor-pointer text-[var(--ui-link)]">
          Find a registration by ID
        </summary>
        <Text className="mt-3 text-[var(--ui-muted)]">
          This read does not identify or replace an unconfirmed original request.
        </Text>
        <form
          className="mt-4 max-w-[600px]"
          onSubmit={(event) => {
            event.preventDefault();
            void lookup();
          }}
        >
          <FloatingInput
            label="Registration ID"
            value={lookupId}
            onChange={(event) => {
              setLookupId(event.target.value);
              setLookupResult(undefined);
              setLookupMessage('');
            }}
          />
          <Flex className="mt-3 justify-end">
            <Button type="submit" variant="outline" disabled={busy || lease.state !== 'held'}>
              Find registration
            </Button>
          </Flex>
        </form>
        {lookupMessage && (
          <Text role="status" className="mt-3">
            {lookupMessage}
          </Text>
        )}
        {lookupResult && (
          <dl className="mt-3">
            <DetailRow label="Registration" help="The separately requested Identity enrollment.">
              <CopyValue value={lookupResult.enrollmentId} label="registration ID" />
            </DetailRow>
            <DetailRow
              label="Owner status"
              help="The recorded state; this read does not reconcile another request."
            >
              <StatusBadge label={lookupResult.state} />
            </DetailRow>
          </dl>
        )}
      </details>
    </Box>
  );
}
