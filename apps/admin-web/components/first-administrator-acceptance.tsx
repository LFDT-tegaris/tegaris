'use client';
import { Box, Button, Collapsible, Flex, Heading, Skeleton, Text } from '@chakra-ui/react';
import { ChevronDown } from 'lucide-react';

import { DateTime } from '../lib/workbench-shared/components/date-time';

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { useFirstAdministratorLease } from '../lib/use-workflow-lease';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';

import {
  firstAdministratorState as state,
  firstAdministratorAssertionOptions,
} from '../lib/workbench-shared/lib/first-administrator-contract';
const unavailable =
  'First-administrator acceptance is unavailable. Retry to check its current state.';
class FirstAdministratorFailure extends Error {}
const attemptKey = 'openpc:first-administrator-original:v1';
const attemptSchema = z.strictObject({
  participantId: z.uuid(),
  invitationId: z.uuid(),
  phase: z.enum(['ENROLL_OPTIONS', 'ENROLL', 'ACCEPT_OPTIONS', 'ACCEPT']),
});
function safeFailure(cause: unknown, fallback: string) {
  return cause instanceof FirstAdministratorFailure ? cause.message : fallback;
}
async function command(body: unknown) {
  const response = await fetch('/api/v1/ui/invitation-proof/first-administrator', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    cache: 'no-store',
  });
  if (!response.ok)
    throw new FirstAdministratorFailure(
      response.status === 401 || response.status === 403
        ? 'Administrator acceptance could not be confirmed in the current context. Refresh to check its current state.'
        : response.status === 409 || response.status === 412
          ? 'Administrator acceptance has changed. Refresh to check for a committed result.'
          : unavailable,
    );
  return response.json().catch(() => {
    throw new FirstAdministratorFailure(
      'The administrator acceptance response is invalid. Refresh to check its current state.',
    );
  });
}
const from = (value: string) =>
  Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
const to = (value: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(value)))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '');

export function FirstAdministratorAcceptance({
  participantId,
  invitationId,
}: {
  participantId: string;
  invitationId: string;
}) {
  const context = `${participantId}:${invitationId}`;
  const lease = useFirstAdministratorLease();
  const [attempt, setAttempt] = useState<z.infer<typeof attemptSchema> | null | undefined>(
    undefined,
  );
  const [view, setView] = useState<{
    context: string;
    current?: z.infer<typeof state>;
    error: string;
    busy: boolean;
  }>({ context, error: '', busy: false });
  const current = view.context === context ? view.current : undefined;
  const error = view.context === context ? view.error : '';
  const busy = view.context === context ? view.busy : false;
  const owner = useRef({ context, live: false, generation: 0 });
  const signingIn = useRef(false);
  useEffect(() => {
    if (lease.state !== 'held') {
      setAttempt(undefined);
      return;
    }
    try {
      const raw = localStorage.getItem(attemptKey);
      const value = raw !== null ? attemptSchema.parse(JSON.parse(raw)) : null;
      if (value && (value.participantId !== participantId || value.invitationId !== invitationId))
        throw new Error('Different invitation');
      setAttempt(value);
    } catch {
      setAttempt(undefined);
    }
  }, [lease.state, participantId, invitationId]);
  function saveAttempt(phase: z.infer<typeof attemptSchema>['phase']) {
    if (!lease.isHeld() || localStorage.getItem(attemptKey) !== null)
      throw new FirstAdministratorFailure('An earlier administrator action needs reconciliation.');
    const value = { participantId, invitationId, phase };
    const raw = JSON.stringify(value);
    localStorage.setItem(attemptKey, raw);
    if (!lease.isHeld() || localStorage.getItem(attemptKey) !== raw)
      throw new FirstAdministratorFailure('The original action could not be retained.');
    setAttempt(value);
  }
  function completeOptions(phase: 'ENROLL_OPTIONS' | 'ACCEPT_OPTIONS') {
    const raw = localStorage.getItem(attemptKey);
    const saved = raw !== null ? attemptSchema.parse(JSON.parse(raw)) : null;
    if (
      !lease.isHeld() ||
      !saved ||
      saved.participantId !== participantId ||
      saved.invitationId !== invitationId ||
      saved.phase !== phase ||
      localStorage.getItem(attemptKey) !== raw
    )
      throw new FirstAdministratorFailure('The original action could not be confirmed.');
    localStorage.removeItem(attemptKey);
    if (localStorage.getItem(attemptKey) !== null)
      throw new FirstAdministratorFailure('The original action could not be cleared.');
    setAttempt(null);
  }
  function reconcileAttempt(value: z.infer<typeof state>) {
    if (!lease.isHeld()) return;
    try {
      const raw = localStorage.getItem(attemptKey);
      if (!raw) return;
      const saved = attemptSchema.parse(JSON.parse(raw));
      if (saved.participantId !== participantId || saved.invitationId !== invitationId) return;
      const confirmed =
        value.state === 'ACCEPTED' ||
        value.state === 'READY' ||
        (saved.phase === 'ENROLL' && value.state === 'CLAIM_PENDING' && !value.enrollmentRequired);
      if (confirmed && localStorage.getItem(attemptKey) === raw && lease.isHeld()) {
        localStorage.removeItem(attemptKey);
        setAttempt(null);
      }
    } catch {
      setAttempt(undefined);
    }
  }
  const adopt = useCallback(
    (value: unknown) => {
      const parsed = state.parse(value);
      if (parsed.participantId !== participantId || parsed.invitationId !== invitationId)
        throw new FirstAdministratorFailure(
          'The acceptance context changed. Open the current invitation again.',
        );
      return parsed;
    },
    [participantId, invitationId],
  );
  useLayoutEffect(() => {
    owner.current.context = context;
    owner.current.live = true;
    owner.current.generation += 1;
    return () => {
      owner.current.live = false;
      owner.current.generation += 1;
    };
  }, [context]);
  useEffect(() => {
    if (!owner.current.live || owner.current.context !== context) return;
    const generation = ++owner.current.generation;
    const owns = () =>
      owner.current.live &&
      owner.current.context === context &&
      owner.current.generation === generation;
    setView({ context, error: '', busy: false });
    void command({ command: 'READ' })
      .then((value) => {
        if (owns()) {
          const observed = adopt(value);
          reconcileAttempt(observed);
          setView({ context, current: observed, error: '', busy: false });
        }
      })
      .catch((cause) => {
        if (owns()) setView({ context, error: safeFailure(cause, unavailable), busy: false });
      });
    return () => {
      if (owns()) owner.current.generation += 1;
    };
  }, [adopt, context]);
  async function run(action: 'refresh' | 'enroll' | 'accept') {
    if (!owner.current.live || owner.current.context !== context) return;
    if (action !== 'refresh' && (!lease.isHeld() || attempt !== null)) return;
    if (
      action !== 'refresh' &&
      (current?.state !== 'CLAIM_PENDING' || Date.parse(current.expiresAt) <= Date.now())
    ) {
      setView({
        context,
        current,
        error: 'The invitation has expired. Refresh its current state.',
        busy: false,
      });
      return;
    }
    const generation = ++owner.current.generation;
    const owns = () =>
      owner.current.live &&
      owner.current.context === context &&
      owner.current.generation === generation;
    setView({ context, current, error: '', busy: true });
    try {
      if (action === 'enroll') {
        saveAttempt('ENROLL_OPTIONS');
        const options = await command({ command: 'ENROLL_OPTIONS' });
        if (!owns()) return;
        completeOptions('ENROLL_OPTIONS');
        const credential = await navigator.credentials.create({
          publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey),
        });
        if (!owns()) return;
        if (!(credential instanceof PublicKeyCredential))
          throw new FirstAdministratorFailure('Authenticator registration was cancelled.');
        saveAttempt('ENROLL');
        await command({
          command: 'ENROLL_COMPLETE',
          enrollmentId: options.enrollmentId,
          response: credential.toJSON(),
        });
        if (!owns()) return;
      } else if (action === 'accept') {
        saveAttempt('ACCEPT_OPTIONS');
        const value = await command({ command: 'ACCEPT_OPTIONS' });
        if (!owns()) return;
        const options = firstAdministratorAssertionOptions.parse(value);
        if (current?.state !== 'CLAIM_PENDING' || options.intentDigest !== current.intentDigest)
          throw new FirstAdministratorFailure(
            'The reviewed invitation changed. Refresh it before accepting.',
          );
        completeOptions('ACCEPT_OPTIONS');
        const credential = await navigator.credentials.get({
          publicKey: {
            challenge: from(options.challenge),
            rpId: options.rpId,
            allowCredentials: options.credentialIds.map((id: string) => ({
              type: 'public-key' as const,
              id: from(id),
            })),
            userVerification: 'required',
          },
        });
        if (!owns()) return;
        if (!(credential instanceof PublicKeyCredential))
          throw new FirstAdministratorFailure('Administrator acceptance was cancelled.');
        const response = credential.response as AuthenticatorAssertionResponse;
        const assertion = JSON.stringify({
          credentialId: credential.id,
          authenticatorData: to(response.authenticatorData),
          clientDataJson: to(response.clientDataJSON),
          signature: to(response.signature),
        });
        saveAttempt('ACCEPT');
        const accepted = await command({
          command: 'ACCEPT',
          intentDigest: options.intentDigest,
          challenge: options.challenge,
          assertion,
        });
        if (!owns()) return;
        const observed = adopt(accepted);
        reconcileAttempt(observed);
        setView({ context, current: observed, error: '', busy: true });
      }
      const value = await command({ command: 'READ' });
      if (!owns()) return;
      const observed = adopt(value);
      reconcileAttempt(observed);
      setView({ context, current: observed, error: '', busy: false });
    } catch (cause) {
      if (!owns()) return;
      setView({
        context,
        error: safeFailure(
          cause,
          'The ceremony could not finish. Refresh to check for a committed result.',
        ),
        busy: false,
      });
    } finally {
      if (owns()) setView((previous) => ({ ...previous, busy: false }));
    }
  }
  async function signIn() {
    if (signingIn.current || busy || current?.state !== 'ACCEPTED') return;
    signingIn.current = true;
    setView({ context, current, error: '', busy: true });
    try {
      const response = await fetch('/api/v1/ui/oidc-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          returnPath: `${process.env.NEXT_PUBLIC_BASE_PATH || ''}/session`,
          participantId,
        }),
      });
      const result = z.object({ authorizationUri: z.url() }).parse(await response.json());
      if (!response.ok || !owner.current.live || owner.current.context !== context)
        throw new Error('Sign-in unavailable');
      try {
        sessionStorage.setItem('openpc:oidc-return-pending', '1');
      } catch {
        // This marker only synchronizes other tabs.
      }
      window.location.assign(result.authorizationUri);
    } catch {
      if (owner.current.live && owner.current.context === context)
        setView({
          context,
          current,
          error: 'Sign-in could not be started. Try again.',
          busy: false,
        });
      signingIn.current = false;
    }
  }
  return (
    <Box
      as="article"
      aria-label="First-administrator acceptance"
      className="grid min-w-0 gap-4 [overflow-wrap:anywhere]"
    >
      <Heading as="h2" className="text-lg leading-6 font-medium">
        {current?.state === 'ACCEPTED'
          ? 'Participant administration accepted'
          : current?.state === 'READY'
            ? 'Administrator setup confirmed'
            : 'Set up Participant administration'}
      </Heading>
      {error ? (
        <Text role="alert" className="text-sm text-[var(--ui-error)]">
          {error}
        </Text>
      ) : null}
      {!current && !error && (
        <Box aria-label="Loading administrator acceptance" aria-busy="true" className="grid gap-3">
          <Skeleton className="h-4 w-72 max-w-full" />
          <Skeleton className="h-4 w-48" />
        </Box>
      )}
      {(attempt || attempt === undefined || lease.state !== 'held') && (
        <Text
          role="status"
          className="rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-3 text-sm"
        >
          {attempt
            ? attempt.phase.endsWith('_OPTIONS')
              ? 'The authenticator request is unconfirmed. This interface cannot identify the original request; do not start another.'
              : 'An administrator action is unconfirmed. Refresh its owner state before any further action.'
            : lease.state === 'busy'
              ? 'This administrator setup is already open in another new-UI tab.'
              : lease.state === 'unavailable'
                ? 'This browser cannot safely coordinate administrator setup.'
                : lease.state === 'held'
                  ? 'Saved administrator work cannot be read safely. Preserve it and return to its original workspace.'
                  : 'Checking administrator setup coordination…'}
        </Text>
      )}
      {current?.state === 'CLAIM_PENDING' ? (
        <>
          <Text className="text-sm leading-5 text-[var(--ui-muted)]">
            Your identity is verified. Accept the independently approved administrator role with
            your authenticator.
          </Text>
          <dl className="m-0">
            <DetailRow
              label="Participant"
              help="The Participant you are being invited to administer."
            >
              <CopyValue value={current.participantId} label="Participant ID" />
            </DetailRow>
            <DetailRow
              label="Administrator"
              help="The administrator identity named in this invitation."
            >
              {current.displayName}
            </DetailRow>
            <DetailRow
              label="Invitation expires"
              help="The invitation must be accepted before this time."
            >
              <DateTime value={current.expiresAt} />
            </DetailRow>
          </dl>
          <Collapsible.Root>
            <Collapsible.Trigger asChild>
              <Button variant="ghost" size="sm" className="cursor-pointer text-[var(--ui-link)]">
                Review administrator capabilities <ChevronDown size={15} aria-hidden="true" />
              </Button>
            </Collapsible.Trigger>
            <Collapsible.Content className="-mx-1.5 px-1.5">
              <ul className="my-2 grid list-disc gap-1 pl-6 text-sm text-[var(--ui-muted)]">
                {current.actionIntentIds.map((action) => (
                  <li key={action}>{action}</li>
                ))}
              </ul>
            </Collapsible.Content>
          </Collapsible.Root>
          <Text className="text-sm leading-5 text-[var(--ui-muted)]">
            {current.awaitOtherAdministrator
              ? 'Your Participant becomes active after both nominated administrators confirm their setup.'
              : 'Acceptance activates your membership and administrator access together and ends temporary Platform bootstrap authority.'}
          </Text>
          <Text className="text-sm leading-5 text-[var(--ui-muted)]">
            Close any older Workbench tab showing this setup before continuing.
          </Text>
        </>
      ) : null}
      {current?.state === 'READY' ? (
        <Text className="text-sm leading-5 text-[var(--ui-muted)]">
          Your setup is confirmed. Waiting for the other nominated administrator to complete setup.
        </Text>
      ) : null}
      {current?.state === 'ACCEPTED' ? (
        <>
          <Text className="text-sm leading-5 text-[var(--ui-muted)]">
            Your membership and administrator assignment are active. Temporary Platform bootstrap
            authority is closed.
          </Text>
          <dl className="m-0">
            <DetailRow
              label="Participant"
              help="The Participant where administration was accepted."
            >
              <CopyValue value={current.participantId} label="Participant ID" />
            </DetailRow>
            <DetailRow label="Membership" help="The activated membership recorded by the owner.">
              <CopyValue value={current.membershipId} label="membership ID" />
            </DetailRow>
            <DetailRow label="Accepted at" help="When administration was accepted.">
              <DateTime value={current.acceptedAt} />
            </DetailRow>
          </dl>
          <Text className="text-sm text-[var(--ui-muted)]">
            Sign in and select this Participant to continue.
          </Text>
        </>
      ) : null}
      <Flex className="flex-wrap justify-end gap-3 border-t border-[var(--ui-border)] pt-4">
        <Button
          variant="outline"
          className="cursor-pointer"
          disabled={busy}
          onClick={() => void run('refresh')}
        >
          Refresh administrator acceptance
        </Button>
        {current?.state === 'CLAIM_PENDING' && (
          <Button
            disabled={busy || attempt !== null || lease.state !== 'held'}
            className="primary cursor-pointer"
            onClick={() => void run(current.enrollmentRequired ? 'enroll' : 'accept')}
          >
            {busy
              ? 'Working…'
              : current.enrollmentRequired
                ? 'Register administrator authenticator'
                : 'Accept Participant administration'}
          </Button>
        )}
        {current?.state === 'ACCEPTED' && (
          <Button className="primary cursor-pointer" disabled={busy} onClick={() => void signIn()}>
            Sign in to your Participant
          </Button>
        )}
      </Flex>
    </Box>
  );
}
