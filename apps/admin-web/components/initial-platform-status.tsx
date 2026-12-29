'use client';

import { Box, Button, Collapsible, Flex, Heading, Skeleton, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, ShieldCheck } from 'lucide-react';
import { z } from 'zod';
import { useEffect, useRef, useState } from 'react';
import { DateTime } from '../lib/workbench-shared/components/date-time';
import {
  participantAdministrationModel,
  platformAdministrationModel,
} from '../../../packages/security-kernel/src/administrative-authority-classes';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { SignIn } from './sign-in';
import { StatusBadge } from './status-badge';
import { useInitialPlatformLease } from '../lib/use-workflow-lease';

const details = {
  confirmed: z.boolean().optional(),
  intentDigest: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/u)
    .optional(),
  operators: z.array(z.string().min(1).max(160)).length(2).optional(),
  platformAuthorityModel: z.literal(platformAdministrationModel).optional(),
  participantAdministrationModel: z.literal(participantAdministrationModel).optional(),
  platformActionIntentIds: z.array(z.string()).max(256).optional(),
  actionIntentIds: z.array(z.string()).max(256).optional(),
  foundationMutations: z
    .array(z.strictObject({ operation: z.string(), action: z.string() }))
    .max(256)
    .optional(),
  foundationReadActions: z.array(z.string()).max(256).optional(),
  foundationApprovalActions: z.array(z.string()).max(256).optional(),
  foundationSignerKeyId: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/u)
    .optional(),
  foundationValidFrom: z.iso.datetime().optional(),
  foundationValidUntil: z.iso.datetime().optional(),
  authorityValidUntil: z.iso.datetime().optional(),
};
const platformStatus = z.discriminatedUnion('available', [
  z.strictObject({ available: z.literal(false) }),
  z.strictObject({
    available: z.literal(true),
    state: z.enum(['PROVED', 'ENROLLED']),
    displayName: z.string().min(1).max(160),
    ...details,
  }),
]);

type Current = Extract<z.infer<typeof platformStatus>, { available: true }>;
const initialAttemptKey = 'openpc:initial-platform-attempt:v1';
const initialAttempt = z.strictObject({
  displayName: z.string(),
  intentDigest: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/u)
    .nullable(),
  action: z.enum(['ENROLL', 'CONFIRM']),
});

/** Show only the setup action allowed by the current Platform status. */
export function InitialPlatformEntry({ localEnabled }: { localEnabled: boolean }) {
  const [exiting, setExiting] = useState(false);
  const [exitError, setExitError] = useState('');
  const query = useQuery({
    queryKey: ['initial-platform-status'],
    retry: false,
    refetchOnWindowFocus: true,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const response = await fetch('/api/v1/ui/initial-platform', { cache: 'no-store', signal });
      if (!response.ok) throw new Error('Initial Platform status unavailable');
      return platformStatus.parse(await response.json());
    },
  });
  if (query.isLoading || (query.isFetching && query.data?.available !== false))
    return (
      <Box
        aria-label="Checking initial Platform setup"
        aria-busy="true"
        className="grid max-w-[600px] gap-3"
      >
        <Skeleton className="h-5 w-48" />
        <Skeleton className="h-4 w-72 max-w-full" />
      </Box>
    );
  if (query.isError || !query.data)
    return (
      <Box className="w-full max-w-[600px] rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <Heading as="h2" className="text-lg font-medium">
          Setup status unavailable
        </Heading>
        <Text className="mt-2 text-sm">
          The current setup could not be checked. Your existing setup has been preserved.
        </Text>
        <Flex className="mt-4 flex-wrap gap-3">
          <Button variant="outline" className="cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
          <Button
            variant="ghost"
            disabled={exiting}
            onClick={() =>
              void (async () => {
                setExiting(true);
                setExitError('');
                try {
                  if (localStorage.getItem(initialAttemptKey) !== null)
                    throw Error('An earlier setup action needs its owner checked.');
                  const response = await fetch('/api/v1/ui/initial-platform', {
                    method: 'DELETE',
                    cache: 'no-store',
                  });
                  if (!response.ok || (await response.json()).status !== 'cleared')
                    throw Error('Setup session could not be cleared.');
                  await query.refetch();
                } catch {
                  setExitError(
                    'The setup session could not be cleared safely. Check the original setup before continuing.',
                  );
                } finally {
                  setExiting(false);
                }
              })()
            }
          >
            Exit setup and sign in
          </Button>
        </Flex>
        {exitError && (
          <Text role="alert" className="mt-3 text-sm text-[var(--ui-error)]">
            {exitError}
          </Text>
        )}
      </Box>
    );
  if (!query.data.available)
    return <SignIn localEnabled={localEnabled} checking={query.isFetching} />;
  return <InitialPlatformSummary current={query.data} refresh={() => void query.refetch()} />;
}

function InitialPlatformSummary({ current, refresh }: { current: Current; refresh(): void }) {
  const lease = useInitialPlatformLease();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [pending, setPending] = useState<z.infer<typeof initialAttempt> | null>();
  const running = useRef(false);
  const optionsSchema = z.strictObject({ enrollmentId: z.uuidv7(), publicKey: z.unknown() });
  const assertionSchema = z.strictObject({
    challenge: z.string().min(32).max(256),
    intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    rpId: z.string().min(1),
    credentialIds: z.array(z.string().min(1)).length(1),
    userVerification: z.literal('required'),
  });
  useEffect(() => {
    if (!lease.isHeld()) return;
    try {
      const raw = localStorage.getItem(initialAttemptKey);
      const saved = raw !== null ? initialAttempt.parse(JSON.parse(raw)) : null;
      if (
        saved &&
        saved.displayName === current.displayName &&
        (saved.intentDigest === null || saved.intentDigest === current.intentDigest) &&
        ((saved.action === 'ENROLL' && current.state === 'ENROLLED') ||
          (saved.action === 'CONFIRM' && current.confirmed))
      ) {
        if (localStorage.getItem(initialAttemptKey) !== raw) throw Error('Original changed');
        localStorage.removeItem(initialAttemptKey);
        setPending(null);
      } else setPending(saved);
    } catch {
      setMessage(
        'Saved setup work could not be read. Preserve it and check the original owner state.',
      );
    }
  }, [
    current.displayName,
    current.intentDigest,
    current.state,
    current.confirmed,
    lease.state,
    lease.isHeld,
  ]);
  function retain(action: 'ENROLL' | 'CONFIRM', before: Current) {
    if (!lease.isHeld()) throw Error('Setup is open in another tab');
    if (
      (action === 'CONFIRM' && !before.intentDigest) ||
      localStorage.getItem(initialAttemptKey) !== null
    )
      throw Error('Another original setup action is pending');
    const value = initialAttempt.parse({
      displayName: before.displayName,
      intentDigest: before.intentDigest ?? null,
      action,
    });
    const text = JSON.stringify(value);
    localStorage.setItem(initialAttemptKey, text);
    if (localStorage.getItem(initialAttemptKey) !== text) throw Error('Original was not retained');
    setPending(value);
    return text;
  }
  function clearRetained(text: string) {
    if (!lease.isHeld()) throw Error('Setup is open in another tab');
    if (localStorage.getItem(initialAttemptKey) !== text) throw Error('Original changed');
    localStorage.removeItem(initialAttemptKey);
    if (localStorage.getItem(initialAttemptKey) !== null) throw Error('Original not cleared');
    setPending(null);
  }
  async function command(body: object) {
    const response = await fetch('/api/v1/ui/initial-platform', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw Error('Setup operation was not confirmed');
    return response.json();
  }
  async function readCurrent() {
    const response = await fetch('/api/v1/ui/initial-platform', { cache: 'no-store' });
    if (!response.ok) throw Error('Setup owner is unavailable');
    const value = platformStatus.parse(await response.json());
    if (!value.available || value.displayName !== current.displayName)
      throw Error('Setup identity changed');
    return value;
  }
  async function act(action: 'ENROLL' | 'CONFIRM') {
    if (running.current || pending !== null || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      const before = await readCurrent();
      if (action === 'ENROLL') {
        if (before.state !== 'PROVED') throw Error('Setup already changed');
        const options = optionsSchema.parse(await command({ command: 'ENROLL_OPTIONS' }));
        const credential = await navigator.credentials.create({
          publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(
            options.publicKey as PublicKeyCredentialCreationOptionsJSON,
          ),
        });
        if (!(credential instanceof PublicKeyCredential)) throw Error('Enrollment cancelled');
        const fresh = await readCurrent();
        if (
          fresh.state !== 'PROVED' ||
          (before.intentDigest && fresh.intentDigest !== before.intentDigest)
        )
          throw Error('Setup changed');
        const retained = retain('ENROLL', before);
        await command({
          command: 'ENROLL_COMPLETE',
          enrollmentId: options.enrollmentId,
          response: credential.toJSON(),
        });
        const after = await readCurrent();
        if (
          after.state !== 'ENROLLED' ||
          (before.intentDigest && after.intentDigest !== before.intentDigest)
        )
          throw Error('Enrollment was not confirmed');
        clearRetained(retained);
      } else {
        if (before.state !== 'ENROLLED' || before.confirmed || !before.intentDigest)
          throw Error('Confirmation is not available');
        const options = assertionSchema.parse(await command({ command: 'CONFIRM_OPTIONS' }));
        if (options.intentDigest !== before.intentDigest) throw Error('Policy changed');
        const decode = (value: string) =>
          Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (c) =>
            c.charCodeAt(0),
          );
        const encode = (value: ArrayBuffer) =>
          btoa(String.fromCharCode(...new Uint8Array(value)))
            .replaceAll('+', '-')
            .replaceAll('/', '_')
            .replace(/=+$/u, '');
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
          throw Error('Confirmation cancelled');
        const fresh = await readCurrent();
        if (
          fresh.state !== 'ENROLLED' ||
          fresh.confirmed ||
          fresh.intentDigest !== before.intentDigest
        )
          throw Error('Policy changed');
        const assertion = JSON.stringify({
          credentialId: credential.id,
          authenticatorData: encode(credential.response.authenticatorData),
          clientDataJson: encode(credential.response.clientDataJSON),
          signature: encode(credential.response.signature),
        });
        const retained = retain('CONFIRM', before);
        await command({
          command: 'CONFIRM',
          intentDigest: before.intentDigest,
          challenge: options.challenge,
          assertion,
        });
        const after = await readCurrent();
        if (!after.confirmed || after.intentDigest !== before.intentDigest)
          throw Error('Confirmation was not recorded');
        clearRetained(retained);
      }
      refresh();
    } catch {
      setMessage(
        'The original setup action was not confirmed. Refresh setup to check its owner state before trying again.',
      );
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  const sections = [
    ['Platform onboarding and session actions', current.platformActionIntentIds],
    ['Participant administration actions', current.actionIntentIds],
    ['Foundation session and read actions', current.foundationReadActions],
    ['Foundation approval actions', current.foundationApprovalActions],
  ] as const;
  return (
    <Box className="w-full max-w-[900px]">
      <Flex className="items-start gap-3">
        <Box className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-[var(--ui-subtle)] text-[var(--ui-link)]">
          <ShieldCheck size={21} aria-hidden="true" />
        </Box>
        <Box>
          <Heading as="h2" className="text-lg font-medium">
            Initial Platform setup
          </Heading>
          <Text className="mt-1 text-sm leading-5 text-[var(--ui-muted)]">
            Review the current setup for the identity you just verified.
          </Text>
        </Box>
      </Flex>
      <Box className="mt-6">
        <dl className="m-0">
          <DetailRow label="Operator" help="The identity owner’s display name for this setup.">
            {current.displayName}
          </DetailRow>
          <DetailRow label="Authenticator" help="The current step recorded by the identity owner.">
            <StatusBadge label={current.state === 'ENROLLED' ? 'Enrolled' : 'Identity verified'} />
          </DetailRow>
          {current.confirmed !== undefined && (
            <DetailRow
              label="Authority confirmation"
              help="The current operator’s confirmation of the exact initial policy."
            >
              <StatusBadge label={current.confirmed ? 'Confirmed' : 'Pending'} />
            </DetailRow>
          )}
          {current.operators && (
            <DetailRow
              label="Initial operators"
              help="Both operators must confirm the same policy."
            >
              {current.operators.join(' and ')}
            </DetailRow>
          )}
          {current.authorityValidUntil && (
            <DetailRow
              label="Authority valid until"
              help="The owner’s recorded expiry for this authority."
            >
              <DateTime value={current.authorityValidUntil} />
            </DetailRow>
          )}
        </dl>
      </Box>
      {current.intentDigest && (
        <Collapsible.Root className="mt-4">
          <Collapsible.Trigger asChild>
            <Button variant="ghost" size="sm" className="cursor-pointer text-[var(--ui-link)]">
              View policy details <ChevronDown size={15} aria-hidden="true" />
            </Button>
          </Collapsible.Trigger>
          <Collapsible.Content className="-mx-1.5 px-1.5">
            <dl className="m-0 mt-3">
              <DetailRow
                label="Policy digest"
                help="The exact initial policy proposed for confirmation."
              >
                <CopyValue value={current.intentDigest} label="policy digest" />
              </DetailRow>
              {current.foundationSignerKeyId && (
                <DetailRow
                  label="Signer"
                  help="The signing key recorded for the foundation policy."
                >
                  <CopyValue value={current.foundationSignerKeyId} label="signer key" />
                </DetailRow>
              )}
              {current.foundationValidFrom && (
                <DetailRow
                  label="Policy valid from"
                  help="The start of the foundation policy validity."
                >
                  <DateTime value={current.foundationValidFrom} />
                </DetailRow>
              )}
              {current.foundationValidUntil && (
                <DetailRow
                  label="Policy valid until"
                  help="The end of the foundation policy validity."
                >
                  <DateTime value={current.foundationValidUntil} />
                </DetailRow>
              )}
            </dl>
            {sections.map(([title, actions]) =>
              actions?.length ? (
                <Box key={title} className="mt-4">
                  <Heading as="h3" className="text-sm font-medium">
                    {title}
                  </Heading>
                  <ul className="mt-2 grid list-disc gap-1 pl-5 text-sm text-[var(--ui-muted)]">
                    {actions.map((action) => (
                      <li key={action}>{action}</li>
                    ))}
                  </ul>
                </Box>
              ) : null,
            )}
            {current.foundationMutations?.length ? (
              <Box className="mt-4">
                <Heading as="h3" className="text-sm font-medium">
                  Foundation policy operations
                </Heading>
                <ul className="mt-2 grid list-disc gap-1 pl-5 text-sm text-[var(--ui-muted)]">
                  {current.foundationMutations.map(({ operation, action }) => (
                    <li key={operation}>
                      {operation} — {action}
                    </li>
                  ))}
                </ul>
              </Box>
            ) : null}
          </Collapsible.Content>
        </Collapsible.Root>
      )}
      <Text className="mt-5 text-sm leading-5 text-[var(--ui-muted)]">
        Both operators must confirm before installation and Platform access can become active. A
        recorded confirmation alone does not establish installation.
      </Text>
      <Text className="mt-3 text-sm leading-5 text-[var(--ui-muted)]">
        If an earlier setup action was interrupted, check its owner state before attempting it
        again.
      </Text>
      {message && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          {message}
        </Text>
      )}
      {pending && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          An earlier setup action is awaiting owner confirmation. Refresh setup to check it before
          continuing.
        </Text>
      )}
      {lease.state === 'busy' && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-muted)]">
          Initial setup is open in another tab. Return to that tab to continue.
        </Text>
      )}
      {lease.state === 'unavailable' && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-error)]">
          Setup cannot safely continue because this browser does not provide the required tab lock.
        </Text>
      )}
      <Flex className="mt-6 flex-wrap justify-end gap-3 border-t border-[var(--ui-border)] pt-4">
        <Button variant="outline" className="cursor-pointer" disabled={busy} onClick={refresh}>
          Refresh setup
        </Button>
        {current.state === 'PROVED' && (
          <Button
            className="primary"
            disabled={busy || pending !== null || lease.state !== 'held'}
            onClick={() => void act('ENROLL')}
          >
            Register authenticator
          </Button>
        )}
        {current.state === 'ENROLLED' && !current.confirmed && current.intentDigest && (
          <Button
            className="primary"
            disabled={busy || pending !== null || lease.state !== 'held'}
            onClick={() => void act('CONFIRM')}
          >
            Confirm with authenticator
          </Button>
        )}
      </Flex>
    </Box>
  );
}
