'use client';
import { Box, Button, Collapsible, Flex, Heading, Skeleton, Text } from '@chakra-ui/react';
import { CheckCircle2, ChevronDown, ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { FloatingInput } from './floating-field';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { DateTime } from '../lib/workbench-shared/components/date-time';

import { useCallback, useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  invitationAcceptance,
  invitationProofInput,
} from '../lib/workbench-shared/lib/invitation-workflow';
import { FirstAdministratorAcceptance } from './first-administrator-acceptance';
const receipt = z
  .strictObject({
    acceptance: invitationAcceptance.nullable(),
    firstAdministrator: z.literal(true).optional(),
  })
  .refine((value) => value.acceptance !== null || value.firstAdministrator === undefined);
const unavailable = 'The acceptance result is unavailable. Retry the acceptance result read.';
class InvitationAcceptanceFailure extends Error {}
const emptyProof = {
  invitationId: '',
  participantId: '',
  privacyDomainId: '',
  tokenVersion: '',
  token: '',
};
export function InvitationAcceptanceWorkflow() {
  const [input, setInput] = useState({
    invitationId: '',
    participantId: '',
    privacyDomainId: '',
    tokenVersion: '1',
    token: '',
  });
  const [accepted, setAccepted] = useState<z.infer<typeof invitationAcceptance>>();
  const [firstAdministrator, setFirstAdministrator] = useState(false);
  const [loginHint, setLoginHint] = useState('');
  const [linkLoaded, setLinkLoaded] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(true);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  const [resultMode, setResultMode] = useState(true);
  const [reading, setReading] = useState(false);
  const [initializing, setInitializing] = useState(true);
  const reader = useRef({ live: false, generation: 0, resultMode: true });
  const openingIdentity = useRef(false);
  const alert = useRef<HTMLParagraphElement>(null);
  const invalidateReceiptRead = useCallback(() => {
    reader.current.generation += 1;
    reader.current.resultMode = false;
    setResultMode(false);
    setReading(false);
    setAccepted(undefined);
    setFirstAdministrator(false);
  }, []);
  const readReceipt = useCallback(async () => {
    if (!reader.current.live || !reader.current.resultMode) return;
    const generation = ++reader.current.generation;
    const current = () =>
      reader.current.live && reader.current.resultMode && reader.current.generation === generation;
    setReading(true);
    setAccepted(undefined);
    setFirstAdministrator(false);
    setError('');
    try {
      const response = await fetch('/api/v1/ui/invitation-proof', {
        cache: 'no-store',
      });
      if (response.status !== 200) throw new Error(unavailable);
      const parsed = receipt.parse(await response.json());
      if (!current()) return;
      setAccepted(parsed.acceptance ?? undefined);
      setFirstAdministrator(parsed.firstAdministrator === true);
    } catch {
      if (current()) setError(unavailable);
    } finally {
      if (current()) setReading(false);
    }
  }, []);
  useEffect(() => {
    if (error) alert.current?.focus();
  }, [error]);
  useEffect(() => {
    reader.current.live = true;
    const consumeLink = () => {
      if (!window.location.hash) return false;
      invalidateReceiptRead();
      setInput({ ...emptyProof });
      setLoginHint('');
      const parsed = invitationProofInput.safeParse(
        Object.fromEntries(new URLSearchParams(window.location.hash.slice(1))),
      );
      window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
      setAccepted(undefined);
      setFirstAdministrator(false);
      setError('');
      if (!openingIdentity.current) setBusy(false);
      setLinkLoaded(parsed.success);
      setDetailsOpen(!parsed.success);
      if (parsed.success) setInput(parsed.data);
      else setError('The invitation link is incomplete. Ask its sender for a current link.');
      return true;
    };
    const linkConsumed = consumeLink();
    const changed = () => {
      consumeLink();
    };
    window.addEventListener('hashchange', changed);
    if (!linkConsumed) void readReceipt();
    setInitializing(false);
    return () => {
      reader.current.live = false;
      reader.current.generation += 1;
      window.removeEventListener('hashchange', changed);
    };
  }, [invalidateReceiptRead, readReceipt]);
  async function begin(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (openingIdentity.current) return;
    openingIdentity.current = true;
    invalidateReceiptRead();
    const generation = reader.current.generation;
    const current = () => reader.current.live && reader.current.generation === generation;
    setBusy(true);
    setError('');
    setAccepted(undefined);
    let redirecting = false;
    try {
      const parsed = invitationProofInput.safeParse(input);
      if (!parsed.success)
        throw new InvitationAcceptanceFailure(
          'Check the invitation, Participant, privacy domain, token version and secret.',
        );
      const response = await fetch('/api/v1/ui/invitation-proof', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...parsed.data,
          ...(loginHint.trim() ? { loginHint: loginHint.trim() } : {}),
        }),
      });
      if (!current()) return;
      if (!response.ok)
        throw new InvitationAcceptanceFailure(
          response.status === 401 || response.status === 403
            ? 'This invitation cannot be accepted in the current authenticated context. Check the invitation before retrying.'
            : response.status === 409 || response.status === 412
              ? 'The invitation has changed. Check its current state before retrying.'
              : 'The invitation identity check could not start. Retry after checking the invitation.',
        );
      const value = await response.json().catch(() => undefined);
      if (!current()) return;
      const target = z.strictObject({ authorizationUri: z.url() }).parse(value);
      setInput((previous) => ({ ...previous, token: '' }));
      window.location.assign(target.authorizationUri);
      redirecting = true;
    } catch (cause) {
      if (!current()) return;
      setError(
        cause instanceof InvitationAcceptanceFailure
          ? cause.message
          : 'The identity check could not start.',
      );
    } finally {
      openingIdentity.current = false;
      if (reader.current.live && !redirecting) setBusy(false);
    }
  }
  return (
    <Box className="max-w-[800px]">
      <Heading as="h1" className="text-[32px] leading-10 font-medium tracking-[-0.5px]">
        Accept a Participant invitation
      </Heading>
      <Text className="mt-3 max-w-[680px] text-sm leading-5 text-[var(--ui-muted)]">
        Verify your identity to join the Participant. Membership and permissions are checked
        separately.
      </Text>
      {error && (
        <Text
          ref={alert}
          role="alert"
          tabIndex={-1}
          className="mt-5 rounded-md border border-[var(--ui-error-border)] bg-[var(--ui-error-bg)] p-4 text-sm text-[var(--ui-error)]"
        >
          {error}
        </Text>
      )}
      {(reading || initializing) && (
        <Box aria-label="Reading acceptance result" aria-busy="true" className="mt-6 grid gap-3">
          <Skeleton className="h-5 w-48" />
          <Skeleton className="h-4 w-72 max-w-full" />
        </Box>
      )}
      {accepted && firstAdministrator ? (
        <Box className="mt-6">
          <FirstAdministratorAcceptance
            participantId={accepted.participantId}
            invitationId={accepted.invitationId}
          />
        </Box>
      ) : accepted ? (
        <Box className="mt-6 grid gap-3 [overflow-wrap:anywhere]" aria-label="Invitation accepted">
          <Flex className="items-center gap-3 pb-2">
            <CheckCircle2
              size={22}
              className="shrink-0 text-[var(--ui-success)]"
              aria-hidden="true"
            />
            <Heading as="h2" className="text-lg leading-6 font-medium">
              Invitation accepted
            </Heading>
          </Flex>
          <dl className="m-0">
            <DetailRow label="Participant" help="The Participant that issued this invitation.">
              <CopyValue value={accepted.participantId} label="Participant ID" />
            </DetailRow>
            <DetailRow
              label="Membership"
              help="The membership recorded when the invitation was accepted."
            >
              <CopyValue value={accepted.membershipId} label="membership ID" />
            </DetailRow>
            <DetailRow
              label="Membership state"
              help="The state recorded at acceptance; current access is checked separately."
            >
              <StatusBadge label={accepted.membershipStateAtAcceptance} />
            </DetailRow>
            <DetailRow
              label="Requested role"
              help="The role recorded with this invitation, if any."
            >
              {accepted.roleIntent.roleId ? (
                <CopyValue value={accepted.roleIntent.roleId} label="role ID" />
              ) : (
                'None'
              )}
            </DetailRow>
            <DetailRow label="Operation" help="The operation that recorded this acceptance.">
              <CopyValue value={accepted.operationId} label="operation ID" />
            </DetailRow>
            <DetailRow label="Accepted at" help="When the owner recorded the acceptance.">
              <DateTime value={accepted.acceptedAt} />
            </DetailRow>
          </dl>
          <Text>
            {accepted.roleIntent.authorityGranted
              ? 'Your approved role is active. Workbench and chain access depend on your permissions.'
              : accepted.membershipStateAtAcceptance === 'PROVISIONED'
                ? 'Your administrator must activate the membership and approve its access.'
                : 'Your Participant membership is active. This invitation granted no access.'}
          </Text>
          <Text>No sign-in session was created by accepting this invitation.</Text>
          <Flex className="mt-2 justify-end border-t border-[var(--ui-border)] pt-4">
            <Button asChild className="primary cursor-pointer">
              <Link href="/session">Sign in</Link>
            </Button>
          </Flex>
        </Box>
      ) : !reading && !initializing ? (
        <form
          onSubmit={(event) => void begin(event)}
          className="mt-6 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6"
        >
          <Flex className="items-start gap-3 border-b border-[var(--ui-border)] pb-5">
            <Box className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-[var(--ui-subtle)] text-[var(--ui-link)]">
              <ShieldCheck size={21} aria-hidden="true" />
            </Box>
            <Box className="min-w-0">
              <Heading as="h2" className="text-lg leading-6 font-medium">
                Verify your identity
              </Heading>
              <Text className="mt-1 text-sm leading-5 text-[var(--ui-muted)]">
                {linkLoaded
                  ? 'Your invitation details are ready. Continue with the identity selected by your administrator.'
                  : 'Enter the details from your invitation, then continue to your identity provider.'}
              </Text>
              <Text className="mt-2 text-sm leading-5 text-[var(--ui-muted)]">
                Open only one invitation identity check at a time in this browser.
              </Text>
            </Box>
          </Flex>
          <Collapsible.Root
            open={detailsOpen}
            onOpenChange={(details) => setDetailsOpen(details.open)}
            className="mt-4"
          >
            <Collapsible.Trigger asChild>
              <Button variant="ghost" size="sm" className="cursor-pointer text-[var(--ui-link)]">
                {linkLoaded ? 'View invitation details' : 'Invitation details'}{' '}
                <ChevronDown size={15} aria-hidden="true" />
              </Button>
            </Collapsible.Trigger>
            <Collapsible.Content className="-mx-1.5 px-1.5">
              <Box className="grid grid-cols-1 gap-x-4 md:grid-cols-2">
                {(
                  [
                    ['invitationId', 'Invitation ID'],
                    ['participantId', 'Participant ID'],
                    ['privacyDomainId', 'Privacy domain ID'],
                    ['tokenVersion', 'Token version'],
                    ['token', 'Invitation secret'],
                  ] as const
                ).map(([key, label]) => (
                  <FloatingInput
                    key={key}
                    label={label}
                    required
                    autoComplete="off"
                    type={key === 'token' ? 'password' : 'text'}
                    onInvalid={() => setDetailsOpen(true)}
                    value={input[key]}
                    onChange={(event) => {
                      invalidateReceiptRead();
                      setInput({ ...input, [key]: event.target.value });
                    }}
                    disabled={busy}
                  />
                ))}
              </Box>
            </Collapsible.Content>
          </Collapsible.Root>
          <Box className="mt-3 max-w-[380px]">
            <FloatingInput
              label="Identity account hint (optional)"
              autoComplete="off"
              value={loginHint}
              onChange={(event) => {
                invalidateReceiptRead();
                setLoginHint(event.target.value);
              }}
              disabled={busy}
            />
          </Box>
          <Flex className="mt-5 flex-wrap justify-end gap-3 border-t border-[var(--ui-border)] pt-5">
            {resultMode && (
              <Button
                type="button"
                variant="outline"
                className="cursor-pointer"
                disabled={busy}
                onClick={() => void readReceipt()}
              >
                Refresh acceptance result
              </Button>
            )}
            <Button type="submit" className="primary cursor-pointer" disabled={busy}>
              {busy ? 'Opening identity provider…' : 'Verify identity and accept'}
            </Button>
          </Flex>
        </form>
      ) : null}
    </Box>
  );
}
