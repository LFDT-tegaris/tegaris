'use client';
import { Box, Button, Collapsible, Flex, Heading, Skeleton, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  ArrowUpRight,
  ChevronDown,
  Landmark,
  LockKeyhole,
  UsersRound,
} from 'lucide-react';
import { useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { notifySessionChange } from '../lib/session-sync';

const localResult = z.object({
  status: z.literal('authenticated'),
  role: z.enum(['operator', 'viewer']),
});
const oidcResult = z.object({ authorizationUri: z.string().url() });
const contextChoices = z.object({
  contexts: z
    .array(
      z.object({
        participantId: z.uuid(),
        kind: z.enum(['PLATFORM', 'PARTICIPANT']),
        label: z.string().optional(),
      }),
    )
    .max(64),
});

export function SignIn({
  localEnabled,
  checking = false,
}: {
  localEnabled: boolean;
  checking?: boolean;
}) {
  const [role, setRole] = useState('operator');
  const [credential, setCredential] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const inFlight = useRef(false);
  const choices = useQuery({
    queryKey: ['oidc-context-choices'],
    queryFn: async ({ signal }) => {
      const response = await fetch('/api/v1/ui/oidc-contexts', { cache: 'no-store', signal });
      if (!response.ok) throw new Error('Sign-in options unavailable');
      return contextChoices.parse(await response.json()).contexts;
    },
    retry: false,
    staleTime: 30_000,
  });

  async function beginOidc(participantId?: string) {
    if (inFlight.current || checking) return;
    inFlight.current = true;
    setBusy(true);
    setMessage('');
    try {
      const response = await fetch('/api/v1/ui/oidc-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          returnPath: `${window.location.pathname}${window.location.search}`,
          ...(participantId ? { participantId, contextSelection: true } : {}),
        }),
      });
      const result = oidcResult.safeParse(await response.json());
      if (!response.ok || !result.success) throw new Error();
      try {
        sessionStorage.setItem('openpc:oidc-return-pending', '1');
      } catch {
        /* Optional synchronization. */
      }
      window.location.assign(result.data.authorizationUri);
      return;
    } catch {
      setMessage(
        'Identity-provider sign-in could not be started. Check the configured provider and try again.',
      );
      inFlight.current = false;
      setBusy(false);
    }
  }

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || checking) return;
    inFlight.current = true;
    setBusy(true);
    setMessage('');
    try {
      const response = await fetch('/api/v1/ui/local-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ role, credential }),
      });
      notifySessionChange();
      const result = localResult.safeParse(await response.json());
      if (!response.ok || !result.success || result.data.role !== role) throw new Error();
      setCredential('');
      window.location.reload();
      return;
    } catch {
      notifySessionChange();
      setCredential('');
      setMessage(
        'Sign-in could not be confirmed. Reload to check the current session before trying again.',
      );
      inFlight.current = false;
      setBusy(false);
    }
  }

  return (
    <Box
      className={`w-full ${choices.data?.length ? 'max-w-[650px]' : 'max-w-[480px]'} rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-8 shadow-[0_8px_28px_rgba(24,47,75,0.04)]`}
    >
      <Flex className="h-11 w-11 items-center justify-center rounded-lg bg-[var(--ui-subtle)] text-[var(--ui-link)]">
        <LockKeyhole size={22} aria-hidden="true" />
      </Flex>
      <Heading as="h1" className="mt-6 text-[26px] leading-9 font-medium tracking-[-0.4px]">
        {choices.data?.length ? 'Choose a workspace' : 'Sign in to Tegaris'}
      </Heading>
      <Text className="mt-2 text-sm leading-5 text-[var(--ui-muted)]">
        {choices.data?.length
          ? 'Select the workspace you want to enter.'
          : 'Continue with your configured identity provider to access your workspace.'}
      </Text>
      {checking && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-muted)]">
          Checking setup status…
        </Text>
      )}
      {choices.isLoading ? (
        <Skeleton aria-label="Loading sign-in options" className="mt-7 h-11 w-full rounded-md" />
      ) : choices.isError ? (
        <Box className="mt-7 rounded-md border border-[var(--ui-error-border)] bg-[var(--ui-error-bg)] p-4">
          <Text role="alert" className="text-sm leading-5 text-[var(--ui-error)]">
            Sign-in options could not be loaded. Try again.
          </Text>
          <Button
            variant="outline"
            size="sm"
            className="mt-3 cursor-pointer"
            onClick={() => void choices.refetch()}
          >
            Retry sign-in options
          </Button>
        </Box>
      ) : choices.data?.length ? (
        <Box as="section" className="mt-7" aria-label="Available workspaces">
          <Text className="mt-1 text-sm leading-5 text-[var(--ui-muted)]">
            Your access will be checked before you enter.
          </Text>
          <Box className="mt-3 grid max-h-[280px] gap-2 overflow-y-auto">
            {choices.data.map((choice) => {
              const Icon = choice.kind === 'PLATFORM' ? Landmark : UsersRound;
              return (
                <Button
                  key={choice.participantId}
                  variant="outline"
                  disabled={busy || checking}
                  onClick={() => void beginOidc(choice.participantId)}
                  className="h-auto min-h-14 min-w-0 cursor-pointer justify-start gap-3 whitespace-normal px-4 py-3 text-left"
                >
                  <Icon size={18} className="shrink-0 text-[var(--ui-muted)]" aria-hidden="true" />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate">{choice.label ?? choice.participantId}</span>
                    <span className="block text-xs font-normal text-[var(--ui-muted)]">
                      {choice.kind === 'PLATFORM' ? 'Platform' : 'Participant'}
                    </span>
                  </span>
                  <ArrowRight
                    size={16}
                    className="shrink-0 text-[var(--ui-muted)]"
                    aria-hidden="true"
                  />
                </Button>
              );
            })}
          </Box>
        </Box>
      ) : (
        <Button
          className="mt-7 w-full cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
          disabled={busy || checking}
          onClick={() => void beginOidc()}
        >
          {busy ? 'Working…' : 'Continue with identity provider'}
          <ArrowRight size={16} aria-hidden="true" />
        </Button>
      )}
      {message && (
        <Text role="alert" className="mt-4 text-sm leading-5 text-[var(--ui-error)]">
          {message}
        </Text>
      )}
      <Collapsible.Root className="mt-7 border-t border-[var(--ui-border)] pt-4">
        <Collapsible.Trigger asChild>
          <Button variant="ghost" size="sm" className="cursor-pointer text-[var(--ui-muted)]">
            Other sign-in options <ChevronDown size={15} aria-hidden="true" />
          </Button>
        </Collapsible.Trigger>
        <Collapsible.Content className="-mx-1.5 px-1.5">
          {localEnabled && (
            <Box as="section" className="mt-4" aria-labelledby="local-sign-in-heading">
              <Heading as="h2" id="local-sign-in-heading" className="text-sm leading-5 font-medium">
                Local development sign-in
              </Heading>
              <form onSubmit={(event) => void login(event)} className="mt-3">
                <FloatingChakraSelect
                  label="Development account"
                  placeholder="Choose an account"
                  value={role}
                  disabled={busy || checking}
                  options={[
                    { value: 'operator', label: 'Operator' },
                    { value: 'viewer', label: 'Viewer' },
                  ]}
                  onChange={setRole}
                />
                <FloatingInput
                  label="Development credential"
                  type="password"
                  autoComplete="current-password"
                  required
                  disabled={busy || checking}
                  value={credential}
                  onChange={(event) => setCredential(event.target.value)}
                />
                <Flex className="justify-end">
                  <Button
                    type="submit"
                    className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                    disabled={busy || checking}
                  >
                    Sign in
                  </Button>
                </Flex>
              </form>
            </Box>
          )}
          <Box className="mt-4 text-sm">
            <a className="inline-flex items-center gap-1 text-[var(--ui-link)]" href="/session">
              Advanced sign-in in Workbench <ArrowUpRight size={14} aria-hidden="true" />
            </a>
          </Box>
        </Collapsible.Content>
      </Collapsible.Root>
    </Box>
  );
}
