'use client';
import { SessionSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { UserRound } from 'lucide-react';
import Link from 'next/link';
import { z } from 'zod';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { useSession } from './session';
import { InitialPlatformEntry } from './initial-platform-status';
import { SessionActions } from './session-actions';
import { ContextSelection } from './context-selection';

export function SessionOverview() {
  const query = useSession();
  const session = query.isError ? undefined : query.data;
  const mode = session?.contextMode;
  const participant = mode === 'PARTICIPANT';
  const presentation = z
    .object({ principalKind: z.string(), authenticatorStatus: z.string() })
    .safeParse(session?.presentation);
  if (query.isLoading) return <SessionSkeleton />;
  if (query.isError)
    return (
      <Box className="w-full max-w-[480px] rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <h2>Session unavailable</h2>
        <p className="mt-2 text-sm text-[var(--ui-muted)]">
          The session could not be loaded. Your existing session has been preserved.
        </p>
        <Button
          variant="outline"
          className="mt-4 cursor-pointer"
          onClick={() => void query.refetch()}
        >
          Try again
        </Button>
      </Box>
    );
  if (!session?.authenticated)
    return <InitialPlatformEntry localEnabled={session?.enabled === true} />;
  return (
    <Box className="max-w-[1100px]">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            <UserRound
              size={25}
              className="mr-2 inline align-[-3px] text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            Session and context
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Inspect your current workspace and account context.
          </Text>
        </Box>
        {session?.authenticated && session.sessionId && (
          <SessionActions sessionId={session.sessionId} revalidate={() => query.refetch()} />
        )}
      </Flex>
      <>
        {presentation.success &&
          presentation.data.principalKind === 'USER' &&
          ['SETUP_REQUIRED', 'RECOVERY_REQUIRED'].includes(
            presentation.data.authenticatorStatus,
          ) && (
            <Box
              role="status"
              className="mb-6 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm"
            >
              Set up your authenticator before continuing with this account.{' '}
              <Link className="text-[var(--ui-link)]" href="/authenticators/setup">
                Set up authenticator
              </Link>
            </Box>
          )}
        {!participant && session.sessionId && session.availableContexts && (
          <ContextSelection
            sessionId={session.sessionId}
            contexts={session.availableContexts}
            current={
              session.participantId && session.privacyDomainId && participant
                ? {
                    participantId: session.participantId,
                    privacyDomainId: session.privacyDomainId,
                  }
                : undefined
            }
            revalidate={() => query.refetch()}
          />
        )}
        {(!presentation.success ||
          !['SETUP_REQUIRED', 'RECOVERY_REQUIRED'].includes(
            presentation.data.authenticatorStatus,
          )) && (
          <p className="mb-6 text-sm text-[var(--ui-muted)]">
            Need to finish authenticator setup or recovery?{' '}
            <Link className="text-[var(--ui-link)]" href="/authenticators/setup">
              Open authenticator setup
            </Link>
          </p>
        )}
        <h2 className="mb-3 text-base font-semibold">Current context</h2>
        <dl className="m-0 max-w-[1000px]">
          <DetailRow
            label="Context"
            help="The workspace context attached to the current browser session."
          >
            <StatusBadge
              label={
                mode === 'PARTICIPANT'
                  ? 'Participant'
                  : mode === 'PLATFORM'
                    ? 'Platform'
                    : 'Unavailable'
              }
            />
          </DetailRow>
          {session.principalId && (
            <DetailRow label="Principal" help="The signed-in principal in the current workspace.">
              <CopyValue value={session.principalId} label="principal ID" />
            </DetailRow>
          )}
          {participant && session.participantId && (
            <DetailRow label="Participant" help="The active Participant selected for this session.">
              <CopyValue value={session.participantId} label="participant ID" />
            </DetailRow>
          )}
          {participant && session.privacyDomainId && (
            <DetailRow
              label="Privacy domain"
              help="The privacy domain selected for this Participant context."
            >
              <CopyValue value={session.privacyDomainId} label="privacy domain ID" />
            </DetailRow>
          )}
        </dl>
        <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
          <summary>View technical details</summary>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Context epoch"
              help="The owner-provided revision of the current context."
            >
              {session.contextEpoch ?? 'Unavailable'}
            </DetailRow>
          </dl>
        </details>
        <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          Session context identifies the workspace. Individual operations and runtime requests are
          authorized separately.
        </Text>
      </>
    </Box>
  );
}
