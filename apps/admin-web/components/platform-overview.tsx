'use client';
import { Box, Button, SimpleGrid } from '@chakra-ui/react';
import { ArrowRight, ShieldCheck, UsersRound } from 'lucide-react';
import Link from 'next/link';
import { SessionSkeleton } from './details-skeleton';
import { useSession } from './session';
export function PlatformOverview() {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  if (session.isError)
    return (
      <Box className="state">
        <h2>Session unavailable</h2>
        <p>Your existing session has been preserved.</p>
        <Button onClick={() => void session.refetch()}>Try again</Button>
      </Box>
    );
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <p>Select an authorized Platform context to view Platform administration.</p>
        <Link href="/session">Open session settings</Link>
      </Box>
    );
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Platform administration</h1>
          <p>Manage Participants and their Platform authority.</p>
        </div>
      </div>
      <h2 className="mb-5">Explore Platform administration</h2>
      <SimpleGrid columns={2} gap="14px" maxW="940px">
        <Link
          href="/platform/participants"
          className="block min-h-[150px] rounded-lg border border-[var(--ui-border)] p-6 text-[var(--ui-text)] hover:border-[var(--ui-hover-border)] hover:no-underline"
        >
          <UsersRound size={21} className="mb-4 text-[var(--ui-link)]" aria-hidden="true" />
          <h3 className="text-[15px] font-semibold">Participants</h3>
          <p className="mt-1 text-[13px] text-[var(--ui-muted)]">
            Inspect Platform Participant records.
          </p>
          <span className="mt-4 inline-flex items-center gap-1.5 text-[13px] font-semibold text-[var(--ui-link)]">
            View Participants <ArrowRight size={15} />
          </span>
        </Link>
        <Link
          href="/platform/handoff"
          className="block min-h-[150px] rounded-lg border border-[var(--ui-border)] p-6 text-[var(--ui-text)] hover:border-[var(--ui-hover-border)] hover:no-underline"
        >
          <ShieldCheck size={21} className="mb-4 text-[var(--ui-link)]" aria-hidden="true" />
          <h3 className="text-[15px] font-semibold">Platform authority handoff</h3>
          <p className="mt-1 text-[13px] text-[var(--ui-muted)]">
            Prepare successor administrators and review withdrawal readiness.
          </p>
          <span className="mt-4 inline-flex items-center gap-1.5 text-[13px] font-semibold text-[var(--ui-link)]">
            Open handoff <ArrowRight size={15} />
          </span>
        </Link>
        <Link
          href="/platform/participants"
          className="block min-h-[150px] rounded-lg border border-[var(--ui-border)] p-6 text-[var(--ui-text)] hover:border-[var(--ui-hover-border)] hover:no-underline"
        >
          <ShieldCheck size={21} className="mb-4 text-[var(--ui-link)]" aria-hidden="true" />
          <h3 className="text-[15px] font-semibold">Platform authority</h3>
          <p className="mt-1 text-[13px] text-[var(--ui-muted)]">
            Select a Participant to review and manage its Platform authority.
          </p>
          <span className="mt-4 inline-flex items-center gap-1.5 text-[13px] font-semibold text-[var(--ui-link)]">
            Select Participant <ArrowRight size={15} />
          </span>
        </Link>
      </SimpleGrid>
    </>
  );
}
