'use client';
import { Button } from '@chakra-ui/react';
import Link from 'next/link';
import { useSession } from './session';
import { PageActionsMenu, PageActionItem } from './page-actions';
export function EventPageHeader() {
  const session = useSession();
  const canOpen =
    session.data?.authenticated && session.data.contextMode === 'PARTICIPANT' && !session.isError;
  return (
    <div className="page-head">
      <div>
        <h1>Event policies</h1>
        <p>Browse event policy versions in your Participant workspace.</p>
      </div>
      <div className="ml-auto flex min-h-[40px] flex-wrap items-center justify-end gap-3">
        {session.isLoading ? (
          <span
            aria-label="Loading actions"
            className="inline-block h-10 w-40 animate-pulse rounded bg-[var(--ui-subtle)]"
          />
        ) : canOpen ? (
          <>
            <Button asChild className="primary cursor-pointer">
              <Link href="/events/author">Create event policy</Link>
            </Button>
            <PageActionsMenu>
              <PageActionItem value="compositions">
                <Link href="/events/compositions">Policy compositions</Link>
              </PageActionItem>
            </PageActionsMenu>
          </>
        ) : null}
      </div>
    </div>
  );
}
