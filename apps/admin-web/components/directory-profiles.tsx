'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { directoryState } from '../lib/workbench-shared/lib/directory-workflow';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { CopyValue } from './copy-value';
import { DirectoryTabs } from './directory-reviews';
export function DirectoryProfiles() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['directory-profiles', ...actorKey(session.data)],
    enabled: actor.success,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const response = await fetch('/api/v1/ui/directory-workbench?read=profiles', {
        cache: 'no-store',
        signal,
      });
      const data = directoryState.parse(response.ok ? await response.json() : undefined);
      if (!sameSimulationActor(actor.data, data.actor) || data.approvals.length || data.nextCursor)
        throw Error('Context changed');
      await verifySessionActor(actor.data, 'PARTICIPANT', signal);
      return data.profiles;
    },
  });
  return (
    <Box className="w-full min-w-0">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Directory</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Registered directory profiles available in this workspace.
          </Text>
        </Box>
        <Link href="/directory/manage" className="primary">
          Change directory
        </Link>
      </Flex>
      <DirectoryTabs selected="profiles" />
      {query.isError ? (
        <Box className="state">
          <h2>Directory profiles unavailable</h2>
          <p>The owner could not provide profiles in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        <>
          <DataTable className="mt-7 min-w-[600px] table-fixed" busy={query.isLoading}>
            <thead>
              <tr>
                <th>Profile</th>
                <th>Reference</th>
              </tr>
            </thead>
            {query.isLoading ? (
              <TableSkeleton columns={2} />
            ) : (
              <tbody>
                {query.data?.map((profile) => (
                  <tr key={profile.profileId}>
                    <td>{profile.label}</td>
                    <td>
                      <CopyValue value={profile.profileId} label="profile ID" />
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {query.data?.length === 0 && (
            <Box className="state">
              <Inbox size={26} aria-hidden="true" />
              <h2>No directory profiles found</h2>
              <p>No profiles were returned for this workspace.</p>
            </Box>
          )}
        </>
      )}
      <Box className="mt-6 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        A registered profile does not establish a current connector or synchronized membership.
      </Box>
    </Box>
  );
}
