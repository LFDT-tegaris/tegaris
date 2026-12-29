'use client';
import { StatusBadge } from './status-badge';
import { Box, Button, Flex, Skeleton, Text } from '@chakra-ui/react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { loadTargetPage, loadTargetAccess } from '../lib/event-targets';
import Link from 'next/link';
import { FloatingChakraSelect } from './chakra-select';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { DetailsSkeleton } from './details-skeleton';
import { actorKey, useSession } from './session';

export function EventTargetAccess() {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  if (!parsed.success) return null;
  return <ScopedTargetAccess key={actorKey(session.data).join(':')} actor={parsed.data} />;
}
function ScopedTargetAccess({ actor }: { actor: SimulationActor }) {
  const [target, setTarget] = useState('');
  const scope = [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const targets = useInfiniteQuery({
    queryKey: ['event-runtime-targets', ...scope],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => loadTargetPage(actor, pageParam, signal),
    getNextPageParam: (page) => page.nextCursor ?? undefined,
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  const access = useQuery({
    queryKey: ['event-runtime-access', ...scope, target],
    enabled: Boolean(target),
    queryFn: ({ signal }) => loadTargetAccess(actor, target, signal),
    staleTime: 0,
    refetchOnWindowFocus: false,
  });
  const unique = new Map<string, { value: string; label: string }>();
  for (const page of targets.data?.pages ?? [])
    for (const item of page.items)
      unique.set(item.targetId, {
        value: item.targetId.slice(-36),
        label: `Runtime target …${item.targetId.slice(-12)} · ${item.state}`,
      });
  const data = access.isError ? undefined : access.data;
  return (
    <Box className="mt-8 border-t border-[var(--ui-border)] pt-6">
      <h2 className="text-base font-semibold">Connection details</h2>
      <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
        Select an authorized runtime target to read its published endpoint and owner state.
      </Text>
      <Flex className="mt-4 flex-wrap items-center gap-3">
        <Box className="w-full max-w-[460px]">
          {targets.isLoading ? (
            <div aria-busy="true" aria-label="Loading targets">
              <span className="sr-only" role="status">
                Loading targets…
              </span>
              <Skeleton aria-hidden="true" className="h-14 w-full rounded-md" />
            </div>
          ) : (
            <FloatingChakraSelect
              label="Runtime target"
              placeholder={targets.isLoading ? 'Loading targets…' : 'Choose a runtime target'}
              value={target}
              disabled={targets.isError}
              options={[...unique.values()]}
              onChange={setTarget}
            />
          )}
        </Box>
        {targets.hasNextPage && (
          <Button
            onClick={() => void targets.fetchNextPage()}
            disabled={targets.isFetchingNextPage}
            className="secondary cursor-pointer"
          >
            {targets.isFetchingNextPage ? 'Loading…' : 'Load more targets'}
          </Button>
        )}
      </Flex>
      {targets.isError && (
        <Text role="status" className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          Targets could not be loaded.{' '}
          <Button className="secondary cursor-pointer" onClick={() => void targets.refetch()}>
            Retry
          </Button>
        </Text>
      )}
      {!targets.isLoading && !targets.isError && unique.size === 0 && (
        <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          {targets.hasNextPage
            ? 'Continue to the next page to see more targets.'
            : targets.data?.pages.some((page) => page.completeness === 'UNKNOWN') ||
                !targets.data?.pages.at(-1)?.authorizedEmpty
              ? 'The owner could not confirm that all targets are visible.'
              : 'No authorized runtime targets were returned.'}
        </Text>
      )}
      {unique.size > 0 && targets.data?.pages.some((page) => page.completeness === 'UNKNOWN') && (
        <Text className="mt-3 text-sm text-[var(--ui-muted)]">
          The owner could not confirm that all targets are visible.
        </Text>
      )}
      {target && access.isFetching && !data && (
        <DetailsSkeleton
          title=""
          labels={['Target', 'WSS endpoint', 'Target owner state', 'Observed']}
          status="Loading connection details…"
        />
      )}
      {target && access.isError && (
        <Text role="status" className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          Connection details could not be loaded or verified.{' '}
          <Button className="secondary cursor-pointer" onClick={() => void access.refetch()}>
            Retry
          </Button>
        </Text>
      )}
      {data && (
        <dl className="m-0 max-w-[1000px] mt-4">
          <DetailRow label="Target" help="The exact target owner record.">
            <Link className="font-semibold text-[var(--blue)]" href={`/targets/${target}`}>
              View runtime target
            </Link>
          </DetailRow>
          <DetailRow
            label="WSS endpoint"
            help="The credential-free WSS endpoint configured for this target, if published."
          >
            {data.endpoint ? (
              <CopyValue value={data.endpoint} label="WSS endpoint" />
            ) : (
              'Not published by this deployment'
            )}
          </DetailRow>
          <DetailRow
            label="Target owner state"
            help="The state recorded by the target owner; this is not a live connection check."
          >
            <StatusBadge label={data.target.state} />
          </DetailRow>
          <DetailRow label="Observed" help="When the target owner last recorded this observation.">
            {new Date(data.target.observedAt).toLocaleString()}
          </DetailRow>
        </dl>
      )}
      <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
        The owner record does not prove current native serving, certificate validity, a usable
        reader lease or event delivery.
      </Text>
    </Box>
  );
}
