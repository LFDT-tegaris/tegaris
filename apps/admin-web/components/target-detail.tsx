'use client';
import { BackLink } from './back-link';
import { DetailsSkeleton } from './details-skeleton';
import { Box, Button, Flex, Skeleton, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Server } from 'lucide-react';
import Link from 'next/link';
import { loadTargetAccess, loadTargetRecord } from '../lib/event-targets';
import { simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { PageActionItem, PageActionsMenu } from './page-actions';
export function TargetDetail({ id }: { id: string }) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const query = useQuery({
    queryKey: ['runtime-target-record', ...actorKey(session.data), id],
    enabled: Boolean(actor),
    queryFn: ({ signal }) => {
      if (!actor) throw Error('No workspace');
      return loadTargetRecord(actor, id, signal);
    },
    staleTime: 0,
    refetchOnWindowFocus: false,
  });
  const endpointQuery = useQuery({
    queryKey: ['event-runtime-access', ...actorKey(session.data), id],
    enabled: Boolean(actor && query.data && !query.isError),
    queryFn: ({ signal }) => {
      if (!actor) throw Error('No workspace');
      return loadTargetAccess(actor, id, signal);
    },
    refetchOnWindowFocus: false,
  });
  const data = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/targets">Runtime targets</BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            <Server
              size={25}
              className="mr-2 inline align-[-3px] text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            Runtime target
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Target owner record</Text>
        </Box>
        <Flex className="ml-auto items-center gap-2">
          <Link className="primary" href={`/targets/${id}/activate`}>
            Refresh activation
          </Link>
          <PageActionsMenu>
            <PageActionItem value="prepare-authority">
              <Link href={`/targets/${id}/authority`}>Prepare runtime authority</Link>
            </PageActionItem>
          </PageActionsMenu>
        </Flex>
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Owner state', 'Observed', 'WSS endpoint']}
          status="Loading target…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Target unavailable</h2>
          <p>The owner did not return a readable target for this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : data ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Owner state"
              help="The state recorded by the target owner; this is not a live connection check."
            >
              <StatusBadge label={data.state} />
            </DetailRow>
            <DetailRow
              label="Observed"
              help="When the owner last recorded this target observation."
            >
              {new Date(data.observedAt).toLocaleString()}
            </DetailRow>
            <DetailRow
              label="WSS endpoint"
              help="The credential-free WSS endpoint configured for this target, if published."
            >
              {endpointQuery.isPending ? (
                <Skeleton
                  aria-label="Loading WSS endpoint"
                  className="inline-block h-4 w-36 rounded"
                />
              ) : endpointQuery.isError ? (
                'Endpoint read unavailable'
              ) : endpointQuery.data?.endpoint ? (
                <CopyValue value={endpointQuery.data.endpoint} label="WSS endpoint" />
              ) : (
                'Not published by this deployment'
              )}
            </DetailRow>
          </dl>
          <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
            <summary>View technical details</summary>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow
                label="Target ID"
                help="The exact runtime target reference returned by the owner."
              >
                <CopyValue value={data.targetId} label="target ID" />
              </DetailRow>
              <DetailRow label="Revision" help="The target owner's record revision.">
                {data.revision}
              </DetailRow>
              {data.desiredGenerationDigest && (
                <DetailRow
                  label="Requested generation"
                  help="The generation Control selected for activation. It may still be staging."
                >
                  <CopyValue
                    value={data.desiredGenerationDigest}
                    label="requested generation digest"
                  />
                </DetailRow>
              )}
              {data.activeGenerationDigest && (
                <DetailRow
                  label="Last observed active generation"
                  help="The last generation observed active by the owner. Current serving also depends on target state and freshness."
                >
                  <CopyValue
                    value={data.activeGenerationDigest}
                    label="last observed active generation digest"
                  />
                </DetailRow>
              )}
              {data.xdsVersionDigest && (
                <DetailRow
                  label="xDS version"
                  help="The recorded xDS version digest; it does not prove effective access."
                >
                  <CopyValue value={data.xdsVersionDigest} label="xDS version digest" />
                </DetailRow>
              )}
            </dl>
          </details>
          <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
            The owner record does not prove current native serving, certificate validity, installed
            Identity, a usable reader lease or event delivery.
          </Text>
        </>
      ) : null}
    </Box>
  );
}
