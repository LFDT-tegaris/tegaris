'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
const targetReference = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  );
const schema = z.object({
  actor: simulationActor,
  operation: z.object({
    operationId: z.uuidv7(),
    actionIntentId: z.string(),
    state: z.string(),
    truthState: z.string(),
    resourceRef: z.string().nullable(),
    revision: z.string(),
    updatedAt: z.string().datetime(),
  }),
});
export function TargetOperationDetail({
  id,
  kind,
}: {
  id: string;
  kind: 'discovery' | 'activation';
}) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['target-operation', ...actorKey(session.data), kind, id],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams({
        operationId: id,
        ...(kind === 'activation' ? { kind: 'runtime-activation' } : {}),
      });
      const response = await fetch(`/api/v1/ui/setup-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Operation unavailable');
      const value = schema.parse(await response.json());
      if (
        !sameSimulationActor(value.actor, actor.data) ||
        value.operation.operationId !== id ||
        value.operation.actionIntentId !==
          (kind === 'discovery'
            ? 'ACT-RUNTIME_TARGETS_CREATE_RESOURCE-V1'
            : 'ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1')
      )
        throw Error('Operation scope changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Session unavailable');
      const checked = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(checked, actor.data)) throw Error('Context changed');
      return value.operation;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this operation.</p>
      </Box>
    );
  const item = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/targets/operations">Runtime operation lookup</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>
            {kind === 'discovery' ? 'Target discovery operation' : 'Target activation refresh'}
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Original operation owner record
          </Text>
        </div>
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Operation state', 'Truth state', 'Updated']}
          status="Loading original operation…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Operation unavailable</h2>
          <p>
            The owner could not provide this exact operation. Keep the original reference and try
            the read again.
          </p>
          <Button onClick={() => void query.refetch()}>Retry read</Button>
        </Box>
      ) : (
        item && (
          <>
            <h2 className="mb-3 text-base font-semibold">Operation status</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow
                label="Operation state"
                help="The owner-recorded state of this exact original operation."
              >
                <StatusBadge label={item.state} />
              </DetailRow>
              <DetailRow
                label="Truth state"
                help="The owner-reported truth state, separate from runtime readiness."
              >
                <StatusBadge label={item.truthState} />
              </DetailRow>
              <DetailRow label="Updated" help="When the owner last updated the operation.">
                {new Date(item.updatedAt).toLocaleString()}
              </DetailRow>
              {item.resourceRef &&
                targetReference.safeParse(item.resourceRef).success &&
                item.state === 'SUCCEEDED' &&
                item.truthState === 'SUCCESS' && (
                  <DetailRow
                    label="Runtime target"
                    help="The resource reference returned by this operation. Its current owner record is a separate read."
                  >
                    <Link
                      className="font-semibold text-[var(--blue)]"
                      href={`/targets/${item.resourceRef.slice(-36)}`}
                    >
                      View target record
                    </Link>
                  </DetailRow>
                )}
            </dl>
            {(item.state === 'WRITE_AMBIGUITY' || item.truthState === 'WRITE_AMBIGUITY') && (
              <Text
                role="status"
                className="mt-4 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
              >
                The original operation has an unknown write outcome. Keep its reference and
                reconcile it with the owner before considering a retry.
              </Text>
            )}
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              An operation outcome does not establish installed Identity, policy, Fact data or live
              serving.
            </Text>
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Operation ID" help="The exact original operation identifier.">
                  <CopyValue value={item.operationId} label="operation ID" />
                </DetailRow>
                <DetailRow label="Revision" help="The owner-recorded operation revision.">
                  {item.revision}
                </DetailRow>
                {item.resourceRef && (
                  <DetailRow
                    label="Resource reference"
                    help="The resource recorded by the operation, whether or not a current target record is available."
                  >
                    <CopyValue value={item.resourceRef} label="resource reference" />
                  </DetailRow>
                )}
              </dl>
            </details>
          </>
        )
      )}
    </Box>
  );
}
