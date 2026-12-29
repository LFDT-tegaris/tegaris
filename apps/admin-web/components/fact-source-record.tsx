'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { z } from 'zod';
import {
  indexerProfileResponseSchema,
  projectionPlanResponseSchema,
} from '../../../services/control-api/src/configuration/resource-contracts';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { factSourceReference, type FactSourceKind } from '../lib/fact-source-kind';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';
import { PageActionItem, PageActionsMenu } from './page-actions';

export function FactSourceRecord({ kind, id }: { kind: FactSourceKind; id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['fact-source-record', ...actorKey(session.data), kind, id],
    enabled: actor.success,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Workspace unavailable');
      const params = new URLSearchParams({
        kind: kind === 'source' ? 'indexers' : 'projections',
        resourceId: id,
      });
      const response = await fetch(`/api/v1/ui/setup-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const schema = z.object({
        actor: simulationActor,
        result: kind === 'source' ? indexerProfileResponseSchema : projectionPlanResponseSchema,
      });
      const value = schema.parse(response.ok ? await response.json() : undefined);
      const record = value.result;
      if (
        !sameSimulationActor(value.actor, actor.data) ||
        ('indexerProfileId' in record && 'participantId' in record
          ? kind !== 'source' ||
            record.indexerProfileId !== `urn:openpc:resource:${id}` ||
            record.participantId !== `urn:openpc:participant:${actor.data.participantId}`
          : kind !== 'projection' ||
            !('projectionPlanId' in record) ||
            record.projectionPlanId !== `urn:openpc:resource:${id}`)
      )
        throw Error('Owner record scope changed');
      await verifySessionActor(actor.data, 'PARTICIPANT', signal);
      return record;
    },
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this record.</p>
      </Box>
    );
  const record = query.isError ? undefined : query.data;
  const source = record && 'participantId' in record ? record : undefined;
  const projection = record && 'projectionPlanId' in record ? record : undefined;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={kind === 'source' ? '/facts/sources' : '/facts/sources?view=projections'}>
        Fact {kind === 'source' ? 'sources' : 'projections'}
      </BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{kind === 'source' ? 'Fact source' : 'Fact projection'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Exact setup owner record</Text>
        </div>
        <Flex className="ml-auto items-center gap-2">
          {kind === 'projection' && (
            <Link className="primary" href={`/facts/sources/projection/${id}/validate`}>
              Validate data view
            </Link>
          )}
          {kind === 'source' && (
            <Link className="primary" href={`/facts/sources/source/${id}/admit`}>
              Admit reader
            </Link>
          )}
          {kind === 'source' && (
            <PageActionsMenu>
              <PageActionItem value="prepare-projection">
                <Link href={`/facts/sources/source/${id}/project`}>Prepare data view</Link>
              </PageActionItem>
            </PageActionsMenu>
          )}
        </Flex>
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['State', 'Revision', 'Updated']}
          status="Loading Fact source record…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Fact source record unavailable</h2>
          <p>The owner could not provide this exact record for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        record && (
          <>
            <h2 className="mb-3 text-base font-semibold">Overview</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="State" help="The state recorded by the setup owner.">
                <StatusBadge label={record.state} />
              </DetailRow>
              {projection && (
                <DetailRow label="Readiness" help="The projection owner's recorded readiness.">
                  <StatusBadge label={projection.readiness} />
                </DetailRow>
              )}
              {source && (
                <>
                  <DetailRow label="Engine" help="The registered source engine.">
                    {source.engine}
                  </DetailRow>
                  <DetailRow label="Engine version" help="The registered engine version.">
                    {source.engineVersion}
                  </DetailRow>
                </>
              )}
              {projection && (
                <DetailRow label="Source" help="The reader used by this projection.">
                  {factSourceReference.safeParse(projection.indexerProfileId).success && (
                    <Link href={`/facts/sources/source/${projection.indexerProfileId.slice(-36)}`}>
                      {projection.indexerProfileId.slice(0, 18)}…
                      {projection.indexerProfileId.slice(-6)}
                    </Link>
                  )}{' '}
                  <CopyValue
                    value={projection.indexerProfileId}
                    label="source ID"
                    showValue={!factSourceReference.safeParse(projection.indexerProfileId).success}
                  />
                </DetailRow>
              )}
              <DetailRow label="Revision" help="The owner's current revision.">
                {record.revision}
              </DetailRow>
              <DetailRow label="Updated" help="The last update recorded by the owner.">
                {new Date(record.updatedAt).toLocaleString()}
              </DetailRow>
            </dl>
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              This record does not admit a Fact or establish policy readiness or runtime access.
            </Text>
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Resource ID" help="The exact setup resource reference.">
                  <CopyValue value={`urn:openpc:resource:${id}`} label="resource ID" />
                </DetailRow>
                <DetailRow
                  label="Artifact digest"
                  help="The artifact digest recorded by the setup owner."
                >
                  <CopyValue
                    value={source ? source.methodProfileDigest : projection!.planDigest}
                    label="artifact digest"
                  />
                </DetailRow>
              </dl>
            </details>
          </>
        )
      )}
    </Box>
  );
}
