'use client';
import { BackLink } from './back-link';
import { PageActionsMenu, PageActionItem } from './page-actions';
import { FactAdmission } from './fact-admission';
import { verifySessionActor } from '../lib/verify-session-actor';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
const artifact = z.object({
  factArtifactId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
  participantId: z.string(),
  privacyDomainId: z.string(),
  artifactDigest: z.string(),
  authorityGeneration: z.string(),
  state: z.enum(['CANDIDATE', 'ADMITTED', 'STALE', 'REORG', 'INVALIDATED', 'QUARANTINED']),
  sourceNeutral: z.literal(true),
  revision: z.string(),
  updatedAt: z.string(),
});
const schema = z.object({
  actor: simulationActor,
  artifacts: z
    .object({
      items: z.array(artifact).max(50),
      nextCursor: z.string().nullable(),
      completeness: z.enum(['COMPLETE', 'UNKNOWN']),
    })
    .optional(),
  selected: z.object({ artifact, etag: z.string() }).nullable().optional(),
});
export function FactDirectory({ id }: { id?: string }) {
  const session = useSession();
  return <Scoped key={`${actorKey(session.data).join(':')}:${id ?? 'list'}`} id={id} />;
}
function Scoped({ id }: { id?: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const reference = id ? `urn:openpc:resource:${id}` : undefined;
  const query = useQuery({
    queryKey: ['fact-artifacts', ...actorKey(session.data), id, cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(
        reference
          ? { view: 'detail', resourceRef: reference }
          : { view: 'artifacts', ...(cursor ? { cursor } : {}) },
      );
      const response = await fetch(`/api/v1/ui/fact-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Fact owner unavailable');
      const data = schema.parse(await response.json());
      if (!reference && !data.artifacts) throw Error('Fact collection unavailable');
      const items = [
        ...(data.artifacts?.items ?? []),
        ...(data.selected ? [data.selected.artifact] : []),
      ];
      if (
        !sameSimulationActor(data.actor, actor.data) ||
        items.some(
          (item) =>
            item.participantId !== `urn:openpc:participant:${actor.data.participantId}` ||
            item.privacyDomainId !== `urn:openpc:privacy-domain:${actor.data.privacyDomainId}`,
        ) ||
        (reference && data.selected?.artifact.factArtifactId !== reference)
      )
        throw Error('Fact scope changed');
      await verifySessionActor(actor.data, session.data?.contextMode, signal);
      return data;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading Fact artifacts.</p>
      </Box>
    );
  const data = query.isError ? undefined : query.data;
  const item = data?.selected?.artifact;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/facts">Fact artifacts</BackLink>}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{id ? 'Fact artifact' : 'Fact artifacts'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id
              ? 'Exact Fact artifact owner record'
              : 'Source-neutral Fact artifact records for this workspace.'}
          </Text>
        </div>
        <div className="ml-auto">
          <PageActionsMenu>
            {!id ? (
              <>
                <PageActionItem value="sources">
                  <Link href="/facts/sources">Sources and projections</Link>
                </PageActionItem>
              </>
            ) : null}
            <PageActionItem value="operations">
              <Link href="/facts/operations">Find operation</Link>
            </PageActionItem>
          </PageActionsMenu>
        </div>
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Fact artifacts unavailable</h2>
          <p>The owner could not provide these records for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['Artifact state', 'Revision', 'Updated']}
            status="Loading Fact artifact…"
          />
        ) : item ? (
          <>
            <h2 className="mb-3 text-base font-semibold">Overview</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow
                label="Artifact state"
                help="The state recorded by the Fact artifact owner."
              >
                <StatusBadge label={item.state} />
              </DetailRow>
              <DetailRow label="Revision" help="The owner's current artifact revision.">
                {item.revision}
              </DetailRow>
              <DetailRow label="Updated" help="The last update time recorded by the owner.">
                {new Date(item.updatedAt).toLocaleString()}
              </DetailRow>
            </dl>
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Artifact ID" help="The exact Fact artifact reference.">
                  <CopyValue value={item.factArtifactId} label="Fact artifact ID" />
                </DetailRow>
                <DetailRow
                  label="Artifact digest"
                  help="The artifact digest recorded by the owner."
                >
                  <CopyValue value={item.artifactDigest} label="artifact digest" />
                </DetailRow>
                <DetailRow
                  label="Authority generation"
                  help="The authority generation recorded for this artifact."
                >
                  <CopyValue value={item.authorityGeneration} label="authority generation" />
                </DetailRow>
              </dl>
            </details>
            {actor.success && reference ? (
              <FactAdmission actor={actor.data} resourceRef={reference} />
            ) : null}
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              Artifact state is separate from current policy readiness and target installation. The
              owner state alone does not establish effective PTV access or event delivery.
            </Text>
          </>
        ) : null
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-[12px] text-[var(--ui-muted)]">Fact artifact owner records</Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(data?.artifacts?.nextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(data?.artifacts?.nextCursor ?? null);
              }}
            />
          </Flex>
          {data?.artifacts?.items.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No Fact artifacts on this page</h2>
              <p>
                {data.artifacts?.completeness === 'UNKNOWN'
                  ? 'The owner could not confirm that this list is complete.'
                  : 'The owner returned no records for this page.'}
              </p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Artifact</th>
                  <th>State</th>
                  <th>Revision</th>
                  <th>Updated</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={4} />
              ) : (
                <tbody>
                  {data?.artifacts?.items.map((value) => (
                    <tr key={value.factArtifactId}>
                      <td>
                        <Link
                          className="font-semibold text-[var(--blue)] block truncate"
                          href={`/facts/${value.factArtifactId.slice(-36)}`}
                          title={value.factArtifactId}
                        >
                          Artifact …{value.factArtifactId.slice(-6)}
                        </Link>
                      </td>
                      <td>
                        <StatusBadge label={value.state} />
                      </td>
                      <td>{value.revision}</td>
                      <td>{new Date(value.updatedAt).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
          {data?.artifacts?.completeness === 'UNKNOWN' &&
            (data.artifacts?.items.length ?? 0) > 0 && (
              <Text className="mt-3 text-sm text-[var(--ui-muted)]">
                The owner could not confirm that this page is complete.
              </Text>
            )}
        </>
      )}
    </Box>
  );
}
