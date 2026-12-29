'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { useSession, actorKey } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { Catalogue } from './catalogue';
const setSchema = z.object({
  policySetId: z.string().regex(/^urn:openpc:policy-set:[0-9a-f-]{36}$/),
  participantId: z.string(),
  name: z.string().min(1),
  state: z.enum(['DRAFT', 'ACTIVE', 'RETIRED']),
  activeVersionDigest: z.string().nullable(),
  revision: z.string(),
});
const pageSchema = z.object({
  items: z.array(setSchema).max(25),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
export function PolicySets({ id }: { id?: string }) {
  const session = useSession();
  return <PolicySetsScoped key={`${actorKey(session.data).join(':')}:${id ?? 'list'}`} id={id} />;
}
function PolicySetsScoped({ id }: { id?: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const reference = id ? `urn:openpc:policy-set:${id}` : undefined;
  const query = useQuery({
    queryKey: ['policy-sets', ...actorKey(session.data), reference, cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(
        reference ? { policySetId: reference } : cursor ? { cursor } : {},
      );
      const response = await fetch(`/api/v1/ui/policy-sets?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Policy sets unavailable');
      const json = await response.json();
      const data = reference ? { item: setSchema.parse(json) } : { page: pageSchema.parse(json) };
      const values = data.item ? [data.item] : (data.page?.items ?? []);
      if (
        values.some(
          (v) =>
            v.participantId !== `urn:openpc:participant:${actor.data.participantId}` ||
            (reference && v.policySetId !== reference),
        )
      )
        throw Error('Policy set scope changed');
      const check = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!check.ok) throw Error('Context unavailable');
      const current = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await check.json());
      if (!sameSimulationActor(current, actor.data)) throw Error('Context changed');
      return data;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading policy sets.</p>
      </Box>
    );
  const data = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/policies/sets">Policy sets</BackLink>}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{id ? (data?.item?.name ?? 'Policy set') : 'Policy sets'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id
              ? 'Composed policy owner record'
              : 'Browse composed policies in this Participant workspace.'}
          </Text>
        </div>
        <Flex className="ml-auto flex-wrap items-center gap-2">
          {id ? (
            <Link href={`/policies/sets/${id}/author`} className="primary">
              Author version
            </Link>
          ) : (
            <Link href="/policies/sets/create" className="primary">
              Create policy set
            </Link>
          )}
        </Flex>
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Policy sets unavailable</h2>
          <p>The owner could not provide these records for this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton labels={['State', 'Revision']} status="Loading policy set…" />
        ) : data?.item ? (
          <>
            <h2 className="mb-3 text-base font-semibold">Overview</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="State" help="The policy set owner's recorded state.">
                <StatusBadge label={data.item.state} />
              </DetailRow>
              <DetailRow label="Revision" help="The policy set owner's revision.">
                {data.item.revision}
              </DetailRow>
            </dl>
            <details className="mt-5 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Policy set ID" help="The exact policy set identifier.">
                  <CopyValue value={data.item.policySetId} label="policy set ID" />
                </DetailRow>
                {data.item.activeVersionDigest && (
                  <DetailRow
                    label="Active version digest"
                    help="The digest recorded on the policy set; target installation is separate."
                  >
                    <CopyValue
                      value={data.item.activeVersionDigest}
                      label="active version digest"
                    />
                  </DetailRow>
                )}
              </dl>
            </details>
            <h2 className="mt-8 mb-4 text-base font-semibold">Versions</h2>
            <Catalogue kind="events" policySetId={data.item.policySetId} />
          </>
        ) : null
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-[12px] text-[var(--ui-muted)]">
              Policy sets returned by the owner
            </Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(data?.page?.nextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(data?.page?.nextCursor ?? null);
              }}
            />
          </Flex>
          {data?.page?.items.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No policy sets on this page</h2>
              <p>
                {data.page.completeness === 'UNKNOWN'
                  ? 'The owner could not confirm that this list is complete.'
                  : 'The owner returned no policy sets for this page.'}
              </p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Policy set</th>
                  <th>State</th>
                  <th>Revision</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={3} />
              ) : (
                <tbody>
                  {data?.page?.items.map((item) => (
                    <tr key={item.policySetId}>
                      <td>
                        <Link
                          href={`/policies/sets/${item.policySetId.slice(-36)}`}
                          className="font-semibold text-[var(--blue)] block max-w-[420px] truncate"
                          title={item.name}
                        >
                          {item.name}
                        </Link>
                      </td>
                      <td>
                        <StatusBadge label={item.state} />
                      </td>
                      <td>{item.revision}</td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
          {data?.page?.completeness === 'UNKNOWN' && data.page.items.length > 0 && (
            <Text className="mt-3 text-sm text-[var(--ui-muted)]">
              The owner could not confirm that this page is complete.
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
