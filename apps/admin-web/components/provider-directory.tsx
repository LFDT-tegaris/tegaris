'use client';
import { BackLink } from './back-link';
import { PageActionsMenu, PageActionItem } from './page-actions';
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
const record = z.object({
  providerProfileId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
  participantId: z.string(),
  chainId: z.string(),
  behaviorFingerprint: z.string(),
  state: z.enum(['REGISTERED', 'SHADOW', 'QUALIFIED', 'ACTIVE', 'QUARANTINED', 'RETIRED']),
  authority: z.literal('NEVER_GRANTS'),
  admissionScope: z.string().nullable().optional(),
  historicalReorgConformance: z.string().nullable().optional(),
  revision: z.string(),
  updatedAt: z.string(),
});
const page = z.object({
  items: z.array(record).max(25),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
export function ProviderDirectory({ id }: { id?: string }) {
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
    queryKey: ['providers', ...actorKey(session.data), id, cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(
        reference
          ? { kind: 'providers', resourceId: id! }
          : { kind: 'providers', limit: '25', ...(cursor ? { cursor } : {}) },
      );
      const response = await fetch(`/api/v1/ui/setup-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Provider owner unavailable');
      const json = await response.json();
      const value = reference
        ? z.object({ actor: simulationActor, result: record }).parse(json)
        : z.object({ actor: simulationActor, result: page }).parse(json);
      if (!sameSimulationActor(value.actor, actor.data)) throw Error('Provider context changed');
      const records = 'items' in value.result ? value.result.items : [value.result];
      if (
        records.some(
          (item) =>
            item.participantId !== `urn:openpc:participant:${actor.data.participantId}` ||
            (reference && item.providerProfileId !== reference),
        )
      )
        throw Error('Provider scope changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Context unavailable');
      const checked = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(checked, actor.data)) throw Error('Context changed');
      return value.result;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading providers.</p>
      </Box>
    );
  const result = query.isError ? undefined : query.data;
  const item = result && 'providerProfileId' in result ? result : undefined;
  const data = result && 'items' in result ? result : undefined;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/providers">Providers</BackLink>}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{id ? 'Provider profile' : 'Providers'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id
              ? 'Exact provider owner record'
              : 'Provider profiles in this Participant workspace.'}
          </Text>
        </div>
        <Flex className="ml-auto items-center gap-2">
          {id && (
            <Link className="primary" href={`/providers/${id}/qualify`}>
              Qualify provider
            </Link>
          )}
          {!id && (
            <Link className="primary" href="/providers/create">
              Register provider
            </Link>
          )}
          <PageActionsMenu>
            {id && (
              <PageActionItem value="renew">
                <Link href={`/providers/${id}/renew`}>Renew observation</Link>
              </PageActionItem>
            )}
            <PageActionItem value="reviews">
              <Link href="/providers/reviews">Find a request</Link>
            </PageActionItem>
          </PageActionsMenu>
        </Flex>
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Providers unavailable</h2>
          <p>The owner could not provide these records for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['Recorded state', 'Chain', 'Admission scope', 'Revision']}
            status="Loading provider…"
          />
        ) : item ? (
          <>
            <h2 className="mb-3 text-base font-semibold">Overview</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow
                label="Recorded state"
                help="The provider owner's lifecycle state; it does not grant runtime permission."
              >
                <StatusBadge label={item.state} />
              </DetailRow>
              <DetailRow label="Chain" help="The chain identity recorded for this provider.">
                {item.chainId}
              </DetailRow>
              <DetailRow
                label="Admission scope"
                help="The scope recorded for provider admission, if provided."
              >
                {item.admissionScope?.replaceAll('_', ' ') ?? 'Not reported'}
              </DetailRow>
              <DetailRow label="Revision" help="The provider owner's record revision.">
                {item.revision}
              </DetailRow>
            </dl>
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Provider ID" help="The exact provider profile reference.">
                  <CopyValue value={item.providerProfileId} label="provider ID" />
                </DetailRow>
                <DetailRow
                  label="Behavior fingerprint"
                  help="The owner-recorded provider behavior fingerprint."
                >
                  <CopyValue value={item.behaviorFingerprint} label="behavior fingerprint" />
                </DetailRow>
                <DetailRow
                  label="Reorg conformance"
                  help="The historical reorganization conformance observation, if present."
                >
                  {item.historicalReorgConformance?.replaceAll('_', ' ') ?? 'Not reported'}
                </DetailRow>
                <DetailRow label="Updated" help="When the owner last updated this record.">
                  {new Date(item.updatedAt).toLocaleString()}
                </DetailRow>
              </dl>
            </details>
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              A provider profile never grants authority. Routing and target adoption are separate
              observations.
            </Text>
          </>
        ) : null
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-[12px] text-[var(--ui-muted)]">Provider owner records</Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(data?.nextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(data?.nextCursor ?? null);
              }}
            />
          </Flex>
          {data?.items.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No providers on this page</h2>
              <p>
                {data.completeness === 'UNKNOWN' || !data.authorizedEmpty
                  ? 'The owner could not confirm that this list is complete.'
                  : 'The owner returned no records for this page.'}
              </p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Chain</th>
                  <th>State</th>
                  <th>Updated</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={4} />
              ) : (
                <tbody>
                  {data?.items.map((value) => (
                    <tr key={value.providerProfileId}>
                      <td>
                        <Link
                          className="font-semibold text-[var(--blue)] block truncate"
                          href={`/providers/${value.providerProfileId.slice(-36)}`}
                          title={value.providerProfileId}
                        >
                          Provider …{value.providerProfileId.slice(-6)}
                        </Link>
                      </td>
                      <td>{value.chainId}</td>
                      <td>
                        <StatusBadge label={value.state} />
                      </td>
                      <td>{new Date(value.updatedAt).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
          {data?.completeness === 'UNKNOWN' && data.items.length > 0 && (
            <Text className="mt-3 text-sm text-[var(--ui-muted)]">
              The owner could not confirm that this page is complete.
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
