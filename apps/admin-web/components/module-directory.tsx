'use client';
import { BackLink } from './back-link';
import { PageActionsMenu, PageActionItem } from './page-actions';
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
import { DetailsSkeleton } from './details-skeleton';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
const moduleRecord = z.object({
  moduleId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
  name: z.string(),
  semanticVersion: z.string(),
  manifestDigest: z.string(),
  supportProfile: z.enum(['R1', 'FUTURE_CONDITIONAL', 'EXCLUDED']),
  state: z.enum(['REGISTERED', 'INSTALLED', 'ACTIVE', 'DISABLED', 'RETIRED', 'UNINSTALLED']),
  revision: z.string(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export function ModuleDirectory({ id }: { id?: string }) {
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
    queryKey: ['modules', ...actorKey(session.data), reference, cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(
        reference ? { moduleId: reference } : { limit: '25', ...(cursor ? { cursor } : {}) },
      );
      const response = await fetch(`/api/v1/ui/module-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Module catalogue unavailable');
      const json = await response.json();
      if (reference) {
        const value = z.object({ actor: simulationActor, item: moduleRecord }).parse(json);
        if (!sameSimulationActor(value.actor, actor.data) || value.item.moduleId !== reference)
          throw Error('Module context changed');
        await verifySessionActor(actor.data, session.data?.contextMode, signal);
        return { item: value.item };
      }
      const value = z
        .object({
          actor: simulationActor,
          items: z.array(moduleRecord).max(25),
          nextCursor: z.string().nullable(),
        })
        .parse(json);
      if (!sameSimulationActor(value.actor, actor.data)) throw Error('Module context changed');
      await verifySessionActor(actor.data, session.data?.contextMode, signal);
      return { page: value };
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading modules.</p>
      </Box>
    );
  const result = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/modules">Modules</BackLink>}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{id ? (result?.item?.name ?? 'Module') : 'Modules'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id ? 'Module owner record' : 'Browse module records in this workspace.'}
          </Text>
        </div>
        <div className="ml-auto flex items-center gap-2">
          {!id && (
            <Link className="primary" href="/modules/create">
              Register module
            </Link>
          )}
          <PageActionsMenu>
            {id && result?.item?.state === 'REGISTERED' && (
              <PageActionItem value="install">
                <Link href={`/modules/${id}/install`}>Install module</Link>
              </PageActionItem>
            )}
            {id && result?.item && ['INSTALLED', 'DISABLED'].includes(result.item.state) && (
              <PageActionItem value="enable">
                <Link href={`/modules/${id}/enable`}>Enable module</Link>
              </PageActionItem>
            )}
            {id && result?.item?.state === 'ACTIVE' && (
              <PageActionItem value="upgrade">
                <Link href={`/modules/${id}/upgrade`}>Review successors</Link>
              </PageActionItem>
            )}
            <PageActionItem value="reviews">
              <Link href="/modules/reviews">Module reviews</Link>
            </PageActionItem>
          </PageActionsMenu>
        </div>
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Modules unavailable</h2>
          <p>The module owner could not provide these records for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['Version', 'Recorded state', 'Support profile', 'Updated']}
            status="Loading module…"
          />
        ) : result?.item ? (
          <>
            <Box
              role="status"
              className="mb-6 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm"
            >
              Disabling and uninstalling modules are not available in this workspace yet.
            </Box>
            <h2 className="mb-3 text-base font-semibold">Overview</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Version" help="The exact release recorded by the module owner.">
                {result.item.semanticVersion}
              </DetailRow>
              <DetailRow
                label="Recorded state"
                help="The module owner's lifecycle state; this does not grant access."
              >
                <StatusBadge label={result.item.state} />
              </DetailRow>
              <DetailRow
                label="Support profile"
                help="The support profile recorded for this module."
              >
                {result.item.supportProfile.replaceAll('_', ' ')}
              </DetailRow>
              <DetailRow label="Updated" help="When the owner last updated this record.">
                {new Date(result.item.updatedAt).toLocaleString()}
              </DetailRow>
            </dl>
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Module ID" help="The exact module installation reference.">
                  <CopyValue value={result.item.moduleId} label="module ID" />
                </DetailRow>
                <DetailRow label="Manifest digest" help="The signed release manifest fingerprint.">
                  <CopyValue value={result.item.manifestDigest} label="manifest digest" />
                </DetailRow>
                <DetailRow label="Revision" help="The module owner's revision.">
                  {result.item.revision}
                </DetailRow>
              </dl>
            </details>
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              Module state is distinct from a current user assignment and effective runtime access.
            </Text>
          </>
        ) : null
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-[12px] text-[var(--ui-muted)]">Module owner records</Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(result?.page?.nextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(result?.page?.nextCursor ?? null);
              }}
            />
          </Flex>
          {result?.page?.items.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No modules on this page</h2>
              <p>The owner returned no records for this page.</p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Module</th>
                  <th>Version</th>
                  <th>State</th>
                  <th>Support</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={4} />
              ) : (
                <tbody>
                  {result?.page?.items.map((item) => (
                    <tr key={item.moduleId}>
                      <td>
                        <Link
                          href={`/modules/${item.moduleId.slice(-36)}`}
                          className="font-semibold text-[var(--blue)] block max-w-[420px] truncate"
                          title={item.name}
                        >
                          {item.name}
                        </Link>
                      </td>
                      <td>{item.semanticVersion}</td>
                      <td>
                        <StatusBadge label={item.state} />
                      </td>
                      <td>{item.supportProfile.replaceAll('_', ' ')}</td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
        </>
      )}
    </Box>
  );
}
