'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Input, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { TableSearch } from './table-search';
import { DetailTabs } from './detail-tabs';
import { PrincipalTabs } from './principal-reviews';
import { PrincipalDraftNotice } from './principal-draft-notice';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { PageActionsMenu, PageActionItem } from './page-actions';
import { ToolbarChakraFilter } from './chakra-select';
const summary = z.object({
  principalId: z.uuid(),
  participantId: z.uuid(),
  displayLabel: z.string().min(1),
  kind: z.string(),
  state: z.string(),
});
const record = summary.extend({
  revision: z.string(),
  identityEpoch: z.string(),
  identitySubjectId: z.uuid().optional(),
  membershipId: z.uuid().optional(),
});
const page = z.object({
  actor: simulationActor,
  items: z.array(z.object({ effect: summary })).max(25),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
  observedAt: z.string(),
});
export function PrincipalDirectory({
  id,
  assignments = false,
}: {
  id?: string;
  assignments?: boolean;
}) {
  const session = useSession();
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${id ?? 'list'}`}
      id={id}
      assignments={assignments}
    />
  );
}
function Scoped({ id, assignments }: { id?: string; assignments: boolean }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  const [kind, setKind] = useState('ALL');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(input.trim());
      setCursor(null);
      setHistory([]);
    }, 250);
    return () => clearTimeout(timer);
  }, [input]);
  const query = useQuery({
    queryKey: ['principal-directory', ...actorKey(session.data), id, search, kind, cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(
        id
          ? { read: 'resource', principalId: id }
          : {
              search,
              state: 'ALL',
              kind,
              view: 'summary',
              limit: '25',
              ...(cursor ? { after: cursor } : {}),
            },
      );
      const response = await fetch(
        `/api/v1/ui/${id ? 'principal-workbench' : 'principal-catalogue'}?${params}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw Error('Principal owner unavailable');
      const json = await response.json();
      if (id) {
        const value = z
          .object({
            actor: simulationActor,
            effect: z.object({ effect: record }),
          })
          .parse(json);
        if (
          !sameSimulationActor(value.actor, actor.data) ||
          value.effect.effect.principalId !== id ||
          value.effect.effect.participantId !== actor.data.participantId
        )
          throw Error('Principal scope changed');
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
        return { item: value.effect.effect };
      }
      const value = page.parse(json);
      if (
        !sameSimulationActor(value.actor, actor.data) ||
        value.items.some((row) => row.effect.participantId !== actor.data.participantId)
      )
        throw Error('Principal scope changed');
      await verifySessionActor(actor.data, 'PARTICIPANT', signal);
      return { page: value };
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading principals.</p>
      </Box>
    );
  const result = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/principals">Principals</BackLink>}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>
            {id
              ? (result?.item?.displayLabel ?? 'Principal')
              : assignments
                ? 'Permission assignments'
                : 'Principals'}
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id
              ? 'Identity owner record'
              : assignments
                ? 'Select a principal to inspect role assignments, or prepare a scoped permission.'
                : 'People, wallets and workloads in this Participant.'}
          </Text>
        </div>
        {assignments ? (
          <Flex className="flex-wrap gap-2">
            <Link className="primary" href="/assignments/manage?mode=scoped">
              Assign scoped permission
            </Link>
            <PageActionsMenu>
              <PageActionItem value="delegate">
                <Link href="/assignments/manage?mode=delegate">Create delegation</Link>
              </PageActionItem>
              <PageActionItem value="find">
                <Link href="/assignments/inspect">Find grant</Link>
              </PageActionItem>
            </PageActionsMenu>
          </Flex>
        ) : (
          <Flex className="flex-wrap items-center justify-end gap-2">
            <Link
              className="primary"
              href={id ? `/principals/manage?principal=${id}` : '/principals/manage'}
            >
              {id ? 'Change principal' : 'Create principal'}
            </Link>
          </Flex>
        )}
      </Flex>
      {assignments && !id ? (
        <DetailTabs
          label="Assignment views"
          items={[
            { href: '/assignments', label: 'Assignments', selected: true },
            {
              href: '/assignments/reviews',
              label: 'Approvals',
              selected: false,
            },
          ]}
        />
      ) : null}
      {!assignments && !id && <PrincipalTabs selected="principals" />}
      {!assignments && <PrincipalDraftNotice />}
      {query.isError ? (
        <Box className="state">
          <h2>Principals unavailable</h2>
          <p>The owner could not provide these records for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['State', 'Kind', 'Identity epoch']}
            status="Loading principal…"
          />
        ) : result?.item ? (
          <>
            <h2 className="mb-3 text-base font-semibold">Overview</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="State" help="The principal owner’s recorded lifecycle state.">
                <StatusBadge label={result.item.state} />
              </DetailRow>
              <DetailRow label="Kind" help="The type of principal recorded by the owner.">
                {result.item.kind}
              </DetailRow>
              <DetailRow label="Identity epoch" help="The owner-recorded identity epoch.">
                {result.item.identityEpoch}
              </DetailRow>
            </dl>
            <details className="mt-6 text-sm text-[var(--ui-muted)]">
              <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                View technical details
              </summary>
              <dl className="mt-4 max-w-[1000px]">
                <DetailRow label="Principal ID" help="The exact Participant principal identifier.">
                  <CopyValue value={result.item.principalId} label="principal ID" />
                </DetailRow>
                {result.item.identitySubjectId && (
                  <DetailRow
                    label="Identity subject"
                    help="The subject linked to this principal; this is distinct from the principal ID."
                  >
                    <CopyValue value={result.item.identitySubjectId} label="Identity subject ID" />
                  </DetailRow>
                )}
                <DetailRow label="Revision" help="The principal owner's record revision.">
                  {result.item.revision}
                </DetailRow>
              </dl>
            </details>
            <div className="mt-4 flex flex-wrap items-center gap-5">
              <Link
                href={`/principals/${result.item.principalId}/roles`}
                className="text-sm font-semibold"
              >
                View assigned roles
              </Link>
              <Link
                href={`/principals/${result.item.principalId}/access`}
                className="text-sm font-semibold"
              >
                Review administrative authority
              </Link>
            </div>
            <Text className="mt-4 text-sm text-[var(--ui-muted)]">
              A principal record does not by itself establish an active assignment or runtime
              access.
            </Text>
          </>
        ) : null
      ) : (
        <>
          <Flex className="mb-3 items-center gap-3">
            <TableSearch
              label="Search principals"
              placeholder="Search principals"
              value={input}
              onChange={setInput}
            />
            <ToolbarChakraFilter
              label="Filter principals by type"
              value={kind}
              defaultValue="ALL"
              options={[
                { value: 'ALL', label: 'All types' },
                { value: 'USER', label: 'User' },
                { value: 'WALLET', label: 'Wallet' },
                { value: 'WORKLOAD', label: 'Workload' },
                { value: 'PLATFORM_OPERATOR', label: 'Platform operator' },
              ]}
              onChange={(value) => {
                setKind(value);
                setCursor(null);
                setHistory([]);
              }}
            />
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
              <h2>{search ? 'No matching principals' : 'No principals on this page'}</h2>
              <p>
                {search ? 'Try another search.' : 'The owner returned no records for this page.'}
              </p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Principal</th>
                  <th>Kind</th>
                  <th>State</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={3} />
              ) : (
                <tbody>
                  {result?.page?.items.map(({ effect }) => (
                    <tr key={effect.principalId}>
                      <td>
                        <Link
                          href={
                            assignments
                              ? `/principals/${effect.principalId}/roles`
                              : `/principals/${effect.principalId}`
                          }
                          className="font-semibold text-[var(--blue)] block max-w-[420px] truncate"
                          title={effect.displayLabel}
                        >
                          {effect.displayLabel}
                        </Link>
                      </td>
                      <td>{effect.kind}</td>
                      <td>
                        <StatusBadge label={effect.state} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
          {result?.page?.observedAt && (
            <Text className="mt-4 text-xs text-[var(--ui-muted)]">
              Observed {new Date(result.page.observedAt).toLocaleString()}
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
