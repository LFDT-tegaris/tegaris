'use client';
import { BackLink } from './back-link';
import { verifySessionActor } from '../lib/verify-session-actor';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, Inbox } from 'lucide-react';
import Link from 'next/link';
import { Fragment, useState } from 'react';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';

const pageSchema = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        approvalRequestId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
        actionIntentId: z.string(),
        state: z.string(),
        createdAt: z.string(),
      }),
    )
    .max(25),
  nextCursor: z.string().nullable(),
});
function requestLabel(action: string) {
  switch (action) {
    case 'ACT-MODULES_CREATE_RESOURCE-V1':
      return 'Register module';
    case 'ACT-MODULE_CREATE_INSTALL-V1':
      return 'Install module';
    case 'ACT-MODULE_ACTIVATE_RESOURCE-V1':
      return 'Enable module';
    case 'ACT-MODULES_UPDATE_RESOURCE-V1':
      return 'Update modules';
    default:
      return 'Module lifecycle request';
  }
}
export function ModuleReviews() {
  const session = useSession();
  return <Scoped key={actorKey(session.data).join(':')} />;
}
function Scoped() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [expanded, setExpanded] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ['module-approvals', ...actorKey(session.data), cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams({
        approvals: '1',
        limit: '25',
        ...(cursor ? { cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/module-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Module approvals unavailable');
      const data = pageSchema.parse(await response.json());
      if (!sameSimulationActor(actor.data, data.actor)) throw Error('Context changed');
      await verifySessionActor(actor.data, session.data?.contextMode, signal);
      return data;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading module reviews.</p>
      </Box>
    );
  const page = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/modules">Modules</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Module reviews</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Module lifecycle approval requests returned for this workspace.
          </Text>
        </div>
      </Flex>
      <Text className="mb-5 text-sm text-[var(--ui-muted)]">
        An approval records a review decision. Registration, installation and enablement are
        separate owner operations.
      </Text>
      <Flex className="mb-3 items-center">
        <Text className="text-[12px] text-[var(--ui-muted)]">Module approvals</Text>
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(page?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setExpanded(null);
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setExpanded(null);
            setHistory([...history, cursor]);
            setCursor(page?.nextCursor ?? null);
          }}
        />
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Module reviews unavailable</h2>
          <p>The owner could not provide approvals for this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : page?.items.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>No module approvals on this page</h2>
          <p>The owner returned no approval requests on this page.</p>
        </Box>
      ) : (
        <DataTable busy={query.isLoading}>
          <thead>
            <tr>
              <th>Request</th>
              <th>Recorded state</th>
              <th>Requested</th>
            </tr>
          </thead>
          {query.isLoading ? (
            <TableSkeleton columns={3} />
          ) : (
            <tbody>
              {page?.items.map((item) => (
                <Fragment key={item.approvalRequestId}>
                  <tr>
                    <td>
                      <button
                        type="button"
                        aria-expanded={expanded === item.approvalRequestId}
                        onClick={() =>
                          setExpanded(
                            expanded === item.approvalRequestId ? null : item.approvalRequestId,
                          )
                        }
                        className="inline-flex cursor-pointer items-center gap-2 border-0 bg-transparent p-0 text-left font-semibold text-[var(--ui-link)]"
                      >
                        <ChevronDown
                          size={16}
                          aria-hidden="true"
                          className={
                            expanded === item.approvalRequestId ? 'shrink-0' : 'shrink-0 -rotate-90'
                          }
                        />
                        {requestLabel(item.actionIntentId)}
                      </button>
                    </td>
                    <td>
                      <StatusBadge label={item.state} />
                    </td>
                    <td>{new Date(item.createdAt).toLocaleString()}</td>
                  </tr>
                  {expanded === item.approvalRequestId && (
                    <tr>
                      <td colSpan={3} className="bg-[var(--ui-subtle)] px-[30px] py-[18px]">
                        <dl className="m-0 max-w-[1000px]">
                          <DetailRow
                            label="Approval ID"
                            help="The exact owner-recorded approval request."
                          >
                            <CopyValue value={item.approvalRequestId} label="approval ID" />
                            <Link
                              className="ml-3 font-semibold text-[var(--blue)]"
                              href={`/modules/reviews/${item.approvalRequestId.slice(-36)}`}
                            >
                              View exact review
                            </Link>
                          </DetailRow>
                          <DetailRow
                            label="Action"
                            help="The action associated with this approval request."
                          >
                            <CopyValue value={item.actionIntentId} label="action ID" />
                          </DetailRow>
                        </dl>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          )}
        </DataTable>
      )}
    </Box>
  );
}
