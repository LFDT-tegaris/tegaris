'use client';
import { BackLink } from './back-link';
import { ParticipantReadVerification } from '../lib/participant-read-verification';
import { ParticipantReadVerificationPanel } from './participant-read-verification';
import { Box, Button, Flex, Skeleton, Text } from '@chakra-ui/react';
import { useQueries, useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { simulationActor } from '../lib/event-simulation';
import { loadPrincipalRoles } from '../lib/access-review';
import { loadRoleSummary } from '../lib/roles';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { RoleLink } from './role-link';
import { CopyValue } from './copy-value';
import { PageActionsMenu, PageActionItem } from './page-actions';
const tableLayout =
  'min-w-[600px] table-fixed [&_th:nth-child(1)]:w-[50%] [&_th:nth-child(2)]:w-[22%] [&_th:nth-child(3)]:w-[28%]';
export function PrincipalRoles({ id }: { id: string }) {
  const session = useSession();
  return <Scoped key={`${actorKey(session.data).join(':')}:${id}`} id={id} />;
}
function Scoped({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: ['principal-roles', ...actorKey(session.data), id, cursor],
    enabled: actor.success,
    queryFn: ({ signal }) => {
      if (!actor.success) throw Error('Workspace unavailable');
      return loadPrincipalRoles(actor.data, id, cursor, signal);
    },
    refetchOnWindowFocus: false,
    retry: (count, error) => !(error instanceof ParticipantReadVerification) && count < 2,
  });
  const page = query.isError ? undefined : query.data;
  const direct = page?.items ?? [];
  const roleIds = [...new Set(direct.map((item) => item.roleId.slice(-36)))];
  const roleQueries = useQueries({
    queries: roleIds.map((roleId) => ({
      queryKey: ['role-summary-detail', ...actorKey(session.data), roleId],
      enabled: actor.success,
      queryFn: ({ signal }: { signal: AbortSignal }) => {
        if (!actor.success) throw Error('Workspace unavailable');
        return loadRoleSummary(actor.data, roleId, signal);
      },
      staleTime: 60_000,
      refetchOnWindowFocus: false,
    })),
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading assignments.</p>
      </Box>
    );
  if (query.error instanceof ParticipantReadVerification)
    return (
      <Box className="max-w-[1100px]">
        <BackLink href={`/principals/${id}`}>Principal details</BackLink>
        <ParticipantReadVerificationPanel
          key={query.error.step.resourceDigest}
          actor={actor.data}
          error={query.error}
          retry={query.refetch}
          description="Verify your authenticator to view assigned roles."
        />
      </Box>
    );
  return (
    <Box className="w-full min-w-0">
      <BackLink href={`/principals/${id}`}>Principal details</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Assigned roles</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Direct role assignments returned for this principal.
          </Text>
        </div>
        <Flex className="ml-auto flex-wrap items-center justify-end gap-2">
          <Link className="primary" href={`/assignments/manage?principal=${id}`}>
            Assign role
          </Link>
          <PageActionsMenu>
            <PageActionItem value="scoped">
              <Link href={`/assignments/manage?mode=scoped&principal=${id}`}>
                Assign scoped permission
              </Link>
            </PageActionItem>
          </PageActionsMenu>
        </Flex>
      </Flex>
      <Text className="mb-5 text-sm text-[var(--ui-muted)]">
        These are owner-observed assignments, not proof that Identity is installed or that a runtime
        request will be allowed. Delegated authority is shown separately in administrative access
        review.
      </Text>
      <Flex className="mb-3 items-center">
        <Text className="text-[12px] text-[var(--ui-muted)]">
          Authority paths for this principal
        </Text>
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(page?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setHistory([...history, cursor]);
            setCursor(page?.nextCursor ?? null);
          }}
        />
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Assignments unavailable</h2>
          <p>The owner could not provide assignments for this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : query.isLoading ? (
        <DataTable className={tableLayout} busy>
          <thead>
            <tr>
              <th>Role assignment</th>
              <th>Recorded state</th>
              <th>Valid until</th>
            </tr>
          </thead>
          <TableSkeleton columns={3} />
        </DataTable>
      ) : direct.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>No direct roles on this page</h2>
          <p>
            {page?.nextCursor
              ? 'Other authority pages may contain assignments.'
              : 'No direct role assignments were returned on this page.'}
          </p>
        </Box>
      ) : (
        <DataTable className={tableLayout}>
          <thead>
            <tr>
              <th>Role assignment</th>
              <th>Recorded state</th>
              <th>Valid until</th>
            </tr>
          </thead>
          <tbody>
            {direct.map((value) => {
              const role = roleQueries[roleIds.indexOf(value.roleId.slice(-36))];
              return (
                <tr key={value.id}>
                  <td>
                    {role?.isPending ? (
                      <Skeleton
                        aria-label="Loading role name"
                        className="inline-block h-4 w-32 rounded"
                      />
                    ) : !/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
                        value.id,
                      ) ? (
                      <span className="inline-flex items-center gap-1">
                        <RoleLink roleId={value.roleId} label={role?.data?.displayName} />
                        <CopyValue value={value.id} label="assignment ID" showValue={false} />
                      </span>
                    ) : (
                      <Link
                        href={`/assignments/${value.id}`}
                        className="block truncate font-semibold text-[var(--ui-link)]"
                        title={role?.data?.displayName ?? value.roleId}
                        aria-label={`View assignment for ${role?.data?.displayName ?? value.roleId}`}
                      >
                        {role?.data?.displayName ??
                          `${value.roleId.slice(0, 10)}…${value.roleId.slice(-6)}`}
                      </Link>
                    )}
                  </td>
                  <td>
                    <StatusBadge label={value.state} />
                  </td>
                  <td>
                    {value.validUntil
                      ? new Date(value.validUntil).toLocaleString()
                      : value.validUntil === null
                        ? 'No expiry recorded'
                        : 'Not reported'}
                    {value.validUntil &&
                      page?.observedAt &&
                      Date.parse(value.validUntil) < Date.parse(page.observedAt) && (
                        <div className="mt-1">
                          <StatusBadge label="Past validity" />
                          <span className="ml-2 text-xs text-[var(--ui-muted)]">
                            At owner observation
                          </span>
                        </div>
                      )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </DataTable>
      )}
      {page?.observedAt && (
        <Text className="mt-4 text-xs text-[var(--ui-muted)]">
          Observed {new Date(page.observedAt).toLocaleString()}
        </Text>
      )}
      <Link href={`/principals/${id}/access`} className="mt-5 inline-block text-sm font-semibold">
        Review administrative authority
      </Link>
    </Box>
  );
}
