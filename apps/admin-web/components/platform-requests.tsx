'use client';
import { TableSearch } from './table-search';
import { Box, Button, Flex, Input, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, Inbox } from 'lucide-react';
import { Fragment, useEffect, useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { SessionSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { verifyPlatformSession } from '../lib/verify-platform-session';

const proposal = z.object({
  kind: z.enum(['CREATE', 'ROTATE', 'REVOKE']).default('CREATE'),
  relationship: z.enum(['MAKER', 'CHECKER', 'OBSERVER']),
  id: z.uuid(),
  participantId: z.uuid(),
  displayName: z.string(),
  candidateDigest: z.string(),
  state: z.string(),
  approvalRequestId: z.string().nullable(),
  approvalState: z.string().nullable(),
});
const pageSchema = z.object({
  items: z.array(proposal).max(25),
  nextCursor: z.string().nullable(),
});
const labels = {
  CREATE: 'Create Participant',
  ROTATE: 'Reissue invitation',
  REVOKE: 'Revoke invitation',
} as const;
export function PlatformRequests({ approvals = false }: { approvals?: boolean }) {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  if (session.isError)
    return (
      <Box className="state">
        <h2>Session unavailable</h2>
        <p>Your existing session has been preserved.</p>
        <Button onClick={() => void session.refetch()}>Try again</Button>
      </Box>
    );
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <p>Select an authorized Platform context to view these records.</p>
        <Link href="/session">Open session settings</Link>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${approvals}`}
      actor={actorKey(session.data)}
      approvals={approvals}
    />
  );
}
function Scoped({
  actor,
  approvals,
}: {
  actor: (string | null | undefined)[];
  approvals: boolean;
}) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(input.trim());
      setCursor(null);
      setHistory([]);
    }, 250);
    return () => clearTimeout(timer);
  }, [input]);
  const [expanded, setExpanded] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ['platform-requests', ...actor, approvals, search, cursor],
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        kind: approvals ? 'approvals' : 'requests',
        limit: '25',
        ...(search ? { search } : {}),
        ...(cursor ? { cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/platform-participants?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Platform requests unavailable');
      const result = pageSchema.parse(await response.json());
      await verifyPlatformSession(actor, signal);
      return result;
    },
    refetchOnWindowFocus: false,
  });
  const result = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{approvals ? 'Participant approvals' : 'Participant requests'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {approvals
              ? 'Requests available in your Platform approval lane.'
              : 'Participant creation and administrator invitation requests.'}
          </Text>
        </div>
      </Flex>
      <Flex className="mb-3 items-center gap-3">
        <TableSearch
          label="Search requests"
          placeholder="Search requests"
          value={input}
          onChange={setInput}
        />
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(result?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setExpanded(null);
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setExpanded(null);
            setHistory([...history, cursor]);
            setCursor(result?.nextCursor ?? null);
          }}
        />
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Requests unavailable</h2>
          <p>
            The owner could not provide this lane. Verify your Platform session and authority, then
            try again.
          </p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : result?.items.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>{search ? 'No matching requests' : 'No requests on this page'}</h2>
          <p>{search ? 'Try another search.' : 'The owner returned no requests for this page.'}</p>
        </Box>
      ) : (
        <DataTable busy={query.isLoading}>
          <thead>
            <tr>
              <th>Participant</th>
              <th>Request</th>
              <th>Relationship</th>
              <th>Request state</th>
              <th>Approval</th>
            </tr>
          </thead>
          {query.isLoading ? (
            <TableSkeleton columns={5} />
          ) : (
            <tbody>
              {result?.items.map((item) => (
                <Fragment key={item.id}>
                  <tr>
                    <td>
                      {item.relationship === 'CHECKER' &&
                      item.approvalRequestId &&
                      z.uuid().safeParse(item.approvalRequestId).success &&
                      /^sha256:[0-9a-f]{64}$/u.test(item.candidateDigest) ? (
                        <Link
                          className="inline-block max-w-[240px] truncate font-semibold text-[var(--ui-link)]"
                          title={item.displayName}
                          href={`/platform/reviews/${item.approvalRequestId}?${new URLSearchParams({ participant: item.participantId, digest: item.candidateDigest })}`}
                        >
                          {item.displayName}
                        </Link>
                      ) : item.relationship === 'MAKER' &&
                        item.kind === 'CREATE' &&
                        !['CANCELLED', 'EXPIRED'].includes(item.state) &&
                        /^sha256:[0-9a-f]{64}$/u.test(item.candidateDigest) ? (
                        <Link
                          className="inline-block max-w-[240px] truncate font-semibold text-[var(--ui-link)]"
                          title={item.displayName}
                          href={`/platform/participants/create?${new URLSearchParams({ participant: item.participantId, digest: item.candidateDigest })}`}
                        >
                          {item.displayName}
                        </Link>
                      ) : (
                        <button
                          type="button"
                          aria-expanded={expanded === item.id}
                          onClick={() => setExpanded(expanded === item.id ? null : item.id)}
                          className="inline-flex max-w-[240px] cursor-pointer items-center gap-2 border-0 bg-transparent p-0 text-left font-semibold text-[var(--ui-link)]"
                        >
                          <ChevronDown
                            size={16}
                            aria-hidden="true"
                            className={expanded === item.id ? 'shrink-0' : 'shrink-0 -rotate-90'}
                          />
                          <span title={item.displayName} className="truncate">
                            {item.displayName}
                          </span>
                        </button>
                      )}
                    </td>
                    <td>{labels[item.kind]}</td>
                    <td>{item.relationship}</td>
                    <td>
                      <StatusBadge label={item.state} />
                    </td>
                    <td>
                      {item.approvalState ? (
                        <StatusBadge label={item.approvalState} />
                      ) : item.approvalRequestId ? (
                        'Unavailable'
                      ) : (
                        'Not requested'
                      )}
                    </td>
                  </tr>
                  {expanded === item.id && (
                    <tr>
                      <td colSpan={5} className="bg-[var(--ui-subtle)] px-[30px] py-[18px]">
                        <dl className="m-0 max-w-[1000px]">
                          <DetailRow
                            label="Request ID"
                            help="The exact proposal identifier from the Platform owner."
                          >
                            <CopyValue value={item.id} label="request ID" />
                          </DetailRow>
                          <DetailRow
                            label="Participant ID"
                            help="The Participant referenced by this proposal."
                          >
                            <CopyValue value={item.participantId} label="Participant ID" />
                          </DetailRow>
                          <DetailRow
                            label="Candidate digest"
                            help="The digest identifies the exact candidate for review."
                          >
                            <CopyValue value={item.candidateDigest} label="candidate digest" />
                          </DetailRow>
                          {item.approvalRequestId && (
                            <DetailRow
                              label="Approval ID"
                              help="The exact associated approval request."
                            >
                              <CopyValue value={item.approvalRequestId} label="approval ID" />
                            </DetailRow>
                          )}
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
      <Text className="mt-4 text-sm text-[var(--ui-muted)]">
        Open a checker request to review its exact candidate. The maker's commit and installation
        remain separate.
      </Text>
    </Box>
  );
}
