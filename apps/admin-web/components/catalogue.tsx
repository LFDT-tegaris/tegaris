'use client';
import { TableSearch } from './table-search';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
import { CursorPagination, DataTable } from './data-table';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { Search, Inbox, ArrowUpRight, FileCode2 } from 'lucide-react';
import Link from 'next/link';
import { CopyValue } from './copy-value';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { simulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { Button } from '@chakra-ui/react';
const version = z
  .object({
    policyVersionId: z
      .string()
      .regex(
        /^urn:openpc:policy-version:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      ),
    policySetId: z
      .string()
      .regex(
        /^urn:openpc:policy-set:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      ),
    semanticVersion: z.string(),
    state: z.string(),
    updatedAt: z.string(),
  })
  .passthrough();
const binding = z
  .object({
    runtimeBindingId: z.string(),
    displayName: z.string(),
    contractAddress: z.string(),
    chainId: z.string(),
    revision: z.string(),
    state: z.string(),
  })
  .passthrough();
const actor = z
  .object({
    sessionId: z.string(),
    principalId: z.string(),
    participantId: z.string(),
    privacyDomainId: z.string(),
    contextEpoch: z.string(),
  })
  .passthrough();
export function Catalogue({
  kind,
  policySetId,
  versionHref,
  currentVersionId,
}: {
  kind: 'events' | 'contracts';
  policySetId?: string;
  versionHref?: (id: string) => string;
  currentVersionId?: string;
}) {
  const session = useSession();
  return (
    <ScopedCatalogue
      key={`${actorKey(session.data).join(':')}:${policySetId ?? ''}:${kind}`}
      kind={kind}
      policySetId={policySetId}
      versionHref={versionHref}
      currentVersionId={currentVersionId}
      session={session}
    />
  );
}
function ScopedCatalogue({
  kind,
  policySetId,
  versionHref,
  currentVersionId,
  session,
}: {
  kind: 'events' | 'contracts';
  policySetId?: string;
  versionHref?: (id: string) => string;
  currentVersionId?: string;
  session: ReturnType<typeof useSession>;
}) {
  const [search, setSearch] = useState('');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  useEffect(() => {
    setCursor(null);
    setHistory([]);
    setSearch('');
  }, [
    session.data?.sessionId,
    session.data?.participantId,
    session.data?.privacyDomainId,
    session.data?.contextEpoch,
    policySetId,
  ]);
  const key = actorKey(session.data);
  const query = useQuery({
    queryKey: [kind, ...key, cursor, policySetId],
    enabled: !!session.data?.authenticated && session.data.contextMode === 'PARTICIPANT',
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams();
      if (kind === 'contracts') params.set('address', '0x');
      if (kind === 'events' && policySetId) params.set('policySetId', policySetId);
      if (cursor) params.set('cursor', cursor);
      const response = await fetch(
        `/api/v1/ui/${kind === 'events' ? 'policy-versions' : 'event-contracts'}?${params}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw new Error('The owner could not provide this catalogue.');
      const pageSchema = z
        .object({
          actor,
          items: z.array(kind === 'events' ? version : binding),
          nextCursor: z.string().nullable(),
          authorizedEmpty: z.boolean().optional(),
        })
        .passthrough();
      const page = pageSchema.parse(await response.json());
      if (
        page.actor.sessionId !== session.data?.sessionId ||
        page.actor.principalId !== session.data?.principalId ||
        page.actor.participantId !== session.data?.participantId ||
        page.actor.privacyDomainId !== session.data?.privacyDomainId ||
        page.actor.contextEpoch !== session.data?.contextEpoch ||
        (policySetId &&
          page.items.some((item) => 'policySetId' in item && item.policySetId !== policySetId))
      )
        throw new Error('Your workspace changed. Refresh this page.');
      const expected = simulationActor.parse(session.data);
      await verifySessionActor(expected, 'PARTICIPANT', signal);
      return page;
    },
    refetchOnWindowFocus: false,
  });
  const rows = (query.data?.items ?? []).filter((item) => {
    const fields =
      'policyVersionId' in item
        ? [item.policyVersionId, item.policySetId, item.semanticVersion, item.state, item.updatedAt]
        : [item.runtimeBindingId, item.displayName, item.contractAddress, item.chainId, item.state];
    return fields.some((value) => String(value).toLowerCase().includes(search.toLowerCase()));
  });
  return (
    <>
      <div className="toolbar">
        <TableSearch
          label={
            kind === 'events' ? 'Search versions on this page' : 'Search contracts on this page'
          }
          placeholder={
            kind === 'events' ? 'Search versions on this page' : 'Search contracts on this page'
          }
          value={search}
          onChange={setSearch}
        />
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(query.data?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setHistory([...history, cursor]);
            setCursor(query.data?.nextCursor ?? null);
          }}
        />
      </div>
      {session.isLoading || query.isLoading ? (
        <DataTable busy>
          <thead>
            <tr>
              {(kind === 'events'
                ? ['Policy version', 'Version', 'State', 'Updated']
                : ['Contract', 'Address', 'Chain', 'Binding']
              ).map((header) => (
                <th key={header}>{header}</th>
              ))}
            </tr>
          </thead>
          <TableSkeleton columns={4} />
        </DataTable>
      ) : query.isError ? (
        <div className="state">
          <h2>Records unavailable</h2>
          <p>{query.error.message}</p>
          <Button className="secondary" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </div>
      ) : rows.length === 0 ? (
        <div className="state">
          <Inbox />
          <h2>No records on this page</h2>
          <p>
            {search
              ? 'Try a different search.'
              : query.data?.authorizedEmpty
                ? 'No records were found in the authorized scope.'
                : 'No records were returned on this page; scope coverage is unconfirmed.'}
          </p>
        </div>
      ) : (
        <DataTable>
          <thead>
            <tr>
              {(kind === 'events'
                ? ['Policy version', 'Version', 'State', 'Updated']
                : ['Contract', 'Address', 'Chain', 'Binding']
              ).map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((item) =>
              'policyVersionId' in item ? (
                <tr key={item.policyVersionId as string}>
                  <td>
                    {!policySetId && (
                      <CopyValue value={item.policySetId as string} label="policy set ID" />
                    )}
                    <small>
                      <CopyValue value={item.policyVersionId as string} label="policy version ID" />
                    </small>
                  </td>
                  <td>
                    {item.policyVersionId === currentVersionId ? (
                      <span aria-current="page">{item.semanticVersion as string} · Current</span>
                    ) : (
                      <Link
                        className="font-semibold text-[var(--blue)]"
                        href={
                          versionHref?.(item.policyVersionId as string) ??
                          `/policies/versions/${(item.policyVersionId as string).slice(-36)}`
                        }
                      >
                        {item.semanticVersion as string}
                      </Link>
                    )}
                  </td>
                  <td>
                    <StatusBadge label={item.state as string} />
                  </td>
                  <td>{new Date(item.updatedAt as string).toLocaleString()}</td>
                </tr>
              ) : (
                <tr key={item.runtimeBindingId as string}>
                  <td>
                    <Link
                      className="font-semibold text-[var(--blue)] contract-name"
                      href={`/contracts/${encodeURIComponent((item.runtimeBindingId as string).slice(-36))}`}
                    >
                      <FileCode2 size={17} aria-hidden="true" />
                      {item.displayName as string}
                    </Link>
                    <small>Revision {item.revision as string}</small>
                  </td>
                  <td className="font-mono text-[12px] text-[var(--ui-muted)]">
                    <CopyValue value={item.contractAddress as string} label="contract address" />
                  </td>
                  <td>{item.chainId as string}</td>
                  <td>
                    <StatusBadge label={item.state as string} />
                  </td>
                </tr>
              ),
            )}
          </tbody>
        </DataTable>
      )}
      {kind === 'events' && (
        <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          These are owner-recorded composed policy versions. A version can include multiple policy
          contributions; this list does not identify PTV or event access by itself.
        </p>
      )}
      {!policySetId && kind === 'events' ? (
        <Link
          className="mt-[20px] inline-flex items-center gap-[4px] text-[13px] text-[var(--blue)]"
          href="/policies/sets"
        >
          View policy sets <ArrowUpRight size={14} />
        </Link>
      ) : null}
    </>
  );
}
