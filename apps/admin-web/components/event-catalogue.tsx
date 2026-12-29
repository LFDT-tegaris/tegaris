'use client';
import { TableSearch } from './table-search';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
import { CursorPagination, DataTable } from './data-table';
import { useQuery } from '@tanstack/react-query';
import { EventOriginalNotice } from './event-original-notice';
import { EventDraftNotice } from './event-draft-notice';
import { Inbox, Search } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import Link from 'next/link';

const versionSchema = z.object({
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
});
const actorSchema = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
  contextEpoch: z.string(),
});
const recordSchema = z.object({
  policyVersionId: z.string(),
  policySetId: z.string(),
  semanticVersion: z.string(),
  roleName: z.string().nullable(),
  metadata: z.object({
    contractName: z.string().nullable(),
    contractAddress: z.string().nullable(),
  }),
});
const pageSchema = z.object({
  actor: actorSchema,
  items: z.array(versionSchema),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
const summarySchema = z.object({
  actor: actorSchema,
  items: z.array(
    z.object({
      policyVersionId: z.string(),
      policySetId: z.string(),
      semanticVersion: z.string(),
      name: z.string(),
      roleName: z.string().nullable(),
      contractName: z.string().nullable(),
      contractAddress: z.string().nullable(),
    }),
  ),
  omitted: z.number().int().nonnegative(),
});

type Actor = z.infer<typeof actorSchema>;
function matches(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.privacyDomainId === b.privacyDomainId &&
    a.contextEpoch === b.contextEpoch
  );
}
export function EventCatalogue() {
  const session = useSession();
  const noticeActor = actorSchema.safeParse(session.data);
  const [search, setSearch] = useState('');
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const scope = actorKey(session.data).join(':');
  const previousScope = useRef<string | null>(null);
  const [readyScope, setReadyScope] = useState<string | null>(null);
  useEffect(() => {
    if (!session.data?.authenticated) return;
    if (previousScope.current && previousScope.current !== scope) {
      window.history.replaceState(
        window.history.state,
        '',
        `${process.env.NEXT_PUBLIC_BASE_PATH || ''}/events`,
      );
    }
    try {
      const saved = JSON.parse(sessionStorage.getItem('openpc-event-history') ?? 'null');
      if (saved?.scope && saved.scope !== scope) {
        window.history.replaceState(
          window.history.state,
          '',
          `${process.env.NEXT_PUBLIC_BASE_PATH || ''}/events`,
        );
        sessionStorage.removeItem('openpc-event-history');
      }
    } catch {
      sessionStorage.removeItem('openpc-event-history');
    }
    previousScope.current = scope;
    const restore = () => {
      const params = new URLSearchParams(window.location.search);
      setCursor(params.get('cursor'));
      setSearch(params.get('search') ?? '');
      try {
        const saved = JSON.parse(sessionStorage.getItem('openpc-event-history') ?? 'null');
        setHistory(
          saved?.scope === scope &&
            saved.cursor === params.get('cursor') &&
            Array.isArray(saved.history)
            ? saved.history
            : [],
        );
      } catch {
        setHistory([]);
      }
      setReadyScope(scope);
    };
    restore();
    window.addEventListener('popstate', restore);
    return () => window.removeEventListener('popstate', restore);
  }, [scope, session.data?.authenticated]);
  function changeLocation(
    nextCursor: string | null,
    nextSearch: string,
    nextHistory: (string | null)[],
  ) {
    setCursor(nextCursor);
    setSearch(nextSearch);
    setHistory(nextHistory);
    const params = new URLSearchParams();
    if (nextCursor) params.set('cursor', nextCursor);
    if (nextSearch) params.set('search', nextSearch);
    const href =
      `${process.env.NEXT_PUBLIC_BASE_PATH || ''}/events` + (params.size ? `?${params}` : '');
    window.history.replaceState(window.history.state, '', href);
    sessionStorage.setItem(
      'openpc-event-history',
      JSON.stringify({ scope, cursor: nextCursor, history: nextHistory }),
    );
    sessionStorage.setItem(
      `openpc-event-return:${scope}`,
      href.replace(process.env.NEXT_PUBLIC_BASE_PATH || '', ''),
    );
  }
  const query = useQuery({
    queryKey: ['event-versions', ...actorKey(session.data), cursor],
    enabled:
      !!session.data?.authenticated &&
      session.data.contextMode === 'PARTICIPANT' &&
      readyScope === scope,
    queryFn: async ({ signal }) => {
      const expected = actorSchema.parse(session.data);
      const query = new URLSearchParams();
      if (cursor) query.set('cursor', cursor);
      const response = await fetch(`/api/v1/ui/policy-versions?${query}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw new Error('The policy owner could not provide this page.');
      const page = pageSchema.parse(await response.json());
      if (!matches(page.actor, expected)) throw new Error('The active workspace changed.');
      const params = new URLSearchParams({
        ids: page.items.map((item) => item.policyVersionId.slice(-36)).join(','),
      });
      const summaryResponse = page.items.length
        ? await fetch(`/api/v1/ui/event-policy-summaries?${params}`, { cache: 'no-store', signal })
        : undefined;
      if (summaryResponse && !summaryResponse.ok)
        throw new Error('Event versions could not be loaded completely for this page.');
      const summary = summaryResponse
        ? summarySchema.parse(await summaryResponse.json())
        : { actor: expected, items: [], omitted: 0 };
      if (
        !matches(summary.actor, expected) ||
        summary.items.length + summary.omitted !== page.items.length
      )
        throw new Error('Event version scope changed.');
      const summaries = new Map(summary.items.map((item) => [item.policyVersionId, item]));
      if (summaries.size !== summary.items.length) throw new Error('Event version scope changed.');
      const rows = page.items.flatMap((version) => {
        const item = summaries.get(version.policyVersionId);
        if (!item) return [];
        if (
          item.policySetId !== version.policySetId ||
          item.semanticVersion !== version.semanticVersion
        )
          throw new Error('Event version scope changed.');
        return [
          {
            name: item.name,
            record: recordSchema.parse({
              ...item,
              metadata: { contractName: item.contractName, contractAddress: item.contractAddress },
            }),
            updatedAt: version.updatedAt,
            state: version.state,
          },
        ];
      });
      if (rows.length !== summary.items.length) throw new Error('Event version scope changed.');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw new Error('Session could not be revalidated.');
      const currentSession = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(actorSchema)
        .parse(await current.json());
      if (!matches(currentSession, expected)) throw new Error('The active workspace changed.');
      return {
        rows,
        omitted: summary.omitted,
        nextCursor: page.nextCursor,
        completeness: page.completeness,
      };
    },
  });
  const rows = (query.data?.rows ?? []).filter(({ name, record }) =>
    [
      name,
      record.roleName,
      record.metadata.contractName,
      record.metadata.contractAddress,
      record.semanticVersion,
    ].some((value) => value?.toLowerCase().includes(search.toLowerCase())),
  );
  return (
    <>
      {noticeActor.success &&
        session.data?.authenticated &&
        session.data.contextMode === 'PARTICIPANT' && (
          <div key={scope}>
            <EventOriginalNotice actor={noticeActor.data} />
            <EventDraftNotice actor={noticeActor.data} />
          </div>
        )}
      <div className="toolbar">
        <TableSearch
          label="Search events on this page"
          placeholder="Search events on this page"
          value={search}
          onChange={(value) => changeLocation(cursor, value, history)}
        />
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(query.data?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => changeLocation(history.at(-1) ?? null, search, history.slice(0, -1))}
          onNext={() =>
            changeLocation(query.data?.nextCursor ?? null, search, [...history, cursor])
          }
        />
      </div>
      {readyScope !== scope || query.isLoading ? (
        <DataTable
          className="min-w-[620px] table-fixed [&_th:nth-child(1)]:w-[34%] [&_th:nth-child(2)]:w-[30%] [&_th:nth-child(3)]:w-[16%] [&_th:nth-child(4)]:w-[20%] [&_td]:overflow-hidden [&_.ellipsis]:block [&_.ellipsis]:max-w-full [&_.ellipsis]:overflow-hidden [&_.ellipsis]:text-ellipsis [&_.ellipsis]:whitespace-nowrap"
          busy
        >
          <thead>
            <tr>
              <th>Policy / version</th>
              <th>Contract</th>
              <th>Version state</th>
              <th>Updated</th>
            </tr>
          </thead>
          <TableSkeleton columns={4} />
        </DataTable>
      ) : query.isError ? (
        <div className="state">
          <h2>Event policies unavailable</h2>
          <p>{query.error.message}</p>
          <button className="secondary" onClick={() => query.refetch()}>
            Try again
          </button>
        </div>
      ) : rows.length === 0 ? (
        <div className="state">
          <Inbox />
          <h2>No event policies on this page</h2>
          <p>
            {search
              ? 'Try a different search.'
              : 'No event policy versions were returned for this page.'}
          </p>
        </div>
      ) : (
        <DataTable className="min-w-[620px] table-fixed [&_th:nth-child(1)]:w-[34%] [&_th:nth-child(2)]:w-[30%] [&_th:nth-child(3)]:w-[16%] [&_th:nth-child(4)]:w-[20%] [&_td]:overflow-hidden [&_.ellipsis]:block [&_.ellipsis]:max-w-full [&_.ellipsis]:overflow-hidden [&_.ellipsis]:text-ellipsis [&_.ellipsis]:whitespace-nowrap">
          <thead>
            <tr>
              <th>Policy / version</th>
              <th>Contract</th>
              <th>Version state</th>
              <th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ name, record, updatedAt, state }) => (
              <tr key={record.policyVersionId}>
                <td>
                  <Link
                    className="font-semibold text-[var(--blue)] ellipsis"
                    title={name}
                    href={`/events/${record.policySetId.slice(-36)}/versions/${record.policyVersionId.slice(-36)}`}
                    onClick={() =>
                      sessionStorage.setItem(
                        `openpc-event-return:${scope}`,
                        window.location.pathname.replace(
                          process.env.NEXT_PUBLIC_BASE_PATH || '',
                          '',
                        ) + window.location.search,
                      )
                    }
                  >
                    {name}
                  </Link>
                  <small>v{record.semanticVersion}</small>
                </td>
                <td>
                  <span
                    className="ellipsis"
                    title={record.metadata.contractName ?? 'Metadata unavailable'}
                  >
                    {record.metadata.contractName ?? 'Metadata unavailable'}
                  </span>
                  {record.metadata.contractAddress && (
                    <small>
                      <CopyValue value={record.metadata.contractAddress} label="contract address" />
                    </small>
                  )}
                </td>
                <td>
                  <StatusBadge label={state} />
                </td>
                <td>
                  <span className="ellipsis" title={new Date(updatedAt).toLocaleString()}>
                    {new Date(updatedAt).toLocaleString()}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      )}
      {query.data?.completeness === 'UNKNOWN' && (
        <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          The owner could not confirm that all policy versions are visible.
        </p>
      )}
      {(query.data?.omitted ?? 0) > 0 && (
        <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          {query.data?.omitted} version(s) on this page could not be displayed as event policies.
          This page may be incomplete.
        </p>
      )}
    </>
  );
}
