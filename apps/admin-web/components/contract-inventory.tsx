'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import {
  contractCataloguePage,
  contractCatalogueDetail,
  contractRecordId,
  type ContractCatalogueListItem,
} from '../lib/workbench-shared/lib/contract-catalogue';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailTabs } from './detail-tabs';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { TableSearch } from './table-search';
import { BackLink } from './back-link';
type Category = 'assets' | 'abis';
export function ContractTabs({ selected }: { selected: 'bindings' | Category | 'reviews' }) {
  return (
    <DetailTabs
      label="Contract inventories"
      items={[
        { href: '/contracts', label: 'Assigned contracts', selected: selected === 'bindings' },
        {
          href: '/contracts/reviews',
          label: 'Contract requests',
          selected: selected === 'reviews',
        },
      ]}
    />
  );
}
export function ContractInventory({ category, id }: { category: Category; id?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <>
        {id && (
          <BackLink href={`/contracts/${category}`}>
            {category === 'assets' ? 'Logical contracts' : 'ABI library'}
          </BackLink>
        )}
        <DetailsSkeleton labels={['Name', 'Registered']} status="Loading workspace…" />
      </>
    );
  if (!actor.success)
    return (
      <>
        {id && (
          <BackLink href={`/contracts/${category}`}>
            {category === 'assets' ? 'Logical contracts' : 'ABI library'}
          </BackLink>
        )}
        <Box className="state">Workspace context is unavailable.</Box>
      </>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${category}:${id ?? ''}`}
      category={category}
      actor={actor.data}
      selected={id ? `urn:openpc:resource:${id}` : ''}
    />
  );
}
function Scoped({
  category,
  actor,
  selected,
}: {
  category: Category;
  actor: SimulationActor;
  selected: string;
}) {
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]),
    [input, setInput] = useState(''),
    [search, setSearch] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(input.trim());
      setCursor(null);
      setHistory([]);
    }, 250);
    return () => clearTimeout(timer);
  }, [input]);
  const invalidDigest = category === 'abis' && !!search && !/^sha256:[0-9a-f]{64}$/u.test(search);
  const loading = input.trim() !== search;
  const listing = useQuery({
    queryKey: [
      'contract-inventory',
      category,
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      cursor,
      search,
    ],
    enabled: !selected && !invalidDigest,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams({
        category,
        ...(category === 'abis' ? { view: 'summary' } : {}),
        limit: '10',
        ...(cursor ? { cursor } : {}),
        ...(search
          ? { field: category === 'assets' ? 'displayName' : 'abiDigest', value: search }
          : {}),
      });
      const response = await fetch(`/api/v1/ui/contract-catalogue?${p}`, {
        cache: 'no-store',
        signal,
      });
      const value = contractCataloguePage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.items.some((item) => item.category !== category)
      )
        throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const detail = useQuery({
    queryKey: [
      'contract-inventory-detail',
      category,
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      selected,
    ],
    enabled: !!selected,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams({ category, id: selected });
      const response = await fetch(`/api/v1/ui/contract-catalogue?${p}`, {
        cache: 'no-store',
        signal,
      });
      const value = contractCatalogueDetail.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.item.category !== category ||
        contractRecordId(value.item) !== selected
      )
        throw Error('Record changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.item;
    },
  });
  const page = listing.isError ? undefined : listing.data,
    item = detail.isError ? undefined : detail.data;
  const name = (entry: ContractCatalogueListItem) =>
    entry.category === 'assets'
      ? entry.record.displayName
      : entry.category === 'abis'
        ? entry.record.provenance.locator
        : '';
  return (
    <Box className="w-full min-w-0">
      {selected && (
        <BackLink href={`/contracts/${category}`}>
          {category === 'assets' ? 'Logical contracts' : 'ABI library'}
        </BackLink>
      )}
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            {selected ? (category === 'assets' ? 'Logical contract' : 'ABI details') : 'Contracts'}
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Browse contracts assigned to this Participant.
          </Text>
        </Box>
      </Flex>
      {!selected && <ContractTabs selected={category} />}
      {selected ? (
        <>
          {detail.isLoading ? (
            <DetailsSkeleton labels={['Name', 'Registered']} status="Loading record…" />
          ) : detail.isError || !item ? (
            <Box className="state">
              <h2>Record unavailable</h2>
              <p>The owner could not provide this record in the current workspace.</p>
              <Button onClick={() => void detail.refetch()}>Try again</Button>
            </Box>
          ) : (
            <>
              <h2 className="mt-6 mb-4 font-semibold">{name(item)}</h2>
              <dl className="max-w-[1000px]">
                {item.category === 'assets' ? (
                  <>
                    <DetailRow label="Name" help="The logical contract display name.">
                      {item.record.displayName}
                    </DetailRow>
                    <DetailRow label="Internal name" help="The logical contract's registered name.">
                      {item.record.logicalName}
                    </DetailRow>
                  </>
                ) : item.category === 'abis' ? (
                  <>
                    <DetailRow label="Source" help="The registered ABI source.">
                      {item.record.provenance.source}
                    </DetailRow>
                    <DetailRow
                      label="Locator"
                      help="The source locator supplied when this ABI was imported."
                    >
                      {item.record.provenance.locator}
                    </DetailRow>
                    <DetailRow label="ABI digest" help="The digest of the imported ABI.">
                      <CopyValue value={item.record.abiDigest} label="ABI digest" />
                    </DetailRow>
                    <DetailRow label="Entries" help="The number of entries in the imported ABI.">
                      {item.record.canonicalAbi.length}
                    </DetailRow>
                  </>
                ) : null}
                <DetailRow label="Registered" help="The owner registration time.">
                  {new Date(item.record.createdAt).toLocaleString()}
                </DetailRow>
                <DetailRow label="Revision" help="The current owner revision.">
                  {item.record.revision}
                </DetailRow>
                <DetailRow label="Reference" help="The owner identifier.">
                  <CopyValue value={contractRecordId(item)} label="record reference" />
                </DetailRow>
              </dl>
              {item.category === 'abis' && (
                <details className="mt-6 text-sm">
                  <summary className="w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
                    View imported ABI
                  </summary>
                  <pre className="mt-3 overflow-auto rounded bg-[var(--ui-subtle)] p-4 text-xs">
                    {JSON.stringify(item.record.canonicalAbi, null, 2)}
                  </pre>
                </details>
              )}
            </>
          )}
        </>
      ) : listing.isError ? (
        <Box className="state">
          <h2>Inventory unavailable</h2>
          <p>The owner could not provide records in the current workspace.</p>
          <Button onClick={() => void listing.refetch()}>Try again</Button>
        </Box>
      ) : (
        <>
          <Flex className="toolbar flex-wrap">
            <TableSearch
              label={category === 'assets' ? 'Search logical contracts' : 'Search ABI digests'}
              placeholder={category === 'assets' ? 'Contract name prefix' : 'Exact ABI digest'}
              value={input}
              onChange={(value) => setInput(value.slice(0, 256))}
            />
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={!!page?.nextCursor}
              busy={listing.isFetching || loading}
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
          {invalidDigest && !loading && (
            <Text className="mb-4 text-sm text-[var(--ui-warning)]">
              Enter a complete SHA-256 ABI digest to search.
            </Text>
          )}
          <DataTable className="min-w-[650px] table-fixed" busy={listing.isLoading || loading}>
            <thead>
              <tr>
                <th>{category === 'assets' ? 'Contract' : 'ABI import'}</th>
                <th>{category === 'assets' ? 'Internal name' : 'Source'}</th>
                <th>Registered</th>
              </tr>
            </thead>
            {listing.isLoading || loading ? (
              <TableSkeleton columns={3} />
            ) : (
              <tbody>
                {page?.items.map((entry) => (
                  <tr key={contractRecordId(entry)}>
                    <td>
                      <Link
                        className="block max-w-full cursor-pointer truncate text-left text-[var(--ui-link)]"
                        title={name(entry)}
                        href={`/contracts/${category}/${contractRecordId(entry).slice(-36)}`}
                      >
                        {name(entry)}
                      </Link>
                    </td>
                    <td className="truncate">
                      {entry.category === 'assets'
                        ? entry.record.logicalName
                        : entry.category === 'abis'
                          ? entry.record.provenance.source
                          : ''}
                    </td>
                    <td>{new Date(entry.record.createdAt).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {page?.completeness === 'UNKNOWN' && (
            <Text className="mt-4 text-sm text-[var(--ui-warning)]">
              The owner could not confirm that this result is complete.
            </Text>
          )}
          {page?.items.length === 0 && (
            <Box className="state">
              <Inbox size={26} aria-hidden="true" />
              <h2>No records found</h2>
              <p>No records were returned for this inventory.</p>
            </Box>
          )}
        </>
      )}
    </Box>
  );
}
