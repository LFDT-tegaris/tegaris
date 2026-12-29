'use client';
import { BackLink } from './back-link';
import { StatusBadge } from './status-badge';
import Link from 'next/link';
import { Button, Collapsible, Skeleton } from '@chakra-ui/react';
import { usePathname, useSearchParams } from 'next/navigation';
import { useQueries, useQuery } from '@tanstack/react-query';
import { ArrowUpRight, ChevronDown, FileCode2, Inbox, Plus } from 'lucide-react';
import { Fragment, useState } from 'react';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { TableSkeleton } from './table-skeleton';
import { DataTable } from './data-table';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { ContractInputDetails } from './contract-input-details';
import { DetailTabs } from './detail-tabs';
import { RoleLink } from './role-link';
import { loadRoleSummary } from '../lib/roles';
import { simulationActor } from '../lib/event-simulation';

const actor = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
  contextEpoch: z.string(),
});
type Actor = z.infer<typeof actor>;
const sameActor = (a: Actor, b: Actor) =>
  Object.keys(a).every((key) => a[key as keyof Actor] === b[key as keyof Actor]);
const bindingSchema = z
  .object({
    runtimeBindingId: z.string(),
    logicalContractId: z.string(),
    abiArtifactId: z.string(),
    abiDigest: z.string(),
    contractAddress: z.string(),
    chainId: z.string(),
    revision: z.string(),
    state: z.string(),
  })
  .passthrough();
const assetSchema = z
  .object({ logicalContractId: z.string(), displayName: z.string() })
  .passthrough();
type Param = { type: string; name?: string; components?: Param[] };
const param: z.ZodType<Param> = z.lazy(() =>
  z.object({
    type: z.string(),
    name: z.string().optional(),
    components: z.array(param).optional(),
  }),
);
const abiEntry = z
  .object({
    type: z.string(),
    name: z.string().optional(),
    inputs: z.array(param).optional(),
    outputs: z.array(param).optional(),
    stateMutability: z.string().optional(),
    constant: z.boolean().optional(),
    payable: z.boolean().optional(),
  })
  .passthrough();
const abiSchema = z
  .object({
    actor,
    runtimeBindingId: z.string(),
    abiDigest: z.string(),
    definitions: z.array(abiEntry),
  })
  .passthrough();
const policySchema = z
  .object({
    contractMethodPolicyId: z.string(),
    runtimeBindingId: z.string(),
    abiArtifactId: z.string(),
    canonicalSignature: z.string(),
    state: z.string(),
    requiredRoles: z.array(z.string()),
    approvalRequirement: z.string(),
  })
  .passthrough();
const eventSchema = z
  .object({
    signature: z.string(),
    inputs: z.array(
      z.object({
        name: z.string(),
        type: z.string(),
        inputIndex: z.number(),
        indexed: z.boolean(),
        topicIndex: z.number().nullable(),
        hashed: z.boolean(),
      }),
    ),
    unsupportedReason: z.string().nullable(),
  })
  .passthrough();
function typeOf(p: Param): string {
  return p.type.startsWith('tuple')
    ? `(${(p.components ?? []).map(typeOf).join(',')})${p.type.slice(5)}`
    : p.type.replace(/^(u?int)(?=$|\[)/u, (_match, integer: string) => `${integer}256`);
}
async function read(url: string, signal: AbortSignal) {
  const response = await fetch(url, { cache: 'no-store', signal });
  if (!response.ok) throw new Error('The owner could not provide this information.');
  return response.json();
}
async function item(category: string, id: string, expected: Actor, signal: AbortSignal) {
  const result = z
    .object({
      actor,
      item: z.object({ category: z.string(), record: z.unknown() }),
    })
    .parse(
      await read(`/api/v1/ui/contract-catalogue?${new URLSearchParams({ category, id })}`, signal),
    );
  if (!sameActor(result.actor, expected) || result.item.category !== category)
    throw new Error('The active workspace or selection changed.');
  return result.item.record;
}
function ErrorState({ title, retry }: { title: string; retry: () => void }) {
  return (
    <div className="state">
      <h2>{title}</h2>
      <p>The owner could not provide this information for the current workspace.</p>
      <Button variant="outline" onClick={retry}>
        Try again
      </Button>
    </div>
  );
}
function Empty({ title }: { title: string }) {
  return (
    <div className="state">
      <Inbox size={24} />
      <h2>{title}</h2>
    </div>
  );
}
export function ContractDetail({ id }: { id: string }) {
  const session = useSession();
  const expected = actor.safeParse(session.data);
  const roleActor = simulationActor.safeParse(session.data);
  const enabled =
    expected.success && session.data?.authenticated && session.data.contextMode === 'PARTICIPANT';
  const params = useSearchParams(),
    pathname = usePathname();
  const tab = params.get('tab') === 'events' ? 'events' : 'methods';
  const [expanded, setExpanded] = useState<string | null>(null);
  const binding = useQuery({
    queryKey: ['binding', ...actorKey(session.data), id],
    enabled: !!enabled,
    queryFn: async ({ signal }) => {
      const result = bindingSchema.parse(await item('bindings', id, expected.data!, signal));
      if (result.runtimeBindingId !== id) throw Error('Binding changed.');
      return result;
    },
  });
  const asset = useQuery({
    queryKey: ['asset', ...actorKey(session.data), binding.data?.logicalContractId],
    enabled: !!enabled && !!binding.data,
    queryFn: async ({ signal }) => {
      const result = assetSchema.parse(
        await item('assets', binding.data!.logicalContractId, expected.data!, signal),
      );
      if (result.logicalContractId !== binding.data!.logicalContractId)
        throw Error('Contract changed.');
      return result;
    },
  });
  const abi = useQuery({
    queryKey: ['assigned-methods-detail', ...actorKey(session.data), id, binding.data?.revision],
    enabled: !!enabled && !!binding.data && tab === 'methods',
    staleTime: 10_000,
    refetchInterval: (query: { state: { status: string; dataUpdatedAt: number } }) =>
      query.state.status === 'error' || !query.state.dataUpdatedAt
        ? false
        : Math.max(250, query.state.dataUpdatedAt + 10_000 - Date.now()),
    refetchOnWindowFocus: 'always',
    queryFn: async ({ signal }) => {
      const result = abiSchema.parse(
        await read(
          `/api/v1/ui/event-contracts?${new URLSearchParams({ bindingId: id, kind: 'methods', include: 'abi' })}`,
          signal,
        ),
      );
      if (
        !sameActor(result.actor, expected.data!) ||
        result.runtimeBindingId !== id ||
        result.abiDigest !== binding.data!.abiDigest
      )
        throw Error('ABI changed.');
      return result;
    },
  });
  const policies = useQuery({
    queryKey: ['method-policies', ...actorKey(session.data), id],
    enabled: !!enabled && !!binding.data && tab === 'methods',
    staleTime: 10_000,
    refetchInterval: (query: { state: { status: string; dataUpdatedAt: number } }) =>
      query.state.status === 'error' || !query.state.dataUpdatedAt
        ? false
        : Math.max(250, query.state.dataUpdatedAt + 10_000 - Date.now()),
    refetchOnWindowFocus: 'always',
    queryFn: async ({ signal }) => {
      let cursor: string | undefined;
      const seen = new Set<string>();
      const records: z.infer<typeof policySchema>[] = [];
      do {
        const query = new URLSearchParams({
          category: 'methods',
          view: 'summary',
          field: 'runtimeBindingId',
          value: id,
          limit: '25',
        });
        if (cursor) query.set('cursor', cursor);
        const page = z
          .object({
            actor,
            items: z.array(
              z.object({
                category: z.literal('methods'),
                record: policySchema,
              }),
            ),
            nextCursor: z.string().nullable(),
          })
          .parse(await read(`/api/v1/ui/contract-catalogue?${query}`, signal));
        if (
          !sameActor(page.actor, expected.data!) ||
          page.items.some((i) => i.record.runtimeBindingId !== id)
        )
          throw Error('Policy scope changed.');
        records.push(...page.items.map((i) => i.record));
        cursor = page.nextCursor ?? undefined;
        if (cursor && (seen.has(cursor) || seen.size >= 100))
          throw Error('Policy list incomplete.');
        if (cursor) seen.add(cursor);
      } while (cursor);
      return records;
    },
  });
  const roleIds = [
    ...new Set((policies.data ?? []).flatMap((policy) => policy.requiredRoles)),
  ].filter((role) => /^urn:openpc:role:[0-9a-f-]{36}$/u.test(role));
  const roleQueries = useQueries({
    queries: roleIds.map((roleId) => ({
      queryKey: ['role-summary-detail', ...actorKey(session.data), roleId.slice(-36)],
      enabled: roleActor.success && tab === 'methods',
      queryFn: ({ signal }: { signal: AbortSignal }) => {
        if (!roleActor.success) throw Error('Workspace unavailable');
        return loadRoleSummary(roleActor.data, roleId.slice(-36), signal);
      },
      staleTime: 60_000,
      refetchOnWindowFocus: false,
    })),
  });
  const events = useQuery({
    queryKey: ['contract-events', ...actorKey(session.data), id],
    enabled: !!enabled && tab === 'events',
    staleTime: 10_000,
    refetchInterval: (query: { state: { status: string; dataUpdatedAt: number } }) =>
      query.state.status === 'error' || !query.state.dataUpdatedAt
        ? false
        : Math.max(250, query.state.dataUpdatedAt + 10_000 - Date.now()),
    refetchOnWindowFocus: 'always',
    queryFn: async ({ signal }) => {
      const value = z
        .object({
          actor,
          runtimeBindingId: z.string(),
          bindingRevision: z.string(),
          abiDigest: z.string(),
          events: z.array(eventSchema),
        })
        .parse(
          await read(
            `/api/v1/ui/event-contracts?${new URLSearchParams({ bindingId: id })}`,
            signal,
          ),
        );
      if (!sameActor(value.actor, expected.data!) || value.runtimeBindingId !== id)
        throw Error('The active workspace changed.');
      return value;
    },
  });
  const functions = (abi.data?.definitions ?? [])
    .filter((i) => i.type === 'function')
    .map((i) => ({
      signature: `${i.name ?? ''}(${(i.inputs ?? []).map(typeOf).join(',')})`,
      name: i.name,
      inputs: i.inputs ?? [],
      mutability: i.stateMutability ?? (i.constant ? 'view' : i.payable ? 'payable' : 'nonpayable'),
    }));
  const invalid =
    functions.some(
      (f) => !f.name || !['view', 'pure', 'payable', 'nonpayable'].includes(f.mutability),
    ) || new Set(functions.map((f) => f.signature)).size !== functions.length;
  return (
    <>
      <BackLink href="/contracts">Contracts</BackLink>
      <div className="page-head">
        <div>
          <h1 className="icon-heading">
            <FileCode2 size={26} aria-hidden="true" />{' '}
            <Skeleton asChild loading={binding.isLoading || asset.isLoading}>
              <span>{asset.data?.displayName ?? 'Contract details'}</span>
            </Skeleton>
          </h1>
          <p>Review the methods and events assigned to this deployment.</p>
        </div>
      </div>
      {binding.isLoading ? (
        <DetailsSkeleton
          title=""
          labels={['Contract address', 'Chain', 'Binding status', 'Revision']}
          status="Loading contract binding…"
        />
      ) : binding.isError ? (
        <ErrorState title="Contract unavailable" retry={() => binding.refetch()} />
      ) : (
        binding.data && (
          <>
            {asset.isError && (
              <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                Contract name unavailable.{' '}
                <Button
                  unstyled
                  type="button"
                  className="border-0 bg-transparent p-0 text-[var(--blue)] underline"
                  onClick={() => asset.refetch()}
                >
                  Retry
                </Button>
              </p>
            )}
            <dl className="m-0 max-w-[1000px]">
              <DetailRow
                label="Contract address"
                help="The address registered for this runtime binding."
              >
                <CopyValue value={binding.data.contractAddress} label="contract address" />
              </DetailRow>
              <DetailRow label="Chain" help="The chain identifier associated with this binding.">
                {binding.data.chainId}
              </DetailRow>
              <DetailRow label="Binding status" help="The lifecycle state of this runtime binding.">
                <StatusBadge label={binding.data.state} />
              </DetailRow>
              <DetailRow label="Revision" help="The revision of this binding record.">
                {binding.data.revision}
              </DetailRow>
            </dl>
            <Collapsible.Root className="my-5 text-[13px] text-[var(--ui-muted)]">
              <Collapsible.Trigger className="group w-fit cursor-pointer text-[var(--ui-link)] underline decoration-dashed underline-offset-[3px]">
                <span className="group-data-[state=open]:hidden">View details</span>
                <span className="hidden group-data-[state=open]:inline">Hide details</span>
              </Collapsible.Trigger>
              <Collapsible.Content>
                <dl className="m-0 max-w-[1000px] mt-[18px]">
                  <DetailRow label="Binding ID" help="The identifier of the runtime binding.">
                    <CopyValue label="binding identifier" value={id} />
                  </DetailRow>
                  <DetailRow
                    label="ABI digest"
                    help="The digest of the ABI associated with this binding."
                  >
                    <CopyValue label="ABI digest" value={binding.data.abiDigest} />
                  </DetailRow>
                </dl>
              </Collapsible.Content>
            </Collapsible.Root>
            <DetailTabs
              label="Contract details"
              onNavigate={() => setExpanded(null)}
              items={[
                {
                  href: `${pathname}?tab=methods`,
                  label: 'Methods',
                  selected: tab === 'methods',
                },
                { href: `${pathname}?tab=events`, label: 'Events', selected: tab === 'events' },
              ]}
            />
            {tab === 'methods' ? (
              <>
                <div className="mb-[20px] flex items-center justify-between gap-[20px]">
                  <div>
                    <h2>Methods</h2>
                    <p className="mt-[5px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                      Assigned methods and their configured policies.
                    </p>
                    {abi.dataUpdatedAt > 0 && !abi.isError && (
                      <p className="text-xs text-[var(--ui-muted)]">
                        Confirmed {new Date(abi.dataUpdatedAt).toLocaleTimeString()}
                      </p>
                    )}
                  </div>
                  <Link
                    className="primary inline-flex items-center gap-2"
                    href={`/contracts/${id.slice(-36)}/methods/configure`}
                  >
                    <Plus size={16} aria-hidden="true" /> Configure method
                  </Link>
                </div>
                {abi.isError || (abi.data && abi.isStale && !abi.isFetching) || invalid ? (
                  <ErrorState title="Methods unavailable" retry={() => abi.refetch()} />
                ) : (
                  <>
                    <DataTable>
                      <thead>
                        <tr>
                          <th>Method signature</th>
                          <th>Mutability</th>
                          <th>Policy, roles and approval</th>
                        </tr>
                      </thead>
                      {abi.isLoading || (abi.isStale && abi.isFetching) ? (
                        <TableSkeleton columns={3} />
                      ) : (
                        <tbody>
                          {functions.map((method) => {
                            const matched =
                              (!policies.isError && !(policies.isStale && policies.isFetching)
                                ? policies.data
                                : undefined
                              )?.filter(
                                (p) =>
                                  p.abiArtifactId === binding.data!.abiArtifactId &&
                                  p.canonicalSignature === method.signature,
                              ) ?? [];
                            return (
                              <Fragment key={method.signature}>
                                <tr>
                                  <td>
                                    <Button
                                      unstyled
                                      type="button"
                                      className="inline-flex cursor-pointer items-center gap-[8px] border-0 bg-transparent p-0 text-left font-semibold [overflow-wrap:anywhere] text-[var(--blue)] [&>svg]:shrink-0 [&>svg]:-rotate-90 [&>svg]:transition-transform [&>svg.turned]:rotate-0"
                                      aria-expanded={expanded === method.signature}
                                      onClick={() =>
                                        setExpanded(
                                          expanded === method.signature ? null : method.signature,
                                        )
                                      }
                                    >
                                      <ChevronDown
                                        size={16}
                                        className={expanded === method.signature ? 'turned' : ''}
                                      />
                                      <span>{method.signature}</span>
                                    </Button>
                                  </td>
                                  <td>{method.mutability}</td>
                                  <td>
                                    {policies.isLoading ||
                                    (policies.isStale && policies.isFetching) ? (
                                      <Skeleton
                                        aria-label="Loading method policy"
                                        className="inline-block h-4 w-20 rounded"
                                      />
                                    ) : policies.isError || (policies.data && policies.isStale) ? (
                                      'Unavailable'
                                    ) : matched.length ? (
                                      matched.map((p) => (
                                        <div
                                          key={p.contractMethodPolicyId}
                                          className="mb-2 last:mb-0"
                                        >
                                          <Link
                                            href={`/method-policies/${p.contractMethodPolicyId.slice(-36)}`}
                                            aria-label={`View method policy ${p.state}`}
                                          >
                                            <StatusBadge label={p.state} />
                                          </Link>
                                          <span className="ml-2">
                                            {p.requiredRoles.length
                                              ? p.requiredRoles.map((role) => (
                                                  <RoleLink
                                                    key={role}
                                                    roleId={role}
                                                    label={
                                                      roleQueries[roleIds.indexOf(role)]?.data
                                                        ?.displayName
                                                    }
                                                  />
                                                ))
                                              : 'No roles specified'}
                                            {' · '}
                                            {p.approvalRequirement.replaceAll('_', ' ')}
                                          </span>
                                        </div>
                                      ))
                                    ) : (
                                      'No configured policy'
                                    )}
                                  </td>
                                </tr>
                                {expanded === method.signature && (
                                  <tr className="[&>td]:bg-[var(--ui-subtle)] [&>td]:px-[30px] [&>td]:py-[18px]">
                                    <td colSpan={3}>
                                      <ContractInputDetails
                                        inputs={method.inputs.map((input) => ({
                                          name: input.name,
                                          type: typeOf(input),
                                        }))}
                                      />
                                      <Link
                                        className="mt-4 inline-flex text-sm text-[var(--ui-link)]"
                                        href={`/contracts/${id.slice(-36)}/methods/configure?${new URLSearchParams({ method: method.signature })}`}
                                      >
                                        Configure this method
                                      </Link>
                                    </td>
                                  </tr>
                                )}
                              </Fragment>
                            );
                          })}
                        </tbody>
                      )}
                    </DataTable>
                    {!abi.isLoading &&
                      !(abi.isStale && abi.isFetching) &&
                      functions.length === 0 && <Empty title="No assigned methods" />}
                  </>
                )}
                {policies.isError && (
                  <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                    Method policies could not be read completely.{' '}
                    <Button
                      unstyled
                      type="button"
                      className="border-0 bg-transparent p-0 text-[var(--blue)] underline"
                      onClick={() => policies.refetch()}
                    >
                      Try again
                    </Button>
                  </p>
                )}
                {!abi.isLoading &&
                  !abi.isError &&
                  !(abi.isStale && abi.isFetching) &&
                  !invalid &&
                  !policies.isError &&
                  !(policies.isStale && policies.isFetching) &&
                  policies.data?.some(
                    (policy) =>
                      policy.abiArtifactId !== binding.data!.abiArtifactId ||
                      !functions.some((method) => method.signature === policy.canonicalSignature),
                  ) && (
                    <section className="mt-5 text-sm" aria-label="Other assigned method policies">
                      <h3 className="font-semibold">Other assigned method policies</h3>
                      <p className="mt-2 text-[var(--ui-muted)]">
                        These readable policies reference another ABI or a method absent from the
                        current assigned method list.
                      </p>
                      <ul className="mt-3 space-y-2">
                        {policies.data
                          .filter(
                            (policy) =>
                              policy.abiArtifactId !== binding.data!.abiArtifactId ||
                              !functions.some(
                                (method) => method.signature === policy.canonicalSignature,
                              ),
                          )
                          .map((policy) => (
                            <li key={policy.contractMethodPolicyId}>
                              <Link
                                className="text-[var(--ui-link)] hover:underline"
                                href={`/method-policies/${policy.contractMethodPolicyId.slice(-36)}`}
                              >
                                {policy.canonicalSignature}
                              </Link>
                            </li>
                          ))}
                      </ul>
                    </section>
                  )}
                <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                  A configured policy does not by itself establish effective runtime access.
                </p>
              </>
            ) : (
              <>
                <div className="mb-[20px] flex items-center justify-between gap-[20px]">
                  <div>
                    <h2>Events</h2>
                    <p className="mt-[5px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                      Assigned events for this deployment.
                    </p>
                    {events.dataUpdatedAt > 0 && !events.isError && (
                      <p className="text-xs text-[var(--ui-muted)]">
                        Confirmed {new Date(events.dataUpdatedAt).toLocaleTimeString()}
                      </p>
                    )}
                  </div>
                  <a className="secondary" href="/events">
                    Manage event policies <ArrowUpRight size={15} />
                  </a>
                </div>
                {events.isError || (events.data && events.isStale && !events.isFetching) ? (
                  <ErrorState title="Events unavailable" retry={() => events.refetch()} />
                ) : events.data &&
                  (events.data.abiDigest !== binding.data.abiDigest ||
                    events.data.bindingRevision !== binding.data.revision) ? (
                  <ErrorState
                    title="Contract data changed"
                    retry={() => {
                      binding.refetch();
                      events.refetch();
                    }}
                  />
                ) : (
                  <>
                    <DataTable>
                      <thead>
                        <tr>
                          <th>Event signature</th>
                          <th>Indexed inputs</th>
                          <th>Support</th>
                        </tr>
                      </thead>
                      {events.isLoading || (events.isStale && events.isFetching) ? (
                        <TableSkeleton columns={3} />
                      ) : (
                        <tbody>
                          {events.data?.events.map((event) => (
                            <Fragment key={event.signature}>
                              <tr>
                                <td>
                                  <Button
                                    unstyled
                                    type="button"
                                    className="inline-flex cursor-pointer items-center gap-[8px] border-0 bg-transparent p-0 text-left font-semibold [overflow-wrap:anywhere] text-[var(--blue)] [&>svg]:shrink-0 [&>svg]:-rotate-90 [&>svg]:transition-transform [&>svg.turned]:rotate-0"
                                    aria-expanded={expanded === event.signature}
                                    onClick={() =>
                                      setExpanded(
                                        expanded === event.signature ? null : event.signature,
                                      )
                                    }
                                  >
                                    <ChevronDown
                                      size={16}
                                      className={expanded === event.signature ? 'turned' : ''}
                                    />
                                    <span>{event.signature}</span>
                                  </Button>
                                </td>
                                <td>
                                  {event.inputs.filter((f) => f.indexed).length} of{' '}
                                  {event.inputs.length}
                                </td>
                                <td>
                                  <StatusBadge
                                    label={event.unsupportedReason ? 'Unsupported' : 'Supported'}
                                  />
                                  {event.unsupportedReason && (
                                    <small>
                                      {event.unsupportedReason.replaceAll('_', ' ').toLowerCase()}
                                    </small>
                                  )}
                                </td>
                              </tr>
                              {expanded === event.signature && (
                                <tr className="[&>td]:bg-[var(--ui-subtle)] [&>td]:px-[30px] [&>td]:py-[18px]">
                                  <td colSpan={3}>
                                    <ContractInputDetails inputs={event.inputs} event />
                                  </td>
                                </tr>
                              )}
                            </Fragment>
                          ))}
                        </tbody>
                      )}
                    </DataTable>
                    {!(events.isStale && events.isFetching) && events.data?.events.length === 0 && (
                      <Empty title="No assigned events" />
                    )}
                  </>
                )}
              </>
            )}
          </>
        )
      )}
    </>
  );
}
