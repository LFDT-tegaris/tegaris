'use client';
import { BackLink } from './back-link';
import { PageActionsMenu, PageActionItem } from './page-actions';
import { StatusBadge } from './status-badge';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { EventSimulation } from './event-simulation';
import { EventClientReference } from './event-client-reference';
import { useQuery } from '@tanstack/react-query';
import { Skeleton } from '@chakra-ui/react';
import { ChevronDown, ShieldCheck } from 'lucide-react';
import { Fragment, useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { TableSkeleton } from './table-skeleton';
import { DataTable } from './data-table';
import { DetailsSkeleton } from './details-skeleton';
import { RoleLink } from './role-link';
import { DetailTabs } from './detail-tabs';
import { PolicyVersionSelector } from './policy-version-selector';
import { eventPolicyLifecycleReadSchema } from '../../../services/module-registry/src/event-policy-read-contract';
import { eventAuthoringSeed } from '../lib/workbench-shared/components/event-policy/authoring-seed';
const actor = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
  contextEpoch: z.string(),
});
const record = eventPolicyLifecycleReadSchema;
type Event = z.infer<typeof record>['events'][number];
type Actor = z.infer<typeof actor>;
const same = (a: Actor, b: Actor) =>
  Object.keys(a).every((k) => a[k as keyof Actor] === b[k as keyof Actor]);
function Rules({ events }: { events: Event[] }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <DataTable>
      <thead>
        <tr>
          <th>Event</th>
          <th>Blocks (inclusive)</th>
        </tr>
      </thead>
      <tbody>
        {events.map((e) => (
          <Fragment key={e.policyId}>
            <tr>
              <td>
                <button
                  className="inline-flex cursor-pointer items-center gap-[8px] border-0 bg-transparent p-0 text-left font-semibold [overflow-wrap:anywhere] text-[var(--blue)] [&>svg]:shrink-0 [&>svg]:-rotate-90 [&>svg]:transition-transform [&>svg.turned]:rotate-0"
                  aria-expanded={open === e.policyId}
                  onClick={() => setOpen(open === e.policyId ? null : e.policyId)}
                >
                  <ChevronDown size={16} className={open === e.policyId ? 'turned' : ''} />
                  {e.signature}
                </button>
              </td>
              <td>
                {e.filter.fromBlock ?? 'No lower bound'} – {e.filter.toBlock ?? 'No upper bound'}
              </td>
            </tr>
            {open === e.policyId && (
              <tr className="[&>td]:bg-[var(--ui-subtle)] [&>td]:px-[30px] [&>td]:py-[18px]">
                <td colSpan={2}>
                  <dl className="m-0 max-w-[1000px]">
                    <DetailRow label="Signature" help="The exact saved event signature.">
                      <CopyValue value={e.signature} label="event signature" />
                    </DetailRow>
                    {Object.keys(e.filter.indexedTopics).length === 0 && (
                      <DetailRow
                        label="Indexed restrictions"
                        help="No indexed-topic restrictions are stored for this event."
                      >
                        Any indexed values
                      </DetailRow>
                    )}
                    {Object.entries(e.filter.indexedTopics).map(([topic, values]) => {
                      const input = e.descriptor?.inputs.find(
                        (i) => i.indexed && String(i.topicIndex) === topic,
                      );
                      return (
                        <DetailRow
                          key={topic}
                          label={`Topic ${topic}`}
                          help="Encoded alternatives for this topic are ORed."
                        >
                          <div>
                            {input ? (
                              <p>
                                {input.name || 'Indexed input'} · {input.type}
                                {input.hashed ? ' · Hashed' : ''}
                              </p>
                            ) : (
                              <p>Input descriptor unavailable</p>
                            )}
                            {values.map((value, i) => (
                              <div key={i}>
                                <CopyValue label={`topic ${topic} encoded value`} value={value} />
                              </div>
                            ))}
                          </div>
                        </DetailRow>
                      );
                    })}
                  </dl>
                </td>
              </tr>
            )}
          </Fragment>
        ))}
      </tbody>
    </DataTable>
  );
}
export function EventVersion({ setId, versionId }: { setId: string; versionId: string }) {
  const session = useSession();
  const requestedTab = useSearchParams().get('tab');
  const tab =
    requestedTab === 'simulation' || requestedTab === 'client' ? requestedTab : 'overview';
  const detailPath = `/events/${setId}/versions/${versionId}`;
  const expected = actor.safeParse(session.data);
  const setRef = `urn:openpc:policy-set:${setId}`,
    versionRef = `urn:openpc:policy-version:${versionId}`;
  const query = useQuery({
    queryKey: ['event-version', ...actorKey(session.data), setId, versionId],
    enabled:
      expected.success &&
      !!session.data?.authenticated &&
      session.data.contextMode === 'PARTICIPANT',
    queryFn: async ({ signal }) => {
      const res = await fetch(
        `/api/v1/ui/event-policy-records?${new URLSearchParams({ versionId, representation: 'EVENT_LIFECYCLE_V1' })}`,
        { cache: 'no-store', signal },
      );
      if ([401, 403, 404].includes(res.status))
        throw Error('The saved version was not found or you do not have access.');
      if (!res.ok) throw Error('The policy owner is temporarily unavailable. Try again.');
      const data = z.object({ actor, record }).parse(await res.json());
      if (
        !same(data.actor, expected.data!) ||
        data.record.policySetId !== setRef ||
        data.record.policyVersionId !== versionRef
      )
        throw Error('The selected version or workspace changed.');
      const nameRes = await fetch(
        `/api/v1/ui/policy-sets?${new URLSearchParams({ policySetId: setRef })}`,
        { cache: 'no-store', signal },
      );
      let name: string | null = null;
      if (nameRes.ok) {
        const set = z
          .object({
            policySetId: z.string(),
            participantId: z.string(),
            name: z.string(),
          })
          .parse(await nameRes.json());
        if (
          set.policySetId !== setRef ||
          set.participantId !== `urn:openpc:participant:${expected.data!.participantId}`
        )
          throw Error('The workspace changed.');
        name = set.name;
      }
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('The session could not be revalidated.');
      const check = actor
        .extend({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .parse(await current.json());
      if (!same(expected.data!, check)) throw Error('The workspace changed.');
      return { record: data.record, name };
    },
  });
  const r = query.isError ? undefined : query.data?.record;
  const copyable = r ? Boolean(eventAuthoringSeed(r, 'EDIT')) : false;
  const [returnHref, setReturnHref] = useState('/events');
  const [showVersions, setShowVersions] = useState(false);
  const actionsRef = useRef<HTMLButtonElement>(null);
  const scope = actorKey(session.data).join(':');
  useEffect(() => setShowVersions(false), [scope, setId, versionId]);
  useEffect(() => {
    setReturnHref(sessionStorage.getItem(`openpc-event-return:${scope}`) || '/events');
  }, [scope]);
  return (
    <>
      <BackLink href={returnHref.startsWith('/events?') ? returnHref : '/events'}>
        Event policies
      </BackLink>
      <div className="page-head">
        <div>
          <h1 className="icon-heading">
            <ShieldCheck size={26} />
            <Skeleton asChild loading={query.isLoading}>
              <span>
                {r ? (query.data?.name ?? 'Event policy version') : 'Event policy version'}
              </span>
            </Skeleton>
          </h1>
          {r && (
            <p>
              Version {r.semanticVersion} · {r.kind === 'WITHDRAW' ? 'Withdrawal' : 'Grant'}
            </p>
          )}
        </div>
        <div className="ml-auto flex min-h-10 items-center justify-end gap-2">
          {query.isLoading ? (
            <span
              aria-label="Loading actions"
              className="inline-block h-10 w-36 animate-pulse rounded bg-[var(--ui-subtle)]"
            />
          ) : (
            <>
              {r && (
                <Link className="primary" href={`/lifecycle/prepare?version=${versionId}`}>
                  Prepare release
                </Link>
              )}
              {r && (
                <PageActionsMenu triggerRef={actionsRef}>
                  <PageActionItem value="choose-version">
                    <button
                      type="button"
                      aria-expanded={showVersions}
                      aria-controls="event-version-picker"
                      onClick={() => setShowVersions((open) => !open)}
                    >
                      Choose another version
                    </button>
                  </PageActionItem>
                  {r?.kind === 'UPSERT' ? (
                    <>
                      {copyable && (
                        <>
                          <PageActionItem value="edit">
                            <Link
                              href={`/events/author?${new URLSearchParams({ mode: 'edit', source: versionId, policy: setRef.slice(-36) })}`}
                            >
                              Edit version
                            </Link>
                          </PageActionItem>
                          <PageActionItem value="clone">
                            <Link
                              href={`/events/author?${new URLSearchParams({ mode: 'clone', source: versionId, policy: setRef.slice(-36) })}`}
                            >
                              Clone version
                            </Link>
                          </PageActionItem>
                        </>
                      )}
                      {r.events.length > 0 && (
                        <PageActionItem value="withdraw">
                          <Link
                            href={`/events/author?${new URLSearchParams({ mode: 'withdraw', source: versionId, policy: setRef.slice(-36) })}`}
                          >
                            Withdraw contribution
                          </Link>
                        </PageActionItem>
                      )}
                    </>
                  ) : null}
                </PageActionsMenu>
              )}
            </>
          )}
        </div>
      </div>
      {r && showVersions && (
        <PolicyVersionSelector
          id="event-version-picker"
          policySetId={setRef}
          currentVersionId={versionRef}
          versionHref={(id) => `/events/${setId}/versions/${id.slice(-36)}`}
          onClose={() => {
            setShowVersions(false);
            actionsRef.current?.focus();
          }}
        />
      )}
      {query.isError ? (
        <div className="state">
          <h2>Version unavailable</h2>
          <p>{query.error.message}</p>
          <button className="secondary" onClick={() => query.refetch()}>
            Try again
          </button>
        </div>
      ) : !r ? (
        <>
          {tab === 'overview' ? (
            <>
              <DetailsSkeleton
                title=""
                labels={['Contract', 'Chain', 'Runtime role', 'Contribution']}
                status="Loading event policy version…"
              />
              <DataTable busy>
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Blocks (inclusive)</th>
                  </tr>
                </thead>
                <TableSkeleton columns={2} />
              </DataTable>
            </>
          ) : tab === 'simulation' ? (
            <DetailsSkeleton
              labels={['Saved event rule', 'Prospective block', 'Sample event', 'Reader']}
              status="Loading simulation inputs…"
            />
          ) : (
            <DetailsSkeleton
              labels={['Runtime role', 'Authorization', 'Wallet proof']}
              status="Loading client reference…"
            />
          )}
        </>
      ) : (
        <>
          <DetailTabs
            label="Event policy version"
            items={[
              {
                href: detailPath,
                label: 'Overview',
                selected: tab === 'overview',
              },
              {
                href: `${detailPath}?tab=simulation`,
                label: 'Simulation',
                selected: tab === 'simulation',
              },
              {
                href: `${detailPath}?tab=client`,
                label: 'Client reference',
                selected: tab === 'client',
              },
            ]}
          />
          {tab === 'client' ? (
            <EventClientReference
              kind={r.kind}
              address={r.metadata.contractAddress}
              topics={r.events.map((event) => event.descriptor?.topic0)}
              roleName={r.roleName}
              roleId={r.roleId}
              setId={setId}
              versionId={versionId}
            />
          ) : tab === 'simulation' ? (
            <EventSimulation
              versionId={versionId}
              kind={r.kind}
              historyStatus={r.historicalEvents.status}
              events={r.kind === 'WITHDRAW' ? r.historicalEvents.events : r.events}
            />
          ) : (
            <>
              {(r.metadata.bindingStatus !== 'CURRENT' || r.metadata.abiStatus !== 'AVAILABLE') && (
                <p
                  className="my-[18px] border-l-[3px] border-[var(--ui-emphasis-border)] bg-[var(--ui-subtle)] px-4 py-[14px] leading-[1.6] text-[var(--ui-muted)]"
                  role="status"
                >
                  Saved ABI: {r.metadata.abiStatus.toLowerCase()} · matching current binding:{' '}
                  {r.metadata.bindingStatus.toLowerCase()}.
                </p>
              )}
              <dl className="m-0 max-w-[1000px]">
                <DetailRow
                  label="Contract"
                  help="Contract details are available when the current binding matches the saved revision."
                >
                  {r.metadata.contractName ?? 'Unavailable'}{' '}
                  {/^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
                    r.runtimeBindingId,
                  ) && (
                    <Link href={`/contracts/${r.runtimeBindingId.slice(-36)}`}>
                      View current binding
                    </Link>
                  )}{' '}
                  {r.metadata.contractAddress && (
                    <CopyValue value={r.metadata.contractAddress} label="contract address" />
                  )}
                </DetailRow>
                <DetailRow label="Chain" help="The chain of the matching binding.">
                  {r.metadata.chainId ?? 'Unavailable'}
                </DetailRow>
                <DetailRow label="Runtime role" help="The role named by the saved contribution.">
                  <RoleLink roleId={r.roleId} label={r.roleName} />
                </DetailRow>
                <DetailRow
                  label="Contribution"
                  help="A saved contribution does not establish current effective access."
                >
                  <StatusBadge label={r.kind === 'UPSERT' ? 'Grant' : 'Withdrawal'} />
                </DetailRow>
                {r.metadata.currentBindingRevision && (
                  <DetailRow
                    label="Current binding"
                    help="This is the current binding, not necessarily the saved revision."
                  >
                    {r.metadata.currentBindingRevision} ·{' '}
                    {r.metadata.currentBindingState ?? 'State unavailable'}
                  </DetailRow>
                )}
              </dl>
              <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
                <summary>
                  <span className="group-open:hidden">View details</span>
                  <span className="hidden group-open:inline">Hide details</span>
                </summary>
                <dl className="m-0 max-w-[1000px] mt-[18px]">
                  {[
                    ['Policy set ID', r.policySetId],
                    ['Version ID', r.policyVersionId],
                    ['Runtime binding ID', r.runtimeBindingId],
                    ['Runtime role ID', r.roleId],
                    ['ABI digest', r.abiDigest],
                  ].map(([label, value]) => (
                    <DetailRow key={label} label={label} help={`Saved ${label.toLowerCase()}.`}>
                      <CopyValue label={label} value={value} />
                    </DetailRow>
                  ))}
                  <DetailRow
                    label="Saved binding revision"
                    help="The binding revision pinned by this version."
                  >
                    {r.bindingRevision}
                  </DetailRow>
                </dl>
              </details>
              {r.kind === 'UPSERT' && !copyable && (
                <p className="mt-4 text-sm text-[var(--ui-muted)]">
                  This version cannot be copied into a new draft because its event rules or ABI
                  metadata are unavailable or unsupported.
                </p>
              )}
              <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                Saved contribution only. Approval, installation and effective access are separate
                checks.
              </p>
              {r.kind === 'WITHDRAW' && (
                <p className="my-[18px] border-l-[3px] border-[var(--ui-emphasis-border)] bg-[var(--ui-subtle)] px-4 py-[14px] leading-[1.6] text-[var(--ui-muted)]">
                  This version withdraws its own contribution. Peer contributions may still permit
                  access.{' '}
                  {r.sourcePolicyVersionId && (
                    <>
                      Source:{' '}
                      {/^urn:openpc:policy-version:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
                        r.sourcePolicyVersionId,
                      ) ? (
                        <Link
                          href={`/events/${setId}/versions/${r.sourcePolicyVersionId.slice(-36)}`}
                        >
                          View source version
                        </Link>
                      ) : (
                        <CopyValue label="source version" value={r.sourcePolicyVersionId} />
                      )}
                    </>
                  )}
                </p>
              )}
              <div className="section-title mt-[30px]">
                <h2>{r.kind === 'WITHDRAW' ? 'Historical event rules' : 'Event rules'}</h2>
              </div>
              {r.kind === 'WITHDRAW' && r.historicalEvents.status !== 'AVAILABLE' ? (
                <div className="state">
                  <h2>
                    Historical rules{' '}
                    {r.historicalEvents.status === 'UNAVAILABLE' ? 'unavailable' : 'not applicable'}
                  </h2>
                </div>
              ) : (r.kind === 'WITHDRAW' ? r.historicalEvents.events : r.events).length ? (
                <Rules events={r.kind === 'WITHDRAW' ? r.historicalEvents.events : r.events} />
              ) : (
                <div className="state">
                  <h2>No event rules returned</h2>
                </div>
              )}
            </>
          )}
        </>
      )}
    </>
  );
}
