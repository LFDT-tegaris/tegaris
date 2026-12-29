'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, Inbox } from 'lucide-react';
import Link from 'next/link';
import { Fragment, useState } from 'react';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailTabs } from './detail-tabs';
const credential = z.object({
  credentialId: z.uuid(),
  state: z.string(),
  credentialEpoch: z.string(),
  revision: z.string(),
  issuer: z.string().nullable(),
  active: z.boolean(),
  replacedCredentialId: z.uuid().nullable(),
});
const snapshot = z.object({
  actor: simulationActor,
  inventory: z.object({
    principalId: z.uuid(),
    participantId: z.uuid(),
    items: z.array(credential).max(50),
    nextCursor: z.uuid().nullable(),
  }),
});
export function AuthenticatorList() {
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
    queryKey: ['authenticator-inventory', ...actorKey(session.data), cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams({
        read: 'inventory',
        ...(cursor ? { credentialCursor: cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/credential-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Authenticator inventory unavailable');
      const value = snapshot.parse(await response.json());
      if (
        !sameSimulationActor(value.actor, actor.data) ||
        value.inventory.principalId !== actor.data.principalId ||
        value.inventory.participantId !== actor.data.participantId
      )
        throw Error('Inventory scope changed');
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
      return value.inventory;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading authenticators.</p>
      </Box>
    );
  const inventory = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>My authenticators</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Authenticator records for the current signed-in principal.
          </Text>
        </div>
        <Link className="primary" href="/authenticators/replace">
          Manage replacement
        </Link>
      </Flex>
      <Text className="mb-5 text-sm text-[var(--ui-muted)]">
        This inventory is scoped to your account. Select an active authenticator to replace it.
      </Text>
      <DetailTabs
        label="Authenticator views"
        items={[
          { href: '/authenticators', label: 'Authenticators', selected: true },
          { href: '/authenticators/reviews', label: 'Approvals', selected: false },
        ]}
      />
      <Flex className="mb-3 items-center">
        <Text className="text-[12px] text-[var(--ui-muted)]">Identity owner inventory</Text>
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(inventory?.nextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setExpanded(null);
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setExpanded(null);
            setHistory([...history, cursor]);
            setCursor(inventory?.nextCursor ?? null);
          }}
        />
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Authenticators unavailable</h2>
          <p>The owner could not provide your inventory in this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : query.isLoading ? (
        <DataTable busy>
          <thead>
            <tr>
              <th>Authenticator</th>
              <th>Availability</th>
              <th>Recorded state</th>
              <th>Issuer</th>
            </tr>
          </thead>
          <TableSkeleton columns={4} />
        </DataTable>
      ) : inventory?.items.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>No authenticators on this page</h2>
          <p>The owner returned no records for this page.</p>
        </Box>
      ) : (
        <DataTable>
          <thead>
            <tr>
              <th>Authenticator</th>
              <th>Availability</th>
              <th>Recorded state</th>
              <th>Issuer</th>
            </tr>
          </thead>
          <tbody>
            {inventory?.items.map((item) => (
              <Fragment key={item.credentialId}>
                <tr>
                  <td>
                    <button
                      type="button"
                      aria-expanded={expanded === item.credentialId}
                      onClick={() =>
                        setExpanded(expanded === item.credentialId ? null : item.credentialId)
                      }
                      className="inline-flex cursor-pointer items-center gap-2 border-0 bg-transparent p-0 text-left font-semibold text-[var(--ui-link)]"
                    >
                      <ChevronDown
                        size={16}
                        aria-hidden="true"
                        className={
                          expanded === item.credentialId ? 'shrink-0' : 'shrink-0 -rotate-90'
                        }
                      />
                      Authenticator …{item.credentialId.slice(-6)}
                    </button>
                  </td>
                  <td>
                    <StatusBadge label={item.active ? 'ACTIVE' : 'INACTIVE'} />
                  </td>
                  <td>
                    <StatusBadge label={item.state} />
                  </td>
                  <td className="max-w-[220px] truncate" title={item.issuer ?? undefined}>
                    {item.issuer ?? 'Not recorded'}
                  </td>
                </tr>
                {expanded === item.credentialId && (
                  <tr>
                    <td colSpan={4} className="bg-[var(--ui-subtle)] px-[30px] py-[18px]">
                      <dl className="m-0 max-w-[1000px]">
                        <DetailRow
                          label="Authenticator ID"
                          help="The exact authenticator record identifier."
                        >
                          <CopyValue value={item.credentialId} label="authenticator ID" />
                        </DetailRow>
                        <DetailRow
                          label="Credential epoch"
                          help="The credential epoch recorded by Identity."
                        >
                          {item.credentialEpoch}
                        </DetailRow>
                        <DetailRow label="Revision" help="The owner-recorded revision.">
                          {item.revision}
                        </DetailRow>
                        {item.replacedCredentialId && (
                          <DetailRow
                            label="Replaced authenticator"
                            help="The authenticator replaced by this record."
                          >
                            <CopyValue
                              value={item.replacedCredentialId}
                              label="replaced authenticator ID"
                            />
                          </DetailRow>
                        )}
                      </dl>
                      {item.active && (
                        <Link
                          className="secondary mt-4 inline-flex"
                          href={`/authenticators/replace?${new URLSearchParams({ credential: item.credentialId })}`}
                        >
                          Replace authenticator
                        </Link>
                      )}
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </DataTable>
      )}
    </Box>
  );
}
