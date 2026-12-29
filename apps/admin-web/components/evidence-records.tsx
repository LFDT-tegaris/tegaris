'use client';

import { Box, Button, Drawer, Flex, Portal, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import Link from 'next/link';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DataTable, CursorPagination } from './data-table';
import { DetailRow } from './info';
import { FloatingInput } from './floating-field';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
import { EvidenceProvenance } from './evidence-provenance';
import { EvidenceTabs } from './evidence-tabs';

const record = z.object({
  evidenceId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
  participantId: z.string(),
  evidenceClass: z.enum(['AUTHENTICATION', 'BUSINESS_TRANSITION', 'EFFECT']),
  recordDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  sequence: z.string(),
  state: z.enum(['ADMITTED', 'EXPORT_PENDING', 'EXPORTED', 'HELD', 'QUARANTINED']),
  occurredAt: z.string(),
  revision: z.string(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
const response = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  actorKey: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  recordDigest: z.string().nullable(),
  recordsUnavailable: z.boolean(),
  records: z
    .object({
      items: z.array(record).max(50),
      nextCursor: z.string().nullable(),
      total: z.string().nullable(),
      completeness: z.enum(['COMPLETE', 'UNKNOWN']),
      authorizedEmpty: z.boolean(),
      snapshotRevision: z.string(),
    })
    .nullable(),
});

export function EvidenceRecords() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  return (
    <Scoped key={actorKey(session.data).join(':')} actor={actor.success ? actor.data : undefined} />
  );
}

function Scoped({ actor }: { actor?: SimulationActor }) {
  const client = useQueryClient();
  const closeRef = useRef<HTMLButtonElement>(null);
  const [visible, setVisible] = useState(true);
  const [input, setInput] = useState('');
  const [digest, setDigest] = useState('');
  const [invalid, setInvalid] = useState(false);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [selected, setSelected] = useState<string | undefined>();
  useEffect(() => {
    const hide = () => {
      setVisible(false);
      setSelected(undefined);
      void client.cancelQueries({ queryKey: ['evidence-records'] });
      client.removeQueries({ queryKey: ['evidence-records'] });
    };
    const focus = () => setVisible(true);
    const visibility = () => {
      if (document.visibilityState !== 'visible') hide();
    };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
      void client.cancelQueries({ queryKey: ['evidence-records'] });
      client.removeQueries({ queryKey: ['evidence-records'] });
    };
  }, [client]);
  const query = useQuery({
    queryKey: [
      'evidence-records',
      actor?.sessionId,
      actor?.principalId,
      actor?.participantId,
      actor?.privacyDomainId,
      actor?.contextEpoch,
      digest,
      cursor,
    ],
    enabled: !!actor && visible,
    retry: false,
    refetchOnWindowFocus: false,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      const params = new URLSearchParams();
      if (digest) params.set('recordDigest', digest);
      if (cursor) params.set('recordsCursor', cursor);
      const res = await fetch(`/api/v1/ui/evidence-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!res.ok) throw Error('Records unavailable');
      const value = response.parse(await res.json());
      if (
        value.actor.participantId !== actor.participantId ||
        value.actor.privacyDomainId !== actor.privacyDomainId ||
        value.recordDigest !== (digest || null) ||
        value.recordsUnavailable ||
        !value.records ||
        value.records.items.some(
          (item) =>
            item.participantId !== `urn:openpc:participant:${actor.participantId}` ||
            (digest && item.recordDigest !== digest),
        )
      )
        throw Error('Owner response mismatch');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  if (!actor)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the Participant session to read evidence.</p>
      </Box>
    );
  const page = visible && !query.isError ? query.data?.records : undefined;
  const detail = page?.items.find((item) => item.evidenceId === selected);
  return (
    <Box className="w-full min-w-0">
      <h1>Evidence audit</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect recorded evidence for this Participant. A historical receipt does not grant current
        authority or establish a current operation outcome.
      </Text>
      <EvidenceTabs selected="records" />
      <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const value = input.trim();
            if (value && !/^sha256:[a-f0-9]{64}$/u.test(value)) {
              setInvalid(true);
              return;
            }
            setInvalid(false);
            setSelected(undefined);
            setCursor(null);
            setHistory([]);
            if (value === digest) void query.refetch();
            else setDigest(value);
          }}
        >
          <div className="max-w-[600px]">
            <FloatingInput
              label="Receipt digest"
              value={input}
              aria-invalid={invalid}
              onChange={(event) => {
                setInput(event.target.value);
                setInvalid(false);
              }}
            />
          </div>
          {invalid && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Enter a complete SHA-256 receipt digest.
            </Text>
          )}
          <Flex className="justify-end">
            <Button type="submit" className="secondary cursor-pointer">
              Find evidence
            </Button>
          </Flex>
        </form>
      </Box>
      <Box className="mt-5 w-full min-w-0">
        <Flex className="mb-4 items-center gap-4">
          <h2 className="text-base font-semibold">Recorded evidence</h2>
          <CursorPagination
            busy={query.isFetching}
            canPrevious={history.length > 0}
            canNext={!!page?.nextCursor}
            onPrevious={() => {
              const next = history[history.length - 1] ?? null;
              setHistory(history.slice(0, -1));
              setCursor(next);
              setSelected(undefined);
            }}
            onNext={() => {
              if (page?.nextCursor) {
                setHistory([...history, cursor]);
                setCursor(page.nextCursor);
                setSelected(undefined);
              }
            }}
          />
        </Flex>
        <DataTable busy={query.isFetching}>
          <thead>
            <tr>
              <th>Sequence</th>
              <th>Class</th>
              <th>State</th>
              <th>Recorded</th>
              <th>
                <span className="sr-only">Details</span>
              </th>
            </tr>
          </thead>
          {query.isFetching ? (
            <TableSkeleton columns={5} />
          ) : (
            <tbody>
              {page?.items.map((item) => (
                <tr key={item.evidenceId}>
                  <td>{item.sequence}</td>
                  <td className="max-w-[220px] truncate" title={item.evidenceClass}>
                    {item.evidenceClass}
                  </td>
                  <td>
                    <StatusBadge label={item.state} />
                  </td>
                  <td className="whitespace-nowrap">{item.occurredAt}</td>
                  <td>
                    <Button
                      type="button"
                      className="secondary cursor-pointer"
                      onClick={() => setSelected(item.evidenceId)}
                    >
                      View details
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          )}
        </DataTable>
        {!visible && (
          <Text className="mt-4 text-sm text-[var(--ui-muted)]">
            Evidence is hidden while this window is inactive.
          </Text>
        )}
        {query.isError && (
          <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
            Evidence records are unavailable in the current workspace.
          </Text>
        )}
        {page && !page.items.length && (
          <Text className="mt-4 text-sm text-[var(--ui-muted)]">
            {page.authorizedEmpty
              ? 'No evidence records were returned.'
              : 'No records were returned on this page.'}
          </Text>
        )}
        {page?.completeness === 'UNKNOWN' && (
          <Text className="mt-4 text-sm text-[var(--ui-muted)]">
            The owner has not established whether the result is complete.
          </Text>
        )}
      </Box>
      <Drawer.Root
        initialFocusEl={() => closeRef.current}
        open={!!detail}
        onOpenChange={({ open }) => {
          if (!open) setSelected(undefined);
        }}
      >
        <Portal>
          <Drawer.Backdrop className="fixed inset-0 bg-black/30" />
          <Drawer.Positioner className="fixed inset-0 flex justify-end">
            <Drawer.Content className="h-full w-full max-w-[560px] bg-[var(--ui-surface)] p-6 shadow-xl">
              <Drawer.Header>
                <Drawer.Title className="text-lg font-semibold">Evidence record</Drawer.Title>
              </Drawer.Header>
              <Drawer.Body className="mt-4 overflow-auto">
                {detail && (
                  <>
                    <dl>
                      <DetailRow label="Sequence" help="The recorded sequence number.">
                        {detail.sequence}
                      </DetailRow>
                      <DetailRow label="Class" help="The owner’s evidence classification.">
                        {detail.evidenceClass}
                      </DetailRow>
                      <DetailRow label="Recorded" help="When the evidence event occurred.">
                        {detail.occurredAt}
                      </DetailRow>
                      <DetailRow label="State" help="The recorded evidence state.">
                        <StatusBadge label={detail.state} />
                      </DetailRow>
                      <DetailRow
                        label="Evidence reference"
                        help="The recorded evidence identifier."
                      >
                        <CopyValue label="evidence reference" value={detail.evidenceId} />
                      </DetailRow>
                      <DetailRow
                        label="Receipt digest"
                        help="The digest of the historical receipt."
                      >
                        <CopyValue label="receipt digest" value={detail.recordDigest} />
                      </DetailRow>
                    </dl>
                    <EvidenceProvenance
                      key={detail.evidenceId}
                      actor={actor}
                      actorKey={query.data!.actorKey}
                      evidenceId={detail.evidenceId}
                      recordDigest={detail.recordDigest}
                    />
                    {detail.evidenceClass === 'AUTHENTICATION' && (
                      <Flex className="mt-5 justify-end">
                        <Button asChild className="secondary cursor-pointer">
                          <Link
                            href={`/evidence/manage?${new URLSearchParams({ kind: 'protected-proof-retention', evidenceId: detail.evidenceId })}`}
                          >
                            Retain protected proof
                          </Link>
                        </Button>
                      </Flex>
                    )}
                  </>
                )}
              </Drawer.Body>
              <Drawer.CloseTrigger asChild>
                <Button ref={closeRef} type="button" className="secondary mt-4 cursor-pointer">
                  Close
                </Button>
              </Drawer.CloseTrigger>
            </Drawer.Content>
          </Drawer.Positioner>
        </Portal>
      </Drawer.Root>
    </Box>
  );
}
