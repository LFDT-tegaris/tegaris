'use client';

import { Box, Button, Drawer, Flex, Portal, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { EvidenceTabs } from './evidence-tabs';
import { DataTable, CursorPagination } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';

type Kind = 'exports' | 'holds' | 'retention';
const resource = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/);
const base = z.object({ participantId: z.string(), state: z.string() });
const exportRecord = base.extend({
  evidenceExportId: resource,
  requestDigest: z.string(),
  checkpoint: z.string(),
  outputDigest: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
const holdRecord = base.extend({
  holdId: resource,
  holdKind: z.enum(['LEGAL', 'REGULATORY', 'INCIDENT']),
  selector: z.object({ type: z.string() }),
  coverage: z.enum(['PENDING', 'VERIFIED', 'UNAVAILABLE']),
  effectiveAt: z.string(),
});
const retentionRecord = base.extend({
  retentionPolicyId: resource,
  dataClass: z.string(),
  policyVersion: z.string(),
  retentionPeriodMs: z.string(),
  localGraceMs: z.string(),
  sinkQuorum: z.number(),
  deletionMode: z.string(),
  makerCheckerRequired: z.boolean(),
  activeFrom: z.string(),
});
const collection = <T extends z.ZodType>(item: T) =>
  z.object({
    items: z.array(item).max(50),
    nextCursor: z.string().nullable(),
    completeness: z.enum(['COMPLETE', 'UNKNOWN']),
    authorizedEmpty: z.boolean(),
  });
const answer = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  exports: collection(exportRecord).nullable(),
  exportsUnavailable: z.boolean(),
  holds: collection(holdRecord).nullable(),
  holdsUnavailable: z.boolean(),
  retentionPolicies: collection(retentionRecord).nullable(),
  retentionPoliciesUnavailable: z.boolean(),
});
type Entry =
  z.infer<typeof exportRecord> | z.infer<typeof holdRecord> | z.infer<typeof retentionRecord>;
const idOf = (item: Entry) =>
  'evidenceExportId' in item
    ? item.evidenceExportId
    : 'holdId' in item
      ? item.holdId
      : item.retentionPolicyId;
const summary = (item: Entry) =>
  'holdKind' in item
    ? `${item.holdKind} · ${item.selector.type}`
    : 'dataClass' in item
      ? item.dataClass
      : 'Evidence export';
const timestamp = (item: Entry) =>
  'holdId' in item ? item.effectiveAt : 'dataClass' in item ? item.activeFrom : item.createdAt;
const titles = {
  exports: 'Evidence exports',
  holds: 'Evidence holds',
  retention: 'Retention policies',
};
const notes = {
  exports: 'A recorded export does not establish current archive availability.',
  holds: 'An active hold blocks matching deletion even while its coverage is pending.',
  retention: 'A recorded policy alone does not establish that deletion is eligible or safe.',
};

export function EvidenceControls({ kind }: { kind: Kind }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${kind}`}
      actor={actor.success ? actor.data : undefined}
      kind={kind}
    />
  );
}
function Scoped({ actor, kind }: { actor?: SimulationActor; kind: Kind }) {
  const client = useQueryClient();
  const closeRef = useRef<HTMLButtonElement>(null);
  const [visible, setVisible] = useState(true),
    [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]),
    [selected, setSelected] = useState<string>();
  useEffect(() => {
    const hide = () => {
      setVisible(false);
      setSelected(undefined);
      void client.cancelQueries({ queryKey: ['evidence-controls'] });
      client.removeQueries({ queryKey: ['evidence-controls'] });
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
      void client.cancelQueries({ queryKey: ['evidence-controls'] });
      client.removeQueries({ queryKey: ['evidence-controls'] });
    };
  }, [client]);
  const query = useQuery({
    queryKey: [
      'evidence-controls',
      actor?.sessionId,
      actor?.principalId,
      actor?.participantId,
      actor?.privacyDomainId,
      actor?.contextEpoch,
      kind,
      cursor,
    ],
    enabled: !!actor && visible,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      const params = new URLSearchParams();
      if (cursor)
        params.set(
          kind === 'exports'
            ? 'exportsCursor'
            : kind === 'holds'
              ? 'holdsCursor'
              : 'retentionCursor',
          cursor,
        );
      const res = await fetch(`/api/v1/ui/evidence-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!res.ok) throw Error('Records unavailable');
      const value = answer.parse(await res.json());
      if (
        value.actor.participantId !== actor.participantId ||
        value.actor.privacyDomainId !== actor.privacyDomainId
      )
        throw Error('Context changed');
      const page =
        kind === 'exports'
          ? value.exports
          : kind === 'holds'
            ? value.holds
            : value.retentionPolicies;
      const unavailable =
        kind === 'exports'
          ? value.exportsUnavailable
          : kind === 'holds'
            ? value.holdsUnavailable
            : value.retentionPoliciesUnavailable;
      if (
        unavailable ||
        !page ||
        page.items.some(
          (item) => item.participantId !== `urn:openpc:participant:${actor.participantId}`,
        )
      )
        throw Error('Records unavailable');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  if (!actor)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the Participant session to read evidence.</p>
      </Box>
    );
  const page = visible && !query.isError ? query.data : undefined;
  const detail = page?.items.find((item) => idOf(item) === selected);
  return (
    <Box className="w-full min-w-0">
      <Flex className="items-center justify-between gap-4">
        <h1>Evidence audit</h1>
        <Button asChild className="primary cursor-pointer">
          <Link
            href={
              kind === 'exports'
                ? '/evidence/exports/create'
                : `/evidence/manage?kind=${kind === 'holds' ? 'evidence-hold' : 'retention-policy'}`
            }
          >
            {kind === 'exports' ? 'Request export' : 'Prepare request'}
          </Link>
        </Button>
      </Flex>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect recorded evidence, exports and protection policies for this Participant.
      </Text>
      <EvidenceTabs selected={kind} />
      <Box className="w-full min-w-0">
        <Flex className="mb-4 items-center gap-4">
          <h2 className="text-base font-semibold">{titles[kind]}</h2>
          <CursorPagination
            busy={query.isFetching}
            canPrevious={history.length > 0}
            canNext={!!page?.nextCursor}
            onPrevious={() => {
              setCursor(history[history.length - 1] ?? null);
              setHistory(history.slice(0, -1));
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
        <Text className="mb-4 text-sm text-[var(--ui-muted)]">{notes[kind]}</Text>
        <DataTable busy={query.isFetching}>
          <thead>
            <tr>
              <th>Type</th>
              <th>State</th>
              <th>Recorded</th>
              <th>
                <span className="sr-only">Details</span>
              </th>
            </tr>
          </thead>
          {query.isFetching ? (
            <TableSkeleton columns={4} />
          ) : (
            <tbody>
              {page?.items.map((item) => (
                <tr key={idOf(item)}>
                  <td className="max-w-[300px] truncate" title={summary(item)}>
                    {summary(item)}
                  </td>
                  <td>
                    <StatusBadge label={item.state} />
                  </td>
                  <td className="whitespace-nowrap">{timestamp(item)}</td>
                  <td>
                    {kind === 'exports' ? (
                      <Button asChild className="secondary cursor-pointer">
                        <Link href={`/evidence/exports/${idOf(item).slice(-36)}`}>
                          View details
                        </Link>
                      </Button>
                    ) : (
                      <Button
                        type="button"
                        className="secondary cursor-pointer"
                        onClick={() => setSelected(idOf(item))}
                      >
                        View details
                      </Button>
                    )}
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
            These records are unavailable in the current workspace.
          </Text>
        )}
        {page && !page.items.length && (
          <Text className="mt-4 text-sm text-[var(--ui-muted)]">
            {page.authorizedEmpty
              ? 'No records were returned.'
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
                <Drawer.Title className="text-lg font-semibold">
                  {titles[kind]} details
                </Drawer.Title>
              </Drawer.Header>
              <Drawer.Body className="mt-4 overflow-auto">
                {detail && (
                  <dl>
                    <DetailRow label="Reference" help="The recorded owner resource.">
                      <CopyValue label="reference" value={idOf(detail)} />
                    </DetailRow>
                    <DetailRow label="State" help="The recorded owner state.">
                      <StatusBadge label={detail.state} />
                    </DetailRow>
                    {'holdId' in detail && (
                      <>
                        <DetailRow label="Hold type" help="The purpose for the hold.">
                          {detail.holdKind}
                        </DetailRow>
                        <DetailRow
                          label="Selector"
                          help="The kind of evidence covered by the rule."
                        >
                          {detail.selector.type}
                        </DetailRow>
                        <DetailRow
                          label="Coverage"
                          help="An active hold blocks matching deletion even while coverage is pending."
                        >
                          {detail.coverage}
                        </DetailRow>
                      </>
                    )}
                    {'dataClass' in detail && (
                      <>
                        <DetailRow label="Data class" help="The class covered by this policy.">
                          {detail.dataClass}
                        </DetailRow>
                        <DetailRow label="Version" help="The recorded policy version.">
                          {detail.policyVersion}
                        </DetailRow>
                        <DetailRow label="Retention" help="Duration in milliseconds.">
                          {detail.retentionPeriodMs} ms
                        </DetailRow>
                        <DetailRow
                          label="Local grace"
                          help="Additional local grace in milliseconds."
                        >
                          {detail.localGraceMs} ms
                        </DetailRow>
                        <DetailRow label="Sink quorum" help="Required archive acknowledgements.">
                          {detail.sinkQuorum}
                        </DetailRow>
                        <DetailRow
                          label="Deletion mode"
                          help="The policy’s configured deletion mode."
                        >
                          {detail.deletionMode}
                        </DetailRow>
                        <DetailRow
                          label="Independent approval"
                          help="Whether this policy requires maker-checker approval."
                        >
                          {detail.makerCheckerRequired ? 'Required' : 'Not required'}
                        </DetailRow>
                      </>
                    )}
                    {'evidenceExportId' in detail && (
                      <>
                        <DetailRow label="Checkpoint" help="The recorded export checkpoint.">
                          {detail.checkpoint}
                        </DetailRow>
                        <DetailRow
                          label="Request digest"
                          help="The original export request digest."
                        >
                          <CopyValue label="request digest" value={detail.requestDigest} />
                        </DetailRow>
                        <DetailRow
                          label="Output digest"
                          help="The recorded artifact digest, if present."
                        >
                          {detail.outputDigest ? (
                            <CopyValue label="output digest" value={detail.outputDigest} />
                          ) : (
                            'Not recorded'
                          )}
                        </DetailRow>
                      </>
                    )}
                  </dl>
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
