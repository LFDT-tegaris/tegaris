'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { directoryState } from '../lib/workbench-shared/lib/directory-workflow';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { DetailTabs } from './detail-tabs';
import { ToolbarChakraFilter } from './chakra-select';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DirectoryDecision } from './directory-decision';
const changeLabels: Record<string, string> = {
  'ID-OP-DIRECTORY-CONNECTOR-CREATE': 'Create connector',
  'ID-OP-DIRECTORY-CONNECTOR-CONFIGURE': 'Configure connector',
  'ID-OP-DIRECTORY-CONNECTOR-SUSPEND': 'Suspend connector',
  'ID-OP-DIRECTORY-CONNECTOR-RESUME': 'Resume connector',
  'ID-OP-DIRECTORY-CONNECTOR-RETIRE': 'Retire connector',
  'ID-OP-DIRECTORY-PROVISION': 'Provision directory members',
  'ID-OP-DIRECTORY-RECONCILE': 'Reconcile directory members',
  'ID-OP-DIRECTORY-MASS-PROVISION': 'Provision directory members · mass change',
  'ID-OP-DIRECTORY-MASS-RECONCILE': 'Reconcile directory members · mass change',
  'ID-OP-GROUP-DIRECTORY-MAP': 'Map directory group',
  'ID-OP-GROUP-DIRECTORY-REFRESH': 'Refresh directory group',
  'ID-OP-GROUP-DIRECTORY-MASS-MAP': 'Map directory group · mass change',
  'ID-OP-GROUP-DIRECTORY-MASS-REFRESH': 'Refresh directory group · mass change',
};
const changeLabel = (operation: string) => changeLabels[operation] ?? 'Directory change';
const directorySummaryPage = z.object({
  actor: simulationActor,
  profiles: z.array(z.unknown()).length(0),
  approvals: z.array(
    z.object({
      approvalRequestId: z.string(),
      candidateDigest: z.string(),
      makerSubjectRef: z.string(),
      checkerSubjectRef: z.string().nullable(),
      state: z.string(),
      summary: z.object({
        candidateDigest: z.string(),
        catalogOperationId: z.string(),
        state: z.string(),
      }),
    }),
  ),
  nextCursor: z.string().nullable(),
});
export function DirectoryTabs({ selected }: { selected: 'profiles' | 'reviews' | 'inspect' }) {
  return (
    <DetailTabs
      label="Directory views"
      items={[
        { href: '/directory', label: 'Profiles', selected: selected === 'profiles' },
        { href: '/directory/reviews', label: 'Approvals', selected: selected === 'reviews' },
        { href: '/directory/inspect', label: 'Find records', selected: selected === 'inspect' },
      ]}
    />
  );
}
export function DirectoryReviews({ id }: { id?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Approval', 'Candidate']} status="Loading workspace…" />;
  if (!actor.success) return <Box className="state">Workspace context is unavailable.</Box>;
  return (
    <Scoped key={`${actorKey(session.data).join(':')}:${id ?? ''}`} actor={actor.data} id={id} />
  );
}
async function digest(value: unknown) {
  const result = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(result))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')}`;
}
function Scoped({ actor, id }: { actor: SimulationActor; id?: string }) {
  const [lane, setLane] = useState('checker'),
    [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'directory-reviews',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
      lane,
      cursor,
    ],
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams(
        id
          ? { detailApprovalId: id }
          : { read: 'approval-summaries', lane, limit: '10', ...(cursor ? { cursor } : {}) },
      );
      const response = await fetch(`/api/v1/ui/directory-workbench?${p}`, {
        cache: 'no-store',
        signal,
      });
      if (id) {
        const v = z
          .object({ actor: simulationActor, approval: directoryState.shape.approvals.element })
          .parse(response.ok ? await response.json() : undefined);
        const a = v.approval;
        if (
          !sameSimulationActor(actor, v.actor) ||
          a.approvalRequestId !== `urn:openpc:resource:${id}` ||
          a.candidateDigest !== a.proposal.candidateDigest ||
          a.candidateDigest !== (await digest(a.proposal.candidate))
        )
          throw Error('Approval changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return { kind: 'detail' as const, value: a };
      }
      const v = directorySummaryPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(actor, v.actor) ||
        v.profiles.length ||
        v.approvals.some(
          (a) =>
            a.candidateDigest !== a.summary.candidateDigest ||
            (lane === 'maker' ? a.makerSubjectRef : a.checkerSubjectRef) !==
              `urn:openpc:resource:${actor.principalId}`,
        )
      )
        throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return { kind: 'list' as const, value: v };
    },
  });
  const data = query.isError ? undefined : query.data,
    list = data?.kind === 'list' ? data.value : undefined,
    item = data?.kind === 'detail' ? data.value : undefined;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/directory/reviews">Directory approvals</BackLink>}
      <h1>{id ? 'Directory approval' : 'Directory approvals'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Directory changes in the selected approval lane.
      </Text>
      {!id && <DirectoryTabs selected="reviews" />}
      {query.isError ? (
        <Box className="state">
          <h2>Directory approvals unavailable</h2>
          <p>The owner could not provide this information in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton labels={['Approval', 'Candidate', 'Maker']} status="Loading approval…" />
        ) : (
          item && (
            <>
              <dl className="mt-6 max-w-[1000px]">
                <DetailRow label="Approval" help="The independent approval state.">
                  <StatusBadge label={item.state} />
                </DetailRow>
                <DetailRow label="Candidate" help="The proposal owner’s separate state.">
                  <StatusBadge label={item.proposal.state} />
                </DetailRow>
                <DetailRow label="Change" help="The owner operation for this proposal.">
                  {changeLabel(item.proposal.catalogOperationId)}
                </DetailRow>
                <DetailRow label="Maker" help="The principal that proposed this change.">
                  <CopyValue value={item.makerSubjectRef} label="maker" />
                </DetailRow>
                <DetailRow label="Checker" help="The independent checker assigned to the proposal.">
                  {item.checkerSubjectRef ? (
                    <CopyValue value={item.checkerSubjectRef} label="checker" />
                  ) : (
                    'Eligible independent checker'
                  )}
                </DetailRow>
                <DetailRow label="Expires" help="The proposal expiry.">
                  {new Date(item.proposal.expiresAt).toLocaleString()}
                </DetailRow>
                <DetailRow label="Candidate digest" help="The immutable proposal digest.">
                  <CopyValue value={item.candidateDigest} label="candidate digest" />
                </DetailRow>
              </dl>
              {'observation' in item.proposal.candidate && (
                <Text className="mt-5 text-sm leading-6 text-[var(--ui-muted)]">
                  If synchronization removes members, the owner cannot complete it while affected
                  group-linked assignments are active or suspended. Approval does not establish that
                  the change was committed.
                </Text>
              )}
              <details className="mt-5 text-sm">
                <summary className="cursor-pointer text-[var(--ui-link)]">
                  View exact proposed change
                </summary>
                <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                  {JSON.stringify(item.proposal.candidate, null, 2)}
                </pre>
              </details>
              <DirectoryDecision
                actor={actor}
                item={item}
                onUpdated={() => {
                  void query.refetch();
                }}
              />
            </>
          )
        )
      ) : (
        <>
          <Flex className="toolbar flex-wrap">
            <ToolbarChakraFilter
              label="Approval lane"
              value={lane}
              defaultValue="checker"
              options={[
                { value: 'checker', label: 'Checker lane' },
                { value: 'maker', label: 'Maker lane' },
              ]}
              onChange={(value) => {
                setLane(value);
                setCursor(null);
                setHistory([]);
              }}
            />
            <Text className="text-sm text-[var(--ui-muted)]">
              {lane === 'checker' ? 'Checker lane' : 'Maker lane'}
            </Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={!!list?.nextCursor}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(list?.nextCursor ?? null);
              }}
            />
          </Flex>
          <DataTable className="min-w-[650px] table-fixed" busy={query.isLoading}>
            <thead>
              <tr>
                <th>Request</th>
                <th>Change</th>
                <th>Approval</th>
                <th>Candidate</th>
              </tr>
            </thead>
            {query.isLoading ? (
              <TableSkeleton columns={4} />
            ) : (
              <tbody>
                {list?.approvals.map((a) => (
                  <tr key={a.approvalRequestId}>
                    <td>
                      <Link
                        className="text-[var(--ui-link)]"
                        href={`/directory/reviews/${a.approvalRequestId.slice(-36)}`}
                      >
                        Request · {a.approvalRequestId.slice(-8)}
                      </Link>
                    </td>
                    <td className="truncate" title={a.summary.catalogOperationId}>
                      {changeLabel(a.summary.catalogOperationId)}
                    </td>
                    <td>
                      <StatusBadge label={a.state} />
                    </td>
                    <td>
                      <StatusBadge label={a.summary.state} />
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {list?.approvals.length === 0 && (
            <Box className="state">
              <Inbox size={26} aria-hidden="true" />
              <h2>No approvals found</h2>
              <p>No directory requests were returned for this lane.</p>
            </Box>
          )}
        </>
      )}
    </Box>
  );
}
