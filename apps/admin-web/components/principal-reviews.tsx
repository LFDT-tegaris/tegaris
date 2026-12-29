'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { DetailTabs } from './detail-tabs';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { ParticipantApprovalDecision } from './participant-approval-decision';
const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  state: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  stepUp: z.object({
    actionIntentId: z.string(),
    actionIntentDigest: z.string(),
    resourceId: z.string(),
    resourceDigest: z.string(),
  }),
  proposal: z.object({
    candidateDigest: z.string(),
    resourceId: z.uuid(),
    mutation: z.enum(['PROVISION', 'ACTIVATE', 'SUSPEND', 'REMOVE']),
    expectedRevision: z.string(),
    state: z.string(),
    expiresAt: z.string().datetime(),
    proposedPrincipal: z.object({
      principalId: z.uuid(),
      participantId: z.uuid(),
      displayLabel: z.string(),
      kind: z.string(),
      state: z.string(),
    }),
  }),
});
const approvalSummary = z.object({
  approvalRequestId: z.string(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  state: z.string(),
  summary: z.object({
    candidateDigest: z.string(),
    mutation: z.enum(['PROVISION', 'ACTIVATE', 'SUSPEND', 'REMOVE']),
    state: z.string(),
    label: z.string(),
  }),
});
const labels = {
  PROVISION: 'Provision principal',
  ACTIVATE: 'Activate principal',
  SUSPEND: 'Suspend principal',
  REMOVE: 'Remove principal',
} as const;
export function PrincipalTabs({ selected }: { selected: 'principals' | 'reviews' }) {
  return (
    <DetailTabs
      label="Principal views"
      items={[
        { href: '/principals', label: 'Principals', selected: selected === 'principals' },
        { href: '/principals/reviews', label: 'Approvals', selected: selected === 'reviews' },
      ]}
    />
  );
}
export function PrincipalReviews({ id }: { id?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Approval', 'Candidate']} status="Loading workspace…" />;
  if (!actor.success) return <Box className="state">Workspace context is unavailable.</Box>;
  return (
    <Scoped key={`${actorKey(session.data).join(':')}:${id ?? ''}`} actor={actor.data} id={id} />
  );
}
function Scoped({ actor, id }: { actor: SimulationActor; id?: string }) {
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: [
      'principal-reviews',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
      cursor,
    ],
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams(
        id
          ? { detailApprovalId: id }
          : { read: 'summary', limit: '10', ...(cursor ? { cursor } : {}) },
      );
      const response = await fetch(`/api/v1/ui/principal-workbench?${p}`, {
        cache: 'no-store',
        signal,
      });
      const raw = response.ok ? await response.json() : undefined;
      if (id) {
        const v = z.object({ actor: simulationActor, approval }).parse(raw),
          a = v.approval;
        if (
          !sameSimulationActor(actor, v.actor) ||
          a.approvalRequestId !== `urn:openpc:resource:${id}` ||
          a.candidateDigest !== a.proposal.candidateDigest ||
          a.proposal.resourceId !== a.proposal.proposedPrincipal.principalId ||
          a.proposal.proposedPrincipal.participantId !== actor.participantId
        )
          throw Error('Approval changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        return { kind: 'detail' as const, value: a };
      }
      const v = z
        .object({
          actor: simulationActor,
          approvals: z.array(approvalSummary),
          nextCursor: z.string().nullable(),
          completeness: z.enum(['COMPLETE', 'UNKNOWN']),
        })
        .parse(raw);
      if (
        !sameSimulationActor(actor, v.actor) ||
        v.approvals.some((a) => a.candidateDigest !== a.summary.candidateDigest)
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
      {id && <BackLink href="/principals/reviews">Principal approvals</BackLink>}
      <h1>{id ? 'Principal approval' : 'Principal approvals'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Identity changes and their independent approval status.
      </Text>
      {!id && <PrincipalTabs selected="reviews" />}
      {query.isError ? (
        <Box className="state">
          <h2>Principal approvals unavailable</h2>
          <p>The owner could not provide this information in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['Approval', 'Candidate', 'Principal']}
            status="Loading approval…"
          />
        ) : (
          item && (
            <>
              <dl className="mt-6 max-w-[1000px]">
                <DetailRow label="Change" help="The principal lifecycle change.">
                  {labels[item.proposal.mutation]}
                </DetailRow>
                <DetailRow label="Principal" help="The proposed principal record.">
                  {item.proposal.proposedPrincipal.displayLabel}
                </DetailRow>
                <DetailRow label="Principal type" help="The proposed principal kind.">
                  {item.proposal.proposedPrincipal.kind}
                </DetailRow>
                <DetailRow label="Approval" help="The independent approval state.">
                  <StatusBadge label={item.state} />
                </DetailRow>
                <DetailRow label="Candidate" help="The proposal owner’s separate state.">
                  <StatusBadge label={item.proposal.state} />
                </DetailRow>
                <DetailRow label="Maker" help="The principal that proposed this change.">
                  <CopyValue value={item.makerSubjectRef} label="maker" />
                </DetailRow>
                <DetailRow label="Checker" help="The independent checker assigned to this request.">
                  {item.checkerSubjectRef ? (
                    <CopyValue value={item.checkerSubjectRef} label="checker" />
                  ) : (
                    'Eligible independent checker'
                  )}
                </DetailRow>
                <DetailRow label="Expires" help="The candidate expiry.">
                  {new Date(item.proposal.expiresAt).toLocaleString()}
                </DetailRow>
                <DetailRow label="Candidate digest" help="The immutable candidate identifier.">
                  <CopyValue value={item.candidateDigest} label="candidate digest" />
                </DetailRow>
              </dl>
              <ParticipantApprovalDecision
                family="principal"
                actor={actor}
                selected={item}
                refresh={async () => {
                  const refreshed = await query.refetch();
                  return {
                    data:
                      refreshed.data?.kind === 'detail'
                        ? { approval: refreshed.data.value }
                        : undefined,
                    isError: refreshed.isError,
                  };
                }}
              />
            </>
          )
        )
      ) : (
        <>
          <Flex className="toolbar">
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
                <th>Principal</th>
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
                        className="block truncate text-[var(--ui-link)]"
                        title={a.summary.label}
                        href={`/principals/reviews/${a.approvalRequestId.slice(-36)}`}
                      >
                        {a.summary.label}
                      </Link>
                    </td>
                    <td>{labels[a.summary.mutation]}</td>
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
          {list?.completeness === 'UNKNOWN' && (
            <Text className="mt-4 text-sm text-[var(--ui-warning)]">
              The owner could not confirm that this result is complete.
            </Text>
          )}
          {list?.approvals.length === 0 && (
            <Box className="state">
              <Inbox size={26} aria-hidden="true" />
              <h2>No approvals found</h2>
              <p>No principal requests were returned.</p>
            </Box>
          )}
        </>
      )}
      <Box className="mt-6 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        Prepare and commit principal changes from the principal workspace.
      </Box>
    </Box>
  );
}
