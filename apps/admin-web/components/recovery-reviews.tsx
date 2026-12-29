'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { z } from 'zod';
import { recoveryMutation } from '../lib/workbench-shared/lib/recovery-workflow';
import { recoveryApprovalPage, recoveryHash } from '../lib/recovery-approval';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { DetailTabs } from './detail-tabs';
import { ToolbarChakraFilter } from './chakra-select';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { CopyValue } from './copy-value';
import { FloatingInput } from './floating-field';
import { RecoveryDecision } from './recovery-decision';
const labels: Record<z.infer<typeof recoveryMutation>, string> = {
  QUALIFY: 'Qualify recovery executor',
  REVOKE: 'Revoke recovery executor',
  BEGIN: 'Open recovery case',
  CUSTODY: 'Record custodian consent',
  COMPLETE: 'Execute recovery',
  POST_REVIEW: 'Complete post-recovery review',
};
export function RecoveryTabs({ selected }: { selected: 'records' | 'reviews' }) {
  return (
    <DetailTabs
      label="Recovery views"
      items={[
        { href: '/account-recovery', label: 'Find records', selected: selected === 'records' },
        { href: '/account-recovery/reviews', label: 'Approvals', selected: selected === 'reviews' },
      ]}
    />
  );
}
export function RecoveryReviews({
  id,
  initialLane = 'checker',
}: {
  id?: string;
  initialLane?: 'maker' | 'checker';
}) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Recovery approvals']} status="Loading workspace…" />
    );
  if (
    session.isError ||
    !actor.success ||
    !session.data?.authenticated ||
    session.data.contextMode !== 'PARTICIPANT'
  )
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to inspect recovery approvals.</p>
      </Box>
    );
  if (id && !z.uuid().safeParse(id).success)
    return (
      <Box className="state">
        <h2>Approval unavailable</h2>
        <p>Enter a valid recovery approval ID.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${id ?? ''}`}
      actor={actor.data}
      id={id}
      initialLane={initialLane}
    />
  );
}
function Scoped({
  actor,
  id,
  initialLane,
}: {
  actor: SimulationActor;
  id?: string;
  initialLane: 'maker' | 'checker';
}) {
  const router = useRouter();
  const [approvalInput, setApprovalInput] = useState('');
  const [approvalError, setApprovalError] = useState('');
  const [lane, setLane] = useState<'maker' | 'checker'>(initialLane),
    [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: ['recovery-reviews', ...Object.values(actor), id, lane, cursor],
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
          lane,
          ...(id ? { approvalRequestId: id } : cursor ? { cursor } : {}),
        }),
        response = await fetch(`/api/v1/ui/recovery-workbench?${params}`, {
          cache: 'no-store',
          signal,
        });
      const data = recoveryApprovalPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(data.actor, actor) ||
        data.approvals.some(
          (a) =>
            (lane === 'maker' ? a.makerSubjectRef : a.checkerSubjectRef) !==
            `urn:openpc:resource:${actor.principalId}`,
        )
      )
        throw Error('Approval scope changed');
      for (const a of data.approvals) {
        if (
          (id && a.approvalRequestId !== `urn:openpc:resource:${id}`) ||
          (await recoveryHash(a.proposal.candidate)) !== a.candidateDigest
        )
          throw Error('Approval changed');
      }
      if (id && (data.approvals.length !== 1 || data.approvalListAccess !== 'NOT_REQUESTED'))
        throw Error('Approval unavailable');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return data;
    },
  });
  const data = query.isError ? undefined : query.data,
    item = id ? data?.approvals[0] : undefined;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/account-recovery/reviews">Recovery approvals</BackLink>}
      <h1>{id ? 'Recovery approval' : 'Recovery approvals'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect recovery candidates and their separate approval states in this Participant
        workspace.
      </Text>
      {!id && <RecoveryTabs selected="reviews" />}
      {query.isError ? (
        <Box className="state mt-5">
          <h2>Recovery approvals unavailable</h2>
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
                <DetailRow label="Candidate" help="The owner candidate state.">
                  <StatusBadge label={item.proposal.state} />
                </DetailRow>
                <DetailRow label="Action" help="The reviewed recovery operation.">
                  {labels[item.proposal.mutation]}
                </DetailRow>
                <DetailRow label="Maker" help="The principal that proposed the recovery action.">
                  <CopyValue value={item.makerSubjectRef} label="maker" />
                </DetailRow>
                <DetailRow label="Checker" help="The independent checker.">
                  {item.checkerSubjectRef ? (
                    <CopyValue value={item.checkerSubjectRef} label="checker" />
                  ) : (
                    'Not assigned'
                  )}
                </DetailRow>
                <DetailRow label="Expires" help="The proposal expiry.">
                  {new Date(item.proposal.expiresAt).toLocaleString()}
                </DetailRow>
                <DetailRow label="Candidate digest" help="The immutable candidate digest.">
                  <CopyValue value={item.candidateDigest} label="candidate digest" />
                </DetailRow>
                {item.proposal.approval?.reason && (
                  <DetailRow label="Reason" help="The recorded reason.">
                    {item.proposal.approval.reason}
                  </DetailRow>
                )}
              </dl>
              <details className="mt-5 text-sm">
                <summary className="cursor-pointer text-[var(--ui-link)]">
                  View exact proposed change
                </summary>
                <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                  {JSON.stringify(item.proposal.candidate, null, 2)}
                </pre>
              </details>
              <RecoveryDecision
                actor={actor}
                item={item}
                onUpdated={() => {
                  void query.refetch();
                }}
              />
              <Text className="mt-5 text-sm text-[var(--ui-muted)]">
                Approval does not execute the recovery transition. The maker must separately verify
                and execute it.
              </Text>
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
                if (value === 'checker' || value === 'maker') {
                  setLane(value);
                  setCursor(null);
                  setHistory([]);
                }
              }}
            />
            <Text className="text-sm text-[var(--ui-muted)]">
              {lane === 'checker' ? 'Checker lane' : 'Maker lane'}
            </Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={!!data?.nextCursor}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(data?.nextCursor ?? null);
              }}
            />
          </Flex>
          {data?.approvalListAccess === 'DENIED' ? (
            <Box className="state">
              <h2>Approval list unavailable</h2>
              <p>
                This recovery identity cannot list approvals. Open an exact request when its ID is
                known.
              </p>
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  const value = approvalInput.trim().replace(/^urn:openpc:resource:/u, '');
                  if (!z.uuid().safeParse(value).success) {
                    setApprovalError('Enter an exact approval UUID or resource reference.');
                    return;
                  }
                  setApprovalError('');
                  router.push(`/account-recovery/reviews/${value}?lane=${lane}`);
                }}
              >
                <FloatingInput
                  label="Approval ID"
                  required
                  value={approvalInput}
                  onChange={(event) => setApprovalInput(event.target.value)}
                />
                {approvalError && (
                  <Text role="alert" className="text-sm text-[var(--ui-error)]">
                    {approvalError}
                  </Text>
                )}
                <Flex className="mt-4 justify-end">
                  <Button type="submit" className="primary cursor-pointer">
                    Find approval
                  </Button>
                </Flex>
              </form>
            </Box>
          ) : (
            <>
              <DataTable className="min-w-[650px] table-fixed" busy={query.isLoading}>
                <thead>
                  <tr>
                    <th>Request</th>
                    <th>Action</th>
                    <th>Approval</th>
                    <th>Candidate</th>
                  </tr>
                </thead>
                {query.isLoading ? (
                  <TableSkeleton columns={4} />
                ) : (
                  <tbody>
                    {data?.approvals.map((a) => (
                      <tr key={a.approvalRequestId}>
                        <td>
                          <Link
                            className="text-[var(--ui-link)]"
                            href={`/account-recovery/reviews/${a.approvalRequestId.slice(-36)}?lane=${lane}`}
                          >
                            Request · {a.approvalRequestId.slice(-8)}
                          </Link>
                        </td>
                        <td className="truncate" title={labels[a.proposal.mutation]}>
                          {labels[a.proposal.mutation]}
                        </td>
                        <td>
                          <StatusBadge label={a.state} />
                        </td>
                        <td>
                          <StatusBadge label={a.proposal.state} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                )}
              </DataTable>
              {data?.approvals.length === 0 && (
                <Box className="state">
                  <Inbox size={26} aria-hidden="true" />
                  <h2>No approvals found</h2>
                  <p>No recovery requests were returned for this lane.</p>
                </Box>
              )}
              {data?.completeness === 'UNKNOWN' && (
                <Text className="mt-4 text-sm text-[var(--ui-muted)]">
                  The owner has not established whether this result is complete.
                </Text>
              )}
            </>
          )}
        </>
      )}
    </Box>
  );
}
