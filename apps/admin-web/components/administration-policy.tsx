'use client';
import { Box, Button, Collapsible, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, Inbox } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { foundationConfirmationKey } from '../lib/platform-bootstrap-custody';
import { z } from 'zod';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { actorKey, useSession } from './session';
import { SessionSkeleton, DetailsSkeleton } from './details-skeleton';
import { DetailTabs } from './detail-tabs';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { FoundationPolicyConfirmation } from './foundation-policy-confirmation';
import { FoundationDecision, FoundationProposal } from './foundation-policy-actions';
import { administrationCapabilityLabel } from '../lib/workbench-shared/lib/administration-capability-label';

function Permissions({
  mutations,
  reads,
  approvals,
}: {
  mutations: { operation: string; action: string }[];
  reads: string[];
  approvals?: string[];
}) {
  return (
    <>
      <h2 className="mt-8 mb-3 text-base font-semibold">Governed changes</h2>
      <DataTable>
        <thead>
          <tr>
            <th>Permission</th>
            <th>Registered action</th>
          </tr>
        </thead>
        <tbody>
          {mutations.map((item) => (
            <tr key={item.operation + item.action}>
              <td className="max-w-[420px] truncate" title={item.operation}>
                {administrationCapabilityLabel(item.operation)}
              </td>
              <td className="max-w-[420px] truncate" title={item.action}>
                {item.action}
              </td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      <Collapsible.Root className="mt-4">
        <Collapsible.Trigger asChild>
          <Button variant="ghost" size="sm" className="cursor-pointer text-[var(--ui-link)]">
            View read and approval actions <ChevronDown size={15} aria-hidden="true" />
          </Button>
        </Collapsible.Trigger>
        <Collapsible.Content>
          <h3 className="mt-4 text-sm font-semibold">Session and read actions</h3>
          <ul className="mt-2 space-y-1 text-sm">
            {reads.map((action) => (
              <li key={action}>
                <CopyValue label="read action" value={action} />
              </li>
            ))}
          </ul>
          {approvals && (
            <>
              <h3 className="mt-4 text-sm font-semibold">Approval actions</h3>
              <ul className="mt-2 space-y-1 text-sm">
                {approvals.map((action) => (
                  <li key={action}>
                    <CopyValue label="approval action" value={action} />
                  </li>
                ))}
              </ul>
            </>
          )}
        </Collapsible.Content>
      </Collapsible.Root>
    </>
  );
}

const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const policy = z.object({
  state: z.enum(['PENDING', 'ACTIVE']),
  policyId: z.uuidv7(),
  revision: z.number().int().positive(),
  intentDigest: digest,
  confirmations: z.number().int().min(0).max(2),
  confirmed: z.boolean(),
  updateActionDigest: digest,
  validFrom: z.iso.datetime(),
  validUntil: z.iso.datetime(),
  readActions: z.array(z.string()).max(256),
  approvalActions: z.array(z.string()).max(256),
  mutations: z.array(z.object({ operation: z.string(), action: z.string() })).max(256),
});
const approval = z.object({
  approvalRequestId: z.string(),
  candidateDigest: digest,
  state: z.string(),
  makerSubjectRef: z.string(),
  checkerSubjectRef: z.string().nullable(),
  revision: z.string(),
  createdAt: z.string(),
});
const approvalPage = z.object({
  items: z.array(approval).max(25),
  nextCursor: z.string().nullable(),
});
const review = z.object({
  approval,
  candidate: z.object({
    candidateDigest: digest,
    expectedRevision: z.string(),
    state: z.string(),
    resourceRef: z.string(),
    businessIdempotencyKey: z.string().nullish(),
    candidate: z.object({
      readActions: z.array(z.string()),
      mutations: z.array(z.tuple([z.string(), z.string()])),
    }),
  }),
  actorId: z.uuid(),
  approvalStepUp: z.object({
    actionIntentId: z.string(),
    actionIntentDigest: digest,
    resourceId: z.uuid(),
    resourceDigest: digest,
  }),
});
async function read(
  command: object,
  actor: readonly (string | null | undefined)[],
  signal: AbortSignal,
) {
  const response = await fetch('/api/v1/ui/foundation-policy', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(command),
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('Administration policy owner unavailable');
  const body: unknown = await response.json();
  await verifyPlatformSession(actor, signal);
  return body;
}
export function AdministrationPolicy({ tab }: { tab: 'overview' | 'approvals' }) {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  if (session.isError)
    return (
      <Box className="state">
        <h2>Session unavailable</h2>
        <p>The current session has been preserved.</p>
        <Button onClick={() => void session.refetch()}>Try again</Button>
      </Box>
    );
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <p>Select an authorized Platform context to view the policy.</p>
        <Link href="/session">Open session settings</Link>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actorKey(session.data)} tab={tab} />;
}
function Scoped({
  actor,
  tab,
}: {
  actor: (string | null | undefined)[];
  tab: 'overview' | 'approvals';
}) {
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]),
    [selected, setSelected] = useState<string>(),
    [confirmationPending, setConfirmationPending] = useState<boolean>();
  function refreshConfirmationCustody() {
    try {
      setConfirmationPending(localStorage.getItem(foundationConfirmationKey) !== null);
    } catch {
      setConfirmationPending(true);
    }
  }
  useEffect(() => {
    refreshConfirmationCustody();
    window.addEventListener('storage', refreshConfirmationCustody);
    return () => window.removeEventListener('storage', refreshConfirmationCustody);
  }, []);
  const current = useQuery({
    queryKey: ['foundation-policy', ...actor],
    queryFn: async ({ signal }) => policy.parse(await read({ command: 'READ' }, actor, signal)),
    retry: false,
    refetchOnWindowFocus: false,
  });
  const updates = useQuery({
    queryKey: ['foundation-policy-approvals', ...actor, cursor],
    queryFn: async ({ signal }) =>
      approvalPage.parse(
        await read({ command: 'LIST_UPDATES', ...(cursor ? { cursor } : {}) }, actor, signal),
      ),
    enabled: tab === 'approvals' && !selected,
    retry: false,
    refetchOnWindowFocus: false,
  });
  const detail = useQuery({
    queryKey: ['foundation-policy-review', ...actor, selected],
    queryFn: async ({ signal }) => {
      const result = review.parse(
        await read({ command: 'REVIEW_UPDATE', approvalId: selected }, actor, signal),
      );
      if (
        result.approval.approvalRequestId.slice(-36) !== selected ||
        result.approval.candidateDigest !== result.candidate.candidateDigest ||
        result.actorId !== actor[2]
      )
        throw Error('Review does not match');
      return result;
    },
    enabled: tab === 'approvals' && Boolean(selected),
    retry: false,
    refetchOnWindowFocus: false,
  });
  return (
    <Box className="w-full min-w-0">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Administration policy</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Review the Platform policy governing administrative actions and its independent
            approvals.
          </Text>
        </div>
      </Flex>
      <DetailTabs
        label="Administration policy"
        items={[
          {
            href: '/platform/administration-policy',
            label: 'Overview',
            selected: tab === 'overview',
          },
          {
            href: '/platform/administration-policy?tab=approvals',
            label: 'Approvals',
            selected: tab === 'approvals',
          },
        ]}
        onNavigate={() => setSelected(undefined)}
      />
      {tab === 'overview' ? (
        current.isLoading ? (
          <DetailsSkeleton
            labels={['Policy', 'Status', 'Revision', 'Valid until']}
            status="Loading administration policy…"
          />
        ) : current.isError || !current.data ? (
          <Box className="state">
            <h2>Policy unavailable</h2>
            <p>The current owner record could not be verified.</p>
            <Button onClick={() => void current.refetch()}>Try again</Button>
          </Box>
        ) : (
          <>
            <h2 className="mb-3 text-base font-semibold">Current policy</h2>
            <dl className="m-0">
              <DetailRow label="Status" help="The policy state recorded by its owner.">
                <StatusBadge label={current.data.state} />
              </DetailRow>
              <DetailRow label="Revision" help="The current policy revision.">
                {current.data.revision}
              </DetailRow>
              <DetailRow label="Policy ID" help="The exact Platform policy identifier.">
                <CopyValue label="policy ID" value={current.data.policyId} />
              </DetailRow>
              <DetailRow label="Valid until" help="The policy validity bound.">
                {new Date(current.data.validUntil).toLocaleString()}
              </DetailRow>
              <DetailRow label="Policy digest" help="The digest of the current policy.">
                <CopyValue label="policy digest" value={current.data.intentDigest} />
              </DetailRow>
            </dl>
            <Permissions
              mutations={current.data.mutations}
              reads={current.data.readActions}
              approvals={current.data.approvalActions}
            />
            <FoundationPolicyConfirmation
              actor={actor}
              policy={current.data}
              custodyPending={confirmationPending}
              refresh={() => {
                refreshConfirmationCustody();
                void current.refetch();
              }}
            />
            {current.data.state === 'ACTIVE' && confirmationPending === false && (
              <FoundationProposal
                actor={actor}
                policy={current.data}
                refresh={() => void current.refetch()}
              />
            )}
          </>
        )
      ) : selected ? (
        detail.isLoading ? (
          <DetailsSkeleton
            labels={['Approval', 'Candidate', 'Revision']}
            status="Loading policy review…"
          />
        ) : detail.isError || !detail.data ? (
          <Box className="state">
            <h2>Review unavailable</h2>
            <Button onClick={() => void detail.refetch()}>Try again</Button>
          </Box>
        ) : (
          <>
            <Button
              variant="plain"
              className="mb-4 cursor-pointer"
              onClick={() => setSelected(undefined)}
            >
              Close review
            </Button>
            <h2 className="mb-3 text-base font-semibold">Policy update review</h2>
            <dl className="m-0">
              <DetailRow label="Approval" help="Independent approval state.">
                <StatusBadge label={detail.data.approval.state} />
              </DetailRow>
              <DetailRow label="Candidate" help="Immutable candidate state.">
                <StatusBadge label={detail.data.candidate.state} />
              </DetailRow>
              <DetailRow label="Based on revision" help="The revision this update targets.">
                {detail.data.candidate.expectedRevision}
              </DetailRow>
              <DetailRow label="Candidate digest" help="The exact candidate submitted for review.">
                <CopyValue label="candidate digest" value={detail.data.candidate.candidateDigest} />
              </DetailRow>
              <DetailRow label="Maker" help="The operator who requested the update.">
                <CopyValue label="maker" value={detail.data.approval.makerSubjectRef} />
              </DetailRow>
            </dl>
            <Permissions
              mutations={detail.data.candidate.candidate.mutations.map(([operation, action]) => ({
                operation,
                action,
              }))}
              reads={detail.data.candidate.candidate.readActions}
            />
            {current.data && (
              <FoundationDecision
                actor={actor}
                policy={current.data}
                review={detail.data}
                refresh={() => {
                  void current.refetch();
                  void detail.refetch();
                  void updates.refetch();
                }}
              />
            )}
          </>
        )
      ) : updates.isError ? (
        <Box className="state">
          <h2>Approvals unavailable</h2>
          <Button onClick={() => void updates.refetch()}>Try again</Button>
        </Box>
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-xs text-[var(--ui-muted)]">Visible policy approvals</Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(updates.data?.nextCursor)}
              busy={updates.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(updates.data?.nextCursor ?? null);
              }}
            />
          </Flex>
          {updates.data?.items.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No policy approvals on this page</h2>
              <p>The owner returned no visible approvals.</p>
            </Box>
          ) : (
            <DataTable busy={updates.isLoading}>
              <thead>
                <tr>
                  <th>Review</th>
                  <th>Status</th>
                  <th>Created</th>
                </tr>
              </thead>
              {updates.isLoading ? (
                <TableSkeleton columns={3} />
              ) : (
                <tbody>
                  {updates.data?.items.map((item) => (
                    <tr key={item.approvalRequestId}>
                      <td>
                        <Button
                          variant="plain"
                          className="cursor-pointer text-[var(--blue)]"
                          onClick={() => {
                            const id = item.approvalRequestId.slice(-36);
                            if (z.uuidv7().safeParse(id).success) setSelected(id);
                          }}
                        >
                          Policy update · {item.approvalRequestId.slice(-8)}
                        </Button>
                      </td>
                      <td>
                        <StatusBadge label={item.state} />
                      </td>
                      <td>{new Date(item.createdAt).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
        </>
      )}
    </Box>
  );
}
