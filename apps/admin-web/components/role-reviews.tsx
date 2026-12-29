'use client';
import { BackLink } from './back-link';
import { DetailTabs } from './detail-tabs';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { BoundedReferences } from './bounded-references';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
import { RoleApprovalDecision } from './role-approval-decision';
const ref = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const approval = z.object({
  approvalRequestId: ref,
  candidateDigest: digest,
  state: z.string(),
  makerSubjectRef: ref,
  checkerSubjectRef: ref.nullable(),
  updatedAt: z.string().datetime(),
});
const summary = approval.extend({
  summary: z.object({
    family: z.literal('role'),
    candidateDigest: digest,
    mutation: z.enum(['CREATE', 'ARCHIVE']),
    label: z.string(),
  }),
});
const role = z.object({
  id: z.uuid(),
  participantId: z.uuid(),
  roleId: z.string(),
  displayName: z.string(),
  state: z.string(),
  actionIntentIds: z.array(z.string()),
  permissionOperationIds: z.array(z.string()).optional(),
  roleClass: z.string().optional(),
  runtimeCapabilityIds: z.array(z.string()).optional(),
});
const detail = approval.extend({
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  stepUp: z.object({
    actionIntentId: z.string(),
    actionIntentDigest: digest,
    resourceId: z.string(),
    resourceDigest: digest,
  }),
  proposal: z.object({
    candidateDigest: digest,
    resourceId: z.uuid(),
    mutation: z.enum(['CREATE', 'ARCHIVE']),
    expectedRevision: z.string(),
    state: z.string(),
    expiresAt: z.string().datetime(),
    proposedRole: role,
    consumption: z.object({ operationId: z.uuid(), effect: role }).nullable(),
  }),
});
export function RoleReviews({ id }: { id?: string }) {
  const session = useSession();
  return <Scoped key={`${actorKey(session.data).join(':')}:${id ?? 'list'}`} id={id} />;
}
function Scoped({ id }: { id?: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: ['role-reviews', ...actorKey(session.data), id, cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(
        id
          ? { detailApprovalId: id }
          : { read: 'approvals', limit: '25', ...(cursor ? { cursor } : {}) },
      );
      const response = await fetch(`/api/v1/ui/role-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Role reviews unavailable');
      const json = await response.json();
      const value = id
        ? z.object({ actor: simulationActor, approval: detail }).parse(json)
        : z
            .object({
              actor: simulationActor,
              approvals: z.array(summary).max(25),
              nextCursor: z.string().nullable(),
              completeness: z.enum(['COMPLETE', 'UNKNOWN']),
            })
            .parse(json);
      if (!sameSimulationActor(value.actor, actor.data)) throw Error('Actor changed');
      if ('approval' in value) {
        const a = value.approval;
        const p = a.proposal;
        const r = p.proposedRole;
        if (
          a.approvalRequestId !== `urn:openpc:resource:${id}` ||
          a.candidateDigest !== p.candidateDigest ||
          r.participantId !== actor.data.participantId ||
          r.id !== p.resourceId ||
          r.roleId !== `urn:openpc:role:${r.id}` ||
          (p.state === 'CONSUMED') !== Boolean(p.consumption) ||
          (p.consumption &&
            (p.consumption.effect.id !== r.id ||
              p.consumption.effect.participantId !== actor.data.participantId ||
              p.consumption.effect.roleId !== r.roleId))
        )
          throw Error('Proposal scope changed');
      } else if (value.approvals.some((a) => a.candidateDigest !== a.summary.candidateDigest))
        throw Error('Approval summary changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Session unavailable');
      const checked = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(checked, actor.data)) throw Error('Context changed');
      return value;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading role reviews.</p>
      </Box>
    );
  const page = query.isError ? undefined : query.data;
  const selected = page && 'approval' in page ? page.approval : undefined;
  const list = page && 'approvals' in page ? page : undefined;
  return (
    <Box className="w-full min-w-0">
      {id ? <BackLink href="/roles/reviews">Role reviews</BackLink> : null}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>
            {selected
              ? selected.proposal.proposedRole.displayName
              : id
                ? 'Role review'
                : 'Role reviews'}
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id
              ? 'Exact role proposal and approval'
              : 'Role changes visible to this Participant workspace.'}
          </Text>
        </div>
      </Flex>
      {!id ? (
        <DetailTabs
          label="Role views"
          items={[
            { href: '/roles', label: 'Roles', selected: false },
            { href: '/roles/reviews', label: 'Approvals', selected: true },
          ]}
        />
      ) : null}
      {query.isError ? (
        <Box className="state">
          <h2>Role reviews unavailable</h2>
          <p>The owner could not provide these records in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['Change', 'Approval', 'Proposal', 'Expires']}
            status="Loading role review…"
          />
        ) : (
          selected && (
            <>
              <h2 className="mb-3 text-base font-semibold">Review status</h2>
              <dl className="m-0 max-w-[1000px]">
                <DetailRow label="Change" help="The proposed role mutation.">
                  {selected.proposal.mutation === 'CREATE' ? 'Create role' : 'Archive role'}
                </DetailRow>
                <DetailRow label="Approval" help="The approval owner's recorded state.">
                  <StatusBadge label={selected.state} />
                </DetailRow>
                <DetailRow label="Proposal" help="The role proposal owner's recorded state.">
                  <StatusBadge label={selected.proposal.state} />
                </DetailRow>
                <DetailRow
                  label="Expires"
                  help="The proposal expiry; the device clock is not an authority decision."
                >
                  {new Date(selected.proposal.expiresAt).toLocaleString()}
                  {Date.parse(selected.proposal.expiresAt) < Date.now() && (
                    <span className="ml-2 text-xs text-[var(--ui-warning)]">
                      Past on device clock
                    </span>
                  )}
                </DetailRow>
                <DetailRow label="Maker" help="The principal that prepared this proposal.">
                  <CopyValue value={selected.makerSubjectRef} label="maker reference" />
                </DetailRow>
                <DetailRow label="Checker" help="The recorded independent reviewer, when selected.">
                  {selected.checkerSubjectRef ? (
                    <CopyValue value={selected.checkerSubjectRef} label="checker reference" />
                  ) : (
                    'Not specified'
                  )}
                </DetailRow>
                {selected.proposal.consumption && (
                  <DetailRow
                    label="Owner record"
                    help="The role recorded by the consumed proposal; this is a separate owner read."
                  >
                    <Link
                      className="font-semibold text-[var(--blue)]"
                      href={`/roles/${selected.proposal.resourceId}`}
                    >
                      View role record
                    </Link>
                  </DetailRow>
                )}
              </dl>
              <h2 className="mt-7 mb-3 text-base font-semibold">Proposed bounds</h2>
              <dl className="m-0 max-w-[1000px]">
                <DetailRow
                  label="Runtime capabilities"
                  help="Runtime capabilities in the proposed role, not effective caller access."
                >
                  {selected.proposal.proposedRole.runtimeCapabilityIds === undefined ? (
                    'Not reported'
                  ) : selected.proposal.proposedRole.runtimeCapabilityIds.length ? (
                    <BoundedReferences
                      values={selected.proposal.proposedRole.runtimeCapabilityIds}
                      label="runtime capabilities"
                    />
                  ) : (
                    'None recorded'
                  )}
                </DetailRow>
                <DetailRow
                  label="Administrative actions"
                  help="Administrative actions in the proposed role."
                >
                  {selected.proposal.proposedRole.actionIntentIds.length ? (
                    <BoundedReferences
                      values={selected.proposal.proposedRole.actionIntentIds}
                      label="administrative actions"
                    />
                  ) : (
                    'None recorded'
                  )}
                </DetailRow>
                <DetailRow
                  label="Permission operations"
                  help="Permission operations in the proposed role."
                >
                  {selected.proposal.proposedRole.permissionOperationIds === undefined ? (
                    'Not reported'
                  ) : selected.proposal.proposedRole.permissionOperationIds.length ? (
                    <BoundedReferences
                      values={selected.proposal.proposedRole.permissionOperationIds}
                      label="permission operations"
                    />
                  ) : (
                    'None recorded'
                  )}
                </DetailRow>
              </dl>
              {actor.success ? (
                <RoleApprovalDecision
                  actor={actor.data}
                  selected={selected}
                  refresh={() => query.refetch()}
                />
              ) : null}
              <Text className="mt-5 text-sm text-[var(--ui-muted)]">
                Approval, committed role state and effective runtime access are separate. The maker
                completes any remaining commit in Workbench.
              </Text>
              <details className="mt-6 text-sm text-[var(--ui-muted)]">
                <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
                  View technical details
                </summary>
                <dl className="mt-4 max-w-[1000px]">
                  <DetailRow label="Approval ID" help="The exact approval request reference.">
                    <CopyValue value={selected.approvalRequestId} label="approval ID" />
                  </DetailRow>
                  <DetailRow label="Candidate digest" help="Digest of the exact proposed role.">
                    <CopyValue value={selected.candidateDigest} label="candidate digest" />
                  </DetailRow>
                  <DetailRow label="Role ID" help="The role reference in the proposal.">
                    <CopyValue value={selected.proposal.proposedRole.roleId} label="role ID" />
                  </DetailRow>
                  <DetailRow
                    label="Expected revision"
                    help="The revision expected by this proposal."
                  >
                    {selected.proposal.expectedRevision}
                  </DetailRow>
                  {selected.proposal.consumption && (
                    <DetailRow
                      label="Operation ID"
                      help="The operation recorded when this proposal was consumed."
                    >
                      <CopyValue
                        value={selected.proposal.consumption.operationId}
                        label="operation ID"
                      />
                    </DetailRow>
                  )}
                </dl>
              </details>
            </>
          )
        )
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-[12px] text-[var(--ui-muted)]">Visible role approvals</Text>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(list?.nextCursor)}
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
          {list?.approvals.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No role reviews on this page</h2>
              <p>The owner returned no visible role approvals on this page.</p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Role</th>
                  <th>Change</th>
                  <th>Approval</th>
                  <th>Updated</th>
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
                          className="block truncate font-semibold text-[var(--blue)]"
                          title={a.summary.label}
                          href={`/roles/reviews/${a.approvalRequestId.slice(-36)}`}
                        >
                          {a.summary.label}
                        </Link>
                      </td>
                      <td>{a.summary.mutation === 'CREATE' ? 'Create role' : 'Archive role'}</td>
                      <td>
                        <StatusBadge label={a.state} />
                      </td>
                      <td>{new Date(a.updatedAt).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
          {list?.completeness === 'UNKNOWN' && (
            <Text className="mt-4 text-sm text-[var(--ui-muted)]">
              The owner could not confirm that all approval summaries on this page are visible.
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
