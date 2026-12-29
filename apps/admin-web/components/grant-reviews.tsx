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
import { RoleLink } from './role-link';
import { TableSkeleton } from './table-skeleton';
import { GrantApprovalDecision } from './grant-approval-decision';
const uuid = z.uuid();
const ref = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/);
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const entry = z.object({
  approvalRequestId: ref,
  state: z.string(),
  mutation: z.enum(['CREATE', 'REVOKE', 'NARROW_SCOPE']),
  kind: z.enum(['assignment', 'delegation']),
  createdAt: z.string().datetime(),
});
const grant = z.object({
  id: uuid,
  participantId: uuid,
  privacyDomainIds: z.array(uuid).length(1),
  state: z.string(),
  principalId: uuid.optional(),
  granteeId: uuid.optional(),
  grantorId: uuid.optional(),
  parentId: uuid.optional(),
  roleId: z.string().optional(),
  authorityEnvelopeId: uuid.optional(),
  validFrom: z.string().datetime(),
  validUntil: z.string().datetime().nullable(),
  actionIntentIds: z.array(z.string()),
  capabilityIds: z.array(z.string()),
  resourceIds: z.array(z.string()),
  riskClasses: z.array(z.string()),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
  onwardDelegationDepth: z.number().int(),
});
const proposal = z.object({
  candidateDigest: digest,
  resourceId: uuid,
  kind: z.enum(['assignment', 'delegation']),
  mutation: z.enum(['CREATE', 'REVOKE', 'NARROW_SCOPE']),
  state: z.string(),
  expiresAt: z.string().datetime(),
  expectedRevision: z.string(),
  proposedGrant: grant,
});
const approval = z.object({
  approvalRequestId: ref,
  candidateDigest: digest,
  state: z.string(),
  makerSubjectRef: ref,
  checkerSubjectRef: ref.nullable(),
  revision: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  stepUp: z.object({
    actionIntentId: z.string(),
    actionIntentDigest: digest,
    resourceId: z.string(),
    resourceDigest: digest,
  }),
  proposal,
});
export function GrantReviews({ id }: { id?: string }) {
  const s = useSession();
  return <Scoped key={`${actorKey(s.data).join(':')}:${id ?? 'list'}`} id={id} />;
}
function Scoped({ id }: { id?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]);
  const query = useQuery({
    queryKey: ['grant-reviews', ...actorKey(session.data), id, cursor],
    enabled: actor.success && session.data?.contextMode === 'PARTICIPANT',
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams(
        id
          ? { detailApprovalId: id }
          : { read: 'approvals', limit: '15', ...(cursor ? { cursor } : {}) },
      );
      const response = await fetch(`/api/v1/ui/grant-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Owner unavailable');
      const json = await response.json();
      const value = id
        ? z.object({ actor: simulationActor, approval }).parse(json)
        : z
            .object({
              actor: simulationActor,
              approvals: z.array(entry).max(15),
              nextCursor: z.string().nullable(),
              completeness: z.enum(['COMPLETE', 'UNKNOWN']),
            })
            .parse(json);
      if (!sameSimulationActor(value.actor, actor.data)) throw Error('Actor changed');
      if ('approval' in value) {
        const a = value.approval,
          p = a.proposal,
          g = p.proposedGrant;
        if (
          a.approvalRequestId !== `urn:openpc:resource:${id}` ||
          a.candidateDigest !== p.candidateDigest ||
          p.resourceId !== g.id ||
          g.participantId !== actor.data.participantId ||
          g.privacyDomainIds[0] !== actor.data.privacyDomainId ||
          (p.kind === 'delegation' &&
            p.mutation === 'CREATE' &&
            a.makerSubjectRef !== `urn:openpc:resource:${g.grantorId}`) ||
          (p.kind === 'assignment'
            ? !g.principalId || !!g.granteeId
            : !g.granteeId || !g.grantorId || !g.parentId || !!g.principalId)
        )
          throw Error('Grant scope changed');
      }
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
  });
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Access reviews']} status="Loading workspace…" />;
  if (!actor.success || session.isError || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session to read grant reviews.</p>
      </Box>
    );
  const page = query.isError ? undefined : query.data,
    selected = page && 'approval' in page ? page.approval : undefined,
    list = page && 'approvals' in page ? page : undefined,
    g = selected?.proposal.proposedGrant;
  return (
    <Box className="w-full min-w-0">
      {id ? <BackLink href="/assignments/reviews">Access reviews</BackLink> : null}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{id ? 'Access review' : 'Access reviews'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id
              ? 'Exact assignment or delegation proposal'
              : 'Assignment and delegation approvals visible to this Participant.'}
          </Text>
        </div>
      </Flex>
      {!id ? (
        <DetailTabs
          label="Assignment views"
          items={[
            { href: '/assignments', label: 'Assignments', selected: false },
            {
              href: '/assignments/reviews',
              label: 'Approvals',
              selected: true,
            },
          ]}
        />
      ) : null}
      {query.isError ? (
        <Box className="state">
          <h2>Access reviews unavailable</h2>
          <p>The owner could not provide these records in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['Change', 'Approval', 'Proposal', 'Validity']}
            status="Loading access review…"
          />
        ) : selected && g ? (
          <>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Change" help="The proposed access change.">
                {selected.proposal.mutation === 'NARROW_SCOPE'
                  ? 'Edit scope'
                  : selected.proposal.mutation === 'CREATE'
                    ? 'Create'
                    : 'Revoke'}{' '}
                {selected.proposal.kind}
              </DetailRow>
              <DetailRow label="Approval" help="The approval owner's recorded state.">
                <StatusBadge label={selected.state} />
              </DetailRow>
              <DetailRow label="Proposal" help="The grant proposal owner's recorded state.">
                <StatusBadge label={selected.proposal.state} />
              </DetailRow>
              <DetailRow
                label="Grant state"
                help="The state in the proposal, not proof of current effective access."
              >
                <StatusBadge label={g.state} />
              </DetailRow>
              {selected.proposal.state === 'CONSUMED' && (
                <DetailRow
                  label={
                    selected.proposal.kind === 'assignment'
                      ? 'Assignment record'
                      : 'Delegation record'
                  }
                  help="Read the grant separately from its proposal."
                >
                  <Link
                    className="font-semibold text-[var(--blue)]"
                    href={`/${selected.proposal.kind === 'assignment' ? 'assignments' : 'delegations'}/${g.id}`}
                  >
                    View {selected.proposal.kind}
                  </Link>
                </DetailRow>
              )}
              {selected.proposal.kind === 'delegation' && g.parentId && g.grantorId && (
                <>
                  <DetailRow
                    label="Parent grant"
                    help="The exact parent grant for this delegation."
                  >
                    <CopyValue value={g.parentId} label="parent grant ID" />
                  </DetailRow>
                  <DetailRow label="Grantor" help="The principal delegating its own authority.">
                    <CopyValue value={g.grantorId} label="grantor ID" />
                  </DetailRow>
                </>
              )}
              <DetailRow label="Valid from" help="The proposed start of the access period.">
                {new Date(g.validFrom).toLocaleString()}
              </DetailRow>
              <DetailRow label="Valid until" help="The proposed end of the access period.">
                {g.validUntil ? new Date(g.validUntil).toLocaleString() : 'No end reported'}
              </DetailRow>
              <DetailRow label="Proposal expires" help="The owner's expiry for this proposal.">
                {new Date(selected.proposal.expiresAt).toLocaleString()}
              </DetailRow>
              <DetailRow label="Maker" help="The principal that prepared the proposal.">
                <CopyValue value={selected.makerSubjectRef} label="maker reference" />
              </DetailRow>
              <DetailRow label="Checker" help="The recorded independent reviewer, when selected.">
                {selected.checkerSubjectRef ? (
                  <CopyValue value={selected.checkerSubjectRef} label="checker reference" />
                ) : (
                  'Not specified'
                )}
              </DetailRow>
            </dl>
            <div
              className="my-6 max-w-[1000px] border-t border-[var(--ui-border)]"
              aria-hidden="true"
            />
            <dl className="m-0 max-w-[1000px]">
              <DetailRow
                label={g.principalId ? 'Principal' : 'Grantee'}
                help="The recipient of this proposed grant."
              >
                <span className="inline-flex items-center gap-2">
                  <Link
                    className="font-semibold text-[var(--blue)]"
                    href={`/principals/${g.principalId ?? g.granteeId}`}
                  >
                    View principal
                  </Link>
                  <CopyValue
                    value={g.principalId ?? g.granteeId!}
                    label="recipient ID"
                    showValue={false}
                  />
                </span>
              </DetailRow>
              {g.roleId && (
                <DetailRow label="Role" help="The role reference included in the assignment.">
                  <RoleLink roleId={g.roleId} label={`Role …${g.roleId.slice(-8)}`} />
                </DetailRow>
              )}
              <DetailRow
                label="Runtime capabilities"
                help="The proposed runtime capabilities, not effective access."
              >
                {g.capabilityIds.length ? (
                  <BoundedReferences values={g.capabilityIds} label="runtime capabilities" />
                ) : (
                  'None recorded'
                )}
              </DetailRow>
              <DetailRow label="Administrative actions" help="The proposed administrative actions.">
                {g.actionIntentIds.length ? (
                  <BoundedReferences values={g.actionIntentIds} label="administrative actions" />
                ) : (
                  'None recorded'
                )}
              </DetailRow>
              <DetailRow label="Resources" help="The proposed resource scope.">
                <BoundedReferences values={g.resourceIds} label="resources" />
              </DetailRow>
              <DetailRow label="Risk classes" help="The proposed risk bounds.">
                <BoundedReferences values={g.riskClasses} label="risk classes" />
              </DetailRow>
              <DetailRow
                label="Independent review"
                help="Whether the proposed scope requires maker/checker review."
              >
                {g.makerCheckerRequired ? 'Required' : 'Not required by this scope'}
              </DetailRow>
              <DetailRow label="Step-up" help="Whether the proposed scope requires step-up.">
                {g.stepUpRequired ? 'Required' : 'Not required by this scope'}
              </DetailRow>
              <DetailRow
                label="Delegation depth"
                help="Maximum onward delegation depth in the proposed scope."
              >
                {g.onwardDelegationDepth}
              </DetailRow>
            </dl>
            {actor.success ? (
              <GrantApprovalDecision
                actor={actor.data}
                selected={selected}
                refresh={() => query.refetch()}
              />
            ) : null}
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              Approval, committed grant state and effective runtime access are separate. The maker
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
                <DetailRow label="Candidate digest" help="Digest of the exact proposal.">
                  <CopyValue value={selected.candidateDigest} label="candidate digest" />
                </DetailRow>
                <DetailRow label="Grant ID" help="The proposed grant resource ID.">
                  <CopyValue value={g.id} label="grant ID" />
                </DetailRow>
                <DetailRow label="Expected revision" help="The revision expected by the proposal.">
                  {selected.proposal.expectedRevision}
                </DetailRow>
              </dl>
            </details>
          </>
        ) : null
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-[12px] text-[var(--ui-muted)]">Visible access approvals</Text>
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
              <h2>No access reviews on this page</h2>
              <p>The owner returned no visible access approvals on this page.</p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Review</th>
                  <th>Change</th>
                  <th>Approval</th>
                  <th>Created</th>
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
                          href={`/assignments/reviews/${a.approvalRequestId.slice(-36)}`}
                        >
                          {a.kind === 'assignment' ? 'Assignment' : 'Delegation'} review{' '}
                          <span className="font-normal text-[var(--ui-muted)]">
                            · {a.approvalRequestId.slice(-8)}
                          </span>
                        </Link>
                      </td>
                      <td>
                        {a.mutation === 'NARROW_SCOPE'
                          ? 'Edit scope'
                          : a.mutation === 'CREATE'
                            ? 'Create'
                            : 'Revoke'}
                      </td>
                      <td>
                        <StatusBadge label={a.state} />
                      </td>
                      <td>{new Date(a.createdAt).toLocaleString()}</td>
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
