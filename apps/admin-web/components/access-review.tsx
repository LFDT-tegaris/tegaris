'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, Inbox, ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { Fragment, useState } from 'react';
import { loadAccessReview } from '../lib/access-review';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { BoundedReferences } from './bounded-references';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
const reasons: Record<string, string> = {
  ENVELOPE_NOT_ACTIVE: 'The authority envelope is inactive.',
  GRANT_NOT_ACTIVE: 'An assignment or delegation is inactive.',
  DELEGATION_NOT_CURRENT: 'The delegation no longer fits its parent authority.',
  ROLE_NOT_ACTIVE: 'The role is inactive.',
  GROUP_MEMBERSHIP_OR_DIRECTORY_NOT_CURRENT:
    'Group membership or its directory observation is not current.',
  PRINCIPAL_NOT_ACTIVE: 'A principal in this authority path is inactive.',
  NOT_YET_VALID: 'The grant is not yet valid.',
  VALIDITY_ENDED: 'The validity period has ended.',
  EMPTY_ADMINISTRATIVE_INTERSECTION: 'The current constraints leave no administrative access.',
};
export function AccessReview({ id }: { id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Access review']} status="Loading workspace…" />;
  if (session.isError || !actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return <Box className="state">Access review context is unavailable.</Box>;
  return (
    <ScopedAccessReview
      key={`${actorKey(session.data).join(':')}:${id}`}
      actor={actor.data}
      id={id}
    />
  );
}
function ScopedAccessReview({ actor, id }: { actor: SimulationActor; id: string }) {
  const [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]),
    [expanded, setExpanded] = useState<string | null>(null);
  const query = useQuery({
    queryKey: [
      'administrative-access-review',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
      cursor,
    ],
    queryFn: ({ signal }) => loadAccessReview(actor, id, cursor, signal),
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  const page = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <BackLink href={`/principals/${id}`}>Principal details</BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            <ShieldCheck
              size={25}
              className="mr-2 inline align-[-3px] text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            Administrative access review
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Review the owner-observed administrative grant constraints for a principal.
          </Text>
        </Box>
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Access review unavailable</h2>
          <p>
            The owner could not return a readable review for this workspace. Check your authority or
            verify your identity and try again.
          </p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <>
          {query.isLoading ? (
            <DetailsSkeleton
              labels={['Principal', 'Recorded state', 'Observed']}
              status="Loading access review…"
            />
          ) : (
            page && (
              <>
                <h2 className="mb-3 text-base font-semibold">Principal</h2>
                <dl className="m-0 max-w-[1000px]">
                  <DetailRow
                    label="Principal ID"
                    help="The exact principal selected for this owner review."
                  >
                    <CopyValue value={page.subject.id} label="principal ID" />
                  </DetailRow>
                  <DetailRow
                    label="Recorded state"
                    help="The principal state observed by the owner."
                  >
                    <StatusBadge label={page.subject.state} />
                  </DetailRow>
                  <DetailRow label="Observed" help="When the owner read these grant constraints.">
                    {new Date(page.observedAt).toLocaleString()}
                  </DetailRow>
                </dl>
              </>
            )
          )}
          <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
            This is a non-authoritative review of administrative grant constraints. It does not
            determine event visibility or runtime access; every request is authorized separately.
          </Text>
          <Flex className="toolbar mt-8">
            <h2 className="text-base font-semibold">Authority paths</h2>
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(page?.nextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setExpanded(null);
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setExpanded(null);
                setHistory([...history, cursor]);
                setCursor(page?.nextCursor ?? null);
              }}
            />
          </Flex>
          <DataTable className="table-fixed min-w-[680px]" busy={query.isLoading}>
            <thead>
              <tr>
                <th>Type</th>
                <th>Grant</th>
                <th>Administrative constraints</th>
                <th>Valid until</th>
              </tr>
            </thead>
            {query.isLoading ? (
              <TableSkeleton columns={4} />
            ) : (
              <tbody>
                {page?.items.map((path) => {
                  const effect = path.grant.effect,
                    kind = effect.principalId ? 'Assignment' : 'Delegation',
                    open = expanded === effect.id;
                  return (
                    <Fragment key={effect.id}>
                      <tr>
                        <td>
                          <button
                            type="button"
                            className="inline-flex cursor-pointer items-center gap-[8px] border-0 bg-transparent p-0 text-left font-semibold [overflow-wrap:anywhere] text-[var(--blue)] [&>svg]:shrink-0 [&>svg]:-rotate-90 [&>svg]:transition-transform [&>svg.turned]:rotate-0"
                            aria-expanded={open}
                            onClick={() => setExpanded(open ? null : effect.id)}
                          >
                            <ChevronDown size={16} className={open ? 'turned' : ''} />
                            {kind}
                          </button>
                        </td>
                        <td>
                          <CopyValue value={effect.id} label={`${kind.toLowerCase()} ID`} />
                        </td>
                        <td>
                          <StatusBadge
                            label={path.current ? 'Within grant bounds' : 'Not current'}
                          />
                        </td>
                        <td>
                          {path.constraints.validUntil
                            ? new Date(path.constraints.validUntil).toLocaleString()
                            : 'No fixed end'}
                        </td>
                      </tr>
                      {open && (
                        <tr className="[&>td]:bg-[var(--ui-subtle)] [&>td]:px-[30px] [&>td]:py-[18px]">
                          <td colSpan={4}>
                            <dl className="m-0 max-w-[1000px]">
                              <DetailRow
                                label="Valid from"
                                help="The start of the owner-observed grant intersection."
                              >
                                {new Date(path.constraints.validFrom).toLocaleString()}
                              </DetailRow>
                              <DetailRow
                                label="Independent approval"
                                help="Whether these grant constraints require maker-checker approval."
                              >
                                {path.constraints.makerCheckerRequired
                                  ? 'Required'
                                  : 'Not required by these grants'}
                              </DetailRow>
                              <DetailRow
                                label="Fresh authentication"
                                help="Whether these grant constraints require step-up authentication."
                              >
                                {path.constraints.stepUpRequired
                                  ? 'Required'
                                  : 'Not required by these grants'}
                              </DetailRow>
                              <DetailRow
                                label="Assignment"
                                help="The root assignment for this authority path."
                              >
                                {/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
                                  path.assignmentId,
                                ) && (
                                  <Link
                                    href={`/assignments/${path.assignmentId}`}
                                    className="mr-2 font-semibold"
                                  >
                                    View assignment
                                  </Link>
                                )}
                                <CopyValue value={path.assignmentId} label="root assignment ID" />
                              </DetailRow>
                              <DetailRow
                                label="Envelope"
                                help="The authority envelope in this observed path."
                              >
                                <CopyValue value={path.envelopeId} label="envelope ID" />
                              </DetailRow>
                            </dl>
                            <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
                              <summary>View grant constraints</summary>
                              <dl className="m-0 max-w-[1000px]">
                                <DetailRow
                                  label="Administrative actions"
                                  help="The owner-observed administrative action intersection."
                                >
                                  {path.constraints.actionIntentIds.length ? (
                                    <BoundedReferences
                                      values={path.constraints.actionIntentIds}
                                      label="administrative actions"
                                    />
                                  ) : (
                                    'None'
                                  )}
                                </DetailRow>
                                <DetailRow
                                  label="Resources"
                                  help="The owner-observed resource intersection."
                                >
                                  {path.constraints.resourceIds.length ? (
                                    <BoundedReferences
                                      values={path.constraints.resourceIds}
                                      label="resource references"
                                    />
                                  ) : (
                                    'None'
                                  )}
                                </DetailRow>
                                <DetailRow
                                  label="Risk classes"
                                  help="The owner-observed risk-class intersection."
                                >
                                  {path.constraints.riskClasses.join(', ') || 'None'}
                                </DetailRow>
                                <DetailRow
                                  label="Grant revision"
                                  help="The reviewed owner grant revision."
                                >
                                  {path.grant.revision}
                                </DetailRow>
                              </dl>
                            </details>
                            {path.reasons.length > 0 && (
                              <Box className="mt-3">
                                <h3 className="text-sm font-semibold">Constraint findings</h3>
                                <ul className="mt-2 list-disc pl-5 text-sm text-[var(--ui-muted)]">
                                  {path.reasons.map((reason) => (
                                    <li key={reason}>
                                      {reasons[reason] ??
                                        'This authority path requires investigation.'}
                                    </li>
                                  ))}
                                </ul>
                              </Box>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            )}
          </DataTable>
          {page?.items.length === 0 && (
            <Box className="state mt-2">
              <Inbox size={26} />
              <h2>No authority paths on this page</h2>
              <p>
                No assignments or delegation paths were returned on this page for this principal in
                this privacy context.
              </p>
            </Box>
          )}
        </>
      )}
    </Box>
  );
}
