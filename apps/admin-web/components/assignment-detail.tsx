'use client';
import { BackLink } from './back-link';
import {
  ParticipantReadVerification,
  throwParticipantReadVerification,
} from '../lib/participant-read-verification';
import { ParticipantReadVerificationPanel } from './participant-read-verification';
import { loadRoleSummary } from '../lib/roles';
import { verifySessionActor } from '../lib/verify-session-actor';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowUpRight, UsersRound } from 'lucide-react';
import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { CopyValue } from './copy-value';
import { BoundedReferences } from './bounded-references';
import { DetailRow } from './info';
import { RoleLink } from './role-link';
import { PrincipalReference } from './principal-reference';
import { actorKey, useSession } from './session';
const revision = z.string().regex(/^(?:0|[1-9][0-9]*)$/);
const assignment = z.object({
  id: z.uuid(),
  participantId: z.uuid(),
  principalId: z.uuid(),
  authorityEnvelopeId: z.uuid(),
  roleId: z
    .string()
    .regex(/^urn:openpc:role:[0-9a-f-]{36}$/)
    .optional(),
  privacyDomainIds: z.array(z.uuid()).length(1),
  state: z.enum(['PROPOSED', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED']),
  validFrom: z.string().datetime(),
  validUntil: z.string().datetime().nullable(),
  scopeDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  delegationEpoch: revision,
  actionIntentIds: z.array(z.string()),
  capabilityIds: z.array(z.string()),
  resourceIds: z.array(z.string()),
  riskClasses: z.array(z.string()),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
  onwardDelegationDepth: z.number().int(),
});
const result = z.object({
  actor: simulationActor,
  effect: z.object({ effect: assignment, revision }),
});
export function AssignmentDetail({ id }: { id: string }) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const query = useQuery({
    queryKey: ['assignment-detail', ...actorKey(session.data), id],
    enabled: Boolean(actor),
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('No workspace');
      const params = new URLSearchParams({
        read: 'resource',
        kind: 'assignment',
        grantId: id,
      });
      const response = await fetch(`/api/v1/ui/grant-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      await throwParticipantReadVerification(response, actor, id);
      if (!response.ok) throw Error('Assignment unavailable');
      const value = result.parse(await response.json());
      const grant = value.effect.effect;
      if (
        !sameSimulationActor(actor, value.actor) ||
        grant.id !== id ||
        grant.participantId !== actor.participantId ||
        grant.privacyDomainIds[0] !== actor.privacyDomainId
      )
        throw Error('Assignment context changed');
      await verifySessionActor(actor, session.data?.contextMode, signal);
      return value.effect;
    },
    refetchOnWindowFocus: false,
    retry: (count, error) => !(error instanceof ParticipantReadVerification) && count < 2,
  });
  const record = query.isError ? undefined : query.data;
  const roleId = record?.effect.roleId;
  const role = useQuery({
    queryKey: ['role-summary-detail', ...actorKey(session.data), roleId?.slice(-36)],
    enabled: !!actor && !!roleId,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!actor || !roleId) throw Error('Role unavailable');
      return loadRoleSummary(actor, roleId.slice(-36), signal);
    },
  });
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/assignments">Permission assignments</BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            <UsersRound
              size={25}
              className="mr-2 inline align-[-3px] text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            Assignment details
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Exact assignment owner record</Text>
        </Box>
        {record?.effect.state === 'ACTIVE' &&
          record.effect.resourceIds.length > 1 &&
          record.effect.actionIntentIds.length === 0 &&
          record.effect.capabilityIds.length > 0 &&
          record.effect.onwardDelegationDepth === 0 && (
            <Link
              className="secondary"
              href={`/assignments/manage?revoke=${id}&kind=assignment&mode=narrow-scope`}
            >
              Edit scope
            </Link>
          )}
        {record?.effect.state === 'ACTIVE' || record?.effect.state === 'SUSPENDED' ? (
          <Link className="secondary" href={`/assignments/manage?revoke=${id}&kind=assignment`}>
            Revoke grant
          </Link>
        ) : null}
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Assignment ID', 'State', 'Principal', 'Role', 'Valid from', 'Valid until']}
          status="Loading assignment…"
        />
      ) : actor && query.error instanceof ParticipantReadVerification ? (
        <ParticipantReadVerificationPanel
          key={query.error.step.resourceDigest}
          actor={actor}
          error={query.error}
          retry={query.refetch}
          description="Verify your authenticator to view this assignment."
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Assignment unavailable</h2>
          <p>
            The owner did not return a readable assignment for this workspace. Check the exact
            record and your authority in Workbench.
          </p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : record ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Assignment ID"
              help="The exact assignment returned by the grant owner."
            >
              <CopyValue value={record.effect.id} label="assignment ID" />
            </DetailRow>
            <DetailRow
              label="State"
              help="The recorded lifecycle state of this assignment. Current authority may be narrower."
            >
              <StatusBadge label={record.effect.state} />
            </DetailRow>
            <DetailRow label="Principal" help="The subject associated with this assignment.">
              {actor && (
                <PrincipalReference
                  actor={actor}
                  reference={record.effect.principalId}
                  label="principal ID"
                />
              )}
            </DetailRow>
            <DetailRow label="Role" help="The role referenced by the owner assignment, if present.">
              {record.effect.roleId ? (
                <RoleLink roleId={record.effect.roleId} label={role.data?.displayName} />
              ) : (
                'Not specified'
              )}
            </DetailRow>
            <DetailRow label="Valid from" help="The assignment's recorded starting time.">
              {new Date(record.effect.validFrom).toLocaleString()}
            </DetailRow>
            <DetailRow label="Valid until" help="The assignment's recorded ending time, if any.">
              {record.effect.validUntil
                ? new Date(record.effect.validUntil).toLocaleString()
                : 'No fixed end date'}
              {record.effect.validUntil && Date.parse(record.effect.validUntil) < Date.now() && (
                <span className="ml-2 text-xs text-[var(--ui-warning)]">
                  Past validity (device clock)
                </span>
              )}
            </DetailRow>
          </dl>
          <h2 className="mt-7 mb-3 text-base font-semibold">Recorded scope</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Runtime capabilities"
              help="The capabilities recorded on this assignment."
            >
              {record.effect.capabilityIds.length ? (
                <BoundedReferences
                  values={record.effect.capabilityIds}
                  label="runtime capabilities"
                />
              ) : (
                'None recorded'
              )}
            </DetailRow>
            <DetailRow
              label="Administrative actions"
              help="The administrative actions recorded on this assignment."
            >
              {record.effect.actionIntentIds.length ? (
                <BoundedReferences
                  values={record.effect.actionIntentIds}
                  label="administrative actions"
                />
              ) : (
                'None recorded'
              )}
            </DetailRow>
            <DetailRow label="Resources" help="The assignment's recorded resource bounds.">
              <BoundedReferences values={record.effect.resourceIds} label="resources" />
            </DetailRow>
            <DetailRow label="Risk classes" help="The assignment's recorded risk bounds.">
              <BoundedReferences values={record.effect.riskClasses} label="risk classes" />
            </DetailRow>
            <DetailRow
              label="Independent review"
              help="Whether the recorded scope requires maker/checker review."
            >
              {record.effect.makerCheckerRequired ? 'Required' : 'Not required by this scope'}
            </DetailRow>
            <DetailRow label="Step-up" help="Whether the recorded scope requires step-up.">
              {record.effect.stepUpRequired ? 'Required' : 'Not required by this scope'}
            </DetailRow>
            <DetailRow label="Delegation depth" help="Maximum permitted onward delegation depth.">
              {record.effect.onwardDelegationDepth}
            </DetailRow>
          </dl>
          <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
            <summary>View technical details</summary>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow
                label="Authority envelope"
                help="The authority envelope referenced by this assignment."
              >
                <CopyValue
                  value={record.effect.authorityEnvelopeId}
                  label="authority envelope ID"
                />
              </DetailRow>
              <DetailRow
                label="Scope digest"
                help="The digest for the assignment's recorded scope."
              >
                <CopyValue value={record.effect.scopeDigest} label="scope digest" />
              </DetailRow>
              <DetailRow label="Revision" help="The grant owner's revision.">
                {record.revision}
              </DetailRow>
              <DetailRow label="Delegation epoch" help="The owner-recorded delegation epoch.">
                {record.effect.delegationEpoch}
              </DetailRow>
            </dl>
          </details>
          <Link
            className="mt-[20px] inline-flex items-center gap-[4px] text-[13px] text-[var(--blue)]"
            href={`/principals/${record.effect.principalId}/access`}
          >
            Review administrative authority <ArrowUpRight size={14} />
          </Link>
          <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
            Assignment state and validity do not establish installed Identity or effective access
            for a runtime request.
          </Text>
        </>
      ) : null}
    </Box>
  );
}
