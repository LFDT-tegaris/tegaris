'use client';
import { BackLink } from './back-link';
import { ParticipantReadVerification } from '../lib/participant-read-verification';
import { ParticipantReadVerificationPanel } from './participant-read-verification';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { Box, Button, Flex, Skeleton, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { loadRole } from '../lib/roles';
import { simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
export function RoleDetail({ id }: { id: string }) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const query = useQuery({
    queryKey: ['role-detail', ...actorKey(session.data), id],
    enabled: Boolean(actor),
    queryFn: ({ signal }) => {
      if (!actor) throw Error('No workspace');
      return loadRole(actor, id, signal);
    },
    refetchOnWindowFocus: false,
    retry: (count, error) => !(error instanceof ParticipantReadVerification) && count < 2,
  });
  const role = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/roles">Roles</BackLink>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>
            <ShieldCheck
              size={25}
              className="mr-2 inline align-[-3px] text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <Skeleton asChild loading={query.isLoading}>
              <span>{role?.displayName ?? 'Role details'}</span>
            </Skeleton>
          </h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Participant role owner record</Text>
        </Box>
        {role?.state === 'ACTIVE' ? (
          <Link className="secondary" href={`/roles/manage?archive=${id}`}>
            Archive role
          </Link>
        ) : null}
      </Flex>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['State', 'Role class', 'Origin', 'Runtime capabilities']}
          status="Loading role…"
        />
      ) : actor && query.error instanceof ParticipantReadVerification ? (
        <ParticipantReadVerificationPanel
          key={query.error.step.resourceDigest}
          actor={actor}
          error={query.error}
          retry={query.refetch}
          description="Verify your authenticator to view this role."
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Role unavailable</h2>
          <p>The owner did not return a readable role for this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : role ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="State" help="The owner-recorded lifecycle state of this role.">
              <StatusBadge label={role.state} />
            </DetailRow>
            <DetailRow label="Role class" help="The owner-recorded role class, when provided.">
              {role.roleClass ?? 'Not specified'}
            </DetailRow>
            {role.origin && (
              <DetailRow label="Origin" help="How this role was recorded by the owner.">
                {role.origin}
              </DetailRow>
            )}
            <DetailRow
              label="Runtime capabilities"
              help="Runtime capability identifiers configured on this role, if any."
            >
              {role.runtimeCapabilityIds?.length ? (
                <span className="break-all">{role.runtimeCapabilityIds.join(', ')}</span>
              ) : (
                'None recorded'
              )}
            </DetailRow>
          </dl>
          <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
            <summary>View technical details</summary>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Role ID" help="The exact role identifier returned by the owner.">
                <CopyValue value={role.roleId} label="role ID" />
              </DetailRow>
              <DetailRow label="Revision" help="The role owner's revision.">
                {role.revision}
              </DetailRow>
              <DetailRow
                label="Action intents"
                help="Administrative action intent identifiers recorded for the role."
              >
                {role.actionIntentIds.length ? (
                  <span className="break-all">{role.actionIntentIds.join(', ')}</span>
                ) : (
                  'None recorded'
                )}
              </DetailRow>
            </dl>
          </details>
          <Text className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
            A role record does not establish a current assignment, installed Identity or effective
            access.
          </Text>
        </>
      ) : null}
    </Box>
  );
}
