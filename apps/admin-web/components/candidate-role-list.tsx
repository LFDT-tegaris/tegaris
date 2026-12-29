'use client';
import { Flex } from '@chakra-ui/react';
import { useQueries } from '@tanstack/react-query';
import type { SimulationActor } from '../lib/event-simulation';
import { loadRoleSummary } from '../lib/roles';
import { RoleLink } from './role-link';

/** Resolve only the role references shown in the selected candidate. */
export function CandidateRoleList({ actor, roles }: { actor: SimulationActor; roles: string[] }) {
  const ids = [...new Set(roles.filter((role) => /^urn:openpc:role:[0-9a-f-]{36}$/u.test(role)))];
  const scope = [
    actor.sessionId,
    'PARTICIPANT',
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const names = useQueries({
    queries: ids.map((roleId) => ({
      queryKey: ['role-summary-detail', ...scope, roleId.slice(-36)],
      staleTime: 60_000,
      refetchOnWindowFocus: false,
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        loadRoleSummary(actor, roleId.slice(-36), signal),
    })),
  });
  return (
    <Flex className="flex-wrap items-center gap-x-4 gap-y-1">
      {roles.map((roleId, index) => (
        <RoleLink
          key={`${roleId}:${index}`}
          roleId={roleId}
          label={names[ids.indexOf(roleId)]?.data?.displayName}
        />
      ))}
    </Flex>
  );
}
