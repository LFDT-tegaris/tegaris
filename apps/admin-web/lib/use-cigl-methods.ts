'use client';

import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { sameSimulationActor, simulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';
import { loadRoles } from './roles';

const pageSchema = z.object({
  actor: simulationActor,
  nextCursor: z.string().nullable(),
  items: z.array(
    z.object({
      category: z.literal('methods'),
      record: z.object({
        contractMethodPolicyId: z.string(),
        runtimeBindingId: z.string(),
        canonicalSignature: z.string(),
        selector: z.string(),
        revision: z.string(),
        requiredRoles: z.array(z.string()),
        approvalRequirement: z.string(),
        state: z.string(),
      }),
    }),
  ),
});

export function useCiglRoleNames(actor: SimulationActor, enabled: boolean) {
  return useQuery({
    queryKey: [
      'cigl-method-role-names',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ],
    enabled,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => loadRoles(actor, '', 'ALL', null, signal),
  });
}

export function ciglMethodLabel(
  record: z.infer<typeof pageSchema>['items'][number]['record'],
  roles: Awaited<ReturnType<typeof loadRoles>>['items'] = [],
) {
  const names = record.requiredRoles.map(
    (id) =>
      roles.find(({ effect }) => effect.roleId === id)?.effect.displayName ??
      `Role …${id.slice(-6)}`,
  );
  const approval =
    record.approvalRequirement === 'NONE'
      ? 'No approval'
      : record.approvalRequirement === 'SINGLE'
        ? 'Single approval'
        : record.approvalRequirement === 'MAKER_CHECKER'
          ? 'Maker-checker approval'
          : record.approvalRequirement;
  return `${record.canonicalSignature} · …${record.contractMethodPolicyId.slice(-6)} · ${names.length ? names.join(', ') : 'No roles'} · ${approval}`;
}

export function useCiglMethods(actor: SimulationActor, binding: string, enabled: boolean) {
  return useQuery({
    queryKey: [
      'cigl-grant-method-options',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      binding,
    ],
    enabled: enabled && !!binding,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const found: z.infer<typeof pageSchema>['items'] = [],
        seen = new Set<string>();
      let cursor: string | undefined;
      do {
        const params = new URLSearchParams({
          category: 'methods',
          view: 'summary',
          field: 'runtimeBindingId',
          value: binding,
          limit: '25',
          ...(cursor ? { cursor } : {}),
        });
        const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
          cache: 'no-store',
          signal,
        });
        const page = pageSchema.parse(response.ok ? await response.json() : undefined);
        if (
          !sameSimulationActor(page.actor, actor) ||
          page.items.some(({ record }) => record.runtimeBindingId !== binding)
        )
          throw Error('Method context changed');
        found.push(
          ...page.items.filter(({ record }) => ['PREPARED', 'ACTIVE'].includes(record.state)),
        );
        cursor = page.nextCursor ?? undefined;
        if (cursor && (seen.has(cursor) || seen.size >= 100)) throw Error('Method list incomplete');
        if (cursor) seen.add(cursor);
      } while (cursor);
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return found;
    },
  });
}
