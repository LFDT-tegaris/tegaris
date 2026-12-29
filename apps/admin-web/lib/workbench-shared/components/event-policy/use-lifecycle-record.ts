'use client';
import { useQuery } from '@tanstack/react-query';
import { eventReadCachePolicy } from './read-cache-policy';
import { z } from 'zod';
import {
  eventLifecycleRepresentation,
  eventPolicyLifecycleReadSchema,
} from '../../../../../../services/module-registry/src/event-policy-read-contract';
import { eventActorKey, eventActorSchema } from '../../lib/event-contracts';
import type { PolicyWorkflowActorBinding } from '../policy-workflow-storage';

const responseSchema = z.strictObject({
  actor: eventActorSchema,
  record: eventPolicyLifecycleReadSchema,
});
export type EventLifecycleRecord = z.infer<typeof eventPolicyLifecycleReadSchema>;

export function useEventLifecycleRecord(
  actor: PolicyWorkflowActorBinding,
  versionId: string,
  policySetId?: string,
) {
  const actorKey = eventActorKey(actor);
  const query = useQuery({
    ...eventReadCachePolicy,
    queryKey: [
      'event-policy-record',
      actorKey,
      versionId,
      policySetId ?? null,
      eventLifecycleRepresentation,
    ],
    queryFn: async ({ signal }) => {
      const parameters = new URLSearchParams({
        versionId,
        representation: eventLifecycleRepresentation,
      });
      const response = await fetch(`/api/v1/ui/event-policy-records?${parameters}`, {
        cache: 'no-store',
        signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
      });
      if (!response.ok) throw Error('Event version unavailable');
      const result = responseSchema.parse(await response.json());
      if (
        eventActorKey(result.actor) !== actorKey ||
        result.record.policyVersionId !== `urn:openpc:policy-version:${versionId}` ||
        (policySetId !== undefined && result.record.policySetId !== policySetId)
      )
        throw Error('Event version context changed');
      return result.record;
    },
  });
  // A failed revalidation must not keep presenting an earlier authorized result.
  const failed = query.isError;
  return {
    record: failed ? undefined : query.data,
    status: failed
      ? 'The authorized event version is unavailable. Reload its owner record.'
      : query.data
        ? ''
        : 'Loading the immutable event version…',
    failed,
    reload: () => {
      void query.refetch();
    },
  };
}

export type EventLifecycleRead = ReturnType<typeof useEventLifecycleRecord>;
