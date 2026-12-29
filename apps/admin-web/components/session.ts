'use client';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
const schema = z
  .object({
    authenticated: z.boolean(),
    enabled: z.boolean().optional(),
    sessionId: z.string().nullable().optional(),
    contextMode: z.string().optional(),
    presentation: z
      .object({ principalKind: z.string(), participantName: z.string().optional() })
      .passthrough()
      .optional(),
    participantId: z.string().nullable().optional(),
    principalId: z.string().nullable().optional(),
    privacyDomainId: z.string().nullable().optional(),
    contextEpoch: z.string().nullable().optional(),
    availableContexts: z
      .array(z.object({ participantId: z.uuid(), privacyDomainId: z.uuid() }).strict())
      .optional(),
  })
  .passthrough();
export function useSession() {
  return useQuery({
    queryKey: ['session'],
    queryFn: async ({ signal }) => {
      const response = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (response.status === 401 || response.status === 403) return { authenticated: false };
      if (!response.ok) throw new Error('The session service is temporarily unavailable.');
      return schema.parse(await response.json());
    },
  });
}
export function actorKey(session: z.infer<typeof schema> | undefined) {
  return [
    session?.sessionId,
    session?.contextMode,
    session?.principalId,
    session?.participantId,
    session?.privacyDomainId,
    session?.contextEpoch,
  ];
}
